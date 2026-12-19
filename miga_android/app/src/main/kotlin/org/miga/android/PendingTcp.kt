package org.miga.android

import org.miga.core.DeferredTcp
import org.miga.core.FlowKey
import org.miga.core.Ipv4Packet
import org.miga.core.TunnelPacketLimits
import java.nio.ByteBuffer

internal class PendingTcp {
    private data class Segment(val flow: FlowKey, val sequence: Int, val length: Int, val flags: Int)
    private data class Entry(val bytes: ByteArray, val time: Long, val observation: DeferredTcp)
    private val pending = linkedMapOf<Segment, Entry>()

    fun offer(bytes: ByteArray, now: Long, observation: DeferredTcp): Boolean {
        if (bytes.size > TunnelPacketLimits.MAX_INNER_PACKET) return false
        val packet = Ipv4Packet.parse(bytes, verifyChecksums = false) ?: return false
        if (packet.protocol != 6) return false
        val offset = packet.headerLength
        val flags = bytes[offset + 13].toInt() and 255
        val flow = FlowKey.from(packet)
        if (flags and 4 != 0) {
            discard { key, _ -> key.flow == flow }
            return false
        }
        expire(now)
        val key = Segment(flow, ByteBuffer.wrap(bytes).getInt(offset + 4),
            bytes.size - offset - packet.transportHeaderLength, flags)
        if (pending.size >= 32 && key !in pending) return false
        pending.put(key, Entry(packet.bytes, now, observation))?.observation?.dropped()
        return true
    }

    private inline fun discard(matches: (Segment, Entry) -> Boolean) {
        val iterator = pending.entries.iterator()
        while (iterator.hasNext()) {
            val (key, entry) = iterator.next()
            if (!matches(key, entry)) continue
            iterator.remove()
            entry.observation.dropped()
        }
    }

    fun expire(now: Long) {
        if (pending.isNotEmpty()) discard { _, entry -> now - entry.time >= 8_000 }
    }

    fun drain(now: Long, send: (ByteArray) -> Long?) {
        expire(now)
        try {
            val iterator = pending.values.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                val submitted = send(entry.bytes)
                iterator.remove()
                if (submitted != null) entry.observation.submitted(submitted) else entry.observation.dropped()
            }
        } finally {
            clear()
        }
    }

    fun clear() = discard { _, _ -> true }
}
