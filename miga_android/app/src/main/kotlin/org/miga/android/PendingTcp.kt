package org.miga.android

import org.miga.core.FlowKey
import org.miga.core.Ipv4Packet
import org.miga.core.TunnelPacketLimits
import java.nio.ByteBuffer

internal class PendingTcp {
    private data class Segment(val flow: FlowKey, val sequence: Int, val length: Int, val flags: Int)
    private data class Entry(val bytes: ByteArray, val time: Long)
    private val pending = linkedMapOf<Segment, Entry>()

    fun offer(bytes: ByteArray, now: Long): Boolean {
        if (bytes.size > TunnelPacketLimits.MAX_INNER_PACKET) return false
        val packet = Ipv4Packet.parse(bytes, verifyChecksums = false) ?: return false
        if (packet.protocol != 6) return false
        val offset = packet.headerLength
        val flags = bytes[offset + 13].toInt() and 255
        val flow = FlowKey.from(packet)
        if (flags and 4 != 0) {
            pending.keys.removeAll { it.flow == flow }
            return false
        }
        expire(now)
        val key = Segment(flow, ByteBuffer.wrap(bytes).getInt(offset + 4),
            bytes.size - offset - packet.transportHeaderLength, flags)
        if (pending.size >= 32 && key !in pending) return false
        pending[key] = Entry(packet.bytes, now)
        return true
    }

    fun expire(now: Long) {
        if (pending.isNotEmpty()) pending.values.removeAll { now - it.time >= 8_000 }
    }

    fun drain(now: Long, send: (ByteArray) -> Unit) {
        expire(now)
        try {
            pending.values.forEach { send(it.bytes) }
        } finally {
            clear()
        }
    }

    fun clear() = pending.clear()
}
