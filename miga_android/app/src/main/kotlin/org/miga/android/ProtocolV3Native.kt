package org.miga.android

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

internal object ProtocolV3Native {
    init { System.loadLibrary("miga-v2") }
    external fun open(invitation: String, previous: Long): Long
    external fun close(handle: Long)
    external fun port(handle: Long): Int
    external fun phase(handle: Long): Int
    external fun status(handle: Long): String
    external fun generation(handle: Long): Long
    external fun poll(handle: Long): ByteArray?
    external fun earlyChannelBind(handle: Long): ByteArray?
    external fun receive(handle: Long, bytes: ByteArray): ByteArray?
    external fun encode(handle: Long, bytes: ByteArray): ByteArray?
    external fun request(handle: Long, kind: Int, high: Long, low: Long, command: ByteArray?): Boolean
    external fun reply(handle: Long): ByteArray?
    external fun replied(handle: Long): Boolean
}

internal class ProtocolV3Path(profile: ServerSession, val socket: DatagramSocket, private val server: InetAddress,
                              previous: ProtocolV3Path? = null) {
    private var handle: Long = ProtocolV3Native.open(profile.invitation, previous?.handle ?: 0L).also { check(it != 0L) }
    val port = ProtocolV3Native.port(handle)
    val generation get() = ProtocolV3Native.generation(handle)
    val status get() = ProtocolV3Native.status(handle)
    val failed get() = when (ProtocolV3Native.phase(handle)) { 10, 12 -> true; else -> false }
    val awaitingChallenge get() = ProtocolV3Native.phase(handle) == 1
    val committing get() = when (ProtocolV3Native.phase(handle)) { 7, 8, 9, 11 -> true; else -> false }
    fun tick() {
        val bytes = ProtocolV3Native.poll(handle) ?: return
        socket.send(DatagramPacket(bytes, bytes.size, server, port))
        if (ProtocolV3Native.phase(handle) == 2) {
            val bind = ProtocolV3Native.earlyChannelBind(handle) ?: return
            socket.send(DatagramPacket(bind, bind.size, server, port))
        }
    }
    fun encode(packet: ByteArray) = ProtocolV3Native.encode(handle, packet)
    fun receive(bytes: ByteArray) = ProtocolV3Native.receive(handle, bytes)
    fun replied() = ProtocolV3Native.replied(handle)
    fun queueProbe() = ProtocolV3Native.request(handle, 0, 0, 0, null)
    fun request(id: java.util.UUID, command: ByteArray): Boolean {
        if (!ProtocolV3Native.request(handle, 1, id.mostSignificantBits, id.leastSignificantBits, command)) return false
        tick()
        return true
    }
    fun reply() = ProtocolV3Native.reply(handle)
    fun close(notify: Boolean) {
        if (handle == 0L) return
        try {
            if (notify) runCatching { if (ProtocolV3Native.request(handle, 2, 0, 0, null)) tick() }
        } finally {
            ProtocolV3Native.close(handle)
            handle = 0L
            socket.close()
        }
    }
}
