package org.miga.core

import java.io.Closeable

interface PacketDevice : Closeable {
    /** Returns null after close. */
    fun read(): ByteArray?
    fun read(receivedAtNanos: LongArray): ByteArray? = read()
    fun write(packet: ByteArray)
    fun write(packet: ByteArray, submittedAtNanos: LongArray) = write(packet)
}

data class ReceivedDatagram(val bytes: ByteArray, val sourceIp: Int, val sourcePort: Int, val receivedAtNanos: Long? = null)

enum class TcpWait { PATH_CHANGE, SEND_FAILURE }

class DeferredTcp(val receivedAtNanos: Long, val reason: TcpWait, private val finish: (Long?) -> Unit) {
    fun submitted(atNanos: Long) = finish(atNanos - receivedAtNanos)
    fun dropped() = finish(null)
}

interface DatagramTransport : Closeable {
    fun deferTcp(packet: ByteArray, observation: DeferredTcp): Boolean = false
    fun receive(): ReceivedDatagram?
    fun send(bytes: ByteArray, destinationPort: Int)
    fun send(bytes: ByteArray, destinationPort: Int, submittedAtNanos: LongArray) = send(bytes, destinationPort)
}

data class PacketDelayStats(val samples: Long = 0, val maxNanos: Long = 0, val over50Millis: Long = 0) {
    internal fun record(nanos: Long) = PacketDelayStats(samples + 1, maxOf(maxNanos, nanos),
        over50Millis + if (nanos > 50_000_000) 1 else 0)

    operator fun plus(other: PacketDelayStats) = PacketDelayStats(samples + other.samples,
        maxOf(maxNanos, other.maxNanos), over50Millis + other.over50Millis)
}

data class InputDrops(val queue: Long = 0, val malformed: Long = 0, val oversized: Long = 0)

data class TunnelStats(
    val sent: Long = 0, val received: Long = 0, val malformed: Long = 0,
    val fragments: Long = 0, val unknownEndpoint: Long = 0,
    val unknownFlow: Long = 0, val oversized: Long = 0,
    val encodeDrops: Long = 0, val unansweredSinceMillis: Long = 0, val lastReplyMillis: Long = 0,
    val error: String? = null,
    val outboundDelay: PacketDelayStats = PacketDelayStats(),
    val inboundDelay: PacketDelayStats = PacketDelayStats(),
    val recoveredTcp: Long = 0,
    val deferredTcpDrops: Long = 0,
    val pathWaitOver100: Long = 0,
    val retryOver100: Long = 0,
)
