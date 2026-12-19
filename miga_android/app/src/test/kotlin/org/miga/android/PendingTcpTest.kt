package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.miga.core.DeferredTcp
import org.miga.core.TcpWait

class PendingTcpTest {
    private val pending = PendingTcp()
    private val results = mutableListOf<Long?>()
    private fun offer(packet: ByteArray, now: Long) = pending.offer(packet, now,
        DeferredTcp(10L, TcpWait.PATH_CHANGE) { results.add(it) })
    private fun packet(seq: Int, ipv6: Boolean = false, flags: Int = 16): ByteArray {
        val offset = if (ipv6) 40 else 20
        return ByteArray(offset + 21).apply {
            this[0] = if (ipv6) 0x60 else 0x45
            this[if (ipv6) 5 else 3] = if (ipv6) 21 else size.toByte()
            this[if (ipv6) 6 else 9] = 6
            this[offset + 7] = seq.toByte()
            this[offset + 12] = 0x50
            this[offset + 13] = flags.toByte()
            this[lastIndex] = seq.toByte()
        }
    }

    private fun drain(now: Long) = mutableListOf<Int>().apply {
        pending.drain(now) { add(it.last().toInt()); 120_000_010L }
    }

    @Test fun keepsBothFamiliesAndCoalescesRetransmissions() {
        val bytes = packet(1)
        assertTrue(offer(bytes, 0))
        assertTrue(offer(packet(1, true), 1))
        assertTrue(offer(packet(2), 2))
        assertTrue(offer(bytes, 3))
        bytes[bytes.lastIndex] = 7
        assertEquals(listOf(1, 1, 2), drain(4))
        assertTrue(drain(5).isEmpty())
        assertEquals(listOf(null, 120_000_000L, 120_000_000L, 120_000_000L), results)
    }

    @Test fun limitsAgeAndCount() {
        repeat(32) { assertTrue(offer(packet(it), 0)) }
        assertFalse(offer(packet(33), 1))
        assertTrue(offer(packet(1), 2))
        assertEquals(listOf(1), drain(8_000))
    }

    @Test fun excludesUdpAndClearsResetFlowOnly() {
        assertFalse(offer(packet(1).apply { this[9] = 17; this[27] = 21 }, 0))
        assertFalse(offer(ByteArray(1281), 0))
        offer(packet(2), 0)
        offer(packet(3, true), 0)
        assertFalse(offer(packet(4, flags = 4), 1))
        assertEquals(listOf(3), drain(2))
        offer(packet(1), 3)
        pending.clear()
        assertTrue(drain(4).isEmpty())
    }

    @Test fun failedFlushCannotLeakIntoNextGeneration() {
        offer(packet(1), 0)
        offer(packet(2), 0)
        assertTrue(runCatching { pending.drain(2) { error("send") } }.isFailure)
        assertTrue(drain(3).isEmpty())
        assertEquals(listOf(null, null), results)
    }
}
