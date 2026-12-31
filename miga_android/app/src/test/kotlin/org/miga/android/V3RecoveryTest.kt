package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.miga.android.V3Recovery.Action

class V3RecoveryTest {
    @Test fun screenOnChecksEvenWhenReceiveLoopKeptRunningDuringSleep() {
        val recovery = V3Recovery(0)
        repeat(380) { assertEquals(Action.NORMAL, recovery.check(it * 150L)) }
        recovery.screenOn(57_000)
        assertEquals(Action.PROBE, recovery.check(57_150))
        recovery.probeSent()
        recovery.screenOn(58_000)
        assertEquals(Action.WAIT, recovery.check(58_150))
        assertEquals(Action.RESTART, recovery.check(59_250))
    }

    @Test fun screenOnPreservesRepliesAndOngoingResume() {
        val recovery = V3Recovery(0)
        recovery.screenOn(45_000)
        recovery.replied(45_100)
        assertEquals(Action.NORMAL, recovery.check(48_000))
        recovery.resuming(49_000)
        recovery.screenOn(50_000)
        assertEquals(Action.WAIT, recovery.check(61_000))
        recovery.resumed(62_000)
        assertEquals(Action.NORMAL, recovery.check(63_000))
    }

    @Test fun checksAfterSleepWithoutWaitingForUserTraffic() {
        val recovery = V3Recovery(0)
        repeat(200) { assertEquals(Action.NORMAL, recovery.check(it * 5_000L)) }
        val wake = 1_503_000L
        assertEquals(Action.PROBE, recovery.check(wake))
        recovery.probeSent()
        assertEquals(Action.WAIT, recovery.check(wake + 150))
        assertEquals(Action.WAIT, recovery.check(wake + 2_249))
        assertEquals(Action.RESTART, recovery.check(wake + 2_250))
        assertTrue(recovery.restart)
    }

    @Test fun expiredAllocationSkipsProbes() {
        assertEquals(Action.PROBE, V3Recovery(0).check(599_999))
        assertEquals(Action.RESTART, V3Recovery(0).check(600_000))
        assertEquals(Action.RESTART, V3Recovery(0).check(28_800_000))
    }

    @Test fun busyControlChannelRetriesWithoutExtendingDeadline() {
        val recovery = V3Recovery(0)
        assertEquals(Action.PROBE, recovery.check(90_000))
        assertEquals(Action.PROBE, recovery.check(90_150))
        assertEquals(Action.RESTART, recovery.check(92_250))
    }

    @Test fun replyBeforeOrAfterWakeCheckKeepsTheSession() {
        val recovery = V3Recovery(0)
        recovery.replied(90_000)
        assertEquals(Action.NORMAL, recovery.check(91_000))
        assertEquals(Action.PROBE, recovery.check(151_000))
        recovery.replied(152_000)
        assertEquals(Action.NORMAL, recovery.check(161_000))
        assertFalse(recovery.restart)
    }

    @Test fun failedResumeRechecksTheOldPathAndCannotPostponeRestart() {
        val recovery = V3Recovery(0)
        recovery.resuming(1_000)
        assertEquals(Action.WAIT, recovery.check(5_000))
        recovery.resumeFailed(6_000)
        assertEquals(Action.PROBE, recovery.check(6_150))
        recovery.resumeFailed(7_000)
        assertEquals(Action.RESTART, recovery.check(8_250))
    }

    @Test fun successfulResumeClearsWakeChecks() {
        val recovery = V3Recovery(0)
        assertEquals(Action.PROBE, recovery.check(90_000))
        recovery.resuming(91_000)
        assertEquals(Action.WAIT, recovery.check(95_000))
        recovery.resumed(96_000)
        assertEquals(Action.NORMAL, recovery.check(100_000))
    }

    @Test fun stalledResumeHasABoundedLifetime() {
        val recovery = V3Recovery(0)
        recovery.resuming(1_000)
        recovery.resuming(21_000)
        assertEquals(Action.WAIT, recovery.check(35_999))
        assertEquals(Action.RESTART, recovery.check(36_000))
    }
}
