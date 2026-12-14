package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DataPathHealthTest {
    @Test fun successfulProbeAfterOneWayTrafficNeverShowsNoResponse() {
        val health = DataPathHealth()
        health.usePath(1)
        repeat(7) {
            val start = it * 25_000L
            health.sent(start)
            assertFalse(health.noResponse(start + 16_000))
            assertFalse(health.check(start + 18_000) { true })
            assertFalse(health.noResponse(start + 18_000))
            assertFalse(health.noResponse(start + 22_999))
            health.replied()
            assertFalse(health.check(start + 23_000) { error("already replied") })
            assertFalse(health.noResponse(start + 23_000))
        }
    }

    @Test fun reconnectsAfterThreeUnansweredChecks() {
        val health = DataPathHealth()
        var probes = 0
        health.usePath(1)
        fun check(now: Long) = health.check(now) { probes++; true }
        assertFalse(check(0))
        health.sent(0)
        assertFalse(check(14_999))
        assertFalse(check(15_000))
        assertFalse(check(19_999))
        assertTrue(health.noResponse(20_000))
        assertFalse(check(20_000))
        assertTrue(health.noResponse(20_000))
        assertFalse(check(25_000))
        assertTrue(health.noResponse(29_999))
        assertTrue(check(30_000))
        assertFalse(health.noResponse(30_000))
        assertEquals(3, probes)
    }

    @Test fun replyAndSessionChangeClearPendingFailures() {
        val health = DataPathHealth()
        var probes = 0
        health.usePath(1)
        health.sent(0)
        for (now in listOf(15_000L, 20_000L, 25_000L)) assertFalse(health.check(now) { probes++; true })
        health.usePath(2)
        assertFalse(health.check(30_000) { probes++; true })
        health.replied()
        assertFalse(health.check(35_000) { probes++; true })
        assertEquals(3, probes)
    }

    @Test fun idleAndLegacyTransportsDoNotProbe() {
        val health = DataPathHealth()
        health.sent(0)
        assertFalse(health.check(15_000) { error("legacy transport") })
        health.usePath(1)
        health.sent(0)
        assertFalse(health.check(60_000) { error("no recent traffic") })
    }

    @Test fun serverWithoutProbeSupportKeepsPassiveTimeout() {
        val health = DataPathHealth()
        health.usePath(1)
        health.sent(1_000)
        assertFalse(health.noResponse(16_000, passiveOnly = true))
        assertTrue(health.noResponse(16_001, passiveOnly = true))
        health.replied()
        assertFalse(health.noResponse(17_000, passiveOnly = true))
    }

    @Test fun newPathDoesNotInheritPreviousUnansweredTraffic() {
        val health = DataPathHealth()
        health.usePath(1)
        health.sent(1_000)
        assertFalse(health.check(16_000) { true })
        assertTrue(health.noResponse(21_000))
        health.usePath(2)
        assertFalse(health.noResponse(21_000))
        assertFalse(health.check(21_000) { error("previous path's traffic") })
        health.sent(21_000)
        assertFalse(health.check(36_000) { true })
        assertFalse(health.check(41_000) { true })
        assertTrue(health.noResponse(41_000))
        health.replied()
        assertFalse(health.noResponse(41_000))
    }

    @Test fun probeExceptionRequestsPathRecoveryWithoutStoppingOtherPaths() {
        val failed = DataPathHealth()
        val healthy = DataPathHealth()
        for (path in listOf(failed, healthy)) {
            path.usePath(1)
            path.sent(0)
        }
        assertTrue(failed.check(15_000) { throw java.net.SocketException("probe failed") })
        assertFalse(failed.noResponse(20_000))
        assertFalse(failed.check(20_000) { error("waiting for new traffic") })
        assertFalse(healthy.check(15_000) { true })
        healthy.replied()
        assertFalse(healthy.noResponse(20_000))
        failed.usePath(2)
        failed.sent(20_000)
        assertFalse(failed.check(35_000) { true })
        assertTrue(failed.noResponse(40_000))
    }

    @Test fun failedLocalSendsDoNotCountAsMissingServerReplies() {
        val health = DataPathHealth()
        health.usePath(1)
        health.sent(0)
        for (now in 15_000L..40_000L step 5_000) assertFalse(health.check(now) { false })
        assertFalse(health.noResponse(40_000))
        for (now in 45_000L..55_000L step 5_000) assertFalse(health.check(now) { true })
        assertFalse(health.check(59_999) { error("not yet due") })
        health.sent(55_000)
        assertTrue(health.check(60_000) { error("should escalate") })
    }
}
