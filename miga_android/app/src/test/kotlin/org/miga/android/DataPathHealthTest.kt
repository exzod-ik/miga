package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DataPathHealthTest {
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
        assertFalse(check(20_000))
        assertFalse(check(25_000))
        assertTrue(check(30_000))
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

    @Test fun newPathDoesNotInheritPreviousUnansweredTraffic() {
        val health = DataPathHealth()
        health.usePath(1)
        health.sent(1_000)
        assertTrue(health.noResponse(17_000))
        health.usePath(2)
        assertFalse(health.noResponse(17_000))
        assertFalse(health.check(17_000) { error("previous path's traffic") })
        health.sent(17_000)
        assertTrue(health.noResponse(33_000))
        health.replied()
        assertFalse(health.noResponse(33_000))
    }

    @Test fun failedLocalSendsDoNotCountAsMissingServerReplies() {
        val health = DataPathHealth()
        health.usePath(1)
        health.sent(0)
        for (now in 15_000L..40_000L step 5_000) assertFalse(health.check(now) { false })
        for (now in 45_000L..55_000L step 5_000) assertFalse(health.check(now) { true })
        assertFalse(health.check(59_999) { error("not yet due") })
        health.sent(55_000)
        assertTrue(health.check(60_000) { error("should escalate") })
    }
}
