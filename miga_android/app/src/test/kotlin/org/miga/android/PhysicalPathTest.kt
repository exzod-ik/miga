package org.miga.android

import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PhysicalPathTest {
    private val wifi = PhysicalPath(100L, PhysicalEgress.WIFI, InetAddress.getByAddress(byteArrayOf(10, 0, 2, 16)))
    private val cellular = PhysicalPath(101L, PhysicalEgress.CELLULAR, InetAddress.getByAddress(byteArrayOf(10, 0, 2, 15)))

    @Test fun observedPathChangesWhileWifiRemainsThePreferredCandidate() {
        val candidates = listOf(wifi, cellular).map {
            PhysicalCandidate(it.networkHandle, it.egress, listOf(requireNotNull(it.source)))
        }
        val original = observePhysicalPath(candidates, wifi.source)
        val moved = observePhysicalPath(candidates, cellular.source)
        assertEquals(wifi, original)
        assertEquals(cellular, moved)
        assertFalse(original.requiresRebind(observePhysicalPath(candidates, wifi.source)))
        assertTrue(original.requiresRebind(moved))
        assertFalse(moved.requiresRebind(observePhysicalPath(candidates, cellular.source)))
        assertTrue(moved.requiresRebind(original))
    }

    @Test fun ambiguousObservationDoesNotReplaceAPathAndFirstKnownPathDoes() {
        val candidates = listOf(
            PhysicalCandidate(wifi.networkHandle, wifi.egress, emptyList()),
            PhysicalCandidate(cellular.networkHandle, cellular.egress, listOf(requireNotNull(cellular.source))))
        val unknown = observePhysicalPath(candidates, wifi.source)
        assertEquals(null, unknown)
        assertFalse(wifi.requiresRebind(unknown))
        assertFalse(wifi.requiresRebind(wifi.copy(source = null)))
        assertTrue(unknown.requiresRebind(observePhysicalPath(candidates, cellular.source)))
        assertTrue(cellular.copy(source = null).requiresRebind(cellular))
    }

    @Test fun clatSourceIsMatchedToAnUnambiguousUnderlyingInterface() {
        val candidates = listOf(
            PhysicalCandidate(wifi.networkHandle, wifi.egress, emptyList(), "wlan0"),
            PhysicalCandidate(cellular.networkHandle, cellular.egress, emptyList(), "rmnet0"))
        val clat = InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 0, 4))
        assertEquals(cellular.copy(source = clat), observePhysicalPath(candidates, clat, "v4-rmnet0"))
        assertEquals(null, observePhysicalPath(candidates, clat, "v4-unknown"))
    }
}
