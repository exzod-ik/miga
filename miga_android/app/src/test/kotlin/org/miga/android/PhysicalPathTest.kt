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

    private fun address(last: Int) = InetAddress.getByAddress(byteArrayOf(10, 0, 2, last.toByte()))

    @Test fun networkHandleOrTypeChangeRebindsOnFirstObservation() {
        val gate = PhysicalPathRebindGate()
        gate.confirm(wifi)
        assertTrue(gate.requiresRebind(wifi.copy(networkHandle = 102L), 1_000L))
        gate.confirm(cellular)
        assertTrue(gate.requiresRebind(wifi, 1_001L))
        // A pending address settle window must not delay a network change.
        gate.confirm(wifi)
        assertFalse(gate.requiresRebind(wifi.copy(source = address(17)), 2_000L))
        assertTrue(gate.requiresRebind(cellular, 2_100L))
    }

    @Test fun transientUnknownAfterNetworkChangeKeepsTheConfirmedPathThenRebinds() {
        val gate = PhysicalPathRebindGate()
        gate.confirm(wifi)
        // During the handover both networks are visible but the new source is not in
        // LinkProperties yet, so the observation is ambiguous and must not replace
        // the confirmed path or pick a candidate by transport type.
        val duringHandover = listOf(
            PhysicalCandidate(wifi.networkHandle, wifi.egress, emptyList()),
            PhysicalCandidate(cellular.networkHandle, cellular.egress, emptyList()))
        val unknown = observePhysicalPath(duringHandover, cellular.source)
        assertEquals(null, unknown)
        assertFalse(gate.requiresRebind(unknown, 1_000L))
        assertFalse(gate.requiresRebind(null, 6_000L))
        assertEquals(wifi, gate.path)
        // Once the new network advertises the source, the confirmed handle/type
        // changed, so no settle delay applies.
        val handover = listOf(
            PhysicalCandidate(wifi.networkHandle, wifi.egress, listOf(requireNotNull(wifi.source))),
            PhysicalCandidate(cellular.networkHandle, cellular.egress, listOf(requireNotNull(cellular.source))))
        assertEquals(cellular, observePhysicalPath(handover, cellular.source))
        assertTrue(gate.requiresRebind(observePhysicalPath(handover, cellular.source), 6_100L))
    }

    @Test fun failedMeasurementAfterRebindDoesNotForgetTheConfirmedPath() {
        val gate = PhysicalPathRebindGate()
        gate.confirm(wifi)
        // The next known route must configure sockets opened while the route was unknown.
        gate.confirm(null)
        assertEquals(wifi, gate.path)
        assertTrue(gate.requiresRebind(wifi, 1_000L))
        gate.confirm(wifi)
        assertFalse(gate.requiresRebind(wifi, 1_001L))
        assertTrue(gate.requiresRebind(cellular, 1_100L))
    }

    @Test fun onlyOutboundAddressChangeWaitsForAStableObservation() {
        val gate = PhysicalPathRebindGate()
        gate.confirm(wifi)
        val renewed = wifi.copy(source = address(17))
        assertFalse(gate.requiresRebind(renewed, 1_000L))
        assertFalse(gate.requiresRebind(renewed, 6_000L))
        assertFalse(gate.requiresRebind(renewed, 10_999L))
        assertTrue(gate.requiresRebind(renewed, 11_000L))
        gate.confirm(renewed)
        assertFalse(gate.requiresRebind(renewed, 11_001L))
    }

    @Test fun repeatedOutboundAddressChangesRestartTheSettleWindow() {
        val gate = PhysicalPathRebindGate()
        gate.confirm(wifi)
        val first = wifi.copy(source = address(17))
        val second = wifi.copy(source = address(18))
        assertFalse(gate.requiresRebind(first, 1_000L))
        // A different address replaces the pending one and restarts the window.
        assertFalse(gate.requiresRebind(second, 5_000L))
        assertFalse(gate.requiresRebind(first, 9_000L))
        // Returning to the confirmed address cancels the pending change entirely.
        assertFalse(gate.requiresRebind(wifi, 10_000L))
        assertFalse(gate.requiresRebind(first, 12_000L))
        assertFalse(gate.requiresRebind(first, 21_999L))
        assertTrue(gate.requiresRebind(first, 22_000L))
    }

    @Test fun unknownObservationInterruptsAddressSettling() {
        val gate = PhysicalPathRebindGate()
        gate.confirm(wifi)
        val renewed = wifi.copy(source = address(17))
        assertFalse(gate.requiresRebind(renewed, 1_000L))
        assertFalse(gate.requiresRebind(null, 6_000L))
        assertFalse(gate.requiresRebind(renewed, 11_000L))
        assertTrue(gate.requiresRebind(renewed, 21_000L))
    }

    @Test fun shortUnknownRouteMeasurementIsRetriedInsteadOfBecomingNotMobile() {
        val calls = mutableListOf<Int>()
        val pauses = mutableListOf<Long>()
        val observed = retryPhysicalMeasurement(3, 100L, { pauses += it }) {
            calls += 1
            if (calls.size < 3) null else cellular
        }
        assertEquals(cellular, observed)
        assertEquals(3, calls.size)
        assertEquals(listOf(100L, 100L), pauses)
        assertEquals(PhysicalEgress.CELLULAR, observed?.egress)

        var failed = 0
        val missing = retryPhysicalMeasurement<PhysicalPath>(3, 100L, {}) { failed++; null }
        assertEquals(null, missing)
        assertEquals(3, failed)
    }
}
