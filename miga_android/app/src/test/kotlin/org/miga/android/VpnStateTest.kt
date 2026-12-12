package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Test
import org.miga.core.TunnelStats
import org.miga.core.ConnectionState

class VpnStateTest {
    @Test fun overallStatusPreservesServersAndUnknownOwnerDropsAcrossTransitions() {
        VpnState.begin()
        VpnState.updateServerState("one", ConnectionState.WAITING_NETWORK)
        VpnState.updateServerState("two", ConnectionState.WAITING_NETWORK)
        VpnState.addUnknownOwnerDrops(7)
        VpnState.updateServerState("one", ConnectionState.CONNECTING)
        VpnState.update(Phase.STARTING, "one connecting")
        VpnState.updateServerState("one", ConnectionState.RUNNING)
        VpnState.updateServerState("two", ConnectionState.RUNNING)
        VpnState.update(Phase.RUNNING, "both running")
        assertEquals(2, VpnState.status.value.servers.size)
        assertEquals(7L, VpnState.status.value.unknownOwnerDrops)
        VpnState.updateServerStats("two", TunnelStats(sent = 1, received = 1, lastReplyMillis = 1000))
        VpnState.updateServerState("one", ConnectionState.RETRYING)
        VpnState.update(Phase.PARTIAL, "one retrying")
        assertEquals(1L, VpnState.status.value.servers.getValue("two").stats.received)
        VpnState.updateServerState("one", ConnectionState.CONNECTING)
        VpnState.updateServerState("one", ConnectionState.RUNNING)
        VpnState.updateServerStats("one", TunnelStats(sent = 1, unansweredSinceMillis = 2000))
        VpnState.update(Phase.RUNNING, "both local transports running")
        VpnState.updateServerResponse("one", true)
        VpnState.update(Phase.PARTIAL, "one has no reply")
        assertEquals(true, VpnState.status.value.servers.getValue("one").noResponse)
        VpnState.updateServerStats("one", TunnelStats(sent = 2, unansweredSinceMillis = 2000))
        assertEquals(true, VpnState.status.value.servers.getValue("one").noResponse)
        VpnState.updateServerStats("one", TunnelStats(sent = 2, received = 1, lastReplyMillis = 20_000))
        VpnState.updateServerResponse("one", false)
        assertEquals(false, VpnState.status.value.servers.getValue("one").noResponse)
        assertEquals(1L, VpnState.status.value.servers.getValue("two").stats.received)
        VpnState.update(Phase.STOPPED, "stopped")
        VpnState.begin()
        assertEquals(emptyMap<String, ServerStatus>(), VpnState.status.value.servers)
        assertEquals(0L, VpnState.status.value.unknownOwnerDrops)
        assertEquals(TunnelStats(), VpnState.status.value.stats)
    }
    @Test fun trafficCountersCannotClearCurrentPathNoResponse() {
        VpnState.begin()
        VpnState.updateServerState("one", ConnectionState.RUNNING)
        VpnState.updateServerStats("one", TunnelStats(sent = 1, received = 1, lastReplyMillis = 1000))
        VpnState.updateServerStats("one", TunnelStats(sent = 2, received = 1,
            lastReplyMillis = 1000, unansweredSinceMillis = 2000))
        VpnState.updateServerResponse("one", true)
        assertEquals(true, VpnState.status.value.servers["one"]!!.noResponse)
        VpnState.updateServerStats("one", TunnelStats(sent = 3, received = 1,
            lastReplyMillis = 1000, unansweredSinceMillis = 2000))
        assertEquals(true, VpnState.status.value.servers["one"]!!.noResponse)
        VpnState.updateServerStats("one", TunnelStats(sent = 3, received = 2, lastReplyMillis = 20_000))
        assertEquals(true, VpnState.status.value.servers["one"]!!.noResponse)
        VpnState.updateServerResponse("one", false)
        assertEquals(false, VpnState.status.value.servers["one"]!!.noResponse)
    }
    @Test fun sharedQueueAndPerProfileEncodingDropsAreIndependent() {
        VpnState.begin()
        VpnState.updateServerState("one", ConnectionState.RUNNING)
        VpnState.updateServerState("two", ConnectionState.RUNNING)
        val input = org.miga.core.InputDrops(queue = 3, malformed = 2, oversized = 1)
        VpnState.updateInputDrops(input)
        VpnState.updateServerStats("one", TunnelStats(encodeDrops = 1))
        VpnState.updateServerStats("two", TunnelStats(encodeDrops = 4))
        VpnState.updateServerStats("two", TunnelStats(encodeDrops = 4))
        assertEquals(input, VpnState.status.value.inputDrops)
        assertEquals(5L, VpnState.status.value.stats.encodeDrops)
        VpnState.updateServerState("two", ConnectionState.RETRYING)
        assertEquals(1L, VpnState.status.value.stats.encodeDrops)
        assertEquals(input, VpnState.status.value.inputDrops)
        VpnState.begin()
        assertEquals(org.miga.core.InputDrops(), VpnState.status.value.inputDrops)
    }
}
