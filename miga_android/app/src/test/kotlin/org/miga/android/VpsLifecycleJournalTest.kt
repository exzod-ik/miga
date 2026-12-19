package org.miga.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VpsLifecycleJournalTest {
    @Test fun recoveredCleanInstallationNeverIssuesAdminForAReplacementOnTheSameSshHost() {
        val storage = mutableMapOf<String, String>()
        fun journal() = VpsLifecycleJournal(storage.values.map(VpsLifecycleAttempt::decode)) { endpoint, attempt ->
            if (attempt == null) storage.remove(endpoint) else storage[endpoint] = attempt.encode()
        }
        val endpoint = Vps("endpoint", "VPS", "192.0.2.1", 22, "operator", pin = "pinned")
        val original = VpnIdentity("192.0.2.45", "A".repeat(43))
        val replacement = original.copy(publicKey = "B".repeat(43))
        val first = journal().begin("server", endpoint, "install", original.host)
        val afterLoss = journal()
        assertEquals(original.host, afterLoss.atEndpoint(endpoint.id)?.installAddress)
        assertEquals(VpsSetupAction.CHECK_OUTCOME,
            vpsSetupAction(VpsAccess.Probe.CLEAN, true, afterLoss.pending("server", listOf(endpoint)) != null, null))
        assertThrows(IllegalStateException::class.java) {
            afterLoss.begin("server", endpoint, "install", endpoint.host)
        }
        val legacy = JSONObject(first.encode()).apply { remove("install_address") }
        assertEquals(null, VpsLifecycleAttempt.decode(legacy.toString()).installAddress)
        val receipt = VpsLifecycleResult.read(JSONObject().put("receipt", "succeeded")
            .put("vpn_identity", JSONObject().put("host", original.host).put("key", original.publicKey)))
        var issued = 0
        fun obtainAdmin(observed: VpnIdentity, result: VpsLifecycleResult = receipt): VpsLifecycleAttempt {
            val current = checkNotNull(afterLoss.atEndpoint(endpoint.id))
            assertTrue(current.canRecover(endpoint))
            return afterLoss.confirmInstallation(current, result, observed).also { issued++ }
        }
        assertThrows(IllegalStateException::class.java) { obtainAdmin(replacement) }
        val wrongAddress = original.copy(host = endpoint.host)
        assertThrows(IllegalStateException::class.java) {
            obtainAdmin(wrongAddress, VpsLifecycleResult(VpsLifecycleReceipt.SUCCEEDED, wrongAddress))
        }
        assertThrows(IllegalStateException::class.java) {
            obtainAdmin(original, VpsLifecycleResult(VpsLifecycleReceipt.SUCCEEDED))
        }
        assertEquals(0, issued)
        val confirmed = obtainAdmin(original)
        assertEquals(first.id, confirmed.id)
        assertEquals(original, journal().atEndpoint(endpoint.id)?.installedIdentity)
        assertThrows(IllegalStateException::class.java) {
            obtainAdmin(replacement, VpsLifecycleResult(VpsLifecycleReceipt.SUCCEEDED, replacement))
        }
        assertEquals(1, issued)
    }

    @Test fun restartRemainsBlockedUntilItsReceiptIsRecovered() {
        val storage = mutableMapOf<String, String>()
        fun journal() = VpsLifecycleJournal(storage.values.map(VpsLifecycleAttempt::decode)) { endpoint, attempt ->
            if (attempt == null) storage.remove(endpoint) else storage[endpoint] = attempt.encode()
        }
        val endpoint = Vps("original", "VPS", "192.0.2.1", 22, "operator", pin = "pinned")
        val alternate = endpoint.copy(id = "alternate", port = 2222)
        val id = "server"
        val first = journal().begin(id, endpoint, "restart")
        val recovered = journal()
        assertEquals(first, recovered.pending(id, listOf(alternate)))
        assertTrue(first.canRecover(endpoint))
        assertFalse(first.canRecover(endpoint.copy(pin = "changed")))
        assertThrows(IllegalStateException::class.java) { recovered.begin(id, alternate, "restart") }
        assertFalse(recovered.reconcile(first, VpsLifecycleReceipt.read(JSONObject().put("active", true))))
        assertFalse(recovered.reconcile(first, VpsLifecycleReceipt.BUSY))
        assertTrue(recovered.reconcile(first, VpsLifecycleReceipt.SUCCEEDED))
        assertNotEquals(first.id, recovered.begin(id, alternate, "restart").id)
    }
}
