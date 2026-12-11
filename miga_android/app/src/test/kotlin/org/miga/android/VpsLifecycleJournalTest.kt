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
        val original = VpnIdentity(endpoint.host, "A".repeat(43))
        val replacement = VpnIdentity(endpoint.host, "B".repeat(43))
        val first = journal().begin("server", endpoint, "install")
        val afterLoss = journal()
        val receipt = VpsLifecycleResult.read(JSONObject().put("receipt", "succeeded")
            .put("vpn_identity", JSONObject().put("host", original.host).put("key", original.publicKey)))
        var issued = 0
        fun obtainAdmin(observed: VpnIdentity, result: VpsLifecycleResult = receipt): VpsLifecycleAttempt {
            val current = checkNotNull(afterLoss.atEndpoint(endpoint.id))
            assertTrue(current.canRecover(endpoint))
            return afterLoss.confirmInstallation(current, result, observed).also { issued++ }
        }
        assertThrows(IllegalStateException::class.java) { obtainAdmin(replacement) }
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
