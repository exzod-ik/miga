package org.miga.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.util.UUID

class AdminOperationIdsTest {
    @Test
    fun delayedFailuresKeepTheOriginalMutationId() {
        replay("admin_timeout", "session_not_ready", "profile_not_configured",
            "admin_busy", "database_unavailable", "server_not_running", "operation_outcome_unknown", "")
    }

    @Test
    fun localSendErrorsKeepTheIdOfAnEarlierAttempt() {
        for (failure in listOf("admin_payload_too_large", "admin_path_mtu_too_small", "session_admin_unsupported"))
            replay("admin_timeout", failure, "")
    }

    @Test
    fun unconfirmedServerResultsKeepTheIdOfAnEarlierAttempt() {
        for (failure in listOf("response_too_large", "permission_denied", "config_sync_failed", "unrecognized_result"))
            replay("admin_timeout", failure, "")
    }

    @Test
    fun definitiveRejectionReleasesOperationId() = runBlocking {
        for (failure in listOf("revision_conflict", "settings_update_busy", "probe_expired",
            "client_not_found", "client_revoked", "client_update_failed", "client_revoke_failed", "client_add_failed",
            "invalid_request_id", "admin_busy", "operation_history_full", "control_ports_entry_unavailable",
            "control_ports_check_failed", "request_conflict")) {
            val ids = AdminOperationIds()
            val rejected = ids.send(failure, { failure }) { it }
            val next = ids.send(failure, { "" }) { it }
            assertNotEquals(rejected, next)
        }
    }

    @Test
    fun missingClientReleasesFreshCommandButKeepsAmbiguousOriginalId() = runBlocking {
        val registry = AdminOperationIds()
        val removed = registry.send("client/update", { "client_not_found" }, "vpn:admin", "removed") { it }
        val other = registry.send("client/update", { "operation_outcome_unknown" }, "vpn:admin", "other") { it }
        assertNotEquals(removed, other)
        assertEquals(other, registry.send("client/update", { "client_not_found" }, "vpn:admin", "other") { it })
        val conflict = runCatching {
            registry.send("client/update", { "" }, "ssh:admin", "other") { it }
        }.exceptionOrNull() as? AdministrationError
        assertEquals("admin_retry_mismatch", conflict?.code)
        assertEquals(other, registry.send("client/update", { "" }, "vpn:admin", "other") { it })
    }

    @Test
    fun serverErrorsWithPossibleSideEffectsKeepTheIdEvenOnFirstReply() = runBlocking {
        for (code in listOf("config_sync_failed", "response_too_large", "database_unavailable", "operation_outcome_unknown")) {
            replay(code, "")
        }
    }

    @Test
    fun nativeDeliveryDeterminesWhetherJournalCanReleaseUuid() = runBlocking {
        val registry = AdminOperationIds()
        for (code in listOf("session_changed", "session_not_ready", "session_admin_unsupported",
            "admin_path_mtu_too_small", "admin_payload_too_large", "admin_send_failed")) {
            val request = "settings/$code"
            val error = JSONObject().put("error", code)
            val unsent = runCatching { registry.send(request, { it.getString("error") }, "vpn", "new") {
                sessionAdminReply(SessionAdminDelivery.NOT_SENT.code, error)
            } }.exceptionOrNull() as? AdministrationPreflightError
            assertEquals(code, unsent?.code)
            val original = registry.send(request, { "admin_timeout" }, "vpn", "different") { it }
            val retry = runCatching { registry.send(request, { it.getString("error") }, "vpn", "different") {
                assertEquals(original, it)
                sessionAdminReply(SessionAdminDelivery.NOT_SENT.code, error)
            } }.exceptionOrNull() as? AdministrationPreflightError
            assertEquals(code, retry?.code)
            val conflict = runCatching {
                registry.send(request, { "" }, "ssh", "different") { it }
            }.exceptionOrNull() as? AdministrationError
            assertEquals("admin_retry_mismatch", conflict?.code)
            assertEquals(original, registry.send(request, { "" }, "vpn", "different") { it })
        }
    }

    @Test
    fun localErrorAfterSendingDoesNotLookLikeAuthoritativeServerRejection() = runBlocking {
        val registry = AdminOperationIds()
        val failure = JSONObject().put("error", "invalid_request")
        var original: UUID? = null
        val error = runCatching { registry.send("settings/set", { it.getString("error") }, "vpn", "payload") {
            original = it
            sessionAdminReply(SessionAdminDelivery.SENT.code, failure)
        } }.exceptionOrNull() as? AdministrationError
        assertEquals("operation_outcome_unknown", error?.code)
        assertEquals(false, error is AdministrationPreflightError)
        assertEquals(original, registry.send("settings/set", { "invalid_request" }, "vpn", "payload") { it })
        assertEquals(failure, sessionAdminReply(SessionAdminDelivery.REPLY.code, failure))
        val noBody = runCatching { sessionAdminReply(SessionAdminDelivery.REPLY.code, null) }
            .exceptionOrNull() as? AdministrationError
        assertEquals("operation_outcome_unknown", noBody?.code)
        val noReceipt = runCatching { sessionAdminReply(0, failure) }.exceptionOrNull() as? AdministrationError
        assertEquals("operation_outcome_unknown", noReceipt?.code)
        val unsent = runCatching { sessionAdminReply(SessionAdminDelivery.NOT_SENT.code, null) }
            .exceptionOrNull() as? AdministrationPreflightError
        assertEquals("admin_send_failed", unsent?.code)
    }

    @Test
    fun firstPermissionDeniedDoesNotBlockEditingAnotherInvitation() = runBlocking {
        val journal = mutableMapOf<String, String>()
        val registry = AdminOperationIds("server", read = journal::get, write = { key, entry ->
            if (entry == null) journal.remove(key) else journal[key] = entry
        })
        val denied = registry.send("client/update", { "permission_denied" }, "vpn:admin", "self user") { it }
        assertEquals(0, journal.size)
        val allowed = registry.send("client/update", { "" }, "vpn:admin", "other user") { it }
        assertNotEquals(denied, allowed)
    }

    @Test
    fun permissionDeniedAfterRestoringUnknownOutcomeStillBlocksDifferentParameters() = runBlocking {
        val journal = mutableMapOf<String, String>()
        fun registry() = AdminOperationIds("server", read = journal::get, write = { key, entry ->
            if (entry == null) journal.remove(key) else journal[key] = entry
        })
        val first = registry().send("client/update", { "admin_timeout" }, "vpn:admin", "other user") { it }
        val second = registry().send("client/update", { "permission_denied" }, "vpn:admin", "other user") { it }
        assertEquals(first, second)
        val error = runCatching {
            registry().send("client/update", { "" }, "vpn:admin", "third user") { it }
        }.exceptionOrNull() as? AdministrationError
        assertEquals("admin_retry_mismatch", error?.code)
    }

    @Test
    fun stoppedSshPreflightKeepsTheIdAndPreventsReplayFromAnotherInitiator() = runBlocking {
        val journal = mutableMapOf<String, String>()
        fun registry() = AdminOperationIds("server", read = journal::get, write = { key, entry ->
            if (entry == null) journal.remove(key) else journal[key] = entry
        })
        val first = registry().send("settings/set", { "admin_timeout" }, "ssh:admin", "dns=IPv4") { it }
        val stopped = runCatching {
            registry().send<UUID>("settings/set", { "" }, "ssh:admin", "dns=IPv4") { id ->
                assertEquals(first, id)
                throw AdministrationPreflightError("server_not_running")
            }
        }.exceptionOrNull() as? AdministrationPreflightError
        assertEquals("server_not_running", stopped?.code)
        val conflict = runCatching {
            registry().send("settings/set", { "" }, "vpn:client", "dns=IPv4") { it }
        }.exceptionOrNull() as? AdministrationError
        assertEquals("admin_retry_mismatch", conflict?.code)
        assertEquals(first, registry().send("settings/set", { "" }, "ssh:admin", "dns=IPv4") { it })
        assertEquals(0, journal.size)
    }

    @Test
    fun sshBecomingActiveDuringJournalWriteBlocksUnsentVpnMutation() = runBlocking {
        val endpoint = Vps("ssh", "VPS", "192.0.2.1", 22, "admin", pin = "pinned")
        val journal = mutableMapOf<String, String>()
        var connected: Any? = null
        var sent = false
        fun selection() = administrationSsh(listOf(endpoint), endpoint.id, { connected }, { false })
        val vpn = AdministrationProbe(selection(), "VPN authorized")
        assertEquals("VPN authorized", vpn.forSource(selection()))
        val ids = AdminOperationIds("server", read = journal::get, write = { key, entry ->
            if (entry == null) journal.remove(key) else {
                journal[key] = entry
                if (connected == null) connected = Any()
            }
        })
        val error = runCatching {
            ids.send("client/update", { "" }, "vpn:client", "role=user") {
                requireAdministrationRoute { selection().permits(null) }
                sent = true
                it
            }
        }.exceptionOrNull() as? AdministrationPreflightError
        assertEquals("admin_route_changed", error?.code)
        assertEquals(null, vpn.forSource(selection()))
        assertEquals(false, sent)
        assertEquals(0, journal.size)
        val ssh = checkNotNull(connected)
        assertEquals("ssh authorized", ids.send("client/update", { "" }, "ssh:admin", "role=user") {
            requireAdministrationRoute { selection().permits(ssh) }
            "ssh authorized"
        })
    }

    @Test
    fun unknownOutcomeBlocksDifferentInitiatorOrParameters() = runBlocking {
        val ids = AdminOperationIds()
        val sent = mutableListOf<UUID>()
        suspend fun update(initiator: String, command: String, reply: String) =
            ids.send("client/update", { it }, initiator, command) { id ->
                sent.add(id)
                reply
            }

        update("ssh:operator", "role=admin", "admin_timeout")
        for ((initiator, command) in listOf("vpn:client-1" to "role=admin", "ssh:operator" to "role=user")) {
            val error = runCatching { update(initiator, command, "") }.exceptionOrNull() as? AdministrationError
            assertEquals("admin_retry_mismatch", error?.code)
        }
        update("ssh:operator", "role=admin", "")
        assertEquals(2, sent.size)
        assertEquals(sent.first(), sent.last())
    }

    @Test
    fun pendingMutationSurvivesRecreatingTheRegistry() = runBlocking {
        val journal = mutableMapOf<String, String>()
        fun registry() = AdminOperationIds("server", read = journal::get, write = { key, entry ->
            if (entry == null) journal.remove(key) else journal[key] = entry
        })
        val first = registry().send("client/add", { "admin_timeout" }, "vpn:first", "name=A") { it }
        val second = registry().send("client/add", { "" }, "vpn:first", "name=A") { it }
        assertEquals(first, second)
        assertEquals(0, journal.size)
    }

    private fun replay(vararg replies: String) = runBlocking {
        val ids = AdminOperationIds()
        val sent = mutableListOf<UUID>()
        val remaining = ArrayDeque(replies.toList() + "")
        val transport: suspend (UUID) -> String = { id ->
            sent.add(id)
            remaining.removeFirst()
        }
        for (reply in replies)
            assertEquals(reply, ids.send("add", { it }, transport))
        assertEquals(1, sent.distinct().size)
        assertEquals("", ids.send("add", { it }, transport))
        assertNotEquals(sent.first(), sent.last())
    }
}
