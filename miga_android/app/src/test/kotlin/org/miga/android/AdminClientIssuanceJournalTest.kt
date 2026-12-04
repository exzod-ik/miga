package org.miga.android

import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.util.Base64

class AdminClientIssuanceJournalTest {
    private class MemoryIssuance : ClientIssuanceStorage {
        var saved: String? = null
        var failWrite = false
        override fun read(): String? = saved
        override fun put(raw: String) {
            if (failWrite) throw IOException("write failed")
            saved = raw
        }
        override fun clear() { saved = null }
    }

    private val signingDevice = "a".repeat(43)
    private val actor = "b".repeat(32)
    private val issuedId = "c".repeat(22)

    @Test fun lostResponseRecoversTheExactOperationAfterRestart() {
        val storage = MemoryIssuance()
        val first = AdminClientIssuanceJournal(storage, actor)
        val operation = first.begin(null, signingDevice, "Телефон \"QA\"", 2)
        val calls = mutableMapOf<String, ByteArray>()
        fun send(request: ClientIssuance) {
            val original = calls.putIfAbsent(request.id, request.body)
            if (original != null) assertArrayEquals(original, request.body)
        }
        send(operation) // The remote side accepted the request, but the response was lost.

        val restarted = AdminClientIssuanceJournal(storage, actor)
        val retry = checkNotNull(restarted.read())
        assertEquals(operation.id, retry.id)
        assertEquals(signingDevice, retry.device)
        assertArrayEquals(operation.body, retry.body)
        assertEquals("Телефон \"QA\"", JSONObject(retry.body.decodeToString()).getString("name"))
        send(retry)
        restarted.record(retry, ClientIssuanceReceipt(ClientIssuanceState.SUCCEEDED, issuedId, "miga2:ephemeral"))

        assertEquals(1, calls.size)
        assertEquals(issuedId, restarted.read()?.clientId)
        assertFalse(checkNotNull(storage.saved).contains("ephemeral"))
    }

    @Test fun acceptedAndTerminalUnknownSurviveRestartWithoutNewIds() {
        val storage = MemoryIssuance()
        val journal = AdminClientIssuanceJournal(storage, actor)
        val original = journal.begin(null, signingDevice, "Phone", 0)
        journal.record(original, ClientIssuanceReceipt(ClientIssuanceState.ACCEPTED))
        val again = AdminClientIssuanceJournal(storage, actor)
        assertEquals(ClientIssuanceState.ACCEPTED, again.read()?.state)
        again.record(original, ClientIssuanceReceipt.parse(JSONObject().put("state", "unknown")))
        assertFalse(checkNotNull(again.read()).state.canContinue)
        assertThrows(IllegalStateException::class.java) { again.record(original, ClientIssuanceReceipt(ClientIssuanceState.ACCEPTED)) }
        assertThrows(IllegalStateException::class.java) { again.begin(null, signingDevice, "Phone", 0) }
        val next = again.begin(original.id, signingDevice, "Phone", 0)
        assertNotEquals(original.id, next.id)
        assertArrayEquals(original.body, next.body)
    }

    @Test fun writeFailureDoesNotReturnAnOperationToSend() {
        val storage = MemoryIssuance().apply { failWrite = true }
        val journal = AdminClientIssuanceJournal(storage, actor)
        assertThrows(IOException::class.java) { journal.begin(null, signingDevice, "Phone", 1) }
        assertNull(journal.read())
    }

    @Test fun vpnReceiptValidatesTheClientIdWithoutRequiringALocalVpnRoute() {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val id = encoder.encodeToString(ByteArray(16) { 2 })
        val secret = encoder.encodeToString(ByteArray(32) { 1 })
        val body = JSONObject().put("v", 2).put("host", "10.0.2.2").put("ports", JSONArray(listOf(11000, 11100)))
            .put("server_key", secret).put("server_secret", secret).put("client_id", id).put("client_secret", secret)
        val invite = "miga2:" + encoder.encodeToString(body.toString().encodeToByteArray())
        val reply = JSONObject().put("id", id).put("invitation", invite)
        val answer = JSONObject().put("state", "succeeded").put("reply", reply)
        assertEquals(id, ClientIssuanceReceipt.parse(answer).clientId)
        assertThrows(IllegalArgumentException::class.java) { parseServerQr(invite) }
        reply.put("id", encoder.encodeToString(ByteArray(16)))
        assertThrows(IllegalArgumentException::class.java) { ClientIssuanceReceipt.parse(answer) }
        val invalidHost = "miga2:" + encoder.encodeToString(body.put("host", "invalid/host").toString().encodeToByteArray())
        reply.put("id", id).put("invitation", invalidHost)
        assertThrows(IllegalArgumentException::class.java) { ClientIssuanceReceipt.parse(answer) }
    }

    @Test fun lookupUsesExactIdOnLaterPageWithoutAddingToTheFirstPage() = runBlocking {
        val first = JSONObject().put("id", "first").put("name", "Phone").put("limit", 1)
        val issued = JSONObject().put("id", issuedId).put("name", "Phone").put("limit", 1)
        val seen = mutableListOf<String?>()
        val result = findIssuedClient(issuedId) { cursor ->
            seen += cursor
            if (cursor == null) AdminClientPage(listOf(first), "second")
            else AdminClientPage(listOf(issued), null)
        }
        assertEquals(listOf(null, "second"), seen)
        assertSame(issued, result.client)
        assertEquals(listOf(first), result.firstPage.clients)
        assertEquals("second", result.firstPage.next)

        val journal = AdminClientIssuanceJournal(MemoryIssuance(), actor)
        val original = journal.begin(null, signingDevice, "Phone", 1)
        assertTrue(original.matchesClient(issued))
        assertFalse(original.matchesClient(issued.put("limit", 2)))
    }
}
