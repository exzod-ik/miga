package org.miga.android

import android.content.Context
import org.json.JSONObject
import java.util.Base64
import java.util.UUID

internal enum class ClientIssuanceState {
    PENDING, ACCEPTED, SUCCEEDED, FAILED, UNKNOWN;

    val canContinue: Boolean get() = this == PENDING || this == ACCEPTED
    val mayHaveCreatedClient: Boolean get() = canContinue || this == UNKNOWN
}

private val issuanceId = Regex("[0-9a-f]{32}")
private val issuanceDevice = Regex("[A-Za-z0-9_-]{43}")
private val issuedClientId = Regex("[A-Za-z0-9_-]{22}")

internal class ClientIssuance(
    val id: String,
    val device: String,
    val body: ByteArray,
    val state: ClientIssuanceState = ClientIssuanceState.PENDING,
    val clientId: String? = null,
) {
    init {
        require(id.matches(issuanceId) && device.matches(issuanceDevice) && body.size in 1..2048)
        require((state == ClientIssuanceState.SUCCEEDED) == (clientId != null))
        require(clientId == null || clientId.matches(issuedClientId))
    }

    fun encode(): String = JSONObject().put("id", id).put("device", device)
        .put("body", Base64.getEncoder().encodeToString(body)).put("state", state.name)
        .put("client", clientId).toString()

    fun matchesClient(client: JSONObject): Boolean {
        val payload = JSONObject(body.decodeToString(throwOnInvalidSequence = true))
        return payload.getString("name") == client.getString("name") && payload.getInt("limit") == client.getInt("limit")
    }

    companion object {
        fun decode(raw: String): ClientIssuance {
            val json = JSONObject(raw)
            return ClientIssuance(json.getString("id"), json.getString("device"),
                Base64.getDecoder().decode(json.getString("body")),
                ClientIssuanceState.valueOf(json.getString("state")), json.opt("client") as? String)
        }
    }
}

internal class IssuedClientLookup(val firstPage: AdminClientPage, val client: JSONObject?)

internal suspend fun findIssuedClient(id: String, load: suspend (String?) -> AdminClientPage): IssuedClientLookup {
    val firstPage = load(null)
    var page = firstPage
    val seen = mutableSetOf<String>()
    while (true) {
        val match = page.clients.firstOrNull { it.getString("id") == id }
        if (match != null) return IssuedClientLookup(firstPage, match)
        val next = page.next ?: return IssuedClientLookup(firstPage, null)
        check(seen.add(next))
        page = load(next)
    }
}

internal class ClientIssuanceReceipt(val state: ClientIssuanceState, val clientId: String? = null,
                                    val invitation: String? = null) {
    companion object {
        fun parse(answer: JSONObject): ClientIssuanceReceipt = when (answer.getString("state")) {
            "accepted" -> ClientIssuanceReceipt(ClientIssuanceState.ACCEPTED)
            "failed", "rolled_back" -> ClientIssuanceReceipt(ClientIssuanceState.FAILED)
            "unknown" -> ClientIssuanceReceipt(ClientIssuanceState.UNKNOWN)
            "succeeded" -> {
                val reply = answer.getJSONObject("reply")
                val id = reply.getString("id")
                val secret = reply.getString("invitation")
                require(id.matches(issuedClientId) && parseServerQr(secret).clientId == id)
                ClientIssuanceReceipt(ClientIssuanceState.SUCCEEDED, id, secret)
            }
            else -> error("Unrecognized client_add receipt")
        }
    }
}

internal interface ClientIssuanceStorage {
    fun read(): String?
    fun put(raw: String)
    fun clear()
}

private class ProtectedClientIssuanceStorage(context: Context, profile: AdminProfile) : ClientIssuanceStorage {
    private val files = ProtectedFiles(context.applicationContext, "miga-client-issuance", "miga_client_issuance_v1")
    private val binding = "MIGA-CLIENT-ISSUANCE-1/${profile.endpoint.installation}/${profile.grant}"
    private val ref = UUID.nameUUIDFromBytes(binding.encodeToByteArray()).toString()

    override fun read(): String? = if (files.exists(ref)) files.read(ref, binding) else null
    override fun put(raw: String) = files.put(ref, binding, raw, replace = true)
    override fun clear() = files.delete(ref)
}

internal class AdminClientIssuanceJournal(private val storage: ClientIssuanceStorage, private val actor: String) {
    constructor(context: Context, profile: AdminProfile) : this(ProtectedClientIssuanceStorage(context, profile), profile.grant)

    fun read(): ClientIssuance? = synchronized(lock) { storage.read()?.let(ClientIssuance::decode) }

    fun begin(previousId: String?, device: String, name: String, limit: Int): ClientIssuance = synchronized(lock) {
        check(read()?.id == previousId)
        require(name.isNotBlank() && name.codePointCount(0, name.length) <= 256 && limit >= 0)
        val body = JSONObject().put("name", name).put("limit", limit).put("actor", actor).toString().encodeToByteArray()
        ClientIssuance(adminOperationId(), device, body).also { storage.put(it.encode()) }
    }

    fun record(operation: ClientIssuance, receipt: ClientIssuanceReceipt): ClientIssuance = synchronized(lock) {
        val current = checkNotNull(read())
        check(current.id == operation.id)
        if (current.state == ClientIssuanceState.SUCCEEDED) {
            check(receipt.state == ClientIssuanceState.SUCCEEDED && receipt.clientId == current.clientId)
            current
        } else {
            check(current.state.canContinue)
            ClientIssuance(current.id, current.device, current.body, receipt.state, receipt.clientId)
                .also { storage.put(it.encode()) }
        }
    }

    fun clear() = synchronized(lock) { storage.clear() }

    private companion object { val lock = Any() }
}
