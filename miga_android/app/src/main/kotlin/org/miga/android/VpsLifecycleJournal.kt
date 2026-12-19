package org.miga.android

import androidx.compose.runtime.mutableStateMapOf
import org.json.JSONObject
import java.util.UUID

internal data class VpsLifecycleAttempt(val id: UUID, val cardId: String, val endpointId: String, val binding: String,
                                        val action: String, val installedIdentity: VpnIdentity? = null,
                                        val installAddress: String? = null) {
    fun encode() = JSONObject().put("id", id.toString()).put("card", cardId).put("ssh", endpointId)
        .put("binding", binding).put("action", action).put("install_address", installAddress)
        .put("vpn_identity", installedIdentity?.let { JSONObject().put("host", it.host).put("key", it.publicKey) }).toString()

    fun canRecover(endpoint: Vps) = endpoint.id == endpointId && endpoint.credentialContext(endpoint.pin) == binding

    companion object {
        fun decode(value: String): VpsLifecycleAttempt {
            val entry = JSONObject(value)
            return VpsLifecycleAttempt(UUID.fromString(entry.getString("id")), entry.getString("card"),
                entry.getString("ssh"), entry.getString("binding"), entry.getString("action"), entry.installationIdentity(),
                if (entry.has("install_address")) entry.getString("install_address") else null)
        }
    }
}

internal enum class VpsLifecycleReceipt {
    SUCCEEDED, FAILED, NOT_STARTED, BUSY, UNKNOWN;

    val terminal get() = this in setOf(SUCCEEDED, FAILED, NOT_STARTED)

    companion object {
        fun read(reply: JSONObject) = entries.firstOrNull { it.name.equals(reply.optString("receipt"), ignoreCase = true) }
            ?: UNKNOWN
    }
}

private fun JSONObject.installationIdentity(): VpnIdentity? = optJSONObject("vpn_identity")?.let {
    val host = SessionValidator.endpoint(it.getString("host"), "1024", "1024").first
    val key = it.getString("key")
    require(key.matches(Regex("[A-Za-z0-9_-]{43}")))
    VpnIdentity(host, key)
}

internal data class VpsLifecycleResult(val receipt: VpsLifecycleReceipt, val installedIdentity: VpnIdentity? = null) {
    companion object {
        fun read(reply: JSONObject) = VpsLifecycleResult(VpsLifecycleReceipt.read(reply), reply.installationIdentity())
    }
}

internal class VpsLifecycleJournal(restore: List<VpsLifecycleAttempt>,
                                   private val save: (String, VpsLifecycleAttempt?) -> Unit) {
    private val attempts = mutableStateMapOf<String, VpsLifecycleAttempt>().apply {
        restore.forEach { put(it.endpointId, it) }
    }

    fun pending(cardId: String, endpoints: List<Vps>): VpsLifecycleAttempt? =
        attempts.values.firstOrNull { attempt -> attempt.cardId == cardId || endpoints.any { it.id == attempt.endpointId } }

    fun atEndpoint(endpointId: String) = attempts[endpointId]

    fun begin(cardId: String, endpoint: Vps, action: String, installAddress: String? = null): VpsLifecycleAttempt {
        check(endpoint.pin.isNotBlank() && pending(cardId, listOf(endpoint)) == null)
        if (action == "install") require(installAddress != null && VpsInstallAddress.valid(installAddress))
        val attempt = VpsLifecycleAttempt(UUID.randomUUID(), cardId, endpoint.id, endpoint.credentialContext(endpoint.pin),
            action, installAddress = installAddress)
        save(endpoint.id, attempt)
        attempts[endpoint.id] = attempt
        return attempt
    }

    fun confirmInstallation(attempt: VpsLifecycleAttempt, result: VpsLifecycleResult,
                            observed: VpnIdentity?): VpsLifecycleAttempt {
        check(attempt.action == "install" && attempts[attempt.endpointId] == attempt &&
            result.receipt == VpsLifecycleReceipt.SUCCEEDED)
        val identity = checkNotNull(result.installedIdentity) { "Сервер не подтвердил ключ завершённой установки." }
        check(attempt.installAddress == null || attempt.installAddress == identity.host) {
            "Адрес установленной службы не совпадает с выбранным IPv4."
        }
        check(observed == identity && (attempt.installedIdentity == null || attempt.installedIdentity == identity)) {
            "Ключ завершённой установки не совпадает с текущим VPS."
        }
        if (attempt.installedIdentity == identity) return attempt
        val bound = attempt.copy(installedIdentity = identity)
        save(attempt.endpointId, bound)
        attempts[attempt.endpointId] = bound
        return bound
    }

    fun reconcile(attempt: VpsLifecycleAttempt, receipt: VpsLifecycleReceipt): Boolean {
        if (!receipt.terminal || attempts[attempt.endpointId] != attempt) return false
        save(attempt.endpointId, null)
        attempts.remove(attempt.endpointId)
        return true
    }
}
