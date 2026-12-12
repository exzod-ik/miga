package org.miga.android

import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

internal data class PortUpdate(
    val host: String, val key: String, val oldFirst: Int, val oldLast: Int,
    val first: Int, val last: Int,
) {
    fun matches(invitation: ServerQr): Boolean =
        invitation.address == host && invitation.publicKey == key &&
            invitation.firstPort == oldFirst && invitation.lastPort == oldLast

    fun apply(invitation: ServerQr): InvitationSecret {
        require(matches(invitation)) { "Пакет относится к другому профилю или диапазону" }
        val replace = requireNotNull(protocols.provider(invitation.invitation).replacePorts)
        val replacement = replace(invitation, first, last)
        val validated = parseServerQr(replacement)
        require(validated.clientId == invitation.clientId && validated.publicKey == invitation.publicKey)
        return InvitationSecret(replacement)
    }

    companion object {
        fun parse(text: String): PortUpdate {
            require(text.length in 2..4096)
            val root = JSONObject(text)
            require(root.keys().asSequence().toSet() == setOf("version", "host", "server_key", "old_ports", "new_ports", "proof"))
            require(root.get("version") == 2)
            val old = root.getJSONArray("old_ports")
            val new = root.getJSONArray("new_ports")
            require(old.length() == 2 && new.length() == 2 && (0..1).all { old.get(it) is Int && new.get(it) is Int })
            val host = root.getString("host")
            val first = new.getInt(0)
            val last = new.getInt(1)
            val oldFirst = old.getInt(0)
            val oldLast = old.getInt(1)
            require(first in 1024..65535 && last in first..65535 && oldFirst in 1024..65535 && oldLast in oldFirst..65535)
            SessionValidator.endpoint(host, first.toString(), last.toString())
            val key = root.getString("server_key")
            val proof = root.getString("proof")
            val keyBytes = decodeCanonical(key, 32)
            val proofBytes = decodeCanonical(proof, 96)
            val message = listOf("MIGA-CONTROL-PORTS-UPDATE-2", host, key, "$oldFirst:$oldLast", "$first:$last")
                .joinToString("\n").encodeToByteArray()
            require(ProtocolV2Native.verifyControlPorts(keyBytes, message, proofBytes)) { "Подпись обновления портов не совпала" }
            return PortUpdate(host, key, oldFirst, oldLast, first, last)
        }

        private fun decodeCanonical(value: String, size: Int): ByteArray =
            Base64.getUrlDecoder().decode(value).also { bytes ->
                require(bytes.size == size && Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == value)
            }
    }
}

internal fun replaceV2Ports(invitation: ServerQr, first: Int, last: Int): String {
    val old = JSONObject(Base64.getUrlDecoder().decode(invitation.invitation.substring(6)).decodeToString())
    old.put("ports", JSONArray(listOf(first, last)))
    return "miga2:" + Base64.getUrlEncoder().withoutPadding().encodeToString(old.toString().encodeToByteArray())
}
