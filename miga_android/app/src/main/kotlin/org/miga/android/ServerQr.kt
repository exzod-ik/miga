package org.miga.android

import org.json.JSONObject
import java.io.InputStream
import java.util.Base64

internal data class ServerQr(
    val address: String, val firstPort: Int, val lastPort: Int, val invitation: String,
    val publicKey: String, val clientId: String, val protocol: String? = null,
)

internal fun readInvitationFile(input: InputStream): ServerQr {
    val bytes = ByteArray(16384 + 1)
    var length = 0
    while (length < bytes.size) {
        val read = input.read(bytes, length, bytes.size - length)
        if (read < 0) break
        length += read
    }
    require(length < bytes.size) { "Файл приглашения слишком большой" }
    return parseServerQr(bytes.decodeToString(endIndex = length, throwOnInvalidSequence = true).removePrefix("\uFEFF").trim())
}

private val invitationHostLabel = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

internal fun invitationClientId(text: String): String = protocols.provider(text).clientId(text)

internal fun v2ClientId(text: String): String {
    val root = invitationFields(text)
    val host = root.opt("host") as? String ?: error("Неверный адрес сервера")
    require(host.length in 1..253 && host.split('.').all(invitationHostLabel::matches)) { "Неверный адрес сервера" }
    return root.getString("client_id")
}

internal fun parseServerQr(text: String): ServerQr = protocols.provider(text).parse(text)

internal fun parseV2Invitation(text: String): ServerQr {
    val root = invitationFields(text)
    val ports = root.getJSONArray("ports")
    val endpoint = SessionValidator.endpoint(root.getString("host"), ports.getInt(0).toString(), ports.getInt(1).toString())
    return ServerQr(endpoint.first, endpoint.second, endpoint.third, text,
        root.getString("server_key"), root.getString("client_id"), root.opt("protocol") as? String)
}

private fun invitationFields(text: String): JSONObject {
    require(text.length <= 4096 && text.startsWith("miga2:")) { "Требуется приглашение miga2:" }
    val encoded = text.substring(6)
    require(encoded.matches(Regex("[A-Za-z0-9_-]+"))) { "Неверное приглашение" }
    val bytes = Base64.getUrlDecoder().decode(encoded)
    require(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == encoded) { "Неверное приглашение" }
    val root = JSONObject(bytes.toString(Charsets.UTF_8))
    val fields = root.keys().asSequence().toSet()
    require(fields - "protocol" == setOf("v", "host", "ports", "server_key", "server_secret", "client_id", "client_secret") &&
        root.get("v") == 2) { "Неверный формат приглашения" }
    require(!root.has("protocol") || root.get("protocol") in setOf("2.0", "2.1")) { "Неподдерживаемая версия протокола" }
    for ((field, size) in listOf("server_key" to 32, "server_secret" to 32, "client_id" to 16, "client_secret" to 32)) {
        val value = root.getString(field)
        val decoded = Base64.getUrlDecoder().decode(value)
        require(decoded.size == size && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == value) { "Неверное приглашение" }
    }
    val ports = root.getJSONArray("ports")
    require(ports.length() == 2 && ports.get(0) is Int && ports.get(1) is Int &&
        ports.getInt(0) in 1024..65535 && ports.getInt(1) in ports.getInt(0)..65535) { "Неверный диапазон управления" }
    return root
}

internal fun validateV2Package(text: String) {
    val bytes = Base64.getUrlDecoder().decode(text.substring(6))
    val obj = UserPackageCodec.strictObject(bytes.decodeToString(throwOnInvalidSequence = true))
    for (field in listOf("host", "server_key", "server_secret", "client_id", "client_secret"))
        require(obj.getAsJsonPrimitive(field).isString)
}
