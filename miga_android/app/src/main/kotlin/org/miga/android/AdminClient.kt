package org.miga.android

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.UUID
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

private val serverKeyPattern = Regex("[A-Za-z0-9_-]{43}")
private val operationIdPattern = Regex("[0-9a-f]{32}")
private val pinPattern = Regex("[0-9a-f]{64}")

internal data class AdminEndpoint(val host: String, val port: Int, val installation: String, val pin: String) {
    init {
        require(host.length in 1..253 && host.matches(Regex("[A-Za-z0-9.-]+")) &&
            URI("https", null, host, port, "/", null, null).host == host)
        require(port in 1024..65535 && installation.matches(serverKeyPattern) && pin.matches(pinPattern))
    }

    fun json() = JSONObject().put("host", host).put("port", port).put("installation", installation).put("pin", pin)

    companion object {
        fun parse(data: JSONObject) = AdminEndpoint(data.getString("host"), data.getInt("port"),
            data.getString("installation"), data.getString("pin"))
    }
}

internal data class AdminInvitation(val endpoint: AdminEndpoint, val id: String, val token: String, val expires: Long) {
    init { require(id.matches(operationIdPattern) && token.matches(serverKeyPattern) && expires > 0) }

    fun encode(): String = "miga-admin1:" + b64(endpoint.json().put("id", id).put("token", token)
        .put("expires", expires).toString().encodeToByteArray())

    companion object {
        fun parse(input: String): AdminInvitation {
            require(input.length in 12..4096 && input.startsWith("miga-admin1:"))
            val raw = input.substringAfter(':')
            val bytes = Base64.getUrlDecoder().decode(raw)
            require(b64(bytes) == raw)
            val data = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
            require(data.keys().asSequence().toSet() == setOf("host", "port", "installation", "pin", "id", "token", "expires"))
            return AdminInvitation(AdminEndpoint.parse(data), data.getString("id"), data.getString("token"),
                data.getLong("expires"))
        }
    }
}

private fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
private fun sha(data: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
internal fun adminOperationId(): String = UUID.randomUUID().toString().replace("-", "")

internal class AdminDeviceKey(context: Context, installation: String) {
    private val app = context.applicationContext
    private val files = ProtectedFiles(app, "miga-admin-key", "miga_admin_devices_v1")
    private val ref = UUID.nameUUIDFromBytes(("miga-admin-device/" + installation).encodeToByteArray()).toString()
    private val binding = "MIGA-ADMIN-DEVICE-1/" + installation

    private fun useKey(transcript: ByteArray?): ByteArray = synchronized(keyCreation) {
        val marker = app.getSharedPreferences("miga_admin_keys", 0)
        val seed = try {
            Base64.getUrlDecoder().decode(files.read(ref, binding))
        } catch (error: SecretUnavailable) {
            if (marker.getBoolean(ref, false) || files.exists(ref)) throw error
            ByteArray(32).also {
                SecureRandom().nextBytes(it)
                files.put(ref, binding, b64(it), replace = false)
                check(marker.edit().putBoolean(ref, true).commit())
            }
        }
        try {
            checkNotNull(ProtocolV2Native.signAdmin(seed, transcript))
        } finally { seed.fill(0) }
    }

    fun publicKey(): String = b64(useKey(null))
    fun sign(transcript: ByteArray): String = b64(useKey(transcript))

    private companion object { val keyCreation = Any() }
}

internal class AdminCommandFailure(val reason: String) : Exception(reason)

internal class AdminClient(context: Context, private val endpoint: AdminEndpoint) {
    private val key = AdminDeviceKey(context, endpoint.installation)
    private val transport = SSLContext.getInstance("TLS").apply {
        init(null, arrayOf<X509TrustManager>(object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
                throw CertificateException("Client certificate not expected")
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty() || sha(chain[0].encoded) != endpoint.pin)
                    throw CertificateException("MIGA VPS certificate mismatch")
                chain[0].checkValidity()
            }
        }), null)
    }

    suspend fun devicePublicKey(): String = withContext(Dispatchers.IO) { key.publicKey() }

    suspend fun call(operation: String, body: JSONObject, id: String = adminOperationId()): Any =
        call(operation, body.toString().encodeToByteArray(), id)

    suspend fun call(operation: String, bytes: ByteArray, id: String, expectedDevice: String? = null): Any =
        withContext(Dispatchers.IO) {
            require(operation.matches(Regex("[a-z_]{1,32}")) && id.matches(operationIdPattern))
            val device = key.publicKey()
            check(expectedDevice == null || device == expectedDevice)
            require(bytes.size in 1..16384)
            val fields = JSONObject().put("installation", endpoint.installation).put("device", device)
                .put("operation", operation).put("request_id", id).put("body", Base64.getEncoder().encodeToString(bytes))
            val challenge = (post("/v1/challenge", fields) as JSONObject).getString("challenge")
            require(challenge.matches(pinPattern))
            val tuple = JSONArray(listOf(endpoint.installation, device, operation, id, challenge)).toString()
            val transcript = ("MIGA-ADMIN-REQUEST-1\n" + tuple + "\n" + sha(bytes)).encodeToByteArray()
            post("/v1/execute", fields.put("challenge", challenge).put("signature", key.sign(transcript)))
        }

    private fun post(path: String, fields: JSONObject): Any {
        val url = URL("https", endpoint.host, endpoint.port, path)
        val conn = url.openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        try {
            conn.sslSocketFactory = transport.socketFactory
            conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { name, _ -> name == endpoint.host }
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 6000
            conn.readTimeout = 35_000
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/json")
            conn.doOutput = true
            val payload = fields.toString().encodeToByteArray()
            conn.setFixedLengthStreamingMode(payload.size)
            conn.outputStream.use { it.write(payload) }
            val status = conn.responseCode
            val stream = if (status == 200) conn.inputStream else conn.errorStream
            val bytes = stream?.use { input ->
                val result = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(result.size() + count <= 131072)
                    result.write(buffer, 0, count)
                }
                result.toByteArray()
            } ?: throw AdminCommandFailure("invalid_response")
            val response = JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
            if (status != 200) throw AdminCommandFailure(response.optString("error", "invalid_response"))
            return response.get("result")
        } finally { conn.disconnect() }
    }
}
