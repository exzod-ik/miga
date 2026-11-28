package org.miga.android

import android.content.Context
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.UserInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64

internal data class VpnIdentity(val host: String, val publicKey: String)

internal object VpsAccess {
    fun confirmed(context: Context): Set<VpnIdentity> {
        val prefs = context.getSharedPreferences("vps_directory", 0)
        val rows = JSONArray(prefs.getString("servers", "[]"))
        return (0 until rows.length()).mapNotNull { index ->
            val row = rows.getJSONObject(index)
            if (row.has("vpnHost") && row.has("vpnKey")) VpnIdentity(row.getString("vpnHost"), row.getString("vpnKey")) else null
        }.toSet()
    }

    // No variable from the UI is interpolated into the remote command. Only the public
    // 32-byte component of the root-owned MIGA identity is sent back over SSH.
    private val readIdentity = """
        import base64, json, os, stat
        if os.geteuid() != 0: raise ValueError()
        with open("/etc/miga/config.json") as f: config = json.load(f)
        path = os.path.join(config.get("state_directory", "/var/lib/miga"), "identity")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_size != 96: raise ValueError()
            f.seek(32)
            public = base64.urlsafe_b64encode(f.read(32)).decode().rstrip("=")
        print(json.dumps(dict(host=config["host"], public=public)))
    """.trimIndent()

    suspend fun verify(host: String, port: Int, user: String, pin: String, password: String): VpnIdentity = withContext(Dispatchers.IO) {
        val digest = pin.trim().removePrefix("SHA256:")
        require(digest.matches(Regex("[A-Za-z0-9+/]{43}"))) { "Введите отпечаток SSH-хоста в формате SHA256" }
        require(user.isNotBlank() && password.isNotEmpty()) { "Введите пользователя и пароль SSH" }
        val client = JSch()
        var mismatch = false
        client.hostKeyRepository = object : HostKeyRepository {
            override fun check(hostname: String, key: ByteArray): Int {
                val actual = Base64.getEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(key))
                mismatch = actual != digest
                return if (mismatch) HostKeyRepository.CHANGED else HostKeyRepository.OK
            }
            override fun add(hostkey: HostKey, ui: UserInfo?) = Unit
            override fun remove(host: String?, type: String?) = Unit
            override fun remove(host: String?, type: String?, key: ByteArray?) = Unit
            override fun getKnownHostsRepositoryID() = "MIGA"
            override fun getHostKey() = emptyArray<HostKey>()
            override fun getHostKey(host: String?, type: String?) = emptyArray<HostKey>()
        }
        val session = client.getSession(user, host, port)
        try {
            session.setConfig("StrictHostKeyChecking", "yes")
            session.setConfig("PreferredAuthentications", "password")
            session.setPassword(password)
            session.timeout = 8000
            session.connect(8000)
            val channel = session.openChannel("exec") as ChannelExec
            try {
                val invoke = "python3 -c '" + readIdentity + "'"
                channel.setCommand("if [ \"\$(id -u)\" = 0 ]; then $invoke; else sudo -n $invoke; fi")
                channel.setInputStream(null)
                val input = channel.inputStream
                channel.connect(8000)
                val stop = android.os.SystemClock.elapsedRealtime() + 10000
                val buf = java.io.ByteArrayOutputStream()
                while (true) {
                    val available = input.available()
                    if (available > 0) {
                        require(available <= 1024 - buf.size()) { "Недопустимый ответ VPS" }
                        val bytes = ByteArray(available); val n = input.read(bytes)
                        if (n > 0) buf.write(bytes, 0, n)
                    } else if (channel.isClosed) break
                    check(android.os.SystemClock.elapsedRealtime() < stop) { "Истекло время проверки VPS" }
                    kotlinx.coroutines.delay(25)
                }
                check(channel.exitStatus == 0) { "VPS не подтвердил административный доступ к установленной MIGA" }
                val obj = JSONObject(buf.toString("UTF-8"))
                val address = SessionValidator.endpoint(obj.getString("host"), "1024", "1024").first
                val key = obj.getString("public")
                require(key.matches(Regex("[A-Za-z0-9_-]{43}")))
                VpnIdentity(address, key)
            } finally { channel.disconnect() }
        } catch (e: com.jcraft.jsch.JSchException) {
            val message = e.message.orEmpty()
            error(when {
                mismatch -> "Отпечаток SSH-хоста не совпал"
                message.contains("Auth fail", ignoreCase = true) -> "Сервер отклонил вход по паролю"
                message.contains("Algorithm negotiation", ignoreCase = true) -> "Не удалось согласовать алгоритмы SSH с VPS"
                e.cause is java.net.ConnectException -> "SSH-порт недоступен"
                e.cause is java.net.SocketTimeoutException -> "Истекло время ожидания SSH"
                else -> "Не удалось установить SSH-соединение. Проверьте адрес VPS и настройки SSH."
            })
        } finally { session.disconnect() }
    }
}
