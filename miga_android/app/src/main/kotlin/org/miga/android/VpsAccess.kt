package org.miga.android

import android.content.Context
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.Session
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
            if (row.optBoolean("verified", true) && row.has("vpnHost") && row.has("vpnKey")) VpnIdentity(row.getString("vpnHost"), row.getString("vpnKey")) else null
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

    class Connection internal constructor(private val session: Session, val identity: VpnIdentity?, val ready: Boolean, val status: String,
                                          val serviceActive: Boolean? = null) {
        val connected get() = session.isConnected
        fun close() = session.disconnect()

        suspend fun verifiedIdentity(): VpnIdentity = withContext(Dispatchers.IO) {
            val reply = execute(session, readIdentity)
            val address = SessionValidator.endpoint(reply.getString("host"), "1024", "1024").first
            val public = reply.getString("public")
            require(public.matches(Regex("[A-Za-z0-9_-]{43}")))
            VpnIdentity(address, public)
        }

        suspend fun currentStatus(expected: VpnIdentity): JSONObject = withContext(Dispatchers.IO) {
            val script = readIdentity.substringBefore("print(json.dumps") + """
                import subprocess
                if public != "PUBLIC_EXPECTED": raise ValueError()
                active = subprocess.run(["systemctl", "is-active", "--quiet", "miga_server.service"])
                if active.returncode not in (0, 3): raise ValueError()
                print(json.dumps(dict(active=active.returncode == 0)))
            """.trimIndent().replace("PUBLIC_EXPECTED", expected.publicKey)
            execute(session, script)
        }

        suspend fun installAdmin(context: Context, expected: VpnIdentity?, cleanHost: String? = null): JSONObject = withContext(Dispatchers.IO) {
            val prefix = "admin-server/"
            val filename = "server-bundle.dat"
            val archive = context.assets.open(prefix + filename).use { it.readBytes() }
            val checksum = context.assets.open(prefix + "SHA256SUMS").bufferedReader().use {
                it.readLine().substringBefore("  ")
            }
            val actual = java.security.MessageDigest.getInstance("SHA-256").digest(archive)
                .joinToString("") { "%02x".format(it) }
            check(checksum.matches(Regex("[0-9a-f]{64}")) && checksum == actual) { "Хеш комплекта MIGA не совпал" }
            val cleanAddress = if (expected == null) {
                SessionValidator.endpoint(requireNotNull(cleanHost), "1024", "1024").first
            } else ""
            val precondition = if (expected == null) """
                import json, os, stat
                if os.geteuid() != 0: raise ValueError()
                if any(os.path.lexists(path) for path in ("/etc/miga/config.json","/var/lib/miga/identity",
                       "/usr/local/miga_server","/etc/systemd/system/miga_server.service")): raise ValueError()
            """.trimIndent() + "\n" else readIdentity.substringBefore("print(json.dumps") +
                "if public != \""+ expected.publicKey + "\": raise ValueError()\n"
            val preflight = precondition + """
                import platform,tempfile
                if platform.system() != "Linux" or platform.machine() != "x86_64":
                    print(json.dumps(dict(state="unsupported")))
                else:
                    directory=tempfile.mkdtemp(prefix="miga-admin-",dir="/tmp")
                    os.chown(directory,int(os.environ.get("SUDO_UID", "0")),int(os.environ.get("SUDO_GID", "0")))
                    print(json.dumps(dict(state="ready",stage=directory)))
            """.trimIndent()
            val directory = execute(session, preflight)
            check(directory.getString("state") == "ready") { "Серверный комплект рассчитан на Linux x86-64" }
            val stage = directory.getString("stage")
            check(stage.matches(Regex("/tmp/miga-admin-[a-zA-Z0-9_]{8}")))
            val upload = session.openChannel("sftp") as com.jcraft.jsch.ChannelSftp
            try {
                upload.connect(8000)
                archive.inputStream().use { upload.put(it, "$stage/package.tar.gz") }
                val apply = precondition + """
                    import hashlib,subprocess,tempfile
                    stage="STAGE_EXPECTED"
                    clean="CLEAN_ADDRESS"
                    fd = os.open(stage + "/package.tar.gz",os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd,"rb") as f:
                        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError()
                        archive=f.read(16000001)
                    if len(archive) > 16000000 or hashlib.sha256(archive).hexdigest() != "HASH_EXPECTED": raise ValueError()
                    with tempfile.TemporaryDirectory(prefix="miga-admin-install-") as private:
                        payload=private + "/package.tar.gz"
                        with open(payload,"wb") as f: f.write(archive)
                        subprocess.run(["tar","-xzf",payload,"-C",private],check=True)
                        if clean:
                            routes=json.loads(subprocess.check_output(["ip","-j","-4","route","show","default"]))
                            outgoing=routes[0]["dev"]
                            subprocess.run(["bash",private + "/install.sh","--protocol-v2",clean,outgoing],
                                           check=True,stdout=subprocess.DEVNULL)
                        subprocess.run(["bash",private + "/install-admin.sh","42743"],check=True,stdout=subprocess.DEVNULL)
                    print(json.dumps(dict(state="installed")))
                """.trimIndent().replace("CLEAN_ADDRESS", cleanAddress)
                    .replace("STAGE_EXPECTED", stage).replace("HASH_EXPECTED", actual)
                execute(session, apply, timeoutMillis = 420_000)
            } finally {
                upload.disconnect()
                runCatching { execute(session, """
                    import json,shutil
                    shutil.rmtree("$stage",ignore_errors=True)
                    print(json.dumps(dict(ok=True)))
                """.trimIndent()) }
            }
        }

        suspend fun enrollAdmin(context: Context, contactHost: String, expected: VpnIdentity): Pair<AdminEndpoint, String> =
            withContext(Dispatchers.IO) {
                val device = AdminDeviceKey(context, expected.publicKey).publicKey()
                val script = readIdentity.substringBefore("print(json.dumps") + """
                    import hashlib, ssl, subprocess
                    if public != "PUBLIC_EXPECTED": raise ValueError()
                    folder = "/var/lib/miga-admin"
                    binary = "/usr/local/lib/miga-admin/current/admin_https.py"
                    subprocess.run(["systemctl","is-active","--quiet","miga-admin.service"],check=True)
                    with open(folder + "/port") as f: port = int(f.read())
                    with open(folder + "/tls.pem") as f: certificate = ssl.PEM_cert_to_DER_cert(f.read())
                    args = ["python3",binary,"--state",folder,"--identity-config","/etc/miga/config.json",
                            "initialize-first-device","--device","DEVICE_KEY","--label","Android"]
                    result = json.loads(subprocess.check_output(args))
                    print(json.dumps(dict(port=port,pin=hashlib.sha256(certificate).hexdigest(),grant=result["grant"])))
                """.trimIndent().replace("PUBLIC_EXPECTED", expected.publicKey).replace("DEVICE_KEY", device)
                val result = execute(session, script)
                AdminEndpoint(contactHost, result.getInt("port"), expected.publicKey, result.getString("pin")) to
                    result.getString("grant")
            }

        suspend fun issue(request: String): ServerQr = withContext(Dispatchers.IO) {
            require(request.matches(Regex("[0-9a-f]{32}")) && ready)
            val identity = requireNotNull(identity)
            val script = readIdentity.substringBefore("print(json.dumps") + """
                import subprocess
                if public != "SERVER_KEY_EXPECTED" or config["host"] != "SERVER_HOST_EXPECTED": raise ValueError()
                subprocess.run(["systemctl", "is-active", "--quiet", "miga_server.service"], check=True)
                cli = "/usr/local/miga_server"
                capability = json.loads(subprocess.check_output([cli, "client", "capabilities", "--json"]))
                if capability.get("add_request_id") is not True: raise ValueError()
                subprocess.run([cli, "client", "add", "--name", "Android", "--limit", "1", "--request-id", "$request", "--json"], check=True)
            """.trimIndent().replace("SERVER_KEY_EXPECTED", identity.publicKey).replace("SERVER_HOST_EXPECTED", identity.host)
            val result = execute(session, script)
            val qr = parseServerQr(result.getString("invitation"))
            check(result.getString("id") == qr.clientId) { "Идентификатор выданного доступа не совпал" }
            check(VpnIdentity(qr.address, qr.publicKey) == identity) { "Идентичность VPS изменилась" }
            qr
        }
    }

    suspend fun connect(host: String, port: Int, user: String, pin: String, password: String, onAuthenticated: suspend () -> Unit): Connection = withContext(Dispatchers.IO) {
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
            withContext(Dispatchers.Main.immediate) { onAuthenticated() }
            try {
                val script = """
                    import os, json, sys
                    if not any(os.path.lexists(p) for p in ("/etc/miga/config.json", "/usr/local/miga_server", "/etc/systemd/system/miga_server.service", "/var/lib/miga/identity")):
                        print(json.dumps(dict(state="clean")))
                        sys.exit(0)
                """.trimIndent() + "\n" + readIdentity.substringBefore("print(json.dumps") + """
                    import subprocess
                    cli = "/usr/local/miga_server"
                    state = subprocess.run(["systemctl", "is-active", "--quiet", "miga_server.service"]).returncode
                    if state not in (0, 3): raise ValueError()
                    ready = False
                    if state == 0:
                        probe = subprocess.run([cli, "client", "capabilities", "--json"], stdout=subprocess.PIPE)
                        ready = probe.returncode == 0 and json.loads(probe.stdout).get("add_request_id") is True
                    print(json.dumps(dict(state="managed", host=config["host"], public=public, ready=ready, active=state == 0)))
                """.trimIndent()
                val obj = execute(session, script, probeRights = true)
                when (obj.getString("state")) {
                    "denied" -> Connection(session, null, false, "SSH подключён · Недостаточно прав")
                    "clean" -> Connection(session, null, false, "SSH подключён · MIGA не установлена · Есть права на установку")
                    "managed" -> {
                        val address = SessionValidator.endpoint(obj.getString("host"), "1024", "1024").first
                        val key = obj.getString("public")
                        require(key.matches(Regex("[A-Za-z0-9_-]{43}")))
                        Connection(session, VpnIdentity(address, key), obj.getBoolean("ready"),
                            "SSH подключён · Управление доступно", obj.getBoolean("active"))
                    }
                    else -> error("Неизвестный ответ VPS")
                }
            } catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { Connection(session, null, false, "SSH подключён · Не удалось проверить права MIGA") }
        } catch (e: com.jcraft.jsch.JSchException) {
            session.disconnect()
            val message = e.message.orEmpty()
            error(when {
                mismatch -> "Отпечаток SSH-хоста не совпал"
                message.contains("Auth fail", ignoreCase = true) -> "Сервер отклонил вход по паролю"
                message.contains("Algorithm negotiation", ignoreCase = true) -> "Не удалось согласовать алгоритмы SSH с VPS"
                e.cause is java.net.ConnectException -> "SSH-порт недоступен"
                e.cause is java.net.SocketTimeoutException -> "Истекло время ожидания SSH"
                else -> "Не удалось установить SSH-соединение. Проверьте адрес VPS и настройки SSH."
            })
        } catch (ex: Throwable) { session.disconnect(); throw ex }
    }
    private suspend fun execute(session: Session, script: String, probeRights: Boolean = false, timeoutMillis: Long = 10_000): JSONObject {
        val channel = session.openChannel("exec") as ChannelExec
        try {
            val invoke = "python3 -c '" + script + "'"
            val unprivileged = if (probeRights) {
                "if ! command -v sudo >/dev/null || ! sudo -n -l -- $invoke >/dev/null 2>&1; then echo '{\"state\":\"denied\"}'; else sudo -n $invoke; fi"
            } else "sudo -n $invoke"
            channel.setCommand("if [ \"\$(id -u)\" = 0 ]; then $invoke; else $unprivileged; fi")
            channel.setInputStream(null)
            val input = channel.inputStream
            channel.connect(8000)
            val stop = android.os.SystemClock.elapsedRealtime() + timeoutMillis
            val buf = java.io.ByteArrayOutputStream()
            while (true) {
                val available = input.available()
                if (available > 0) {
                    require(available <= 8192 - buf.size()) { "Недопустимый ответ VPS" }
                    val bytes = ByteArray(available); val n = input.read(bytes)
                    if (n > 0) buf.write(bytes, 0, n)
                } else if (channel.isClosed) break
                check(android.os.SystemClock.elapsedRealtime() < stop) { "Истекло время проверки VPS" }
                kotlinx.coroutines.delay(25)
            }
            check(channel.exitStatus == 0) { "VPS отклонил операцию. Проверьте службу, права и версию сервера." }
            return JSONObject(buf.toString("UTF-8"))
        } finally { channel.disconnect() }
    }

}
