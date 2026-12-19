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
import java.util.UUID

private val adminCommands = mapOf(
    "client" to setOf("capabilities", "list", "add", "update", "disconnect", "revoke"),
    "session" to setOf("list", "disconnect"),
    "server" to setOf("status", "version", "network", "time", "sync_time"),
    "settings" to setOf("get", "set"),
    "udp_probe" to setOf("prepare"),
    "control_ports" to setOf("get", "check", "begin", "status", "package"),
)
private val adminOptions = mapOf(
    "id" to "--id", "after" to "--after", "name" to "--name", "limit" to "--limit", "role" to "--role",
    "revision" to "--revision", "dns_server" to "--dns-server", "log_level" to "--log-level",
    "max_sessions" to "--max-sessions", "first_port" to "--first-port", "last_port" to "--last-port",
)

internal fun adminCliArguments(id: UUID, command: JSONObject): List<String> {
    val scope = command.optString("scope", "client")
    val operation = command.getString("operation")
    require(adminCommands[scope]?.contains(operation) == true)
    return buildList {
        add(scope)
        add(operation)
        if (scope == "client" && operation == "list") add("--page")
        add("--json")
        add("--request-id")
        add(id.toString().replace("-", ""))
        command.keys().asSequence().sorted().forEach { key ->
            if (key != "scope" && key != "operation") {
                add(adminOptions.getValue(key))
                val value = command.get(key)
                require(value is String || value is Int || value is Long)
                add(value.toString())
            }
        }
    }
}

internal object VpsAccess {
    class UnknownHostKey(val fingerprint: String) : IllegalStateException()
    class HostKeyChanged : IllegalStateException("Отпечаток SSH-хоста не совпал")
    class AuthenticationRejected : IllegalStateException("Сервер отклонил вход по паролю")

    fun confirmed(context: Context): Set<VpnIdentity> {
        val prefs = context.getSharedPreferences("vps_directory", 0)
        val rows = JSONArray(prefs.getString("servers", "[]"))
        return (0 until rows.length()).mapNotNull { index ->
            val row = rows.getJSONObject(index)
            if (row.optBoolean("verified", true) && row.optString("pin").isNotBlank() &&
                row.has("vpnHost") && row.has("vpnKey")) VpnIdentity(row.getString("vpnHost"), row.getString("vpnKey")) else null
        }.toSet()
    }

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

    enum class Probe(val status: String) {
        DENIED("SSH подключён · Недостаточно прав"),
        CLEAN("SSH подключён · MIGA не установлена · Есть права на установку"),
        MANAGED("SSH подключён · Управление доступно"),
        FAILED("SSH подключён · Не удалось проверить состояние службы MIGA")
    }

    class Connection internal constructor(private val session: Session, val identity: VpnIdentity?, val ready: Boolean, val probe: Probe,
                                          val serviceActive: Boolean? = null) {
        val status get() = probe.status
        val connected get() = session.isConnected
        fun close() = session.disconnect()

        suspend fun verifiedIdentity(): VpnIdentity = withContext(Dispatchers.IO) {
            val reply = execute(session, readIdentity)
            val address = SessionValidator.endpoint(reply.getString("host"), "1024", "1024").first
            val public = reply.getString("public")
            require(public.matches(Regex("[A-Za-z0-9_-]{43}")))
            VpnIdentity(address, public)
        }

        suspend fun refreshService(): Connection = inspectService(session)

        suspend fun routingReport(context: Context, expected: VpnIdentity, isCurrent: () -> Boolean): String =
            withContext(Dispatchers.IO) {
                requireAdministrationRoute(isCurrent)
                if (verifiedIdentity() != expected) throw AdministrationPreflightError("identity_changed")
                val command = context.assets.open("server-routing.sh").bufferedReader().use { it.readText() }
                    .replace("\r\n", "\n")
                val report = executeCommand(session, command, 30_000, 192 * 1024) {
                    requireAdministrationRoute(isCurrent)
                }
                requireAdministrationRoute(isCurrent)
                if (report.isBlank()) throw AdministrationError("admin_response_unavailable")
                report
            }

        suspend fun installAddresses(): List<VpsInstallAddress> = withContext(Dispatchers.IO) {
            check(connected && probe == Probe.CLEAN)
            val reply = execute(session, """
                import json, subprocess
                links = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show"], timeout=6))
                print(json.dumps(dict(links=links)))
            """.trimIndent(), maxReplyBytes = 262144)
            VpsInstallAddress.parse(reply.getJSONArray("links"))
        }

        private fun requireIdentity(expected: VpnIdentity): String {
            check(connected)
            val arguments = encodedArguments(listOf(expected.host, expected.publicKey))
            return readIdentity.substringBefore("print(json.dumps") + """
                import subprocess, sys
                expected = json.loads(base64.b64decode("$arguments"))
                if [config["host"], public] != expected:
                    print(json.dumps(dict(error="identity_changed")))
                    sys.exit(0)
            """.trimIndent() + "\n"
        }

        suspend fun admin(expected: VpnIdentity, id: UUID, command: JSONObject,
                          isCurrent: () -> Boolean): JSONObject = withContext(Dispatchers.IO) {
            requireAdministrationRoute(isCurrent)
            if (!connected) throw AdministrationPreflightError("admin_connection_unavailable")
            if (identity != null && identity != expected) throw AdministrationPreflightError("identity_changed")
            val arguments = encodedArguments(adminCliArguments(id, command))
            val script = requireIdentity(expected) + """
                if subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", "miga_server.service"]).returncode != 0:
                    print(json.dumps(dict(preflight="server_not_running")))
                else:
                    socket = os.path.join(config.get("state_directory", "/var/lib/miga"), "admin.sock")
                    if not os.path.exists(socket) or not stat.S_ISSOCK(os.lstat(socket).st_mode):
                        print(json.dumps(dict(preflight="admin_connection_unavailable")))
                    else:
                        result = subprocess.run(["/usr/local/bin/miga-server"] + json.loads(base64.b64decode("$arguments")),
                                                stdout=subprocess.PIPE)
                        try:
                            print(json.dumps(dict(result=json.loads(result.stdout))))
                        except ValueError:
                            print(json.dumps(dict(error="admin_response_unavailable")))
            """.trimIndent()
            val answer = execute(session, script, probeRights = true, timeoutMillis = 35000, maxReplyBytes = 128 * 1024) {
                requireAdministrationRoute(isCurrent)
            }
            answer.optJSONObject("result")?.let { return@withContext it }
            if (answer.optString("state") == "denied") throw AdministrationPreflightError("permission_denied")
            if (answer.optString("error") == "identity_changed") throw AdministrationPreflightError("identity_changed")
            answer.optString("preflight").takeIf { it.isNotEmpty() }?.let { throw AdministrationPreflightError(it) }
            throw AdministrationError("admin_response_unavailable")
        }

        private fun lifecycleSource(context: Context) =
            context.assets.open("ssh-lifecycle.py").use { Base64.getEncoder().encodeToString(it.readBytes()) }

        private suspend fun lifecycleRequest(context: Context, id: UUID, command: String? = null,
                                             timeoutMillis: Long = 10000): JSONObject {
            val runner = lifecycleSource(context)
            val work = Base64.getEncoder().encodeToString(command.orEmpty().encodeToByteArray())
            val operation = id.toString().replace("-", "")
            val mode = if (command == null) "recover" else "run"
            return execute(session, """
                import base64, json
                exec(compile(base64.b64decode("$runner"), "ssh-lifecycle.py", "exec"))
                receipt = lifecycle("$mode", "$operation", "$work")
                print(json.dumps(receipt))
            """.trimIndent(), timeoutMillis = timeoutMillis, maxReplyBytes = 16384)
        }

        suspend fun recoverLifecycle(context: Context, id: UUID): VpsLifecycleResult = withContext(Dispatchers.IO) {
            VpsLifecycleResult.read(lifecycleRequest(context, id))
        }

        suspend fun controlService(context: Context, expected: VpnIdentity, action: String, id: UUID): JSONObject =
            withContext(Dispatchers.IO) {
            require(action in setOf("start", "stop", "restart"))
            lifecycleRequest(context, id, requireIdentity(expected) + """
                subprocess.run(["/usr/bin/flock", "-n", "/run/miga-update.lock", "/usr/bin/systemctl",
                                "$action", "miga_server.service"], check=True)
                print(json.dumps(dict(ok=True)))
            """.trimIndent(), timeoutMillis = 65000)
        }

        suspend fun lifecycle(context: Context, expected: VpnIdentity, operation: String,
                              token: String? = null, id: UUID? = null): JSONObject = withContext(Dispatchers.IO) {
            require(operation in setOf("inspect", "preview", "remove"))
            require(if (operation == "remove") token?.matches(Regex("[0-9a-f]{64}")) == true else token == null)
            val arguments = encodedArguments(listOfNotNull(operation, token))
            val script = context.assets.open("server-lifecycle.py").use {
                Base64.getEncoder().encodeToString(it.readBytes())
            }
            val command = requireIdentity(expected) + """
                subprocess.run(["/usr/bin/python3", "-"] + json.loads(base64.b64decode("$arguments")),
                               input=base64.b64decode("$script"), check=True)
            """.trimIndent()
            if (operation == "remove") lifecycleRequest(context, checkNotNull(id), command, timeoutMillis = 300000)
            else execute(session, command, timeoutMillis = 30000, maxReplyBytes = 16384)
        }

        suspend fun installVpn(context: Context, host: String, update: VpnIdentity? = null,
                               id: UUID = UUID.randomUUID()): JSONObject = withContext(Dispatchers.IO) {
            if (update == null) {
                check(connected && probe == Probe.CLEAN)
                require(VpsInstallAddress.valid(host)) { "Укажите IPv4-адрес службы MIGA." }
            }
            val prefix = "vpn-server/"
            val filename = "server-bundle.dat"
            val archive = context.assets.open(prefix + filename).use { it.readBytes() }
            val checksum = context.assets.open(prefix + "SHA256SUMS").bufferedReader().use {
                it.readLine().substringBefore("  ")
            }
            val actual = java.security.MessageDigest.getInstance("SHA-256").digest(archive)
                .joinToString("") { "%02x".format(it) }
            check(checksum.matches(Regex("[0-9a-f]{64}")) && checksum == actual) { "Хеш комплекта MIGA не совпал" }
            val address = SessionValidator.endpoint(host, "1024", "1024").first
            val precondition = if (update != null) requireIdentity(update) else """
                import json, os, stat
                if os.geteuid() != 0: raise ValueError()
                if any(os.path.lexists(path) for path in ("/etc/miga/config.json","/var/lib/miga/identity",
                       "/usr/local/miga_server","/etc/systemd/system/miga_server.service")): raise ValueError()
            """.trimIndent() + "\n"
            val preflight = precondition + """
                import platform,tempfile
                if platform.system() != "Linux" or platform.machine() != "x86_64":
                    print(json.dumps(dict(state="unsupported")))
                else:
                    directory=tempfile.mkdtemp(prefix="miga-vpn-install-",dir="/tmp")
                    os.chown(directory,int(os.environ.get("SUDO_UID", "0")),int(os.environ.get("SUDO_GID", "0")))
                    print(json.dumps(dict(state="ready",stage=directory)))
            """.trimIndent()
            val directory = execute(session, preflight)
            check(directory.getString("state") == "ready") { "Серверный комплект рассчитан на Linux x86-64" }
            val stage = directory.getString("stage")
            check(stage.matches(Regex("/tmp/miga-vpn-install-[a-zA-Z0-9_]{8}")))
            val upload = session.openChannel("sftp") as com.jcraft.jsch.ChannelSftp
            try {
                upload.connect(8000)
                archive.inputStream().use { upload.put(it, "$stage/package.tar.gz") }
                val installer = if (update != null) """
                    subprocess.run(["bash", private + "/install.sh", "--update", clean], check=True,
                                   stdout=subprocess.DEVNULL)
                    result = dict(state="installed")
                """.trimIndent() else """
                    installed = subprocess.check_output(["bash", private + "/install.sh", "--install", clean, "--bind-ipv4",
                                                         "--install-receipt"])
                    marker = b"miga_install_receipt="
                    proof, = [line[len(marker):] for line in installed.splitlines() if line.startswith(marker)]
                    result = dict(state="installed", vpn_identity=json.loads(proof))
                """.trimIndent()
                val apply = precondition + """
                    import hashlib,subprocess,tempfile
                    stage="STAGE_EXPECTED"
                    clean="CLEAN_ADDRESS"
                    fd = os.open(stage + "/package.tar.gz",os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd,"rb") as f:
                        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError()
                        archive=f.read(16000001)
                    if len(archive) > 16000000 or hashlib.sha256(archive).hexdigest() != "HASH_EXPECTED": raise ValueError()
                    with tempfile.TemporaryDirectory(prefix="miga-vpn-unpack-") as private:
                        payload=private + "/package.tar.gz"
                        with open(payload,"wb") as f: f.write(archive)
                        subprocess.run(["tar","-xzf",payload,"-C",private],check=True)
                """.trimIndent() + "\n" + installer.prependIndent("    ") + "\nprint(json.dumps(result))"
                val script = apply.replace("CLEAN_ADDRESS", address)
                    .replace("STAGE_EXPECTED", stage).replace("HASH_EXPECTED", actual)
                lifecycleRequest(context, id, script, timeoutMillis = if (update == null) 420_000 else 900_000)
            } finally {
                upload.disconnect()
                runCatching { execute(session, """
                    import json,shutil
                    shutil.rmtree("$stage",ignore_errors=True)
                    print(json.dumps(dict(ok=True)))
                """.trimIndent()) }
            }
        }

        suspend fun issue(context: Context, request: String, admin: Boolean = false): ServerQr = withContext(Dispatchers.IO) {
            require(request.matches(Regex("[0-9a-f]{32}")) && ready)
            val identity = requireNotNull(identity)
            val runner = lifecycleSource(context)
            val arguments = encodedArguments(listOf(identity.host, identity.publicKey, request))
            val script = """
                import base64, json
                exec(compile(base64.b64decode("$runner"), "ssh-lifecycle.py", "exec"))
                result = issue_bound_invitation(*json.loads(base64.b64decode("$arguments")), ${if (admin) "True" else "False"})
                print(json.dumps(result))
            """.trimIndent()
            val result = execute(session, script)
            if (result.has("error")) throw AdministrationError(result.getString("error"))
            val field = if (result.has("versioned_invitation")) "versioned_invitation" else "invitation"
            val qr = parseServerQr(result.getString(field))
            check(result.getString("id") == qr.clientId) { "Идентификатор выданного доступа не совпал" }
            check(VpnIdentity(qr.address, qr.publicKey) == identity) { "Идентичность VPS изменилась" }
            qr
        }
    }

    internal suspend fun <T> withHostKey(pin: String, remember: (String) -> Unit, open: suspend (String) -> T): T {
        if (pin.isNotEmpty()) return open(pin)
        return try {
            open("")
        } catch (first: UnknownHostKey) {
            remember(first.fingerprint)
            open(first.fingerprint)
        }
    }

    suspend fun connect(host: String, port: Int, user: String, pin: String, password: String,
                        rememberHostKey: (String) -> Unit = { error("Отпечаток SSH-хоста не сохранён") },
                        onAuthenticated: suspend () -> Unit): Connection =
        withHostKey(pin, rememberHostKey) { expected ->
            connectPinned(host, port, user, expected, password, onAuthenticated)
        }

    private suspend fun connectPinned(host: String, port: Int, user: String, pin: String, password: String,
                                      onAuthenticated: suspend () -> Unit): Connection = withContext(Dispatchers.IO) {
        val digest = pin.trim().removePrefix("SHA256:")
        require(pin.isEmpty() || digest.matches(Regex("[A-Za-z0-9+/]{43}"))) { "Введите отпечаток SSH-хоста в формате SHA256" }
        require(user.isNotBlank() && password.isNotEmpty()) { "Введите пользователя и пароль SSH" }
        val client = JSch()
        var observedFingerprint: String? = null
        client.hostKeyRepository = object : HostKeyRepository {
            override fun check(hostname: String, key: ByteArray): Int {
                val actual = Base64.getEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(key))
                observedFingerprint = actual
                return when {
                    digest.isEmpty() -> HostKeyRepository.NOT_INCLUDED
                    actual != digest -> HostKeyRepository.CHANGED
                    else -> HostKeyRepository.OK
                }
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
            if (digest.isNotEmpty()) session.setPassword(password)
            session.timeout = 8000
            session.connect(8000)
            session.serverAliveInterval = 15_000
            session.serverAliveCountMax = 3
            withContext(Dispatchers.Main.immediate) { onAuthenticated() }
            inspectService(session)
        } catch (e: com.jcraft.jsch.JSchException) {
            session.disconnect()
            val fingerprint = observedFingerprint
            if (digest.isEmpty() && fingerprint != null) throw UnknownHostKey("SHA256:" + fingerprint)
            if (fingerprint != null && fingerprint != digest) throw HostKeyChanged()
            val message = e.message.orEmpty()
            if (message.contains("Auth fail", ignoreCase = true)) throw AuthenticationRejected()
            error(when {
                message.contains("Algorithm negotiation", ignoreCase = true) -> "Не удалось согласовать алгоритмы SSH с VPS"
                e.cause is java.net.ConnectException -> "SSH-порт недоступен"
                e.cause is java.net.SocketTimeoutException -> "Истекло время ожидания SSH"
                else -> "Не удалось установить SSH-соединение. Проверьте адрес VPS и настройки SSH."
            })
        } catch (ex: Throwable) { session.disconnect(); throw ex }
    }

    private suspend fun inspectService(session: Session): Connection = withContext(Dispatchers.IO) {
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
                "denied" -> Connection(session, null, false, Probe.DENIED)
                "clean" -> Connection(session, null, false, Probe.CLEAN)
                "managed" -> {
                    val address = SessionValidator.endpoint(obj.getString("host"), "1024", "1024").first
                    val key = obj.getString("public")
                    require(key.matches(Regex("[A-Za-z0-9_-]{43}")))
                    Connection(session, VpnIdentity(address, key), obj.getBoolean("ready"),
                        Probe.MANAGED, obj.getBoolean("active"))
                }
                else -> error("Неизвестный ответ VPS")
            }
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (_: Exception) { Connection(session, null, false, Probe.FAILED) }
    }

    private fun encodedArguments(arguments: List<String>): String =
        Base64.getEncoder().encodeToString(JSONArray(arguments).toString().toByteArray(Charsets.UTF_8))

    private suspend fun execute(session: Session, script: String, probeRights: Boolean = false,
                                timeoutMillis: Long = 10_000, maxReplyBytes: Int = 8192,
                                beforeDispatch: () -> Unit = {}) : JSONObject {
        val invoke = "python3 -c '" + script.replace("'", "'\"'\"'") + "'"
        val unprivileged = if (probeRights) {
            "if ! command -v sudo >/dev/null || ! sudo -n -l -- $invoke >/dev/null 2>&1; then echo '{\"state\":\"denied\"}'; else sudo -n $invoke; fi"
        } else "sudo -n $invoke"
        val command = "if [ \"\$(id -u)\" = 0 ]; then $invoke; else $unprivileged; fi"
        return JSONObject(executeCommand(session, command, timeoutMillis, maxReplyBytes, beforeDispatch))
    }

    private suspend fun executeCommand(session: Session, command: String, timeoutMillis: Long,
                                       maxReplyBytes: Int, beforeDispatch: () -> Unit): String {
        val channel = session.openChannel("exec") as ChannelExec
        try {
            channel.setCommand(command)
            channel.setInputStream(null)
            val input = channel.inputStream
            beforeDispatch()
            channel.connect(8000)
            val stop = android.os.SystemClock.elapsedRealtime() + timeoutMillis
            val buf = java.io.ByteArrayOutputStream()
            while (true) {
                val available = input.available()
                if (available > 0) {
                    require(available <= maxReplyBytes - buf.size()) { "Недопустимый ответ VPS" }
                    val bytes = ByteArray(available); val n = input.read(bytes)
                    if (n > 0) buf.write(bytes, 0, n)
                } else if (channel.isClosed) break
                check(android.os.SystemClock.elapsedRealtime() < stop) { "Истекло время проверки VPS" }
                kotlinx.coroutines.delay(25)
            }
            check(channel.exitStatus == 0) { "VPS отклонил операцию. Проверьте службу, права и версию сервера." }
            return buf.toString("UTF-8")
        } finally { channel.disconnect() }
    }

}
