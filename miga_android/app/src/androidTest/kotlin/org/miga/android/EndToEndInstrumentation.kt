package org.miga.android

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import org.miga.core.ConnectionState
import org.miga.core.Ipv4Interval
import org.miga.core.StaticIpv4Rule
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID

class EndToEndInstrumentation : Instrumentation() {
    private var suite = ""
    private var stage = "fixture"
    private var activity: Activity? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        suite = arguments?.getString("suite").orEmpty()
        start()
    }

    override fun onStart() {
        val result = Bundle()
        val status = try {
            check(targetContext.packageName == "org.miga.android.e2e")
            val config = JSONObject(targetContext.filesDir.resolve("e2e.json").readText())
            activity = startActivitySync(Intent(targetContext, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            runOnMainSync { activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
            runBlocking {
                when (suite) {
                    "provision" -> provision(config, expectFailure = false)
                    "reject-unreachable-bind" -> provision(config, expectFailure = true)
                    "transport" -> transport(config)
                    else -> error("Unknown suite")
                }
            }
            result.putString("passed", suite)
            Activity.RESULT_OK
        } catch (failure: Exception) {
            result.putString("failed", "$stage (${failure.javaClass.simpleName})")
            Activity.RESULT_CANCELED
        } finally {
            runOnMainSync { activity?.finish() }
        }
        finish(status, result)
    }

    private suspend fun provision(config: JSONObject, expectFailure: Boolean) {
        val host = config.getString("sshHost")
        val port = config.getInt("sshPort")
        val user = config.getString("sshUser")
        val password = config.getString("sshPassword")
        val expectedPin = config.getString("sshFingerprint")
        val address = config.getString("serverAddress")

        stage = "first SSH connection reports the verified fingerprint"
        val first = runCatching { VpsAccess.connect(host, port, user, "", password) {} }
        first.getOrNull()?.close()
        check((first.exceptionOrNull() as? VpsAccess.UnknownHostKey)?.fingerprint == expectedPin)

        stage = "changed SSH fingerprint is rejected"
        val wrongPin = "SHA256:" + (if (expectedPin[7] == 'A') 'B' else 'A') + expectedPin.substring(8)
        val changed = runCatching { VpsAccess.connect(host, port, user, wrongPin, password) {} }
        changed.getOrNull()?.close()
        check(changed.exceptionOrNull()?.message == "Отпечаток SSH-хоста не совпал")

        stage = "wrong SSH password is rejected"
        val badPassword = runCatching { VpsAccess.connect(host, port, user, expectedPin, UUID.randomUUID().toString()) {} }
        badPassword.getOrNull()?.close()
        check(badPassword.exceptionOrNull()?.message == "Сервер отклонил вход по паролю")

        stage = "clean VPS status can be checked on the already connected SSH session"
        if (!expectFailure) verifyServiceScreen(host, port, user, password, expectedPin)
        val connection = VpsAccess.connect(host, port, user, expectedPin, password) {}
        try {
            repeat(2) {
                val status = connection.refreshService()
                check(status.connected && status.identity == null && status.status.contains("Есть права на установку"))
            }
            stage = "server bundle installation"
            if (expectFailure) {
                val install = runCatching { connection.installVpn(targetContext, address) }
                check(install.isFailure) { "An installation with an unbound IP reported success" }
                check(connection.refreshService().serviceActive != true)
                return
            }
            check(connection.installVpn(targetContext, address).getString("state") == "installed")
            val identity = connection.verifiedIdentity()
            check(identity.host == address)

            stage = "installed service is ready"
            val refreshed = connection.refreshService()
            check(refreshed.identity == identity && refreshed.serviceActive == true && refreshed.ready)

            stage = "issue and apply the Android VPN profile"
            val model = MigaViewModel(targetContext.applicationContext as Application)
            withTimeout(10_000) { model.settings.filterNotNull().first() }
            val invitation = model.deviceInvitation(identity, refreshed)
            check(model.deviceInvitation(identity, refreshed).invitation == invitation.invitation)
            val name = "MIGA E2E ${UUID.randomUUID()}"
            model.importDevice(name, invitation)
            check(model.settings.value?.profiles?.count { it.name == name } == 1)
            check(model.committedSettings().profiles.none { it.name == name })
            model.applyEdits { null }
            val profile = model.committedSettings().profiles.single { it.name == name }
            check(model.pendingDevice(identity) == null)

            stage = "remove the test VPN profile"
            model.deleteConnection(profile.id)
            withTimeout(10_000) { model.settings.filterNotNull().first { settings -> settings.profiles.none { it.id == profile.id } } }
            model.applyEdits { null }
            check(model.committedSettings().profiles.none { it.id == profile.id })
        } finally {
            connection.close()
        }
    }

    private fun verifyServiceScreen(host: String, port: Int, user: String, password: String, pin: String) {
        val app = targetContext
        val preferences = app.getSharedPreferences("vps_directory", 0)
        val previous = preferences.getString("servers", null)
        check(previous == null || JSONArray(previous).length() == 0)
        val rowId = UUID.randomUUID().toString()
        val name = "MIGA E2E SSH"
        val credentialRef = UUID.nameUUIDFromBytes(rowId.toByteArray(Charsets.UTF_8)).toString()
        val context = JSONArray(listOf(rowId, host, port, user, pin.removePrefix("SHA256:"))).toString()
        val credentials = ProtectedFiles(app, "vps-ssh", "miga_vps_ssh_v1")
        credentials.put(credentialRef, context, password, replace = false)
        val row = JSONObject().put("id", rowId).put("name", name).put("host", host)
            .put("port", port).put("user", user).put("pin", pin).put("verified", false)
        try {
            check(preferences.edit().putString("servers", JSONArray().put(row).toString()).commit())
            click("Серверы")
            click("Администрирование серверов")
            click(name)
            click("Действия службы")
            repeat(2) {
                click("Проверить состояние службы")
                waitForIdleSync()
                waitForText("SSH подключён · MIGA не установлена · Есть права на установку")
                check(findText("Подключиться по SSH · $name") == null)
            }
            click("Туннель")
            waitForIdleSync()
        } finally {
            check(preferences.edit().putString("servers", previous).commit())
            credentials.delete(credentialRef)
        }
    }

    private fun findText(text: String): AccessibilityNodeInfo? {
        val pending = ArrayDeque<AccessibilityNodeInfo>()
        uiAutomation.rootInActiveWindow?.let(pending::addLast)
        while (pending.isNotEmpty()) {
            val node = pending.removeFirst()
            if (node.text?.toString() == text || node.contentDescription?.toString() == text) return node
            for (index in 0 until node.childCount) node.getChild(index)?.let(pending::addLast)
        }
        return null
    }

    private fun waitForText(text: String): AccessibilityNodeInfo {
        val deadline = SystemClock.elapsedRealtime() + 15_000
        while (SystemClock.elapsedRealtime() < deadline) {
            findText(text)?.let { return it }
            SystemClock.sleep(150)
        }
        error("Expected test screen text was absent")
    }

    private fun click(text: String) {
        var node: AccessibilityNodeInfo? = waitForText(text)
        while (node != null) {
            if (node.isClickable && node.isEnabled && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return
            node = node.parent
        }
        error("Test screen action was not available")
    }

    private suspend fun transport(config: JSONObject) {
        val app = targetContext
        val id = "e2e"
        val invitation = app.filesDir.resolve("e2e.miga").readText().trim()
        val qr = parseServerQr(invitation)
        val profile = ServerProfile(id, id, qr.address, qr.firstPort, qr.lastPort, id)
        val validated = SessionValidator.server(profile, InvitationSecret(invitation))
        val transportAddress = config.optString("transportAddress")
        val server = if (transportAddress.isBlank()) validated else ServerSession(
            transportAddress, Ipv4Interval.address(transportAddress).toInt(), validated.firstPort, validated.lastPort,
            validated.invitation, validated.loginKey, validated.protocol
        )
        val address = config.getString("echoAddress")
        val endpoint = InetSocketAddress(address, config.getInt("echoPort"))
        val interval = Ipv4Interval.parse(address)

        stage = "Android VPN consent and isolated route preflight"
        check(VpnService.prepare(app) == null)
        check(!echoTcp(endpoint) && !echoUdp(endpoint))
        val settings = listOf(
            SessionSettings(mapOf(id to server), mapOf(app.packageName to id)),
            SessionSettings(mapOf(id to server), emptyMap(), captureMode = CaptureMode.PUBLIC_IPV4_RULES,
                ipv4Rules = listOf(StaticIpv4Rule(id, id, interval))),
            SessionSettings(mapOf(id to server), emptyMap(), captureMode = CaptureMode.FULL_PUBLIC_IPV4)
        )
        for ((index, session) in settings.withIndex()) {
            val request = index.toLong() + 1
            stage = "${session.captureMode} starts and establishes a real tunnel"
            PendingSession.put(request, session)
            try {
                ContextCompat.startForegroundService(app, Intent(app, MigaVpnService::class.java)
                    .putExtra(MigaVpnService.EXTRA_REQUEST_ID, request))
                withTimeout(60_000) {
                    VpnState.status.first { it.servers[id]?.state == ConnectionState.RUNNING }
                }
                stage = "${session.captureMode} delivers TCP and UDP in both directions"
                withTimeout(20_000) {
                    while (!echoTcp(endpoint) || !echoUdp(endpoint)) delay(300)
                }
                config.optString("dnsName").takeIf(String::isNotBlank)?.let { name ->
                    stage = "${session.captureMode} resolves the lab DNS name"
                    check(echoTcp(InetSocketAddress(name, endpoint.port)))
                }
            } finally {
                PendingSession.discard(request)
                app.startService(Intent(app, MigaVpnService::class.java).setAction(MigaVpnService.ACTION_STOP))
                withTimeout(15_000) { VpnState.status.first { it.phase == Phase.STOPPED } }
            }
            stage = "${session.captureMode} stops and the isolated endpoint becomes unreachable"
            check(!echoTcp(endpoint) && !echoUdp(endpoint))
        }
    }

    private fun echoTcp(endpoint: InetSocketAddress): Boolean = runCatching {
        val payload = UUID.randomUUID().toString().toByteArray()
        Socket().use { socket ->
            socket.connect(endpoint, 1500)
            socket.soTimeout = 1500
            socket.getOutputStream().write(payload)
            val reply = ByteArray(payload.size)
            DataInputStream(socket.getInputStream()).readFully(reply)
            reply.contentEquals(payload)
        }
    }.getOrDefault(false)

    private fun echoUdp(endpoint: InetSocketAddress): Boolean = runCatching {
        val payload = UUID.randomUUID().toString().toByteArray()
        DatagramSocket().use { socket ->
            socket.connect(endpoint)
            socket.soTimeout = 1500
            socket.send(DatagramPacket(payload, payload.size))
            val reply = DatagramPacket(ByteArray(payload.size + 1), payload.size + 1)
            socket.receive(reply)
            reply.data.copyOf(reply.length).contentEquals(payload)
        }
    }.getOrDefault(false)
}
