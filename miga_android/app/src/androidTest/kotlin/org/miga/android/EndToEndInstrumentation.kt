package org.miga.android

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.ClipboardManager
import android.content.ClipData
import android.content.ContentValues
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Bitmap
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import android.provider.MediaStore
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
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
    private var relayPort = 0
    private var transportMode = "auto"
    private var resumePath = false
    private var maximum = "auto"
    private var directServer = false
    private var stage = "fixture"
    private var activity: Activity? = null

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        suite = arguments?.getString("suite").orEmpty()
        transportMode = arguments?.getString("transport") ?: "auto"
        resumePath = arguments?.getString("recover") == "true"
        maximum = arguments?.getString("maxProtocolVersion") ?: "auto"
        directServer = arguments?.getString("directServer") == "true"
        relayPort = arguments?.getString("port")?.toIntOrNull() ?: 0
        start()
    }

    override fun onStart() {
        val result = Bundle()
        val status = try {
            check(targetContext.packageName == "org.miga.android.selfhosted.e2e")
            val localFixture = suite == "remove-admin-invitation" || suite == "copy-admin-invitation"
            val config = if (localFixture || suite == "import-admin-invitation" || suite in listOf("dualstack", "socket")) JSONObject() else
                JSONObject(targetContext.filesDir.resolve("e2e.json").readText())
            val fixture = runBlocking {
                when {
                    localFixture -> seedAdministrationRemoval(suite == "copy-admin-invitation")
                    suite == "import-admin-invitation" -> seedAdministrativeImport()
                    else -> null
                }
            }
            if (suite != "socket") activity = startActivitySync(Intent(targetContext, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            runOnMainSync { activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
            runBlocking {
                when (suite) {
                    "provision" -> provision(config, expectFailure = false)
                    "reject-unreachable-bind" -> provision(config, expectFailure = true)
                    "transport" -> transport(config)
                    "socket" -> DualStackTunnel(this@EndToEndInstrumentation, relayPort).socketCheck(transportMode, resumePath) { stage = it }
                    "dualstack" -> DualStackTunnel(this@EndToEndInstrumentation, relayPort).run(directServer, maximum) { stage = it }
                    "remove-admin-invitation" -> verifyAdministrationRemoval(checkNotNull(fixture))
                    "copy-admin-invitation" -> verifyAdministrationCopy(checkNotNull(fixture))
                    "import-admin-invitation" -> verifyAdministrationImport(checkNotNull(fixture))
                    else -> error("Unknown suite")
                }
            }
            result.putString("passed", suite)
            Activity.RESULT_OK
        } catch (failure: Exception) {
            result.putString("failed", "$stage (${failure.javaClass.simpleName})")
            if (suite.endsWith("-admin-invitation")) result.putString("detail", failure.message)
            Activity.RESULT_CANCELED
        } finally {
            runOnMainSync { activity?.finish() }
        }
        finish(status, result)
    }

    private suspend fun seedAdministrationRemoval(multipleInvitations: Boolean): SavedSettings {
        stage = "seed isolated invitations"
        val store = DataStoreSettings(targetContext)
        check(store.read().document == null)
        val secrets = KeystoreSecretStore(targetContext)
        val repository = SettingsRepository(store, secrets) { false }
        val host = "192.0.2.87"
        fun encode(bytes: ByteArray) = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        fun invitation(client: Int): InvitationSecret {
            val key = encode(ByteArray(32) { (it + 1).toByte() })
            val id = encode(ByteArray(16) { (it + client).toByte() })
            val json = JSONObject().put("v", 2).put("host", host).put("ports", JSONArray(listOf(12000, 12000)))
                .put("server_key", key).put("server_secret", key).put("client_id", id).put("client_secret", key)
            return InvitationSecret("miga2:" + encode(json.toString().toByteArray(Charsets.UTF_8)))
        }
        stage = "seed the route invitation"
        val route = repository.saveProfile(null, "VPS Route Test", host, "12000", "12000", invitation(1)).profiles.single()
        stage = "seed the hidden admin invitation"
        val admin = repository.saveProfile(null, "VPS Admin Test", host, "12000", "12000", invitation(2),
            deviceRequest = UUID.randomUUID().toString(), hiddenAdmin = true).profiles.single { it.hiddenFromRoutes }
        if (multipleInvitations) repository.saveProfile(null, "VPS Admin Alternate", host, "12000", "12000", invitation(3),
            deviceRequest = UUID.randomUUID().toString(), hiddenAdmin = true)
        stage = "seed the routing rules"
        repository.configureRouting(route.id, full = false)
        repository.editRules(route.id, RouteTab.APPS, setOf("org.example.route"), true)
        repository.editRules(route.id, RouteTab.IP, setOf("8.8.4.4"), true)
        return repository.editRules(route.id, RouteTab.DOMAINS, setOf("route.example"), true).also {
            check(it.profiles.contains(admin))
        }
    }

    private suspend fun verifyAdministrationRemoval(before: SavedSettings) {
        val store = DataStoreSettings(targetContext)
        val secrets = KeystoreSecretStore(targetContext)
        val admin = before.profiles.single { it.hiddenFromRoutes }
        val route = before.profiles.single { !it.hiddenFromRoutes }
        val routeInvitation = secrets.get(route.secretRef)
        stage = "open the invitation-backed VPS"
        tap("Серверы")
        tap("Администрирование")
        waitForText("Добавить сервер")
        tap(route.name)
        stage = "confirm removal through the VPS card"
        tap("Удалить сервер")
        waitForText("Удалить сервер «${route.name}»?")
        tap("Удалить")
        waitForText("Добавить сервер")
        check(findText(route.name) == null)
        stage = "verify saved profile, secret and routing rules"
        check(store.read().decode() == before.copy(profiles = listOf(route)))
        check(runCatching { secrets.get(admin.secretRef) }.exceptionOrNull() is SecretUnavailable)
        check(secrets.get(route.secretRef) == routeInvitation)
    }

    private suspend fun verifyAdministrationCopy(before: SavedSettings) {
        val hidden = before.profiles.filter { it.hiddenFromRoutes }
        val profile = hidden.single { it.name == "VPS Admin Alternate" }
        val route = before.profiles.single { !it.hiddenFromRoutes }
        val expected = KeystoreSecretStore(targetContext).get(profile.secretRef).invitation
        stage = "open administration card without connecting"
        tap("Серверы")
        tap("Администрирование")
        tap(route.name)
        stage = "copy one of two hidden invitations"
        tap("Поделиться приглашением")
        waitForText("Каким приглашением поделиться?")
        tap(profile.name + " · " + profile.address + " · " + profile.id.take(8))
        waitForText("Поделиться доступом")
        waitForText("Сохранить файл .miga")
        waitForText("Сохранить изображение")
        tap("Копировать текст")
        val clipboard = targetContext.getSystemService(ClipboardManager::class.java)
        try {
            withTimeout(5000) {
                var matches = false
                while (!matches) {
                    runOnMainSync { matches = clipboard?.primaryClip?.getItemAt(0)?.text?.toString() == expected }
                    if (!matches) delay(100)
                }
            }
        } finally {
            runOnMainSync { clipboard?.clearPrimaryClip() }
        }
        stage = "verify profile visibility and routing were unchanged"
        check(DataStoreSettings(targetContext).read().decode() == before)
    }

    private fun tap(text: String) {
        val bounds = android.graphics.Rect()
        waitForText(text).getBoundsInScreen(bounds)
        check(!bounds.isEmpty)
        val result = uiAutomation.executeShellCommand("input tap ${bounds.centerX()} ${bounds.centerY()}")
        android.os.ParcelFileDescriptor.AutoCloseInputStream(result).use { it.readBytes() }
    }

    private fun administrationImportInvitation(host: String, clientNumber: Int): String {
        fun encode(bytes: ByteArray) = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        val key = encode(ByteArray(32) { (it + clientNumber).toByte() })
        val client = encode(ByteArray(16) { (it + clientNumber + 1).toByte() })
        val data = JSONObject().put("v", 2).put("protocol", "2.1").put("host", host)
            .put("ports", JSONArray(listOf(12000, 12000)))
            .put("server_key", key).put("server_secret", key).put("client_id", client).put("client_secret", key)
        return "miga2:" + encode(data.toString().toByteArray(Charsets.UTF_8))
    }

    private suspend fun seedAdministrativeImport(): SavedSettings {
        val store = DataStoreSettings(targetContext)
        check(store.read().document == null)
        val repository = SettingsRepository(store, KeystoreSecretStore(targetContext)) { false }
        val address = "192.0.2.91"
        val profile = repository.saveProfile(null, "Existing route", address, "12000", "12000",
            InvitationSecret(administrationImportInvitation(address, 1))).profiles.single()
        repository.configureRouting(profile.id, full = false)
        return repository.editRules(profile.id, RouteTab.DOMAINS, setOf("keep.example"), true)
    }

    private suspend fun verifyAdministrationImport(before: SavedSettings) {
        val store = DataStoreSettings(targetContext)
        val host = "192.0.2.89"
        val invitation = administrationImportInvitation(host, 2)
        val clipboard = checkNotNull(targetContext.getSystemService(ClipboardManager::class.java))
        stage = "open administration import"
        tap("Серверы")
        tap("Администрирование")
        fun openImport() {
            tap("Импорт приглашения")
            waitForText("Импорт административного приглашения")
        }
        stage = "cancel administrative import"
        openImport()
        runOnMainSync { clipboard.setPrimaryClip(ClipData.newPlainText("MIGA test", invitation)) }
        try {
            tap("Вставить текст…")
            tap("Вставить из буфера")
            tap("Продолжить")
            waitForText("Импорт приглашения")
            tap("Отмена")
        } finally { runOnMainSync { clipboard.clearPrimaryClip() } }
        check(store.read().decode() == before) { "Cancelling import changed saved settings" }
        tap(targetContext.getString(R.string.back))

        stage = "import administrative invitation file"
        openImport()
        importAdministrationDocument("application/octet-stream", "miga") { it.write(invitation.toByteArray()) }
        waitForText("Импортировать")
        tap("Импортировать")
        waitForText(host)

        stage = "repeat import from an image of the same QR code"
        openImport()
        importAdministrationDocument("image/png", "png") { output ->
            val qr = QRCodeWriter().encode(invitation, BarcodeFormat.QR_CODE, 480, 480)
            val bitmap = Bitmap.createBitmap(qr.width, qr.height, Bitmap.Config.ARGB_8888)
            try {
                for (y in 0 until qr.height) for (x in 0 until qr.width)
                    bitmap.setPixel(x, y, if (qr[x, y]) Color.BLACK else Color.WHITE)
                check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, output))
            } finally { bitmap.recycle() }
        }
        waitForText("Импортировать")
        tap("Импортировать")
        waitForText(host)

        stage = "verify hidden profile and unchanged routing"
        val settings = store.read().decode()
        val profile = settings.profiles.single { it.hiddenFromRoutes }
        check(!profile.enabled && settings.copy(profiles = settings.profiles - profile) == before) {
            "Administrative import changed the existing profile or routing"
        }
        check(KeystoreSecretStore(targetContext).get(profile.secretRef).invitation == invitation) { "Stored invitation changed" }
        tap("Мои серверы")
        waitForText("Existing route")
        check(findText(host) == null) { "Administration card appeared in My Servers" }
    }

    private fun importAdministrationDocument(mime: String, extension: String, write: (java.io.OutputStream) -> Unit) {
        val resolver = targetContext.contentResolver
        val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "miga-e2e-${UUID.randomUUID()}.$extension")
            put(MediaStore.MediaColumns.MIME_TYPE, mime)
        }))
        try {
            checkNotNull(resolver.openOutputStream(uri)).use(write)
            val filter = IntentFilter(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                addDataType("*/*")
            }
            val monitor = addMonitor(filter, ActivityResult(Activity.RESULT_OK, Intent().setData(uri)), true)
            try {
                tap("Приглашение")
                waitForText("Импортировать")
                check(monitor.hits == 1) { "The import did not use the document picker" }
            } finally { removeMonitor(monitor) }
        } finally { resolver.delete(uri, null, null) }
    }

    private suspend fun provision(config: JSONObject, expectFailure: Boolean) {
        val host = config.getString("sshHost")
        val port = config.getInt("sshPort")
        val user = config.getString("sshUser")
        val password = config.getString("sshPassword")
        val expectedPin = config.getString("sshFingerprint")
        val address = config.getString("serverAddress")

        stage = "first SSH connection pins the fingerprint before authentication"
        var pinned: String? = null
        val first = VpsAccess.connect(host, port, user, "", password, { pinned = it }) {
            check(pinned == expectedPin)
        }
        try { check(first.connected && pinned == expectedPin) } finally { first.close() }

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
            click("Администрирование")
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
