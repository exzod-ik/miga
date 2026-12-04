package org.miga.android

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import kotlinx.coroutines.runBlocking
import java.util.UUID

/** Explicit QA entry point for an emulator provisioned with one synthetic profile. */
class RoutingScaleInstrumentation : Instrumentation() {
    private var fixtureId = ""
    private var traffic = false
    override fun onCreate(arguments: Bundle?) {
        traffic = arguments?.getString("traffic") == "true"
        fixtureId = arguments?.getString("fixture").orEmpty()
        super.onCreate(arguments)
        start()
    }
    private fun clockProbe(legacy: Boolean, oldServer: Boolean) {
        // The Android emulator maps 10.0.2.2 to the host loopback. The published UDP
        // sockets belong exclusively to the isolated Linux fixture.
        val host = java.net.InetAddress.getByName("10.0.2.2")
        val ip = 0x0a000202
        val invitation = targetContext.filesDir.resolve(if (oldServer) "clock-qa-legacy.invitation" else "clock-qa.invitation").readText()
        val packet = ByteArray(36).apply {
            this[0] = 0x45; this[3] = 36; this[8] = 64; this[9] = 17
            this[12] = 10; this[13] = 0xfe.toByte(); this[14] = 83; this[15] = 2
            this[16] = 0xc0.toByte(); this[18] = 2; this[19] = 3
            this[20] = 0x12; this[21] = 0x34; this[23] = 7; this[25] = 16
            "MIGA-QA1".toByteArray().copyInto(this, 28)
        }
        java.net.DatagramSocket().use { data -> java.net.DatagramSocket().use { control ->
            android.os.ParcelFileDescriptor.fromDatagramSocket(data).use { dataFd ->
                android.os.ParcelFileDescriptor.fromDatagramSocket(control).use { controlFd ->
                    // The emulator fixture is loopback: no cellular path and no warmup burst.
                    val handle = ProtocolV2Native.open(invitation, ip, dataFd.fd, controlFd.fd, legacy,
                        false, 0, 1000, 0, 150, 0)
                    check(handle != 0L)
                    try {
                        val expectRejection = oldServer && !legacy
                        val deadline = SystemClock.elapsedRealtime() + if (expectRejection) 32000 else 45000
                        data.soTimeout = 1000
                        while (SystemClock.elapsedRealtime() < deadline) {
                            val port = ProtocolV2Native.port(handle)
                            if (expectRejection) check(port == 0) { "Unexpected downgrade" }
                            val encrypted = ProtocolV2Native.encode(handle, packet, port)
                            if (encrypted == null) { Thread.sleep(100); continue }
                            data.send(java.net.DatagramPacket(encrypted, encrypted.size, host, port))
                            val response = java.net.DatagramPacket(ByteArray(2048), 2048)
                            try { data.receive(response) } catch (_: java.net.SocketTimeoutException) { continue }
                            if (response.port != port || response.address != host) continue
                            val plain = ProtocolV2Native.decode(handle, response.data.copyOf(response.length), port)
                            if (plain != null && plain.size == 36 && plain.copyOfRange(28,36).contentEquals(packet.copyOfRange(28,36)) &&
                                plain.copyOfRange(16,20).contentEquals(packet.copyOfRange(12,16))) return
                        }
                        if (expectRejection && ProtocolV2Native.port(handle) == 0) return
                        error("Linux echo deadline, negotiated work port=" + ProtocolV2Native.port(handle))
                    } finally { ProtocolV2Native.close(handle) }
                }
            }
        } }
    }
    private fun useLabEndpoint(original: SessionSettings, profileId: String): SessionSettings {
        if (!traffic) return original
        val fixture = targetContext.filesDir.resolve("clock-qa.invitation").readText()
        val ports = parseServerQrForLab(fixture)
        val lab = ServerSession("10.0.2.2", 0x0a000202, ports[0], ports[1], fixture)
        return SessionSettings(mapOf(profileId to lab), original.assignments, original.dnsProfileId,
            original.captureMode, original.ipv4Rules, original.domainRules, original.strictFullMode, original.source)
    }

    private fun parseServerQrForLab(text: String): IntArray {
        val json = org.json.JSONObject(String(android.util.Base64.decode(text.removePrefix("miga2:"),
            android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP)))
        val ports = json.getJSONArray("ports")
        return intArrayOf(ports.getInt(0), ports.getInt(1))
    }

    private fun throughVpn() {
        val command = "am instrument -w -e suite route-echo org.miga.android.devicechecks/org.miga.android.NativeLoadInstrumentation"
        val descriptor = uiAutomation.executeShellCommand(command)
        val result = android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor).bufferedReader().use { it.readText() }
        check("route-echo=passed" in result) { "Peer application did not receive the UDP echo: " + result.takeLast(200) }

    }
    private fun recipientProbe(mode: String) {
        val context = targetContext
        val invitation = context.filesDir.resolve("recipient-qa.invitation").readText()
        val json = org.json.JSONObject(String(android.util.Base64.decode(invitation.removePrefix("miga2:"),
            android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP)))
        val repo = SettingsRepository(DataStoreSettings(context), KeystoreSecretStore(context)) { false }
        val incoming = UserPackageCodec.read(invitation.byteInputStream())
        val imported = runBlocking { repo.applyPackage(repo.previewPackage(incoming, false, false)) }
        val profile = imported.vpnProfiles.single()
        val id = profile.id
        val identity = runBlocking { repo.loginPolicyKey(id) }
        val prefs = context.getSharedPreferences("login_policy", 0)
        val app = if (mode.startsWith("recipient-recovery")) "org.miga.android.devicechecks" else "com.android.settings"
        val ports = json.getJSONArray("ports")
        val source = if (traffic) imported.copy(full = FullPreferences(true, id))
            else imported.copy(full = FullPreferences(), assignments = mapOf(app to id))
        val endpoint = ServerSession("10.0.2.2", 0x0a000202, ports.getInt(0), ports.getInt(1), invitation, identity)
        startActivitySync(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        check(VpnService.prepare(context) == null)
        val service = Intent(context, MigaVpnService::class.java)
        PendingSession.put(9100, SessionSettings(mapOf(id to endpoint), source.assignments,
            captureMode = if (traffic) CaptureMode.FULL_PUBLIC_IPV4 else CaptureMode.ASSIGNED_APPS, source = source))
        context.startForegroundService(Intent(service).putExtra(MigaVpnService.EXTRA_REQUEST_ID, 9100L))
        fun nodes(root: android.view.accessibility.AccessibilityNodeInfo?): List<android.view.accessibility.AccessibilityNodeInfo> {
            if (root == null) return emptyList()
            return listOf(root) + (0 until root.childCount).flatMap { nodes(root.getChild(it)) }
        }
        uiAutomation.serviceInfo = uiAutomation.serviceInfo.apply {
            flags = flags or android.accessibilityservice.AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
        }
        fun await(test: () -> Boolean) {
            val until = SystemClock.elapsedRealtime() + 55_000
            while (!test()) {
                check(SystemClock.elapsedRealtime() < until) {
                    "Deadline: ${VpnState.status.value.phase} eligible=${id in MigaVpnService.legacyChoices.value} " +
                        "window=${uiAutomation.rootInActiveWindow?.packageName} texts=" +
                        nodes(uiAutomation.rootInActiveWindow).mapNotNull { it.text }.joinToString("|").takeLast(240)
                }
                Thread.sleep(50)
            }
        }
        val action = "Подключиться к серверу прежней версии"
        fun choices() = nodes(uiAutomation.rootInActiveWindow).filter {
            it.text?.toString() == action || it.contentDescription?.toString() == action
        }
        when (mode) {
            "recipient-recovery-arm", "recipient-recovery-baseline", "recipient-recovery-fixed" -> {
                check(prefs.getBoolean("verified-legacy/" + identity, false))
                val started = SystemClock.elapsedRealtime()
                var active = false
                // Read the same transport observation on both APKs without changing the installed service.
                val field = MigaVpnService::class.java.getDeclaredField("transports").apply { isAccessible = true }
                while (!active && SystemClock.elapsedRealtime() - started < 390_000) {
                    runOnMainSync {
                        MigaVpnService.current?.let { vpn ->
                            val map = field.get(vpn) as Map<*, *>
                            active = ((map[id] as? ProtocolV2Transport)?.port ?: 0) != 0
                            if (mode == "recipient-recovery-fixed" && !active) {
                                check(VpnState.status.value.phase != Phase.REPLIED) { "UI confirmed before native READY" }
                            }
                        }
                    }
                    if (!active) Thread.sleep(200)
                }
                check(active) { "No native READY after the slot should be free" }
                val readyMs = SystemClock.elapsedRealtime() - started
                if (mode == "recipient-recovery-arm") {
                    sendStatus(1, Bundle().apply { putString("checkpoint", "force-stop-now") })
                    Thread.sleep(30_000)
                    error("Host did not force-stop the app")
                }
                Thread.sleep(6500)
                val passive = VpnState.status.value
                sendStatus(1, Bundle().apply {
                    putString("recovery", "READY_ms=$readyMs phase=${passive.phase} rx=${passive.stats.received}")
                })
                if (mode == "recipient-recovery-fixed") {
                    check(passive.phase == Phase.REPLIED || (traffic && passive.phase == Phase.NO_RESPONSE &&
                        passive.servers[id]?.noResponse == true))
                    val screen = checkNotNull(uiAutomation.takeScreenshot())
                    context.filesDir.resolve("recovery-ready.png").outputStream().use {
                        check(screen.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it))
                    }
                    screen.recycle()
                }
                throughVpn()
                await { VpnState.status.value.phase == Phase.REPLIED }
            }
            "recipient-old", "recipient-missing" -> {
                await { choices().isNotEmpty() }
                if (mode == "recipient-old") {
                    val screenshot = checkNotNull(uiAutomation.takeScreenshot())
                    context.filesDir.resolve("recipient-legacy-action.png").outputStream().use {
                        check(screenshot.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it))
                    }
                    screenshot.recycle()
                }
                check(!prefs.contains("verified-legacy/" + identity))
                var node: android.view.accessibility.AccessibilityNodeInfo? = choices().first()
                while (node != null && !node.isClickable) node = node.parent
                check(node?.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK) == true)
                if (mode == "recipient-old") await { prefs.getBoolean("verified-legacy/" + identity, false) }
                else {
                    Thread.sleep(8000)
                    check(!prefs.contains("verified-legacy/" + identity) && !prefs.contains(challengePin(identity)))
                }
            }
            "recipient-legacy-restart" -> {
                check(prefs.getBoolean("verified-legacy/" + identity, false))
                await { VpnState.applied.value === source }
                check(choices().isEmpty())
                sendStatus(1, Bundle().apply { putString("checkpoint", "inspect-live-session") })
                Thread.sleep(8000)
            }
            "recipient-challenge", "recipient-challenge-hold" -> {
                await { prefs.getBoolean(challengePin(identity), false) }
                check(choices().isEmpty())
                if (mode == "recipient-challenge-hold") {
                    sendStatus(1, Bundle().apply { putString("checkpoint", "challenge-ready") })
                    Thread.sleep(60_000)
                    error("Host did not stop the process")
                }
            }
            "recipient-pinned-offline" -> {
                check(prefs.getBoolean(challengePin(identity), false))
                Thread.sleep(36_000)
                check(id !in MigaVpnService.legacyChoices.value && choices().isEmpty())
            }
            else -> error("Unknown recipient test")
        }
        if (traffic && !mode.startsWith("recipient-recovery")) throughVpn()
        context.startService(Intent(service).setAction(MigaVpnService.ACTION_STOP))
        await { VpnState.applied.value == null && MigaVpnService.current == null }
    }

    override fun onStart() {
        val result = Bundle()
        try {
            if (fixtureId == "admin-client-fixture") {
                val context = targetContext
                val invite = AdminInvitation.parse(context.filesDir.resolve("qa-admin-invitation.txt").readText().trim())
                val client = AdminClient(context, invite.endpoint)
                val original = runBlocking {
                    client.call("invite_submit", org.json.JSONObject().put("invitation", invite.id)
                        .put("token", invite.token).put("label", "Android QA"))
                } as org.json.JSONObject
                check(original.getString("state") == "pending")
                val request = original.getString("id")
                val until = SystemClock.elapsedRealtime() + 30_000
                var grant: String? = null
                while (grant == null) {
                    val status = runBlocking {
                        client.call("invite_status", org.json.JSONObject().put("request", request))
                    } as org.json.JSONObject
                    if (status.getString("state") == "approved") grant = status.getString("grant_id")
                    else {
                        check(status.getString("state") == "pending" && SystemClock.elapsedRealtime() < until)
                        Thread.sleep(300)
                    }
                }
                AdminProfiles(context).save(invite.endpoint, grant)
                val loaded = AdminProfiles(context).list().single { it.endpoint == invite.endpoint }
                val reply = runBlocking {
                    AdminClient(context, loaded.endpoint).call("grant_list", org.json.JSONObject().put("actor", loaded.grant))
                } as org.json.JSONArray
                check(reply.length() == 2)
                result.putString("admin-client-fixture", "installed Android generated its own key, submitted via pinned HTTPS, received grant and listed administrators")
                finish(Activity.RESULT_OK, result)
                return
            }
            if (fixtureId == "admin-artifacts") {
                val file = targetContext.filesDir.resolve("qa-signed-ports.json")
                val accepted = PortUpdate.parse(file.readText())
                check(accepted.first == 12201 && accepted.last == 12299)
                val tampered = org.json.JSONObject(file.readText())
                tampered.put("new_ports", org.json.JSONArray(listOf(12202, 12299)))
                check(runCatching { PortUpdate.parse(tampered.toString()) }.isFailure)
                val seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
                    .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                val device = checkNotNull(ProtocolV2Native.signAdmin(seed, null))
                check(device.joinToString("") { "%02x".format(it) } ==
                    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                val signature = checkNotNull(ProtocolV2Native.signAdmin(seed, byteArrayOf(0x72)))
                check(signature.size == 64)
                result.putString("admin-artifacts", "native device key, signed port import and tamper rejection passed")
                finish(Activity.RESULT_OK, result)
                return
            }
            if (fixtureId.startsWith("recipient-")) {
                recipientProbe(fixtureId)
                result.putString(fixtureId, "passed")
                finish(Activity.RESULT_OK, result)
                return
            }
            if (fixtureId in setOf("clock-network", "clock-legacy", "clock-no-fallback")) {
                clockProbe(fixtureId == "clock-legacy", fixtureId != "clock-network")
                result.putString(fixtureId, if (fixtureId == "clock-no-fallback") "No session on old server"
                    else "pinned Noise, BIND and two-way inner UDP passed")
                finish(Activity.RESULT_OK, result)
                return
            }
            val context = targetContext
            val repo = SettingsRepository(DataStoreSettings(context), KeystoreSecretStore(context)) { false }
            val saved = runBlocking { repo.load() }
            val profile = saved.profiles.single()
            check(fixtureId == profile.id && profile.name == "ClockQA")
            startActivitySync(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            check(VpnService.prepare(context) == null) { "Test VPN consent required" }
            val installed = context.packageManager.getInstalledApplications(0).map { it.packageName }.toSet()
            val peerApp = "org.miga.android.devicechecks"
            if (traffic) check(peerApp in installed)
            val names = listOf(if (traffic) peerApp else context.packageName) + installed.filter {
                it.contains('.') && it != (if (traffic) peerApp else context.packageName)
            }.sorted()
            val service = Intent(context, MigaVpnService::class.java)
            var operation = 8000L
            fun await(test: () -> Boolean) {
                val limit = SystemClock.elapsedRealtime() + 15000
                while (!test()) {
                    check(SystemClock.elapsedRealtime() < limit) { VpnState.status.value.message }
                    Thread.sleep(25)
                }
            }
            for (count in listOf(1, 10, 50, 100, names.size).distinct().filter { it <= names.size }) {
                val assignments = (names.take(count) + "org.miga.fixture.removed").associateWith { profile.id }
                val appOnly = saved.copy(full = FullPreferences(), assignments = assignments, ipv4Rules = emptyList(), domainRules = emptyList())
                val mixed = appOnly.copy(ipv4Rules = listOf(SavedIpv4Rule(UUID.randomUUID().toString(), profile.id, "192.88.99.0/32")), domainRules = listOf(SavedDomainRule(UUID.randomUUID().toString(), profile.id, "example.org")))
                val startAt = SystemClock.elapsedRealtime()
                val next = useLabEndpoint(runBlocking { repo.snapshot(installed, true, appOnly) }, profile.id)
                check(next.packages.size == count && next.captureMode == CaptureMode.ASSIGNED_APPS)
                PendingSession.put(++operation, next)
                context.startForegroundService(Intent(service).putExtra(MigaVpnService.EXTRA_REQUEST_ID, operation))
                await { VpnState.applied.value === appOnly }
                val startMs = SystemClock.elapsedRealtime() - startAt
                if (traffic) throughVpn()
                val mixedSettings = useLabEndpoint(runBlocking { repo.snapshot(installed, true, mixed) }, profile.id)
                val applyAt = SystemClock.elapsedRealtime()
                runOnMainSync { MigaVpnService.current!!.replace(appOnly, mixedSettings) }
                check(VpnState.applied.value === mixed)
                val applyMs = SystemClock.elapsedRealtime() - applyAt
                if (traffic) throughVpn()
                result.putString("apps_$count", "assigned_start_ms=$startMs mixed_apply_ms=$applyMs udp_echo=$traffic")
                sendStatus(1, Bundle(result))
                context.startService(Intent(service).setAction(MigaVpnService.ACTION_STOP))
                await { VpnState.applied.value == null && MigaVpnService.current == null }
            }
            check(runBlocking { repo.load() } == saved)
            finish(Activity.RESULT_OK, result)
        } catch (e: Throwable) {
            result.putString("failure", e.javaClass.simpleName + " " + e.message?.take(400))
            finish(Activity.RESULT_CANCELED, result)
        }
    }
}
