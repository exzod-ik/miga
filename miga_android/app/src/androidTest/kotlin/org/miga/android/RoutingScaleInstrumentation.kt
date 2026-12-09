package org.miga.android

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import kotlinx.coroutines.runBlocking
import java.util.UUID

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
        val endpoint = ServerSession("10.0.2.2", 0x0a000202, ports.getInt(0), ports.getInt(1), invitation, identity,
            parseServerQr(invitation).protocol)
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
                    "Deadline: ${VpnState.status.value.phase} " +
                        "window=${uiAutomation.rootInActiveWindow?.packageName} texts=" +
                        nodes(uiAutomation.rootInActiveWindow).mapNotNull { it.text }.joinToString("|").takeLast(240)
                }
                Thread.sleep(50)
            }
        }
        val field = MigaVpnService::class.java.getDeclaredField("transports").apply { isAccessible = true }
        fun hasSession(checkUi: Boolean = false): Boolean {
            var active = false
            runOnMainSync {
                MigaVpnService.current?.let { vpn ->
                    val map = field.get(vpn) as Map<*, *>
                    active = ((map[id] as? ProtocolV2Transport)?.port ?: 0) != 0
                    if (checkUi && !active) {
                        check(VpnState.status.value.phase != Phase.REPLIED) { "UI confirmed before native READY" }
                    }
                }
            }
            return active
        }
        when (mode) {
            "recipient-recovery-arm", "recipient-recovery-baseline", "recipient-recovery-fixed" -> {
                val started = SystemClock.elapsedRealtime()
                var active = false
                while (!active && SystemClock.elapsedRealtime() - started < 390_000) {
                    active = hasSession(checkUi = mode == "recipient-recovery-fixed")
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
            "recipient-old" -> {
                check(endpoint.protocol == null)
                await { hasSession() }
                check(!prefs.getBoolean(challengePin(identity), false))
            }
            "recipient-missing" -> {
                Thread.sleep(36_000)
                check(!hasSession() && !prefs.getBoolean(challengePin(identity), false))
            }
            "recipient-legacy-restart" -> {
                await { VpnState.applied.value === source }
                sendStatus(1, Bundle().apply { putString("checkpoint", "inspect-live-session") })
                Thread.sleep(8000)
            }
            "recipient-challenge", "recipient-challenge-hold" -> {
                await { prefs.getBoolean(challengePin(identity), false) }
                if (mode == "recipient-challenge-hold") {
                    sendStatus(1, Bundle().apply { putString("checkpoint", "challenge-ready") })
                    Thread.sleep(60_000)
                    error("Host did not stop the process")
                }
            }
            "recipient-pinned-offline" -> {
                check(prefs.getBoolean(challengePin(identity), false))
                Thread.sleep(36_000)
                check(!hasSession())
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
            if (fixtureId == "port-update-artifact") {
                val file = targetContext.filesDir.resolve("qa-signed-ports.json")
                val accepted = PortUpdate.parse(file.readText())
                check(accepted.first == 12201 && accepted.last == 12299)
                val tampered = org.json.JSONObject(file.readText())
                tampered.put("new_ports", org.json.JSONArray(listOf(12202, 12299)))
                check(runCatching { PortUpdate.parse(tampered.toString()) }.isFailure)
                result.putString("port-update-artifact", "signed port import and tamper rejection passed")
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
