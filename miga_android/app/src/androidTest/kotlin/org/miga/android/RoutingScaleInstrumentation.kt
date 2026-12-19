package org.miga.android

import android.app.Activity
import android.app.Instrumentation
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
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
                        false, UdpWarmupConfig(0, 1000, 0, 150, 0))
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

    private fun landscapeRuleEditor() {
        fun id() = UUID.randomUUID().toString()
        val a = ServerProfile(id(), "A", "1.1.1.1", 5100, 5101, id())
        val b = ServerProfile(id(), "B", "2.2.2.2", 5100, 5101, id())
        val first = RuleList(name = "First", apps = listOf("org.example.calls"),
            domains = listOf("conflict.example.org", "test.example.org", "route.example.org"), ips = listOf("9.9.9.9"))
        val second = RuleList(name = "Second", domains = first.domains.take(2))
        val base = RuleLibrary(listOf(first, second)).bind(first.id, a.id, true).bind(second.id, b.id, true)
        val saved = SavedSettings(profiles = listOf(a, b), activeProfileId = a.id, library = base)
        val library = base.copy(choices = mapOf(RoutePlan(saved).intersections.first().key to second.id))
        val plan = RoutePlan(saved.copy(library = library))
        val activity = startActivitySync(Intent(targetContext, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        val submitted = java.util.concurrent.LinkedBlockingQueue<RuleList>()
        try {
            val screen = activity.resources.configuration
            check(screen.screenWidthDp > screen.screenHeightDp) { "Run in landscape" }
            runOnMainSync {
                activity.setContent {
                    ListEditor(first, library, saved.profiles, a.id, AppCatalogState(loading = false), plan,
                        RouteTab.DOMAINS, {}, {}, {}, {}) { updated, _, _, _ -> submitted.add(updated) }
                }
            }
            val labels = listOf("⊗ Конфликт маршрутов", "⚠ Пересечения", first.domains.first(), "Отмена", "Сохранить")
            val visible = mutableMapOf<String, android.view.accessibility.AccessibilityNodeInfo>()
            fun collect(node: android.view.accessibility.AccessibilityNodeInfo?) {
                if (node == null) return
                if (node.isVisibleToUser && node.text != null) {
                    labels.firstOrNull { node.text.toString().startsWith(it) }?.let { visible[it] = node }
                }
                for (i in 0 until node.childCount) collect(node.getChild(i))
            }
            val deadline = SystemClock.elapsedRealtime() + 12000
            while (true) {
                visible.clear()
                collect(uiAutomation.rootInActiveWindow)
                if (visible.keys.containsAll(labels)) break
                check(SystemClock.elapsedRealtime() < deadline) { "Missing: ${labels - visible.keys}" }
                Thread.sleep(100)
            }
            var button = visible["Сохранить"]
            while (button != null && !button.isClickable) button = button.parent
            check(button?.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK) == true)
            check(submitted.poll(3, java.util.concurrent.TimeUnit.SECONDS)?.domains == first.domains)
        } finally { runOnMainSync { activity.finish() } }
    }

    private fun emptyCatalogPreview() {
        val list = RuleList(name = "Empty", source = "https://example.org", version = 1, remoteId = 1)
        val saved = SavedSettings(library = RuleLibrary(listOf(list)))
        val activity = startActivitySync(Intent(targetContext, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        val invoked = java.util.concurrent.LinkedBlockingQueue<String>()
        try {
            runOnMainSync {
                activity.setContent {
                    ListEditor(list, saved.library, emptyList(), null, AppCatalogState(loading = false), RoutePlan(saved),
                        null, {}, { invoked.add("Закрыть") }, { invoked.add("Обновить") }, { invoked.add("Сделать локальным") }) {
                            _, _, _, _ -> error("Read-only list was saved")
                        }
                }
            }
            fun click(node: android.view.accessibility.AccessibilityNodeInfo?, label: String): Boolean {
                if (node == null) return false
                if (node.text?.toString() == label) {
                    var button = node
                    while (button != null && !button.isClickable) button = button.parent
                    return button?.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK) == true
                }
                return (0 until node.childCount).any { click(node.getChild(it), label) }
            }
            for (label in listOf("Обновить", "Сделать локальным", "Закрыть")) {
                val deadline = SystemClock.elapsedRealtime() + 10000
                while (!click(uiAutomation.rootInActiveWindow, label)) {
                    check(SystemClock.elapsedRealtime() < deadline) { "Missing action: $label" }
                    Thread.sleep(100)
                }
                check(invoked.poll(3, java.util.concurrent.TimeUnit.SECONDS) == label)
            }
        } finally { runOnMainSync { activity.finish() } }
    }

    private fun ruleLists() {
        val activity = startActivitySync(Intent(targetContext, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        fun waitFor(message: String, ready: () -> Boolean) {
            val deadline = SystemClock.elapsedRealtime() + 10000
            while (!ready()) {
                check(SystemClock.elapsedRealtime() < deadline) { message }
                Thread.sleep(100)
            }
        }
        fun find(node: android.view.accessibility.AccessibilityNodeInfo?, label: String): android.view.accessibility.AccessibilityNodeInfo? {
            if (node == null) return null
            if (node.text?.toString() == label || node.contentDescription?.toString() == label) return node
            for (index in 0 until node.childCount) find(node.getChild(index), label)?.let { return it }
            return null
        }
        fun click(label: String) = waitFor("Missing enabled action: $label") {
            var node = find(uiAutomation.rootInActiveWindow, label)
            while (node != null && !node.isClickable) node = node.parent
            node?.isEnabled == true && node.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK)
        }
        try {
            lateinit var model: MigaViewModel
            runOnMainSync { model = androidx.lifecycle.ViewModelProvider(activity)[MigaViewModel::class.java] }
            waitFor("Settings not loaded") { model.settings.value != null }
            val before = checkNotNull(model.settings.value)
            check(before.profiles.isEmpty()) { "Run on an empty test installation" }
            fun id() = UUID.randomUUID().toString()
            val server = ServerProfile(id(), "Primary", "192.0.2.1", 5100, 5101, id())
            val other = ServerProfile(id(), "Other", "192.0.2.2", 5100, 5101, id())
            if (fixtureId == "rule-cards") {
                val first = server.copy(name = "USA")
                val second = other.copy(name = "192.0.2.2")
                val local = RuleList(name = "YouTube - domains", domains = listOf("*.youtube.com") +
                    (1..10).map { "video$it.example.org" })
                val remote = RuleList(name = "YouTube - domains (2)", domains = local.domains,
                    source = "https://example.org", remoteId = 1, version = 1)
                val library = RuleLibrary(listOf(local, remote)).bind(local.id, first.id, true).bind(remote.id, second.id, true)
                val saved = before.copy(profiles = listOf(first, second), activeProfileId = first.id, library = library)
                val preview = PackagePreview(before, saved, emptyList(), emptyMap(), emptySet())
                runOnMainSync { model.applyPackage(preview, {}, { error(it) }) }
                waitFor("Missing test lists") { model.settings.value?.library?.lists?.size == 2 }
                click("Правила")
                waitFor("Missing rule list actions or warning") {
                    val root = uiAutomation.rootInActiveWindow
                    listOf("Редактировать", "Просмотр", "⚠ Пересечения с локальными правилами · 11",
                        "Включить список ${local.name}", "Включить список ${remote.name}").all { find(root, it) != null }
                }
                waitForIdleSync()
                val screen = checkNotNull(uiAutomation.takeScreenshot())
                targetContext.filesDir.resolve("rule-cards.png").outputStream().use {
                    check(screen.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it))
                }
                screen.recycle()
                click("Включить список ${remote.name}")
                waitFor("Switch did not disable the catalog list") {
                    model.settings.value?.library?.assignments?.get(second.id)?.get(remote.id) == false
                }
                click("Включить список ${remote.name}")
                waitFor("Missing restored intersections") {
                    find(uiAutomation.rootInActiveWindow, "⚠ Пересечения с локальными правилами · 11") != null
                }
                click("Просмотр")
                waitFor("Catalog preview did not open") { find(uiAutomation.rootInActiveWindow, "Из каталога · Только чтение") != null }
                click("Закрыть")
                click("Редактировать")
                waitFor("Editor did not open") { find(uiAutomation.rootInActiveWindow, "Редактор списка") != null }
                click("Отмена")
                runOnMainSync { model.discardChanges() }
                return
            }
            val full = before.copy(profiles = listOf(other, server), activeProfileId = other.id,
                full = FullPreferences(true, server.id))
            val preview = PackagePreview(before, full, emptyList(), emptyMap(), emptySet())
            runOnMainSync { model.applyPackage(preview, {}, { error(it) }) }
            waitFor("Missing primary server") { model.settings.value?.primaryVpnProfile?.id == server.id }
            click("Раздельное туннелирование")
            click("Отмена")
            check(model.settings.value == full)
            click("Раздельное туннелирование")
            click("Создать список")
            waitFor("New list editor did not open for the primary server") {
                val root = uiAutomation.rootInActiveWindow
                find(root, "Редактор списка") != null && find(root, server.name + " ▾") != null
            }
            click("Отмена")
            waitFor("Wrong server filter") {
                val root = uiAutomation.rootInActiveWindow
                find(root, "Маршрутизация") != null && find(root, server.name + " ▾") != null
            }
            val empty = RuleList(name = "Local")
            runOnMainSync { model.changeLists { it.store(empty).bind(empty.id, server.id, true) } }
            waitFor("Missing empty list") { model.settings.value?.library?.lists?.contains(empty) == true }
            check(model.settings.value?.full?.enabled == true && !model.splitPrompt.value)
            val active = empty.copy(apps = listOf("org.example.calls"))
            runOnMainSync { model.changeLists { it.store(active) } }
            waitFor("First rule did not enable split") { model.settings.value?.full?.enabled == false }
            check(!model.splitPrompt.value && model.dirty.value)
            check(model.settings.value?.primaryVpnProfile?.id == server.id)
            runOnMainSync { model.changeLists { it.store(empty) } }
            waitFor("Lost full mode after removing last rule") { model.settings.value?.full?.enabled == true }
            click("Туннель")
            click("Раздельное туннелирование")
            click("Загрузить из каталога")
            waitFor("Catalog did not open") { find(uiAutomation.rootInActiveWindow, "Каталог правил") != null }
            click("Отмена")
            waitFor("Missing rule lists") { find(uiAutomation.rootInActiveWindow, "Маршрутизация") != null }
            click("Туннель")
            waitFor("Missing tunnel") { find(uiAutomation.rootInActiveWindow, "Раздельное туннелирование") != null }
            click("Правила")
            runOnMainSync { model.changeLists { it.store(active) } }
            waitFor("Abandoned split request suppressed the normal prompt") { model.splitPrompt.value }
            check(model.settings.value?.full?.enabled == true)
            click("Отмена")
            runOnMainSync { model.discardChanges() }
            waitFor("Routing changes escaped the draft") { model.settings.value == before && !model.dirty.value }
        } finally { runOnMainSync { activity.finish() } }
    }

    private fun vpsSetupButtons() {
        val activity = startActivitySync(Intent(targetContext, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        val clicks = java.util.concurrent.LinkedBlockingQueue<VpsSetupAction>()
        val next = androidx.compose.runtime.mutableStateOf(VpsSetupAction.INSTALL)
        val showKeys = androidx.compose.runtime.mutableStateOf(false)
        val decisions = java.util.concurrent.LinkedBlockingQueue<Boolean>()
        val previous = VpnIdentity("192.0.2.1", "A".repeat(43))
        val observed = previous.copy(publicKey = "B".repeat(43))
        fun find(node: android.view.accessibility.AccessibilityNodeInfo?, label: String): android.view.accessibility.AccessibilityNodeInfo? {
            if (node == null) return null
            if (node.isVisibleToUser && node.text?.toString() == label) return node
            for (i in 0 until node.childCount) find(node.getChild(i), label)?.let { return it }
            return null
        }
        try {
            runOnMainSync {
                activity.setContent {
                    MaterialTheme(colorScheme = darkColorScheme().withMigaBrand(true)) {
                        Surface(Modifier.fillMaxSize()) {
                            Column(Modifier.systemBarsPadding().padding(horizontal = 15.dp, vertical = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                val action = next.value
                                val title = when (action) {
                                    VpsSetupAction.INSTALL -> "Установка MIGA"
                                    VpsSetupAction.RETRY -> "Действия службы"
                                    else -> "Управление VPS"
                                }
                                VpsSetupHeader(title, {}, action, true) { clicks.add(action) }
                                if (showKeys.value) VpsKeyDialog("VPS", previous, observed) {
                                    showKeys.value = false
                                    decisions.add(it)
                                }
                            }
                        }
                    }
                }
            }
            var anchor: android.graphics.Rect? = null
            for (action in VpsSetupAction.entries) {
                runOnMainSync { next.value = action }
                val deadline = SystemClock.elapsedRealtime() + 10000
                while (true) {
                    var button = find(uiAutomation.rootInActiveWindow, action.label)
                    while (button != null && !button.isClickable) button = button.parent
                    if (button != null && button.isEnabled) {
                        val bounds = android.graphics.Rect()
                        button.getBoundsInScreen(bounds)
                        if (anchor == null) anchor = bounds
                        check(!bounds.isEmpty && bounds.top == anchor.top && bounds.left == anchor.left &&
                            bounds.right == anchor.right) { "Moved ${action.label}: $bounds vs $anchor" }
                        check(button.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK))
                        check(clicks.poll(3, java.util.concurrent.TimeUnit.SECONDS) == action)
                        break
                    }
                    check(SystemClock.elapsedRealtime() < deadline) { "Missing ${action.label}" }
                    Thread.sleep(100)
                }
            }
            for (accept in listOf(false, true)) {
                runOnMainSync { showKeys.value = true }
                val deadline = SystemClock.elapsedRealtime() + 10000
                while (true) {
                    val root = uiAutomation.rootInActiveWindow
                    var button = find(root, if (accept) "Да" else "Нет")
                    while (button != null && !button.isClickable) button = button.parent
                    if (button != null && button.isEnabled && find(root, previous.serviceFingerprint()) != null &&
                        find(root, observed.serviceFingerprint()) != null) {
                        check(button.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK))
                        check(decisions.poll(3, java.util.concurrent.TimeUnit.SECONDS) == accept)
                        break
                    }
                    check(SystemClock.elapsedRealtime() < deadline) { "Missing key dialog or fingerprints" }
                    Thread.sleep(100)
                }
                waitForIdleSync()
            }
        } finally { runOnMainSync { activity.finish() } }
    }

    override fun onStart() {
        val result = Bundle()
        try {
            if (fixtureId in setOf("first-rule", "rule-cards", "empty-catalog", "landscape-rules", "vps-setup")) {
                when (fixtureId) {
                    "vps-setup" -> vpsSetupButtons()
                    "first-rule", "rule-cards" -> ruleLists()
                    "empty-catalog" -> emptyCatalogPreview()
                    else -> landscapeRuleEditor()
                }
                result.putString(fixtureId, "passed")
                finish(Activity.RESULT_OK, result)
                return
            }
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
