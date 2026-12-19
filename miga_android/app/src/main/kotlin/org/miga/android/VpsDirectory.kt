package org.miga.android

import android.content.ActivityNotFoundException
import androidx.activity.compose.BackHandler
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.launch
import kotlinx.coroutines.CancellationException
import androidx.compose.ui.text.input.PasswordVisualTransformation
import java.net.URI
import java.util.UUID

internal data class Vps(val id: String, val name: String, val host: String, val port: Int, val user: String, val identity: VpnIdentity? = null, val pin: String = "", val verified: Boolean = true) {
    val confirmedIdentity get() = identity?.takeIf { verified && pin.isNotBlank() }
    fun serviceKeyChanged(observed: VpnIdentity?) =
        identity != null && observed != null && identity.publicKey != observed.publicKey

    fun observeIdentity(observed: VpnIdentity?, fingerprint: String = pin, approved: VpnIdentity? = null): Vps {
        val digest = fingerprint.trim().removePrefix("SHA256:")
        if (digest.isBlank() || pin.isNotBlank() && pin.trim().removePrefix("SHA256:") != digest)
            return copy(verified = false)
        if (serviceKeyChanged(observed) && observed != approved)
            return copy(pin = fingerprint.trim(), verified = false)
        return copy(identity = observed ?: identity, pin = fingerprint.trim(),
            verified = observed != null || confirmedIdentity != null)
    }
    val credentialRef get() = UUID.nameUUIDFromBytes(id.toByteArray(Charsets.UTF_8)).toString()
    fun credentialContext(fingerprint: String) =
        JSONArray(listOf(id, host, port, user, fingerprint.trim().removePrefix("SHA256:"))).toString()
    fun uri() = URI("ssh", user.ifBlank { null }, host, port, null, null, null)
    fun json() = JSONObject().put("id", id).put("name", name).put("host", host).put("port", port).put("user", user).put("pin", pin).put("verified", verified).apply {
        identity?.let { put("vpnHost", it.host); put("vpnKey", it.publicKey) }
    }
}

internal fun android.content.SharedPreferences.removedAdministrationProfiles() =
    getStringSet("removed_administration_profiles", null).orEmpty().toSet()

internal fun android.content.SharedPreferences.savedVps(): List<Vps> {
    val array = JSONArray(getString("servers", "[]"))
    return List(array.length()) { index ->
        val row = array.getJSONObject(index)
        Vps(row.getString("id"), row.getString("name"), row.getString("host"), row.getInt("port"), row.getString("user"),
            if (row.has("vpnKey")) VpnIdentity(row.getString("vpnHost"), row.getString("vpnKey")) else null,
            row.optString("pin"), row.optBoolean("verified", true))
    }
}

private fun lifecycleMessage(reply: JSONObject): String = when (reply.optString("reason", reply.optString("error"))) {
    "identity_changed" -> "Ключ VPS изменился. Проверьте сервер."
    "root_required" -> "Для действия со службой нужны права root через SSH."
    "pending_ports" -> "Дождитесь завершения смены управляющих портов."
    "changed" -> "Состав установки изменился. Откройте новый план удаления."
    "busy", "service_transition" -> "На сервере уже выполняется действие со службой."
    "foreign_files", "foreign_unit", "foreign_process", "foreign_firewall", "persistent_firewall" ->
        "На VPS обнаружены изменения штатной установки. Проверьте состав службы."
    else -> if (reply.optString("status") == "partial") "Удаление выполнено частично. Проверьте состояние службы."
        else "Не удалось подтвердить штатную установку MIGA."
}

@Composable
private fun QuickDialog(title: String, subtitle: String, close: () -> Unit, body: @Composable ColumnScope.() -> Unit) {
    Dialog(onDismissRequest = close, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(modifier = Modifier.widthIn(max = 440.dp).fillMaxWidth().padding(horizontal = 16.dp),
            shape = RoundedCornerShape(16.dp), tonalElevation = 0.dp) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                    IconButton(close, Modifier.size(40.dp).semantics { contentDescription = "Закрыть" }) { Text("×") }
                }
                Text(subtitle, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(4.dp))
                body()
            }
        }
    }
}

@Composable
private fun QuickAction(label: String, enabled: Boolean = true, destructive: Boolean = false, click: () -> Unit) {
    OutlinedButton(onClick = click, enabled = enabled, modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp), shape = RoundedCornerShape(6.dp)) {
        Text(label, Modifier.fillMaxWidth(),
            color = if (destructive && enabled) MaterialTheme.colorScheme.error else LocalContentColor.current)
    }
}

internal enum class VpsSetupAction(val label: String) {
    CONFIRM_KEY("Подтвердить привязку"),
    INSTALL("Установить службу"),
    CHECK_OUTCOME("Проверить исход действия"),
    RETRY("Повторить проверку"),
    CONNECT("Подключить это устройство"),
    RESUME("Продолжить добавление")
}

internal fun vpsSetupAction(probe: VpsAccess.Probe?, kitAvailable: Boolean, pendingLifecycle: Boolean,
                            device: VpsSetupAction?, keyChanged: Boolean = false): VpsSetupAction? = when {
    keyChanged -> VpsSetupAction.CONFIRM_KEY
    pendingLifecycle -> VpsSetupAction.CHECK_OUTCOME
    probe == VpsAccess.Probe.CLEAN && kitAvailable -> VpsSetupAction.INSTALL
    probe == VpsAccess.Probe.FAILED -> VpsSetupAction.RETRY
    else -> device
}

internal fun VpnIdentity.serviceFingerprint(): String {
    if (!publicKey.matches(Regex("[A-Za-z0-9_-]{43}"))) return "Отпечаток недоступен"
    val key = java.util.Base64.getUrlDecoder().decode(publicKey)
    return java.security.MessageDigest.getInstance("SHA-256").digest(key).joinToString("") { "%02x".format(it) }
}

@Composable
internal fun VpsKeyDialog(name: String, previous: VpnIdentity, observed: VpnIdentity, decide: (Boolean) -> Unit) {
    AlertDialog(onDismissRequest = { decide(false) }, title = { Text("Подтвердить привязку") },
        text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("На сервере «$name» изменился ключ службы MIGA. Сверьте отпечатки с данными на VPS.")
            Text("Было")
            Text(previous.serviceFingerprint(), fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
            Text("Стало")
            Text(observed.serviceFingerprint(), fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
            Text("Принять изменения и включить управление?")
        } },
        confirmButton = { TextButton({ decide(true) }) { Text("Да") } },
        dismissButton = { TextButton({ decide(false) }) { Text("Нет") } })
}

@Composable
internal fun VpsSetupHeader(title: String, back: () -> Unit, action: VpsSetupAction?, enabled: Boolean, run: () -> Unit) {
    Header(title, onBack = back)
    if (action != null) {
        Button(onClick = run, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(action.label, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        }
    }
}

@Composable internal fun VpsDirectory(saved: SavedSettings, model: MigaViewModel,
                                     selectedId: String?, onSelect: (String?) -> Unit, onNavigate: () -> Unit,
                                     createRequested: Boolean, onCreateShown: () -> Unit,
                                     onImportInvitation: () -> Unit,
                                     onOpen: (String) -> Unit, canEditProfiles: Boolean) {
    val context = LocalContext.current
    val store = remember { context.getSharedPreferences("vps_directory", 0) }
    val passwords = remember { ProtectedFiles(context.applicationContext, "vps-ssh", "miga_vps_ssh_v1") }
    var rows by remember { mutableStateOf(store.savedVps()) }
    var removedProfileIds by remember { mutableStateOf(store.removedAdministrationProfiles()) }
    fun save(next: List<Vps>, removed: Set<String> = removedProfileIds) {
        store.edit().putString("servers", JSONArray(next.map { it.json() }).toString())
            .putStringSet("removed_administration_profiles", removed).apply()
        rows = next
        removedProfileIds = removed
    }
    var edit by rememberSaveable { mutableStateOf<String?>(null) }
    var setupId by rememberSaveable { mutableStateOf<String?>(null) }
    var initialLogin by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    LaunchedEffect(createRequested) {
        if (createRequested) {
            edit = ""
            onCreateShown()
        }
    }
    val scope = rememberCoroutineScope()
    var verifying by remember { mutableStateOf<Vps?>(null) }
    var replacePassword by remember { mutableStateOf(false) }
    var credentialRevision by remember { mutableIntStateOf(0) }
    val kitAvailable = remember { context.assets.list("vpn-server")?.isNotEmpty() == true }
    var opening by remember { mutableStateOf<String?>(null) }
    var removing by remember { mutableStateOf<String?>(null) }
    var removingBusy by remember { mutableStateOf(false) }
    val connections = model.vpsConnections
    val authenticating = model.authenticatingVps
    val outcomes = model.vpsOutcomes
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(model, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            SshSessionService.retryOnResume()
            while (true) {
                connections.entries.filterNot { it.value.connected }.map { it.key }.forEach { id ->
                    connections.remove(id)?.close()
                    if (outcomes[id]?.startsWith("SSH подключён") == true)
                        outcomes[id] = "SSH отключён · Соединение закрыто"
                }
                delay(1_000)
            }
        }
    }
    fun currentSsh(cardId: String, preferred: String?) = administrationSsh(
        rows.filter { (it.confirmedIdentity?.cardId ?: it.id) == cardId }, preferred,
        connected = { id -> connections[id]?.takeIf { it.connected } }, checking = authenticating::containsKey)
    fun showServiceStatus(row: Vps, session: VpsAccess.Connection, approved: VpnIdentity? = null, removed: Boolean = false) {
        val savedRow = rows.firstOrNull { it.id == row.id && it.uri() == row.uri() && it.pin == row.pin } ?: return
        val updated = if (removed && session.identity == null) savedRow.copy(identity = null, verified = false)
            else savedRow.observeIdentity(session.identity, approved = approved)
        outcomes[row.id] = if (updated.serviceKeyChanged(session.identity)) "Ключ сервера изменился" else session.status
        if (updated != savedRow) {
            if (selectedId != null && selectedId == savedRow.confirmedIdentity?.cardId &&
                updated.confirmedIdentity != savedRow.confirmedIdentity) onSelect(row.id)
            save(rows.map { if (it.id == row.id) updated else it })
        }
    }
    LaunchedEffect(connections.toMap()) {
        for (row in rows) {
            val session = connections[row.id] ?: continue
            if (session.connected && session.identity != null && row.observeIdentity(session.identity) != row)
                showServiceStatus(row, session)
        }
    }
    fun needsLogin(row: Vps): Boolean {
        if (validVpsUser(row.user)) return false
        edit = row.id
        return true
    }
    fun checkService(row: Vps, approval: VpsAccess.Connection? = null) {
        if (opening != null || verifying != null || needsLogin(row)) return
        opening = row.id
        scope.launch {
            val attempt = Any()
            var sshLease: Long? = null
            try {
                val current = connections[row.id]?.takeIf { it.connected }
                if (approval != null && (current !== approval || !row.serviceKeyChanged(approval.identity))) return@launch
                val session = if (current != null) current.refreshService() else {
                    val credential = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        try { passwords.read(row.credentialRef, row.credentialContext(row.pin)) }
                        catch (_: SecretUnavailable) { null }
                    }
                    if (credential == null) {
                        replacePassword = false
                        verifying = row
                        return@launch
                    }
                    sshLease = SshSessionService.begin(context)
                    VpsAccess.connect(row.host, row.port, row.user, row.pin, credential) { authenticating[row.id] = attempt }
                        .also { opened ->
                            SshSessionService.replace(row.id, opened, checkNotNull(sshLease)) {
                                VpsAccess.connect(row.host, row.port, row.user, row.pin, credential) {}
                            }
                        }
                }
                if (current != null) {
                    if (connections[row.id] !== current || !session.connected || row !in rows) return@launch
                    connections[row.id] = session
                }
                showServiceStatus(row, session, approved = approval?.identity)
            } catch (error: CancellationException) { throw error }
            catch (error: Exception) { outcomes[row.id] = error.message ?: "Команда не выполнена" }
            finally {
                if (sshLease != null) SshSessionService.finish()
                if (authenticating[row.id] === attempt) authenticating.remove(row.id)
                opening = null
            }
        }
    }
    var working by remember { mutableStateOf(false) }
    var revision by remember { mutableIntStateOf(0) }
    var message by remember { mutableStateOf("") }
    val directoryProfiles by model.vpnDirectoryProfiles.collectAsState()
    if (selectedId == null) {
        OutlinedButton(onClick = { edit = "" }, modifier = Modifier.fillMaxWidth()) { Text("Добавить сервер") }
        OutlinedButton(onClick = onImportInvitation, modifier = Modifier.fillMaxWidth(), enabled = canEditProfiles) {
            Text("Импорт приглашения")
        }
    }
    val status by model.status.collectAsState()
    val cards = administrationCards(rows, directoryProfiles.profiles, directoryProfiles.identities, removedProfileIds)
    val selected = cards.firstOrNull { card -> card.id == selectedId ||
        card.ssh.any { it.id == selectedId } || card.profiles.any { "profile:${it.id}" == selectedId } }
    LaunchedEffect(selectedId, cards, directoryProfiles) {
        if (selectedId != null && selected == null && directoryProfiles.profiles == saved.profiles) onSelect(null)
    }
    cards.filter { selectedId == null || it == selected }.forEach { card -> key(card.id) {
        var endpointId by rememberSaveable(selectedId) { mutableStateOf(card.ssh.firstOrNull { it.id == selectedId }?.id) }
        val ssh = currentSsh(card.id, endpointId)
        fun isCurrent(route: AdministrationRoute): Boolean {
            val snapshot = Snapshot.takeSnapshot()
            val active = try { snapshot.enter { currentSsh(card.id, endpointId) } }
            finally { snapshot.dispose() }
            return when (route) {
                is AdministrationRoute.Ssh -> active.permits(route.connection) &&
                    active.endpoint?.confirmedIdentity == route.identity && active.endpoint.id == route.endpoint.id
                is AdministrationRoute.Vpn -> active.permits(null) && MigaVpnService.current === route.service &&
                    model.vpnDirectoryProfiles.value.identities[route.target.profileId] == route.target.identity
                is AdministrationRoute.Direct -> {
                    val snapshot = Snapshot.takeSnapshot()
                    try { snapshot.enter { active.permits(null) && model.directAdministration[card.id] === route } }
                    finally { snapshot.dispose() }
                }
            }
        }
        val row = ssh.endpoint
        val connection = row?.let { connections[it.id] }
        val direct = model.directAdministration[card.id]
        val access = rememberAdministrationAccess(card, ssh, status, direct, ::isCurrent)
        val sshConnected = ssh.connection != null
        val sshRequested = card.ssh.firstOrNull { SshSessionService.isRequested(it.id) }
        val sshHasConnection = sshConnected || sshRequested != null
        val migaConnected = direct != null || access.route is AdministrationRoute.Vpn
        val rowOutcome = row?.let { outcomes[it.id] }?.takeUnless {
            it.startsWith("SSH отключён") && sshHasConnection ||
                it.startsWith("SSH подключён") && (connection?.connected != true ||
                    it.contains("Управление доступно") && access.route !is AdministrationRoute.Ssh)
        }
        fun disconnectSsh() {
            val id = (sshRequested ?: ssh.endpoint)?.id ?: return
            SshSessionService.disconnect(id)
            outcomes.remove(id)
        }
        val expanded = selected == card
        val hiddenProfiles = card.profiles.filter { it.hiddenFromRoutes }
        val visibleProfiles = card.profiles.filterNot { it.hiddenFromRoutes }
        val changedKey = connection?.takeIf { it.connected && row?.serviceKeyChanged(it.identity) == true }
        val canRestore = changedKey == null && card.identity != null && hiddenProfiles.isNotEmpty()
        val directProfiles = card.directProfiles.filterNot { MigaVpnService.current?.usesProfile(it.id) == true }
        val canStartDirect = changedKey == null && !access.checkingTunnel && !model.adminHandoff.pending(card.id) && !sshHasConnection &&
            !migaConnected && directProfiles.isNotEmpty()
        var directConnecting by remember(card.id) { mutableStateOf(false) }
        var chooseDirect by remember(card.id, canStartDirect) { mutableStateOf(false) }
        fun connectDirect(profile: ServerProfile) {
            if (currentSsh(card.id, endpointId).let { it.connection != null || it.checking } ||
                card.ssh.any { SshSessionService.isRequested(it.id) } ||
                opening != null || verifying != null || directConnecting || !canStartDirect) return
            val identity = card.identity ?: return
            chooseDirect = false
            directConnecting = true
            scope.launch {
                try { model.connectDirectAdministration(profile, identity) }
                catch (error: CancellationException) { throw error }
                catch (error: Exception) { model.report(error) }
                finally { directConnecting = false }
            }
        }
        val directAction: @Composable () -> Unit = {
            if (direct != null || canStartDirect) {
                VariantPanel {
                    if (direct != null) {
                        VariantRow("Отключить MIGA") { model.disconnectDirectAdministration(card.id) }
                    } else {
                        VariantRow("Подключиться по MIGA", enabled = !directConnecting &&
                            opening == null && verifying == null && !ssh.checking) {
                            if (directProfiles.size == 1) connectDirect(directProfiles.single()) else chooseDirect = true
                        }
                    }
                }
            }
        }
        if (expanded && chooseDirect) QuickDialog("Выберите приглашение для управления", card.name, { chooseDirect = false }) {
            directProfiles.forEach { profile ->
                QuickAction(profile.name + " · " + profile.id.take(8)) { connectDirect(profile) }
            }
        }
        var chooseRestore by remember(card.id) { mutableStateOf(false) }
        fun restoreProfile(profile: ServerProfile) {
            val identity = card.identity ?: return
            chooseRestore = false
            scope.launch {
                try {
                    model.restoreRouteProfile(profile.id, identity)
                    if (saved.routeProfiles.isEmpty() && model.committedSettings().primaryVpnProfile?.id == profile.id)
                        onOpen(profile.id)
                }
                catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { model.report(ex) }
            }
        }
        fun restoreConnection() {
            if (hiddenProfiles.size == 1) restoreProfile(hiddenProfiles.single())
            else if (hiddenProfiles.isNotEmpty()) chooseRestore = true
        }
        if (expanded && chooseRestore) {
                QuickDialog("Какое подключение восстановить?", card.name, { chooseRestore = false }) {
                    hiddenProfiles.forEach { profile ->
                        QuickAction(profile.name + " · " + profile.address + " · " + profile.id.take(8)) {
                            restoreProfile(profile)
                        }
                    }
                }
        }
        var chooseShare by remember(card.id) { mutableStateOf(false) }
        var sharingProfile by remember(card.id) { mutableStateOf<ServerProfile?>(null) }
        fun shareInvitation(profile: ServerProfile) {
            chooseShare = false
            sharingProfile = profile
        }
        val shareInvitationAction: @Composable () -> Unit = {
            if (canRestore) VariantPanel {
                VariantRow("Поделиться приглашением", enabled = canEditProfiles && !removingBusy,
                    leadingIcon = R.drawable.ic_nav_share) {
                    if (hiddenProfiles.size == 1) shareInvitation(hiddenProfiles.single()) else chooseShare = true
                }
            }
        }
        if (expanded && chooseShare) QuickDialog("Каким приглашением поделиться?", card.name, { chooseShare = false }) {
            hiddenProfiles.forEach { profile ->
                QuickAction(profile.name + " · " + profile.address + " · " + profile.id.take(8)) { shareInvitation(profile) }
            }
        }
        if (expanded) sharingProfile?.let { profile ->
            PackageActions(saved, !canEditProfiles, model, sharing = profile, onFinish = { sharingProfile = null })
        }
        var administration by rememberSaveable { mutableStateOf(false) }
        if (administration && expanded) ServerAdministrationDialog(card, access, model, ::isCurrent) {
            administration = false
            model.closeAdministration(card.id)
        }
        if (row == null) {
            if (expanded) {
                BackHandler { onSelect(null) }
                VpsSetupHeader("Управление VPS", { onSelect(null) }, VpsSetupAction.CONNECT.takeIf { canRestore },
                    canEditProfiles, ::restoreConnection)
                VariantIdentity(card.name, card.address, details = access.overview())
                if (access.reason.isNotEmpty()) Text(access.reason)
                shareInvitationAction()
                directAction()
                VariantPanel {
                    VariantRow("Управление сервером", enabled = access.route != null,
                        leadingIcon = R.drawable.ic_settings) { administration = true }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Действия службы", "Чтобы управлять службой, добавьте реквизиты SSH") { edit = "" }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Удалить сервер", enabled = canEditProfiles && !directConnecting, destructive = true) { removing = card.id }
                }
            } else VariantPanel { VariantRow(card.name, "${card.address} · ${access.description}") { onSelect(card.id) } }
        } else {
        var menu by remember { mutableStateOf(false) }
        var sshDetails by rememberSaveable(selectedId) { mutableStateOf(false) }
        var serviceDetails by rememberSaveable(selectedId) { mutableStateOf(false) }
        var install by rememberSaveable { mutableStateOf(false) }
        var serviceAction by rememberSaveable { mutableStateOf<String?>(null) }
        var removalPlan by remember { mutableStateOf<JSONObject?>(null) }
        val matches = visibleProfiles
        val identity = card.identity
        val lifecycleJournal = model.lifecycleJournal
        val pendingLifecycle = lifecycleJournal.pending(card.id, card.ssh)
        val probe = connection?.takeIf { it.connected }?.probe
        val clean = probe == VpsAccess.Probe.CLEAN
        val active = connection?.serviceActive
        val lifecycleIdentity = row.confirmedIdentity?.takeIf {
            connection?.connected == true && connection.identity == it
        }
        val serviceState = when {
            active == true -> "Работает"
            active == false -> "Остановлена"
            clean -> "Не установлена"
            else -> "Не проверена"
        }
        val hasCredential by produceState(false, row, credentialRevision) {
            value = false
            if (row.pin.isNotBlank()) value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                try { passwords.read(row.credentialRef, row.credentialContext(row.pin)); true }
                catch (_: SecretUnavailable) { false }
            }
        }
        fun openSsh(change: Boolean = false) {
            if (migaConnected || directConnecting || sshHasConnection && (!change || !sshConnected)) return
            if (needsLogin(row)) return
            replacePassword = change
            verifying = row
        }
        val pending = remember(identity, revision) { identity?.let(model::pendingDevice) }
        val configChanged by model.dirty.collectAsState()
        LaunchedEffect(matches.map { it.id }, pending, working, configChanged) {
            if (!working && matches.isNotEmpty() && pending != null && identity != null) {
                try { model.finishDevice(identity); revision++ }
                catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { model.report(ex) }
            }
        }
        val canIssue = changedKey == null && identity != null && hiddenProfiles.isEmpty() && matches.isEmpty() &&
            (connection?.let { it.connected && it.ready && it.identity == identity } == true || pending != null)
        val offer = canRestore || canIssue
        val canConnect = !working && canEditProfiles
        val deviceAction = if (canRestore || pending == null) VpsSetupAction.CONNECT else VpsSetupAction.RESUME
        fun connectDevice() {
            menu = false
            if (!offer || !canConnect || working) return
            if (canRestore) {
                restoreConnection()
                return
            }
            val confirmedIdentity = identity ?: return
            working = true
            scope.launch {
                try {
                    val qr = model.deviceInvitation(confirmedIdentity, connection)
                    val request = checkNotNull(model.pendingDevice(confirmedIdentity))
                    model.importDevice(row.name, qr)
                    if (saved.routeProfiles.isEmpty() && model.committedSettings().primaryVpnProfile?.id == request) {
                        model.finishDevice(confirmedIdentity)
                        onOpen(request)
                    }
                }
                catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { message = ex.message ?: "Не удалось добавить подключение" }
                finally { working = false; revision++ }
            }
        }
        fun goBack() {
            when {
                sshDetails -> { sshDetails = false; onNavigate() }
                serviceDetails -> { serviceDetails = false; onNavigate() }
                else -> onSelect(null)
            }
        }
        suspend fun finishLifecycle(target: Vps, session: VpsAccess.Connection, attempt: VpsLifecycleAttempt,
                                    result: VpsLifecycleResult) {
            val receipt = result.receipt
            if (!receipt.terminal || lifecycleJournal.atEndpoint(attempt.endpointId) != attempt) {
                outcomes[target.id] = if (receipt == VpsLifecycleReceipt.BUSY) "Действие ещё выполняется. Проверьте исход позднее."
                    else "Исход действия не подтверждён. Повтор заблокирован."
                return
            }
            val refreshed = session.refreshService()
            connections[target.id] = refreshed
            val cleared = receipt == VpsLifecycleReceipt.SUCCEEDED && attempt.action == "remove"
            var confirmed = attempt
            if (receipt == VpsLifecycleReceipt.SUCCEEDED && attempt.action == "install") {
                try {
                    confirmed = lifecycleJournal.confirmInstallation(attempt, result, refreshed.identity)
                    showServiceStatus(target, refreshed)
                    if (target.serviceKeyChanged(refreshed.identity)) return
                    model.saveInstalledAdmin(target.name, checkNotNull(confirmed.installedIdentity), refreshed, confirmed.id)
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) {
                    outcomes[target.id] = if (confirmed.installedIdentity == null || confirmed.installedIdentity != refreshed.identity)
                        failure.message ?: "Не удалось подтвердить ключ завершённой установки."
                    else "MIGA установлена. Проверьте исход выдачи приглашения администратора."
                    return
                }
            } else showServiceStatus(target, refreshed, removed = cleared)
            check(lifecycleJournal.reconcile(confirmed, receipt))
            outcomes[target.id] = when (receipt) {
                VpsLifecycleReceipt.SUCCEEDED -> when (attempt.action) {
                    "install" -> "Профиль администратора сохранён"
                    "remove" -> "Служба MIGA удалена"
                    "restart" -> "Перезапуск службы подтверждён"
                    else -> "Действие со службой подтверждено"
                }
                VpsLifecycleReceipt.FAILED -> "Сервер подтвердил ошибку действия. Состояние службы проверено."
                VpsLifecycleReceipt.NOT_STARTED -> "Сервер подтвердил, что действие не запускалось."
                else -> error("Неопределённый исход действия")
            }
        }
        fun recoverLifecycle(attempt: VpsLifecycleAttempt) {
            val target = card.ssh.firstOrNull(attempt::canRecover) ?: return
            val session = connections[target.id]
            if (session?.connected != true) {
                if (needsLogin(target)) return
                replacePassword = false
                verifying = target
                return
            }
            opening = target.id
            scope.launch {
                try { finishLifecycle(target, session, attempt, session.recoverLifecycle(context, attempt.id)) }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { outcomes[target.id] = "Не удалось проверить исход. Повтор заблокирован." }
                finally { opening = null }
            }
        }
        fun runServiceAction(action: String) {
            if (opening != null || pendingLifecycle != null) return
            val plan = removalPlan
            val session = connection ?: return
            val expected = lifecycleIdentity ?: return
            opening = row.id
            serviceAction = null
            scope.launch {
                try {
                    if (action != "remove") {
                        val state = session.lifecycle(context, expected, "inspect")
                        check(state.optString("status") == "installed") { lifecycleMessage(state) }
                    }
                    val attempt = lifecycleJournal.begin(card.id, row, action)
                    val reply = when (action) {
                        "remove" -> session.lifecycle(context, expected, "remove", checkNotNull(plan).getString("token"), attempt.id)
                        "update", "reinstall" -> session.installVpn(context, expected.host, update = expected, id = attempt.id)
                        else -> session.controlService(context, expected, action, attempt.id)
                    }
                    finishLifecycle(row, session, attempt, VpsLifecycleResult.read(reply))
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) {
                    outcomes[row.id] = if (lifecycleJournal.atEndpoint(row.id) != null)
                        "Действие не подтверждено. Проверьте исход перед повтором."
                    else failure.message ?: "Действие не выполнено"
                } finally {
                    removalPlan = null
                    opening = null
                }
            }
        }
        fun prepareRemoval() {
            val session = connection ?: return
            val expected = lifecycleIdentity ?: return
            if (pendingLifecycle != null) return
            opening = row.id
            scope.launch {
                try {
                    val plan = session.lifecycle(context, expected, "preview")
                    check(plan.optString("status") == "preview" && (plan.optJSONArray("files")?.length() ?: 0) > 0) {
                        lifecycleMessage(plan)
                    }
                    removalPlan = plan
                    serviceAction = "remove"
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) { outcomes[row.id] = failure.message ?: "Не удалось проверить состав установки" }
                finally { opening = null }
            }
        }
        var publicHost by rememberSaveable(row.id, row.host) { mutableStateOf(row.host) }
        val setup = setupId == row.id && !serviceDetails && !sshDetails && pendingLifecycle == null
        val installing = setup && clean && kitAvailable
        if (expanded) {
            BackHandler { goBack() }
            val primary = if (sshDetails) null else vpsSetupAction(probe, kitAvailable, pendingLifecycle != null,
                deviceAction.takeIf { offer && !serviceDetails && !installing }, changedKey != null)
            var confirmKey by remember(row, connection) { mutableStateOf(false) }
            val origin = pendingLifecycle?.let { card.ssh.firstOrNull(it::canRecover) }
            val idle = opening == null && verifying == null
            val canCheck = idle && !migaConnected && !directConnecting && (!sshHasConnection || sshConnected)
            val enabled = when (primary) {
                VpsSetupAction.CONFIRM_KEY -> canCheck
                VpsSetupAction.INSTALL -> idle && (!installing || publicHost.isNotBlank())
                VpsSetupAction.CHECK_OUTCOME -> idle && origin != null
                VpsSetupAction.RETRY -> canCheck
                VpsSetupAction.CONNECT, VpsSetupAction.RESUME -> canConnect
                null -> false
            }
            VpsSetupHeader(when {
                sshDetails -> "Реквизиты SSH"
                serviceDetails -> "Действия службы"
                installing -> "Установка MIGA"
                else -> "Управление VPS"
            }, ::goBack, primary, enabled) {
                when (primary) {
                    VpsSetupAction.CONFIRM_KEY -> confirmKey = true
                    VpsSetupAction.INSTALL -> install = true
                    VpsSetupAction.CHECK_OUTCOME -> recoverLifecycle(checkNotNull(pendingLifecycle))
                    VpsSetupAction.RETRY -> checkService(row)
                    VpsSetupAction.CONNECT, VpsSetupAction.RESUME -> connectDevice()
                    null -> Unit
                }
            }
            if (confirmKey && changedKey != null) {
                VpsKeyDialog(row.name, checkNotNull(row.identity), checkNotNull(changedKey.identity)) { accept ->
                    confirmKey = false
                    if (accept) checkService(row, changedKey)
                }
            }
            if (primary == VpsSetupAction.CHECK_OUTCOME) {
                Text("Повтор заблокирован до подтверждения", style = MaterialTheme.typography.bodySmall)
                if (origin != null && origin.id != row.id) outcomes[origin.id]?.let { Text(it) }
            }
            val sshState = when {
                connection?.connected == true -> "Подключён"
                hasCredential -> "Пароль сохранён"
                else -> "Нет активной сессии"
            }
            val overview = when {
                sshDetails -> listOf("SSH" to sshState)
                serviceDetails -> listOf("Служба MIGA" to serviceState)
                else -> access.overview(serviceState)
            }
            if (installing) {
                Text("Шаг 2 из 2 · ${row.name}")
                VariantIdentity(card.name, card.address, details = listOf("Подключение по SSH" to sshState, "Права на установку" to "Есть"))
                rowOutcome?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                OutlinedTextField(publicHost, { publicHost = it }, Modifier.fillMaxWidth(), enabled = opening == null,
                    label = { Text("Публичный IPv4 VPS") }, singleLine = true)
                Text("На VPS будет установлена и запущена служба MIGA.", style = MaterialTheme.typography.bodySmall)
                TextButton({ setupId = null }) { Text("Открыть управление сервером") }
            } else {
            VariantIdentity(row.name, if (sshDetails) row.host + ":" + row.port else card.address, details = overview)
            if (sshDetails) {
                VariantPanel {
                    VariantRow("Пользователь SSH", row.user.ifBlank { "Не указан" })
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Пароль SSH", if (hasCredential) "Сохранён на этом устройстве" else "Не сохранён")
                }
                rowOutcome?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                VariantPanel {
                    VariantRow("Редактировать реквизиты") { edit = row.id }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    if (hasCredential && !migaConnected) {
                        VariantRow("Изменить пароль SSH", enabled = opening == null && verifying == null) { openSsh(change = true) }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    VariantRow("Открыть в SSH-клиенте") {
                        try { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(row.uri().toASCIIString()))) }
                        catch (_: ActivityNotFoundException) { message = "На устройстве нет приложения для SSH-ссылок" }
                        catch (_: SecurityException) { message = "Android запретил открыть SSH-клиент" }
                    }
                }
            } else if (serviceDetails) {
                rowOutcome?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                VariantPanel {
                    if (primary != VpsSetupAction.RETRY) {
                        VariantRow("Проверить состояние службы", enabled = canCheck) { checkService(row) }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    val canControl = lifecycleIdentity != null && pendingLifecycle == null && idle
                    listOf(
                        "Запустить службу" to "start",
                        "Остановить службу" to "stop",
                        "Перезапустить службу" to "restart",
                        "Обновить службу" to "update",
                        "Переустановить службу" to "reinstall",
                    ).forEach { (label, action) ->
                        val applicable = when (action) {
                            "start" -> active == false
                            "stop", "restart" -> active == true
                            else -> kitAvailable
                        }
                        VariantRow(label, if (lifecycleIdentity == null) "Требуется проверенный SSH" else null,
                            enabled = canControl && applicable) {
                            if (action == "start") runServiceAction(action) else serviceAction = action
                        }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    VariantRow("Удалить службу с сервера", if (lifecycleIdentity == null) "Требуется проверенный SSH" else null,
                        enabled = canControl, onClick = ::prepareRemoval)
                }
            } else {
                rowOutcome?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (access.reason.isNotEmpty() && access.reason != rowOutcome) Text(access.reason, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (card.ssh.size > 1) {
                    VariantPanel {
                        card.ssh.forEach { endpoint ->
                            VariantRow(endpoint.name, "${endpoint.user}@${endpoint.host}:${endpoint.port}",
                                enabled = endpoint != row && !sshHasConnection && opening == null && verifying == null) { endpointId = endpoint.id }
                        }
                    }
                }
                if (offer && primary != deviceAction) {
                    OutlinedButton(::connectDevice, Modifier.fillMaxWidth(), enabled = canConnect) { Text(deviceAction.label) }
                }
                shareInvitationAction()
                if (sshHasConnection) VariantPanel {
                    VariantRow("Отключить SSH", detail = if (sshConnected) null else "Восстанавливаем SSH…",
                        onClick = ::disconnectSsh)
                }
                else if (!migaConnected) VariantPanel {
                    VariantRow("Подключиться по SSH", enabled = opening == null && verifying == null && !directConnecting) { openSsh() }
                }
                directAction()
                VariantPanel {
                    VariantRow("Управление сервером", enabled = access.route != null,
                        leadingIcon = R.drawable.ic_settings) { administration = true }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Действия службы", symbol = "↻") {
                        serviceDetails = true
                        onNavigate()
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Реквизиты SSH", symbol = "⌘") { sshDetails = true; onNavigate() }
                }
            }
            }
        } else {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    VariantPanel {
                        VariantRow(card.name, "${card.address} · ${access.description}") { onSelect(row.id) }
                    }
                }
            Box {
                IconButton({ menu = true }, Modifier.semantics { contentDescription = "Действия VPS ${row.name}" }) { Text("⋮") }
                if (menu) QuickDialog("Действия с VPS", row.name + " · " + row.host + ":" + row.port + " · " + row.user,
                    { menu = false }) {
                    QuickAction("Открыть управление") { menu = false; onSelect(row.id) }
                    if (offer) QuickAction(deviceAction.label, canConnect) { connectDevice() }
                    if (matches.isNotEmpty()) {
                        QuickAction("Открыть в Туннеле") {
                            menu = false
                            onOpen((matches.find { it.id == saved.primaryVpnProfile?.id } ?: matches.first()).id)
                        }
                    }
                    QuickAction("Редактировать VPS") { menu = false; edit = row.id }
                    QuickAction("Удалить сервер", enabled = canEditProfiles && pendingLifecycle == null &&
                        opening == null && verifying == null && !directConnecting,
                        destructive = true) { menu = false; removing = card.id }
                }
            }
            }
        }
        if (install && connection != null) {
            AlertDialog(onDismissRequest = { if (opening == null) install = false },
                title = { Text("Установка MIGA") },
                text = {
                    if (installing) Text("Установить и запустить службу на ${row.name} · $publicHost?")
                    else OutlinedTextField(publicHost, { publicHost = it }, enabled = opening == null,
                        label = { Text("Публичный IPv4 VPS") })
                },
                confirmButton = { Button(enabled = pendingLifecycle == null && opening == null && publicHost.isNotBlank(), onClick = {
                    opening = row.id
                    scope.launch {
                        try {
                            val attempt = lifecycleJournal.begin(card.id, row, "install")
                            val reply = connection.installVpn(context, publicHost, id = attempt.id)
                            finishLifecycle(row, connection, attempt, VpsLifecycleResult.read(reply))
                            install = false
                        } catch (error: CancellationException) { throw error }
                        catch (_: Exception) {
                            outcomes[row.id] = "Установка не подтверждена. Проверьте исход действия."
                            install = false
                        } finally { opening = null }
                    }
                }) { Text("Установить службу") } },
                dismissButton = { TextButton(enabled = opening == null, onClick = { install = false }) { Text("Отмена") } })
        }
        serviceAction?.let { action ->
            val title = when (action) {
                "stop" -> "Остановить службу"
                "restart" -> "Перезапустить службу"
                "update" -> "Обновить службу"
                "reinstall" -> "Переустановить службу"
                else -> "Удалить службу с сервера"
            }
            val plan = removalPlan
            if (action == "remove" && plan == null) {
                LaunchedEffect(Unit) { serviceAction = null }
            } else AlertDialog(onDismissRequest = { if (opening == null) serviceAction = null },
                title = { Text("$title · ${card.name}") },
                text = {
                    if (action == "remove") {
                        Column(Modifier.heightIn(max = 240.dp).verticalScroll(rememberScrollState())) {
                            Text("Ключи сервера, приглашения и настройки будут удалены. Действующие VPN-сеансы завершатся.")
                            val files = plan?.optJSONArray("files")
                            repeat(files?.length() ?: 0) { Text(checkNotNull(files).getString(it)) }
                        }
                    } else if (action == "update" || action == "reinstall") {
                        Text("Ключи, приглашения и настройки сохранятся. Работающая служба перезапустится.")
                    } else Text("Действующие VPN-сеансы будут прерваны.")
                },
                confirmButton = { TextButton(enabled = pendingLifecycle == null && opening == null && lifecycleIdentity != null, onClick = {
                    runServiceAction(action)
                }) { Text("Подтвердить") } },
                dismissButton = { TextButton({ serviceAction = null }, enabled = opening == null) { Text("Отмена") } })
        }
        HorizontalDivider()
    } } }
    if (message.isNotEmpty()) Text(message)
    verifying?.let { row ->
        var password by remember(row.id) { mutableStateOf(initialLogin?.takeIf { row.id == setupId }?.first.orEmpty()) }
        var rememberPassword by remember(row.id) { mutableStateOf(initialLogin?.takeIf { row.id == setupId }?.second ?: replacePassword) }
        var changingPassword by remember(row.id) { mutableStateOf(replacePassword) }
        val hasPassword by produceState<Boolean?>(null, row.credentialRef, row.pin) {
            value = null
            value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                try { passwords.read(row.credentialRef, row.credentialContext(row.pin)); true }
                catch (_: SecretUnavailable) { false }
            }
        }
        val useStored = hasPassword == true && !changingPassword
        var busy by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf("") }
        var submit by remember(row.id) { mutableStateOf(initialLogin != null && row.id == setupId) }
        fun verify() {
            busy = true
            var connectionPin = row.pin
            error = ""
            scope.launch {
                val attempt = Any()
                var sshLease: Long? = null
                try {
                    val credential = if (useStored) kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        passwords.read(row.credentialRef, row.credentialContext(row.pin))
                    } else password
                    sshLease = SshSessionService.begin(context)
                    val session = VpsAccess.connect(row.host, row.port, row.user, connectionPin, credential, { firstPin ->
                        check(rows.any { it == row } && verifying == row)
                        connectionPin = firstPin
                        save(rows.map { if (it.id == row.id) it.copy(pin = firstPin, verified = false) else it })
                    }) {
                        authenticating[row.id] = attempt
                        outcomes[row.id] = "SSH подключён · Проверяем права MIGA…"
                    }
                    try {
                        if (!useStored && session.probe != VpsAccess.Probe.FAILED) {
                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                if (rememberPassword) passwords.put(row.credentialRef, row.credentialContext(connectionPin), credential, replace = true)
                                else passwords.delete(row.credentialRef)
                            }
                        }
                    } catch (e: Exception) { session.close(); throw e }
                    SshSessionService.replace(row.id, session, checkNotNull(sshLease)) {
                        VpsAccess.connect(row.host, row.port, row.user, connectionPin, credential) {}
                    }
                    credentialRevision++
                    showServiceStatus(row.copy(pin = connectionPin), session)
                    verifying = null
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) {
                    password = ""
                    val hostKeyChanged = e is VpsAccess.HostKeyChanged
                    if (changingPassword && !hostKeyChanged) {
                        error = e.message ?: "Не удалось заменить пароль SSH"
                        return@launch
                    }
                    SshSessionService.disconnect(row.id)
                    if (hostKeyChanged) save(rows.map { if (it.id == row.id) it.copy(verified = false) else it })
                    outcomes[row.id] = "Не удалось подключиться по SSH · " +
                        (e.message ?: "Ошибка соединения")
                    verifying = null
                } finally {
                    if (sshLease != null) SshSessionService.finish()
                    if (authenticating[row.id] === attempt) authenticating.remove(row.id)
                    busy = false
                }
            }
        }
        LaunchedEffect(hasPassword) {
            if (submit && hasPassword != null) {
                submit = false
                initialLogin = null
                if (!useStored && password.isNotBlank()) verify()
            }
        }
        if (!submit) {
            AlertDialog(onDismissRequest = { if (!busy) verifying = null },
                title = { Text("Подключиться по SSH · ${row.name}") },
                text = { Column {
                    Text("Вход по SSH для ${row.uri().rawAuthority}")
                    if (useStored) Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("••••••••", Modifier.weight(1f))
                        TextButton(enabled = !busy, onClick = {
                            password = ""; changingPassword = true; rememberPassword = true
                        }) { Text("Изменить") }
                    } else {
                        OutlinedTextField(password, { password = it }, label = { Text("Пароль SSH") },
                            singleLine = true, enabled = !busy, visualTransformation = PasswordVisualTransformation())
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = rememberPassword, onCheckedChange = { rememberPassword = it }, enabled = !busy)
                            Text("Сохранить пароль на этом устройстве")
                        }
                    }
                    if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
                } },
            confirmButton = { TextButton(enabled = !busy && hasPassword != null && (useStored || password.isNotBlank()), onClick = ::verify) {
                Text("Подключиться")
            } },
                dismissButton = { TextButton({ verifying = null }, enabled = !busy) { Text("Отмена") } })
        }
    }
    cards.firstOrNull { it.id == removing }?.let { card ->
        AlertDialog(onDismissRequest = { if (!removingBusy) removing = null }, title = { Text("Удалить сервер «${card.name}»?") },
            text = { Text("Записи SSH и приглашения только для администрирования будут удалены с устройства. Приглашения для маршрутизации и правила сохранятся.") },
            confirmButton = { TextButton({
                removingBusy = true
                scope.launch {
                    try {
                        val deleted = model.removeAdministrationInvitations(card.profiles)
                        val endpoints = card.ssh.map { it.id }.toSet()
                        card.ssh.forEach { endpoint ->
                            passwords.delete(endpoint.credentialRef)
                            SshSessionService.disconnect(endpoint.id)
                            outcomes.remove(endpoint.id)
                        }
                        model.disconnectDirectAdministration(card.id)
                        model.closeAdministration(card.id)
                        save(rows.filterNot { it.id in endpoints }, (removedProfileIds + card.profiles.map { it.id }) - deleted)
                        onSelect(null)
                    } catch (ex: CancellationException) { throw ex }
                    catch (ex: Exception) { model.report(ex) }
                    finally {
                        removingBusy = false
                        removing = null
                    }
                }
            }, enabled = canEditProfiles && !removingBusy && model.lifecycleJournal.pending(card.id, card.ssh) == null) { Text("Удалить") } },
            dismissButton = { TextButton({ removing = null }, enabled = !removingBusy) { Text("Отмена") } })
    }
    edit?.let { id -> key(id) {
        val row = rows.find { it.id == id }
        var name by rememberSaveable { mutableStateOf(row?.name.orEmpty()) }
        var host by rememberSaveable { mutableStateOf(row?.host.orEmpty()) }
        var port by rememberSaveable { mutableStateOf(vpsPortDraft(row?.port)) }
        var user by rememberSaveable { mutableStateOf(row?.user.orEmpty()) }
        var error by remember { mutableStateOf(if (row != null && user.isBlank()) "Введите имя пользователя SSH" else "") }
        var password by remember { mutableStateOf("") }
        var savePassword by remember { mutableStateOf(false) }
        fun saveVps(checkConnection: Boolean) {
            if (user.isBlank()) { error = "Введите имя пользователя SSH"; return }
            val n = port.toIntOrNull()
            if (name.isBlank() || name.length > 80 || host.isBlank() || n == null || n !in 1..65535 ||
                !validVpsUser(user)) { error = "Проверьте название, адрес, порт и имя пользователя"; return }
            val value = Vps(row?.id ?: UUID.randomUUID().toString(), name.trim(), host.trim(), n, user)
            if (runCatching { value.uri().host }.getOrNull() == null) { error = "Проверьте адрес VPS"; return }
            if (rows.any { it.id != value.id && it.uri() == value.uri() }) { error = "Такое подключение уже есть"; return }
            if (row != null && row.uri() != value.uri() && model.lifecycleJournal.atEndpoint(row.id) != null) {
                error = "Сначала проверьте исход действия со службой"
                return
            }
            if (row != null && row.uri() != value.uri()) { passwords.delete(row.credentialRef); SshSessionService.disconnect(row.id); outcomes.remove(row.id) }
            val updated = if (row != null && row.uri() == value.uri()) value.copy(identity = row.identity, pin = row.pin, verified = row.verified) else value
            save(if (row == null) rows + updated else rows.map { if (it.id == updated.id) updated else it })
            edit = null
            outcomes[updated.id] = "Реквизиты SSH сохранены"
            if (row == null) {
                onSelect(updated.id)
                if (checkConnection) {
                    setupId = updated.id
                    initialLogin = password to savePassword
                    replacePassword = false
                    verifying = updated
                }
            }
        }
        val fields: @Composable () -> Unit = {
            OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), label = { Text("Название сервера") }, singleLine = true)
            OutlinedTextField(host, { host = it }, Modifier.fillMaxWidth(), label = { Text("Имя хоста или IP") }, singleLine = true)
            OutlinedTextField(port, { port = it }, Modifier.fillMaxWidth(), label = { Text("Порт SSH") }, singleLine = true)
            OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), label = { Text("Пользователь SSH") }, singleLine = true)
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        }
        if (row == null) Dialog({ edit = null }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Surface(Modifier.fillMaxSize()) {
                Column(Modifier.imePadding().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Header("Подключение по SSH", onBack = { edit = null })
                    Text("Шаг 1 из 2 · Данные от провайдера")
                    fields()
                    OutlinedTextField(password, { password = it }, Modifier.fillMaxWidth(), label = { Text("Пароль SSH") },
                        singleLine = true, visualTransformation = PasswordVisualTransformation())
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(savePassword, { savePassword = it })
                        Text("Сохранить пароль на этом устройстве после успешного входа")
                    }
                    Text("При проверке запись VPS сохранится. Установка службы потребует отдельного подтверждения.",
                        style = MaterialTheme.typography.bodySmall)
                    Row(Modifier.height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val padding = PaddingValues(horizontal = 6.dp, vertical = 10.dp)
                        Button({ saveVps(true) }, Modifier.weight(1.2f).fillMaxHeight(), contentPadding = padding) {
                            Text("Проверить подключение", textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                        }
                        OutlinedButton({ saveVps(false) }, Modifier.weight(1f).fillMaxHeight(), contentPadding = padding) {
                            Text("Сохранить сервер", textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                        }
                    }
                }
            }
        } else AlertDialog(onDismissRequest = { edit = null }, title = { Text("Изменить VPS") },
            text = { Column { fields() } }, confirmButton = { TextButton({ saveVps(false) }) { Text("Сохранить") } },
            dismissButton = { TextButton({ edit = null }) { Text("Отмена") } })
    } }
}
