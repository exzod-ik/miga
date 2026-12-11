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
    fun observeIdentity(observed: VpnIdentity?, fingerprint: String = pin): Vps {
        val sameHostKey = pin.isNotBlank() && pin.trim().removePrefix("SHA256:") == fingerprint.trim().removePrefix("SHA256:")
        return copy(identity = observed ?: identity?.takeIf { sameHostKey }, pin = fingerprint.trim(),
            verified = observed != null || (sameHostKey && confirmedIdentity != null))
    }
    val credentialRef get() = UUID.nameUUIDFromBytes(id.toByteArray(Charsets.UTF_8)).toString()
    fun credentialContext(fingerprint: String) =
        JSONArray(listOf(id, host, port, user, fingerprint.trim().removePrefix("SHA256:"))).toString()
    fun uri() = URI("ssh", user.ifBlank { null }, host, port, null, null, null)
    fun json() = JSONObject().put("id", id).put("name", name).put("host", host).put("port", port).put("user", user).put("pin", pin).put("verified", verified).apply {
        identity?.let { put("vpnHost", it.host); put("vpnKey", it.publicKey) }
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

@Composable internal fun VpsDirectory(saved: SavedSettings, model: MigaViewModel,
                                     selectedId: String?, onSelect: (String?) -> Unit, onNavigate: () -> Unit,
                                     createRequested: Boolean, onCreateShown: () -> Unit,
                                     onImportInvitation: () -> Unit,
                                     onOpen: (String) -> Unit, canEditProfiles: Boolean) {
    val context = LocalContext.current
    val store = remember { context.getSharedPreferences("vps_directory", 0) }
    val passwords = remember { ProtectedFiles(context.applicationContext, "vps-ssh", "miga_vps_ssh_v1") }
    var rows by remember {
        val array = JSONArray(store.getString("servers", "[]"))
        mutableStateOf(List(array.length()) { index -> array.getJSONObject(index).let {
            Vps(it.getString("id"), it.getString("name"), it.getString("host"), it.getInt("port"), it.getString("user"),
                if (it.has("vpnKey")) VpnIdentity(it.getString("vpnHost"), it.getString("vpnKey")) else null, it.optString("pin"), it.optBoolean("verified", true))
        } })
    }
    var removedProfileIds by remember { mutableStateOf(store.getStringSet("removed_administration_profiles", null).orEmpty().toSet()) }
    fun save(next: List<Vps>, removed: Set<String> = removedProfileIds) {
        store.edit().putString("servers", JSONArray(next.map { it.json() }).toString())
            .putStringSet("removed_administration_profiles", removed).apply()
        rows = next
        removedProfileIds = removed
    }
    var edit by rememberSaveable { mutableStateOf<String?>(null) }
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
    fun showServiceStatus(row: Vps, session: VpsAccess.Connection, pin: String = row.pin) {
        outcomes[row.id] = session.status
        val updated = row.observeIdentity(session.identity, pin)
        if (updated != row) save(rows.map { if (it.id == row.id) updated else it })
    }
    fun checkService(row: Vps) {
        if (opening != null || verifying != null) return
        opening = row.id
        scope.launch {
            val attempt = Any()
            var sshLease: Long? = null
            try {
                val current = connections[row.id]?.takeIf { it.connected }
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
                if (current != null) connections[row.id] = session
                showServiceStatus(row, session)
            } catch (error: CancellationException) { throw error }
            catch (error: Exception) { outcomes[row.id] = error.message ?: "Команда не выполнена" }
            finally {
                if (sshLease != null) SshSessionService.finish()
                if (authenticating[row.id] === attempt) authenticating.remove(row.id)
                opening = null
            }
        }
    }
    var preview by remember { mutableStateOf<Pair<Vps, ServerQr>?>(null) }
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
        var endpointId by rememberSaveable { mutableStateOf<String?>(null) }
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
        val row = card.ssh.firstOrNull { it.id == endpointId } ?: ssh.endpoint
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
        val canRestore = card.identity != null && hiddenProfiles.isNotEmpty()
        var directConnecting by remember(card.id) { mutableStateOf(false) }
        var chooseDirect by remember(card.id) { mutableStateOf(false) }
        fun connectDirect(profile: ServerProfile) {
            if (currentSsh(card.id, endpointId).let { it.connection != null || it.checking } ||
                card.ssh.any { SshSessionService.isRequested(it.id) } ||
                opening != null || verifying != null || directConnecting || migaConnected) return
            val identity = card.identity ?: return
            chooseDirect = false
            directConnecting = true
            scope.launch {
                try { model.connectHiddenAdministration(profile.id, identity) }
                catch (error: CancellationException) { throw error }
                catch (error: Exception) { model.report(error) }
                finally { directConnecting = false }
            }
        }
        val directAction: @Composable () -> Unit = {
            if (direct != null || canRestore && !sshHasConnection && !migaConnected) {
                VariantPanel {
                    if (direct != null) {
                        VariantRow("Отключить MIGA 2.1") { model.disconnectHiddenAdministration(card.id) }
                    } else {
                        VariantRow("Подключиться по MIGA 2.1", enabled = !directConnecting &&
                            opening == null && verifying == null && !ssh.checking) {
                            if (hiddenProfiles.size == 1) connectDirect(hiddenProfiles.single()) else chooseDirect = true
                        }
                    }
                }
            }
        }
        if (expanded && chooseDirect) QuickDialog("Выберите приглашение для управления", card.name, { chooseDirect = false }) {
            hiddenProfiles.forEach { profile ->
                QuickAction(profile.name + " · " + profile.id.take(8)) { connectDirect(profile) }
            }
        }
        var chooseRestore by remember(card.id) { mutableStateOf(false) }
        fun restoreProfile(profile: ServerProfile) {
            val identity = card.identity ?: return
            chooseRestore = false
            scope.launch {
                try { model.restoreRouteProfile(profile.id, identity) }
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
        val connectDeviceButton: @Composable (String, Boolean, () -> Unit) -> Unit = { label, enabled, connect ->
            Button(onClick = connect, enabled = enabled, modifier = Modifier.fillMaxWidth()) { Text(label) }
        }
        if (row == null) {
            if (expanded) {
                BackHandler { onSelect(null) }
                Header("Управление VPS", onBack = { onSelect(null) })
                VariantIdentity(card.name, card.address, details = listOf("Канал" to access.channel, "Роль" to access.role))
                if (access.reason.isNotEmpty()) Text(access.reason)
                if (canRestore) connectDeviceButton("Подключить это устройство", canEditProfiles, ::restoreConnection)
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
        val clean = connection?.connected == true && connection.status.contains("Есть права на установку")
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
        val canIssue = identity != null && hiddenProfiles.isEmpty() && matches.isEmpty() &&
            (connection?.let { it.connected && it.ready && it.identity == identity } == true || pending != null)
        val offer = canRestore || canIssue
        val canConnect = !working && (!canRestore || canEditProfiles)
        val action = if (canRestore || pending == null) "Подключить это устройство" else "Продолжить добавление"
        fun connectDevice() {
            menu = false
            if (!offer || !canConnect) return
            if (canRestore) {
                restoreConnection()
                return
            }
            val confirmedIdentity = identity ?: return
            working = true
            scope.launch {
                try { preview = row to model.deviceInvitation(confirmedIdentity, connection) }
                catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { message = ex.message ?: "Не удалось получить приглашение" }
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
                    model.saveInstalledAdmin(target.name, checkNotNull(confirmed.installedIdentity), refreshed, confirmed.id)
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (failure: Exception) {
                    outcomes[target.id] = if (confirmed.installedIdentity == null || confirmed.installedIdentity != refreshed.identity)
                        failure.message ?: "Не удалось подтвердить ключ завершённой установки."
                    else "MIGA установлена. Проверьте исход выдачи приглашения администратора."
                    return
                }
            } else showServiceStatus(if (cleared) target.copy(identity = null, verified = false) else target, refreshed)
            check(lifecycleJournal.reconcile(confirmed, receipt))
            outcomes[target.id] = when (receipt) {
                VpsLifecycleReceipt.SUCCEEDED -> when (attempt.action) {
                    "install" -> "MIGA установлена. Профиль администратора сохранён"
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
        if (expanded) {
            BackHandler { goBack() }
            Header(when {
                sshDetails -> "Реквизиты SSH"
                serviceDetails -> "Действия службы"
                else -> "Управление VPS"
            }, onBack = ::goBack)
            val sshState = when {
                connection?.connected == true -> "Подключён"
                hasCredential -> "Пароль сохранён"
                else -> "Нет активной сессии"
            }
            val overview = when {
                sshDetails -> listOf("SSH" to sshState)
                serviceDetails -> listOf("Служба MIGA" to serviceState)
                else -> listOf("Служба MIGA" to serviceState, "Канал управления" to access.channel, "Роль" to access.role)
            }
            VariantIdentity(card.name, if (sshDetails) row.host + ":" + row.port else card.address, details = overview)
            if (sshDetails) {
                VariantPanel {
                    VariantRow("Пользователь SSH", row.user.ifBlank { "По умолчанию" })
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
                    VariantRow("Проверить состояние службы", enabled = opening == null && verifying == null &&
                        !migaConnected && !directConnecting && (!sshHasConnection || connection?.connected == true)) { checkService(row) }
                    if (pendingLifecycle != null) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        val origin = card.ssh.firstOrNull(pendingLifecycle::canRecover)
                        VariantRow("Проверить исход действия", "Повтор заблокирован до подтверждения",
                            enabled = origin != null && opening == null && verifying == null) { recoverLifecycle(pendingLifecycle) }
                        if (origin != null && origin.id != row.id) {
                            outcomes[origin.id]?.let { Text(it, Modifier.padding(12.dp)) }
                        }
                    }
                    if (clean && kitAvailable && pendingLifecycle == null) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow("Установить MIGA", enabled = opening == null) { install = true }
                    }
                    val canControl = lifecycleIdentity != null && pendingLifecycle == null && opening == null && verifying == null
                    listOf(
                        "Запустить службу" to "start",
                        "Остановить службу" to "stop",
                        "Перезапустить службу" to "restart",
                        "Обновить службу" to "update",
                        "Переустановить службу" to "reinstall",
                    ).forEach { (label, action) ->
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        val applicable = when (action) {
                            "start" -> active == false
                            "stop", "restart" -> active == true
                            else -> kitAvailable
                        }
                        VariantRow(label, if (lifecycleIdentity == null) "Требуется проверенный SSH" else null,
                            enabled = canControl && applicable) { serviceAction = action }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Удалить службу с сервера", if (lifecycleIdentity == null) "Требуется проверенный SSH" else null,
                        enabled = canControl, onClick = ::prepareRemoval)
                }
            } else {
                rowOutcome?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (access.reason.isNotEmpty()) Text(access.reason, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (card.ssh.size > 1) {
                    VariantPanel {
                        card.ssh.forEach { endpoint ->
                            VariantRow(endpoint.name, "${endpoint.user}@${endpoint.host}:${endpoint.port}",
                                enabled = endpoint != row && opening == null && verifying == null) { endpointId = endpoint.id }
                        }
                    }
                }
                if (offer) connectDeviceButton(action, canConnect, ::connectDevice)
                shareInvitationAction()
                if (clean && kitAvailable && pendingLifecycle == null) {
                    VariantPanel { VariantRow("Установить MIGA", enabled = opening == null) { install = true } }
                }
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
                    if (offer) QuickAction(action, canConnect) { connectDevice() }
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
            var publicHost by rememberSaveable(row.id) { mutableStateOf(row.host) }
            AlertDialog(onDismissRequest = { if (opening == null) install = false },
                title = { Text("Установить MIGA · " + row.name) },
                text = { OutlinedTextField(publicHost, { publicHost = it }, enabled = opening == null,
                    label = { Text("Публичный IPv4 VPS") }) },
                confirmButton = { TextButton(enabled = pendingLifecycle == null && opening == null && publicHost.isNotBlank(), onClick = {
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
                }) { Text("Установить") } },
                dismissButton = { TextButton(enabled = opening == null, onClick = { install = false }) { Text("Отмена") } })
        }
        serviceAction?.let { action ->
            val title = when (action) {
                "start" -> "Запустить службу"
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
                    } else if (action != "start") Text("Действующие VPN-сеансы будут прерваны.")
                },
                confirmButton = { TextButton(enabled = pendingLifecycle == null && opening == null && lifecycleIdentity != null, onClick = {
                    val session = connection ?: return@TextButton
                    val expected = lifecycleIdentity ?: return@TextButton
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
                }) { Text("Подтвердить") } },
                dismissButton = { TextButton({ serviceAction = null }, enabled = opening == null) { Text("Отмена") } })
        }
        HorizontalDivider()
    } } }
    if (message.isNotEmpty()) Text(message)
    preview?.let { (row, qr) ->
        QuickDialog("Сохранить VPN-профиль?", row.name + " · " + row.host + ":" + row.port + " · " + row.user,
            { if (!working) preview = null }) {
            Text("Доступ для этого устройства готов. Сохраните подключение в список VPN-профилей.")
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                OutlinedButton(enabled = !working, onClick = { preview = null }) { Text("Отмена") }
                Spacer(Modifier.width(8.dp))
                Button(enabled = !working, onClick = {
                    if (!working) {
                        working = true
                        scope.launch {
                            try { model.importDevice(row.name, qr); preview = null }
                            catch (ex: CancellationException) { throw ex }
                            catch (ex: Exception) { message = ex.message ?: "Не удалось сохранить профиль" }
                            finally { working = false; revision++ }
                        }
                    }
                }) { Text("Сохранить профиль") }
            }
        }
    }
    verifying?.let { row ->
        var firstFingerprint by remember(row.id) { mutableStateOf<String?>(null) }
        var password by remember(row.id) { mutableStateOf("") }
        var rememberPassword by remember(row.id) { mutableStateOf(replacePassword) }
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
        AlertDialog(onDismissRequest = { if (!busy) verifying = null },
            title = { Text("Подключиться по SSH · ${row.name}") },
            text = { Column {
                val fingerprint = firstFingerprint
                if (fingerprint != null) {
                    Text("Первое подключение к ${row.uri().rawAuthority}. Доверяете этому SSH-хосту?")
                    Text(fingerprint)
                } else {
                    Text("Вход по SSH для ${row.uri().rawAuthority}")
                }
                if (fingerprint == null && useStored) Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("••••••••", Modifier.weight(1f))
                    TextButton(enabled = !busy, onClick = {
                        password = ""; changingPassword = true; rememberPassword = true
                    }) { Text("Изменить") }
                } else if (fingerprint == null) {
                    OutlinedTextField(password, { password = it }, label = { Text("Пароль SSH") },
                        singleLine = true, enabled = !busy, visualTransformation = PasswordVisualTransformation())
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = rememberPassword, onCheckedChange = { rememberPassword = it }, enabled = !busy)
                        Text("Сохранить пароль на этом устройстве")
                    }
                }
                if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = !busy && hasPassword != null && (useStored || password.isNotBlank()), onClick = {
                busy = true
                val connectionPin = firstFingerprint ?: row.pin
                error = ""
                scope.launch {
                    val attempt = Any()
                    var sshLease: Long? = null
                    try {
                        val credential = if (useStored) kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                            passwords.read(row.credentialRef, row.credentialContext(row.pin))
                        } else password
                        sshLease = SshSessionService.begin(context)
                        val session = VpsAccess.connect(row.host, row.port, row.user, connectionPin, credential) {
                            authenticating[row.id] = attempt
                            outcomes[row.id] = "SSH подключён · Проверяем права MIGA…"
                        }
                        try {
                            if (!useStored && !session.status.contains("Не удалось")) {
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
                        showServiceStatus(row, session, connectionPin)
                        verifying = null
                    } catch (e: VpsAccess.UnknownHostKey) {
                        firstFingerprint = e.fingerprint
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) {
                        password = ""
                        firstFingerprint = null
                        val hostKeyChanged = e is VpsAccess.HostKeyChanged
                        if (changingPassword && !hostKeyChanged) {
                            error = e.message ?: "Не удалось заменить пароль SSH"
                            return@launch
                        }
                        SshSessionService.disconnect(row.id)
                        if (hostKeyChanged) save(rows.map { if (it.id == row.id) row.copy(verified = false) else it })
                        outcomes[row.id] = "Не удалось подключиться по SSH · " +
                            (e.message ?: "Ошибка соединения")
                        verifying = null
                    } finally {
                        if (sshLease != null) SshSessionService.finish()
                        if (authenticating[row.id] === attempt) authenticating.remove(row.id)
                        busy = false
                    }
                }
            }) { Text(if (firstFingerprint == null) "Подключиться" else "Доверять и подключиться") } },
            dismissButton = { TextButton({ verifying = null }, enabled = !busy) { Text("Отмена") } })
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
                        model.disconnectHiddenAdministration(card.id)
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
        var error by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { edit = null }, title = { Text(if (row == null) "Добавить VPS" else "Изменить VPS") },
            text = { Column {
                OutlinedTextField(name, { name = it }, label = { Text("Название") }, singleLine = true)
                OutlinedTextField(host, { host = it }, label = { Text("Имя хоста или IP") }, singleLine = true)
                OutlinedTextField(port, { port = it }, label = { Text("Порт SSH") }, singleLine = true)
                OutlinedTextField(user, { user = it }, label = { Text("Пользователь SSH") }, singleLine = true)
                if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
            } }, confirmButton = { TextButton({
                val n = port.toIntOrNull()
                if (name.isBlank() || name.length > 80 || host.isBlank() || n == null || n !in 1..65535 ||
                    !user.matches(Regex("[a-zA-Z0-9._-]{0,64}"))) { error = "Проверьте название, адрес, порт и имя пользователя"; return@TextButton }
                val value = Vps(row?.id ?: UUID.randomUUID().toString(), name.trim(), host.trim(), n, user)
                if (runCatching { value.uri().host }.getOrNull() == null) { error = "Проверьте адрес VPS"; return@TextButton }
                if (rows.any { it.id != value.id && it.uri() == value.uri() }) { error = "Такое подключение уже есть"; return@TextButton }
                if (row != null && row.uri() != value.uri() && model.lifecycleJournal.atEndpoint(row.id) != null) {
                    error = "Сначала проверьте исход действия со службой"
                    return@TextButton
                }
                if (row != null && row.uri() != value.uri()) { passwords.delete(row.credentialRef); SshSessionService.disconnect(row.id); outcomes.remove(row.id) }
                val updated = if (row != null && row.uri() == value.uri()) value.copy(identity = row.identity, pin = row.pin, verified = row.verified) else value
                save(if (row == null) rows + updated else rows.map { if (it.id == updated.id) updated else it })
                edit = null
                outcomes[updated.id] = "Реквизиты SSH сохранены"
            if (row == null) onSelect(updated.id)
            }) { Text("Сохранить") } }, dismissButton = { TextButton({ edit = null }) { Text("Отмена") } })
    } }
}
