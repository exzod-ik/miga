package org.miga.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal data class AdminProfile(val endpoint: AdminEndpoint, val grant: String)

internal class AdminProfiles(context: Context) {
    private val prefs = context.getSharedPreferences("miga_admin_profiles", 0)

    fun list(): List<AdminProfile> = prefs.all.values.mapNotNull {
        runCatching {
            val json = JSONObject(it as String)
            AdminProfile(AdminEndpoint.parse(json), json.getString("grant"))
        }.getOrNull()
    }.sortedBy { it.endpoint.host }

    fun observe() = prefs.observeValues(::list)

    fun save(endpoint: AdminEndpoint, grant: String) {
        require(grant.matches(Regex("[0-9a-f]{32}")))
        check(prefs.edit().putString(endpoint.installation, endpoint.json().put("grant", grant).toString()).commit())
    }
}

@Composable
internal fun AdminVpsList(onAdd: () -> Unit,
    onOpen: (AdminProfile) -> Unit, onResume: (PendingAdminRequest) -> Unit) {
    val context = LocalContext.current.applicationContext
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val profileStore = remember(context) { AdminProfiles(context) }
    val requestStore = remember(context) { PendingAdminRequests(context) }
    val profiles by remember(profileStore) { profileStore.observe() }.collectAsStateWithLifecycle(initialValue = emptyList())
    val pending by remember(requestStore) { requestStore.observe() }.collectAsStateWithLifecycle(initialValue = emptyList())
    val sshKeys = remember(context) { VpsAccess.confirmed(context).map { it.publicKey }.toSet() }
    Text("Админка MIGA", style = MaterialTheme.typography.titleLarge)
    VariantPrimaryButton("Добавить админку", onAdd)
    Text("По приглашению MIGA.", style = MaterialTheme.typography.bodyMedium)
    pending.forEach { request ->
        LaunchedEffect(lifecycle, request) {
            val client = AdminClient(context, request.endpoint)
            lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                while (true) {
                    try {
                        val answer = client.checkEnrollment(request)
                        if (answer !is AdminEnrollmentStatus.Waiting) {
                            withContext(Dispatchers.IO) { requestStore.finish(answer, profileStore) }
                            break
                        }
                    } catch (error: CancellationException) { throw error }
                    catch (_: Exception) { /* A network failure leaves the request available to reopen. */ }
                    delay(5000)
                }
            }
        }
        VariantPanel { VariantRow(request.endpoint.host, "Ожидает подтверждения", onClick = { onResume(request) }) }
    }
    profiles.filterNot { it.endpoint.installation in sshKeys }.forEach { profile ->
        VariantPanel { VariantRow(profile.endpoint.host, "Доступ к управлению", onClick = { onOpen(profile) }) }
    }
}

@Composable
internal fun AdminPortsImport(model: MigaViewModel) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var portsImport by remember { mutableStateOf<Pair<PortUpdate, List<ServerProfile>>?>(null) }
    val choose = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            try {
                val bytes = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { stream ->
                        val bytes = ByteArray(4097)
                        var size = 0
                        while (size < bytes.size) {
                            val n = stream.read(bytes, size, bytes.size - size)
                            if (n < 0) break
                            size += n
                        }
                        require(size in 1..4096)
                        bytes.copyOf(size)
                    }
                }
                val content = checkNotNull(bytes).decodeToString(throwOnInvalidSequence = true).trim()
                val update = withContext(Dispatchers.IO) { PortUpdate.parse(content) }
                val targets = model.portTargets(update)
                require(targets.isNotEmpty()) { "Нет профиля с прежним диапазоном и ключом VPS" }
                portsImport = update to targets
            } catch (error: CancellationException) { throw error }
            catch (_: Exception) { message = "Файл портов не подходит ни одному VPN-профилю" }
        }
    }
    TextButton(enabled = !busy, onClick = { choose.launch(arrayOf("*/*")) }) { Text("Загрузить обновление портов .miga-ports") }
    if (message.isNotEmpty()) Text(message)
    portsImport?.let { (update, targets) ->
        AlertDialog(onDismissRequest = { portsImport = null }, title = { Text("Подписанное обновление портов") },
            text = { Text(update.host + " · UDP " + update.oldFirst + "–" + update.oldLast + " → " + update.first + "–" + update.last) },
            confirmButton = { Column {
                targets.forEach { target ->
                    TextButton(enabled = !busy, onClick = {
                        busy = true
                        scope.launch {
                            try {
                                model.applyPorts(target.id, update)
                                message = "Порты VPN-профиля обновлены"
                                portsImport = null
                            } catch (error: CancellationException) { throw error }
                            catch (_: Exception) { message = "Остановите VPN и проверьте, что профиль ещё использует прежние порты" }
                            finally { busy = false }
                        }
                    }) { Text("Применить к «" + target.name + "»") }
                }
            } }, dismissButton = { TextButton(onClick = { portsImport = null }) { Text("Отмена") } })
    }
}

internal enum class AdminSection(val title: String, val symbol: String) {
    ACCESS("VPN-доступы", "▤"),
    PORTS("Порты MIGA", "↔"),
    ADMINS("Администраторы", "◎"),
    SERVICE("Действия службы", "↻"),
}

private class VpnIssuanceView(val receipt: ClientIssuanceReceipt, val lookup: IssuedClientLookup? = null,
                              val historyMessage: String? = null)

@Composable
internal fun AdminProfileScreen(profile: AdminProfile, model: MigaViewModel, initial: AdminSection?,
                                name: String?, sshAddress: String? = null, onService: (Boolean?) -> Unit = {},
                                onNavigate: () -> Unit = {}, onClose: () -> Unit) {
    key(profile) { AdminProfileContents(profile, model, initial, name, sshAddress, onService, onNavigate, onClose) }
}

@Composable
private fun AdminProfileContents(profile: AdminProfile, model: MigaViewModel, initial: AdminSection?,
                                 name: String?, sshAddress: String?, onService: (Boolean?) -> Unit,
                                 onNavigate: () -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val scope = rememberCoroutineScope()
    val client = remember(profile) { AdminClient(context, profile.endpoint) }
    val checkCache = remember { AdminCheckCache(context, profile) }
    var pastChecks by remember { mutableStateOf(checkCache.read()) }
    val issuanceJournal = remember { AdminClientIssuanceJournal(context, profile) }
    var issuance by remember { mutableStateOf<ClientIssuance?>(null) }
    var issuanceReady by remember { mutableStateOf(false) }
    var issuanceUnavailable by remember { mutableStateOf(false) }
    LaunchedEffect(issuanceJournal) {
        try {
            issuance = withContext(Dispatchers.IO) { issuanceJournal.read() }
            issuanceReady = true
        } catch (error: CancellationException) { throw error }
        catch (_: Exception) { issuanceUnavailable = true }
    }
    val invitationFile = remember { ProtectedFiles(context, "miga-admin-issued", "miga_admin_issued_v1") }
    val invitationRef = remember(profile) { java.util.UUID.nameUUIDFromBytes(profile.grant.encodeToByteArray()).toString() }
    val invitationBinding = profile.endpoint.installation + "/" + profile.grant
    var issued by remember(profile) {
        mutableStateOf(runCatching {
            AdminInvitation.parse(invitationFile.read(invitationRef, invitationBinding))
        }.getOrNull())
    }
    var section by rememberSaveable(profile.endpoint.installation) { mutableStateOf(initial) }
    var serviceActive by remember { mutableStateOf<Boolean?>(null) }
    var serviceStateUnknown by remember { mutableStateOf(false) }
    var servicePresent by remember { mutableStateOf<Boolean?>(null) }
    var serverVersion by remember { mutableStateOf<String?>(null) }
    var serverVersionAt by remember { mutableStateOf<Long?>(null) }
    var accessRevoked by remember { mutableStateOf(false) }
    val localOps = remember { context.getSharedPreferences("miga_admin_local_operations", 0) }
    val issueKey = profile.grant + "/issue"
    val removalKey = profile.grant + "/remove"
    val removalAtKey = removalKey + "/at"
    fun nextIssueId(): String = localOps.getString(issueKey, null) ?: adminOperationId().also {
        check(localOps.edit().putString(issueKey, it).commit())
    }
    var requests by remember { mutableStateOf<List<JSONObject>>(emptyList()) }
    var requestsInvitationId by remember { mutableStateOf<String?>(null) }
    var activeInvitations by remember(profile) { mutableStateOf<List<JSONObject>?>(null) }
    var selectedInvitation by rememberSaveable(profile.grant) { mutableStateOf<String?>(null) }
    var exportingInvitation by remember { mutableStateOf<AdminInvitation?>(null) }
    var administrators by remember { mutableStateOf<List<JSONObject>>(emptyList()) }
    var confirm by remember { mutableStateOf<Pair<String, () -> Unit>?>(null) }
    var busy by remember { mutableStateOf(false) }
    var qr by remember { mutableStateOf<Bitmap?>(null) }
    var message by remember { mutableStateOf("") }
    var vpnClients by remember { mutableStateOf<List<JSONObject>?>(null) }
    var nextClient by remember { mutableStateOf<String?>(null) }
    var maxSessions by remember { mutableStateOf<Int?>(null) }
    var limitRequested by remember { mutableStateOf(false) }
    var vpnDraft by remember { mutableStateOf<JSONObject?>(null) }
    var vpnSecret by remember { mutableStateOf<String?>(null) }
    var issuedClient by remember { mutableStateOf<JSONObject?>(null) }
    var totalDraft by remember { mutableStateOf<String?>(null) }
    var portState by remember { mutableStateOf<PortSnapshot?>(null) }
    var portUpdate by remember { mutableStateOf<JSONObject?>(null) }
    var editingPorts by remember { mutableStateOf(false) }
    val saveVpn = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) vpnSecret?.let { secret ->
            scope.launch { withContext(Dispatchers.IO) { context.contentResolver.openOutputStream(uri)?.use { it.write(secret.encodeToByteArray()) } } }
        }
    }
    val savePorts = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) portUpdate?.let { update ->
            scope.launch { withContext(Dispatchers.IO) { context.contentResolver.openOutputStream(uri)?.use { it.write(update.toString().encodeToByteArray()) } } }
        }
    }
    var removeToken by remember { mutableStateOf<String?>(null) }
    var removalId by remember { mutableStateOf(localOps.getString(removalKey, null)) }
    var removalAt by remember { mutableStateOf(localOps.getLong(removalAtKey, 0L)) }
    fun clearRemovalReceipt() {
        removalId = null
        removalAt = 0L
        check(localOps.edit().remove(removalKey).remove(removalAtKey).commit())
    }
    LaunchedEffect(removalId, removalAt) {
        if (removalId != null && adminRemovalReceiptExpired(removalAt, adminNowSeconds())) {
            message = adminRemovalExpiredMessage()
            clearRemovalReceipt()
        }
    }
    suspend fun saveCheck(kind: AdminCheckKind, summary: String?) {
        try {
            val checkedAt = System.currentTimeMillis()
            val record = withContext(Dispatchers.IO) { checkCache.rememberSuccess(kind, summary, checkedAt) } ?: return
            pastChecks = pastChecks + (kind to record)
        } catch (error: CancellationException) { throw error }
        catch (_: Exception) { message = "Не удалось сохранить время проверки" }
    }
    suspend fun clearChecks(kinds: Set<AdminCheckKind> = AdminCheckKind.entries.toSet()) {
        pastChecks = pastChecks - kinds
        try { withContext(Dispatchers.IO) { checkCache.clear(kinds) } }
        catch (error: CancellationException) { throw error }
        catch (_: Exception) { message = "Не удалось очистить историю проверок" }
    }
    suspend fun markAccessRevoked() {
        accessRevoked = true
        serviceActive = null
        servicePresent = null
        onService(null)
        portState = null
        portUpdate = null
        vpnClients = null
        vpnSecret = null
        issuedClient = null
        qr = null
        clearChecks()
        message = "Доступ отозван"
    }
    fun runAdmin(request: suspend () -> Any, onFailure: suspend (AdminCommandFailure) -> Boolean = { false },
                 apply: suspend (Any) -> Unit = {}) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val result = request()
                accessRevoked = false
                message = "Управление доступно"
                apply(result)
            } catch (error: CancellationException) { throw error }
            catch (error: AdminCommandFailure) {
                when {
                    error.reason == "access_denied" -> markAccessRevoked()
                    onFailure(error) -> Unit
                    else -> message = "VPS отклонил команду"
                }
            }
            catch (_: Exception) { message = "Результат неизвестен" }
            finally { busy = false }
        }
    }
    fun run(operation: String, values: JSONObject = JSONObject(), id: String = adminOperationId(),
            onFailure: suspend (AdminCommandFailure) -> Boolean = { false }, apply: suspend (Any) -> Unit = {}) =
        runAdmin({ client.call(operation, values.put("actor", profile.grant), id) }, onFailure, apply)
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = exportingInvitation?.encode()?.encodeToByteArray()
        exportingInvitation = null
        if (uri != null && bytes != null) scope.launch {
            try { withContext(Dispatchers.IO) { checkNotNull(context.contentResolver.openOutputStream(uri)).use { it.write(bytes) } } }
            catch (error: CancellationException) { throw error }
            catch (_: Exception) { message = "Не удалось сохранить приглашение" }
        }
    }
    val receipt: suspend (Any) -> Unit = { value ->
        val answer = value as JSONObject
        val reply = answer.optJSONObject("reply")
        if (answer.optString("state") == "succeeded") when (reply?.optString("status")) {
            "installed" -> {
                servicePresent = true
                serviceStateUnknown = false
                serviceActive = reply.optBoolean("active")
                onService(serviceActive)
                adminServerVersion(reply)?.let { version ->
                    serverVersion = version
                    serverVersionAt = adminNowSeconds()
                }
            }
            "clean", "removed" -> {
                servicePresent = false
                serviceStateUnknown = false
                serviceActive = null
                serverVersion = null
                serverVersionAt = null
                onService(null)
            }
        }
        if (answer.optString("state") == "succeeded" && reply?.optString("status") == "removed") {
            clearRemovalReceipt()
            clearChecks()
            portState = null
            portUpdate = null
            vpnClients = null
            vpnSecret = null
            issuedClient = null
            qr = null
            try {
                withContext(Dispatchers.IO) { issuanceJournal.clear() }
                issuance = null
            } catch (error: CancellationException) { throw error }
            catch (_: Exception) { issuanceUnavailable = true }
        }
        message = when (answer.getString("state")) {
            "succeeded" -> when {
                reply?.optString("status") == "removed" -> "MIGA удалена с VPS"
                reply?.has("active") == true -> if (reply.optBoolean("active")) "MIGA работает" else "MIGA остановлена"
                else -> "Команда выполнена"
            }
            "accepted" -> "Команда принята"
            "failed" -> if (reply?.optString("status") == "partial") "Удаление завершилось частично" else "VPS отклонил команду"
            "rolled_back" -> "Команда не выполнена: изменения отменены"
            else -> "Результат неизвестен"
        }
    }
    suspend fun lookupIssuedClient(id: String, device: String): IssuedClientLookup =
        findIssuedClient(id) { cursor ->
            val body = JSONObject().put("actor", profile.grant).put("after", cursor ?: JSONObject.NULL)
            val answer = client.call("client_list", body.toString().encodeToByteArray(), adminOperationId(), device) as JSONObject
            checkNotNull(adminClientPage(answer))
        }
    fun historicalIssuance(issued: ClientIssuance, lookup: IssuedClientLookup): String? = when {
        lookup.client == null -> "История выдачи: VPN-доступ больше не числится среди действующих"
        !issued.matchesClient(lookup.client) -> "История выдачи: параметры VPN-доступа уже изменились"
        else -> null
    }
    fun submitVpnIssuance(name: String? = null, limit: Int? = null) {
        val previous = issuance
        var operation = previous
        vpnSecret = null
        issuedClient = null
        qr = null
        runAdmin(request = request@{
            if (name != null) {
                val device = client.devicePublicKey()
                operation = withContext(Dispatchers.IO) {
                    issuanceJournal.begin(previous?.id, device, name, checkNotNull(limit))
                }
                issuance = operation
            }
            val request = checkNotNull(operation)
            check(request.state.canContinue || request.state == ClientIssuanceState.SUCCEEDED)
            var lookup = request.clientId?.let { lookupIssuedClient(it, request.device) }
            var history = lookup?.let { historicalIssuance(request, it) }
            if (history != null) {
                return@request VpnIssuanceView(ClientIssuanceReceipt(ClientIssuanceState.SUCCEEDED), lookup, history)
            }
            val answer = client.call("client_add", request.body, request.id, request.device) as JSONObject
            val result = ClientIssuanceReceipt.parse(answer)
            val recorded = withContext(Dispatchers.IO) { issuanceJournal.record(request, result) }
            issuance = recorded
            if (lookup == null && result.clientId != null) {
                try { lookup = lookupIssuedClient(result.clientId, request.device) }
                catch (error: CancellationException) { throw error }
                catch (error: AdminCommandFailure) { if (error.reason == "access_denied") throw error }
                catch (_: Exception) { /* A saved successful receipt can be opened later. */ }
                if (lookup == null) {
                    val visible = if (name != null) result else ClientIssuanceReceipt(ClientIssuanceState.SUCCEEDED)
                    return@request VpnIssuanceView(visible, historyMessage = "Выдача подтверждена. Список доступов не удалось проверить")
                }
                history = historicalIssuance(recorded, lookup)
                if (history != null) {
                    return@request VpnIssuanceView(ClientIssuanceReceipt(ClientIssuanceState.SUCCEEDED), lookup, history)
                }
            }
            VpnIssuanceView(result, lookup)
        }, onFailure = { error ->
            if (error.reason in setOf("operation_conflict", "invalid_client_limit", "invalid_client_name")) {
                operation?.takeIf { it.state.canContinue }?.let { request ->
                    try {
                        issuance = withContext(Dispatchers.IO) {
                            issuanceJournal.record(request, ClientIssuanceReceipt(ClientIssuanceState.FAILED))
                        }
                    } catch (error: CancellationException) { throw error }
                    catch (_: Exception) { issuanceUnavailable = true }
                }
                message = if (error.reason == "operation_conflict") "VPS отклонил повтор выдачи: другой запрос с тем же идентификатором"
                    else "VPS отклонил параметры выдачи"
                true
            } else false
        }) { value ->
            val view = value as VpnIssuanceView
            val result = view.receipt
            view.lookup?.let { lookup ->
                vpnClients = lookup.firstPage.clients
                nextClient = lookup.firstPage.next
                issuedClient = lookup.client
                saveCheck(AdminCheckKind.ACCESS, adminClientCheck(lookup.firstPage.clients.size, lookup.firstPage.next != null))
            }
            vpnSecret = result.invitation
            message = view.historyMessage ?: when (result.state) {
                ClientIssuanceState.SUCCEEDED -> if (result.invitation == null) "VPN-доступ больше не числится среди действующих"
                    else "VPN-приглашение готово"
                ClientIssuanceState.ACCEPTED -> "VPS принял выдачу. Проверьте результат позже"
                ClientIssuanceState.FAILED -> "VPS отклонил выдачу"
                ClientIssuanceState.UNKNOWN -> "VPS не подтвердил результат. Обновите список доступов"
                ClientIssuanceState.PENDING -> "Результат выдачи пока неизвестен"
            }
        }
    }
    fun list(label: String, operation: String, apply: (List<JSONObject>) -> Unit): Pair<String, () -> Unit> = label to {
        run(operation) { value ->
            val array = value as JSONArray
            apply(List(array.length()) { array.getJSONObject(it) })
        }
    }
    LaunchedEffect(lifecycle, section, issued?.id, selectedInvitation, busy) {
        if (section != AdminSection.ADMINS || busy) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                try {
                    try {
                        val active = client.call("invite_active", JSONObject().put("actor", profile.grant)) as JSONArray
                        activeInvitations = List(active.length()) { active.getJSONObject(it) }
                    } catch (error: AdminCommandFailure) {
                        if (error.reason != "unsupported_operation") throw error
                        activeInvitations = null
                    }
                    val available = activeInvitations
                    val id = if (available == null) issued?.id else
                        (available.firstOrNull { it.optString("id") == selectedInvitation } ?: available.firstOrNull())?.getString("id")
                    requests = if (id == null) emptyList() else {
                        val items = client.call("invite_pending", JSONObject().put("invitation", id)
                            .put("actor", profile.grant)) as JSONArray
                        List(items.length()) { items.getJSONObject(it) }
                    }
                    requestsInvitationId = id
                } catch (error: CancellationException) { throw error }
                catch (_: Exception) { /* Manual check displays the reason without clearing known requests. */ }
                delay(5000)
            }
        }
    }
    fun back() {
        if (busy) return
        if (section == null || section == initial) onClose() else { section = null; onNavigate() }
    }
    BackHandler { back() }
    Header(section?.title ?: "Управление VPS", onBack = ::back)
    val service = when (serviceActive) {
        true -> "Служба MIGA работает"
        false -> "Служба MIGA остановлена"
        null -> when {
            servicePresent == false -> "MIGA не установлена"
            serviceStateUnknown -> "Состояние службы MIGA неизвестно"
            else -> "Служба MIGA не проверена"
        }
    }
    val version = if (servicePresent == false) "не установлена" else adminVersionCaption(serverVersion, serverVersionAt)
    VariantIdentity(name ?: profile.endpoint.host, sshAddress ?: profile.endpoint.host,
        if (busy) "Выполняем действие…" else service,
        listOf("Порт управления" to profile.endpoint.port.toString(), "Версия MIGA" to version))
    if (message.isNotEmpty()) Text(message,
        color = if (accessRevoked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
    if (accessRevoked) {
        Text("Откройте новое приглашение для повторного доступа.")
        return
    }
    pastChecks[AdminCheckKind.SERVICE]?.let {
        Text(it.caption(AdminCheckKind.SERVICE), style = MaterialTheme.typography.bodySmall)
    }
    if (section == null) {
        VariantPanel {
            listOf(AdminSection.ACCESS, AdminSection.PORTS, AdminSection.ADMINS).forEachIndexed { index, item ->
                if (index != 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                VariantRow(item.title, symbol = item.symbol, enabled = !busy) { section = item; onNavigate() }
            }
        }
        VariantPanel { VariantRow(AdminSection.SERVICE.title, symbol = AdminSection.SERVICE.symbol) { section = AdminSection.SERVICE; onNavigate() } }
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (section == AdminSection.SERVICE) {
                VariantPanel {
                    VariantRow("Проверить состояние службы", enabled = !busy) {
                        run("server_inspect") { value ->
                            val answer = value as JSONObject
                            val summary = adminServiceCheck(answer)
                            receipt(value)
                            if (summary == null) {
                                servicePresent = null
                                serviceActive = null
                                serviceStateUnknown = true
                                onService(null)
                                if (answer.optString("state") == "succeeded") message = "VPS вернул неполное состояние службы"
                            }
                            saveCheck(AdminCheckKind.SERVICE, summary)
                        }
                    }
                    if (serviceActive == false) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow("Запустить MIGA", enabled = !busy) { run("server_start", apply = receipt) }
                    }
                    if (serviceActive == true) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow("Остановить…", enabled = !busy) {
                            confirm = "Остановить службу? Активные VPN-сеансы прервутся." to { run("server_stop", apply = receipt) }
                        }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow("Перезапустить…", enabled = !busy) {
                            confirm = "Перезапустить службу? VPN-сеансы временно прервутся." to { run("server_restart", apply = receipt) }
                        }
                    }
                    if (servicePresent == true) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow("Обновить или переустановить MIGA…", enabled = !busy) {
                            confirm = "Обновить установленную MIGA с сохранением настроек и клиентских доступов?" to {
                                run("server_update", apply = receipt)
                            }
                        }
                    }
                }
                if (servicePresent == true)                 TextButton(enabled = !busy, onClick = {
                    run("server_remove_preview") { value ->
                        val reply = (value as JSONObject).optJSONObject("reply")
                        removeToken = reply?.optString("token")?.takeIf { it.isNotEmpty() }
                        if (removeToken != null) {
                            val files = reply?.optJSONArray("files")
                            confirm = ("Удалить MIGA с VPS? Файлов в плане: " + (files?.length() ?: 0)) to {
                                val token = requireNotNull(removeToken)
                                val id = adminOperationId()
                                val started = adminNowSeconds()
                                check(localOps.edit().putString(removalKey, id).putLong(removalAtKey, started).commit())
                                removalId = id
                                removalAt = started
                                run("server_remove", JSONObject().put("token", token), id, apply = receipt)
                            }
                        } else receipt(value)
                    }
                }) { Text("Удалить MIGA с VPS") }
                removalId?.let { id ->
                    TextButton(enabled = !busy, onClick = {
                        if (adminRemovalReceiptExpired(removalAt, adminNowSeconds())) {
                            message = adminRemovalExpiredMessage()
                            clearRemovalReceipt()
                        } else run("server_remove_receipt", JSONObject().put("operation_id", id),
                            apply = receipt, onFailure = { error ->
                                if (error.reason == "operation_not_found") {
                                    message = adminRemovalMissingMessage()
                                    clearRemovalReceipt()
                                    true
                                } else false
                            })
                    }) { Text("Проверить результат удаления") }
                }
                }
                if (section == AdminSection.ACCESS) {
                 pastChecks[AdminCheckKind.ACCESS]?.let {
                     Text(it.caption(AdminCheckKind.ACCESS), style = MaterialTheme.typography.bodySmall)
                 }
                OutlinedButton(enabled = !busy, onClick = {
                    run("client_list", JSONObject().put("after", JSONObject.NULL)) { value ->
                        val page = adminClientPage(value as JSONObject)
                        if (page == null) {
                            vpnClients = null
                            nextClient = null
                            receipt(value)
                            if (value.optString("state") == "succeeded") message = "VPS вернул неполный список доступов"
                            return@run
                        }
                        vpnClients = page.clients
                        nextClient = page.next
                        saveCheck(AdminCheckKind.ACCESS, adminClientCheck(page.clients.size, page.next != null))
                        if (!limitRequested) {
                            limitRequested = true
                            scope.launch {
                                try {
                                    val settings = client.call("settings_get",
                                        JSONObject().put("actor", profile.grant)) as JSONObject
                                    maxSessions = settings.optJSONObject("reply")?.optInt("max_sessions")
                                        ?.takeIf { it in 1..512 }
                                } catch (error: CancellationException) { throw error }
                                catch (error: AdminCommandFailure) { if (error.reason == "access_denied") markAccessRevoked() }
                                catch (_: Exception) { /* The limit line stays "неизвестен". */ }
                            }
                        }
                    }
                }) { Text("Обновить список доступов") }
                 val found = issuedClient
                 if (found != null && vpnClients.orEmpty().none { it.getString("id") == found.getString("id") }) {
                     VariantPanel {
                         Text("Выданный VPN-доступ", style = MaterialTheme.typography.titleMedium)
                         Text(found.getString("name"))
                     }
                 }
                if (vpnClients != null) {
                    val loaded = vpnClients.orEmpty()
                    adminLoadedAccessesCaption(loaded.size, nextClient != null)?.let { Text(it) }
                    Text(adminSessionsCaption(loaded))
                    Text(adminSessionsLimitCaption(maxSessions))
                    TextButton(enabled = !busy && issuanceReady && !issuanceUnavailable,
                        onClick = { vpnDraft = JSONObject().put("name", "").put("limit", 1) }) {
                        Text("Новое приглашение VPN")
                    }
                    loaded.forEach { row ->
                        if (found?.getString("id") == row.getString("id")) Text("Выданный VPN-доступ")
                        VariantIdentity(row.getString("name"), "Подключений: " + row.optInt("sessions"),
                            "Лимит: " + row.optInt("limit").let { if (it == 0) "без лимита" else it.toString() })
                        TextButton(onClick = { vpnDraft = row }) { Text("Изменить имя и лимит") }
                        for ((caption, op) in listOf("Отключить сессии" to "client_disconnect", "Отозвать VPN-доступ" to "client_revoke")) {
                            TextButton(enabled = !busy, onClick = {
                                confirm = (caption + " · " + row.getString("name")) to {
                                    val clientId = row.getString("id")
                                    run(op, JSONObject().put("client", clientId)) { value ->
                                        receipt(value)
                                        if (op == "client_revoke" && (value as JSONObject).optString("state") == "succeeded") {
                                            vpnClients = vpnClients?.filterNot { it.optString("id") == clientId }
                                            clearChecks(setOf(AdminCheckKind.ACCESS))
                                            if (issuance?.clientId == clientId) { vpnSecret = null; issuedClient = null; qr = null }
                                        }
                                    }
                                }
                            }) { Text(caption) }
                        }
                    }
                    nextClient?.let { cursor ->
                        TextButton(enabled = !busy, onClick = {
                            run("client_list", JSONObject().put("after", cursor)) { value ->
                                 val page = adminClientPage(value as JSONObject)
                                 if (page == null || page.next == cursor) {
                                     receipt(value)
                                     if (value.optString("state") == "succeeded") message = "VPS вернул неполную страницу доступов"
                                     return@run
                                 }
                                 val loaded = (vpnClients.orEmpty() + page.clients).distinctBy { it.getString("id") }
                                 vpnClients = loaded
                                 nextClient = page.next
                                 saveCheck(AdminCheckKind.ACCESS, adminClientCheck(loaded.size, page.next != null))
                            }
                        }) { Text("Показать ещё") }
                    }
                    TextButton(enabled = !busy, onClick = {
                        run("settings_get") { value ->
                            val reply = (value as JSONObject).optJSONObject("reply")
                            val limit = reply?.optInt("max_sessions")?.takeIf { it in 1..512 }
                            maxSessions = limit
                            totalDraft = limit?.toString()
                        }
                    }) { Text("Общий лимит подключений") }
                }
                 if (issuanceUnavailable) Text("Журнал выдачи недоступен")
                 issuance?.let { issue ->
                     when (issue.state) {
                         ClientIssuanceState.PENDING, ClientIssuanceState.ACCEPTED ->
                             TextButton(enabled = !busy && !issuanceUnavailable, onClick = { submitVpnIssuance() }) {
                                 Text(if (issue.state == ClientIssuanceState.ACCEPTED) "Проверить результат выдачи" else "Продолжить выдачу")
                             }
                         ClientIssuanceState.SUCCEEDED -> if (vpnSecret == null) {
                             TextButton(enabled = !busy && !issuanceUnavailable, onClick = { submitVpnIssuance() }) {
                                 Text("Открыть результат выдачи")
                             }
                         }
                         ClientIssuanceState.UNKNOWN -> Text("Результат предыдущей выдачи неизвестен. Обновите список доступов.")
                         ClientIssuanceState.FAILED -> Text("VPS отклонил предыдущую выдачу")
                     }
                 }
                vpnSecret?.let { entry ->
                    Text("VPN-приглашение готово")
                    TextButton(onClick = { saveVpn.launch("miga-vpn.miga") }) { Text("Сохранить VPN-файл") }
                    TextButton(onClick = {
                        context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("MIGA", entry))
                    }) { Text("Копировать VPN-приглашение") }
                    TextButton(onClick = { qr = invitationQrBitmap(entry) }) { Text("Показать QR VPN") }
                    TextButton(enabled = !busy, onClick = {
                        model.importInvitation(null, profile.endpoint.host, entry,
                            onSuccess = { message = "VPN-профиль добавлен" }, onFailure = { message = it })
                    }) { Text("Добавить себе") }
                }
                }
                if (section == AdminSection.PORTS) {
                 pastChecks[AdminCheckKind.PORTS]?.let {
                     Text(it.caption(AdminCheckKind.PORTS), style = MaterialTheme.typography.bodySmall)
                 }
                OutlinedButton(enabled = !busy, onClick = {
                    run("ports_read") { value ->
                        receipt(value)
                        val answer = value as JSONObject
                        val read = answer.optJSONObject("reply")
                        val snapshot = portSnapshot(read)
                        portState = snapshot
                        portUpdate = (snapshot as? PortSnapshot.Loaded)?.update
                        if (snapshot !is PortSnapshot.Loaded) editingPorts = false
                        if (read != null && read.has("active")) {
                            val readActive = portActive(read)
                            serviceStateUnknown = readActive == null
                            serviceActive = readActive
                            onService(readActive)
                        }
                        saveCheck(AdminCheckKind.PORTS, adminPortCheck(answer, snapshot))
                    }
                }) { Text("Прочитать порты MIGA") }
                when (val ports = portState) {
                    is PortSnapshot.Loaded -> {
                        val portsActive = serviceActive ?: ports.active
                        Text("Текущий UDP: " + ports.start + "–" + ports.end)
                        Text(if (portsActive) "Служба работает" else "Служба остановлена")
                        TextButton(enabled = !busy && ports.canchange, onClick = { editingPorts = true }) {
                            Text("Проверить новый диапазон")
                        }
                        TextButton(enabled = !busy && portsActive, onClick = {
                            run("ports_probe", apply = receipt)
                        }) { Text("Проверить UDP с VPS") }
                        TextButton(enabled = !busy && portsActive && ports.start >= 1024, onClick = {
                            busy = true
                            scope.launch {
                                try {
                                    val valid = withContext(Dispatchers.IO) {
                                        probeDeviceUdp(context, profile.endpoint.host, ports.start)
                                    }
                                    message = if (valid) "UDP-ответ получен с этого устройства" else "Ответ UDP не совпал"
                                } catch (error: CancellationException) { throw error }
                                catch (_: Exception) { message = "Нет подтверждённого UDP-ответа с этого устройства" }
                                finally { busy = false }
                            }
                        }) { Text("Проверить UDP с этого устройства") }
                    }
                    is PortSnapshot.Pending -> {
                        Text("Обновление портов не завершено: действующий диапазон неизвестен.")
                        val pendingActive = serviceActive ?: ports.active
                        Text(when (pendingActive) {
                            true -> "Служба работает"
                            false -> "Служба остановлена"
                            null -> "Состояние службы неизвестно"
                        })
                        if (ports.hasBackup) Text("Есть резервная копия прежней конфигурации.")
                        Text("Восстановление вернёт прежний диапазон. Сначала остановите службу в «Действиях службы»; " +
                            "автоматически служба не останавливается.")
                        TextButton(enabled = !busy, onClick = {
                            run("ports_recover") { value ->
                                receipt(value)
                                val answer = value as JSONObject
                                message = portOperationMessage(PortOperation.RECOVER, answer) ?: message
                                val recovered = answer.optJSONObject("reply")?.optString("status")
                                if (recovered == "rolled_back" || recovered == "nothing_to_recover") {
                                    portState = null
                                    serviceStateUnknown = false
                                    serviceActive = false
                                    onService(false)
                                }
                            }
                        }) { Text("Восстановить порты после обрыва") }
                    }
                    is PortSnapshot.Failed -> {
                        Text("Порты не загружены: " + ports.message)
                        if (serviceActive == null) Text("Состояние службы неизвестно")
                        Text("Устраните причину и нажмите «Прочитать порты MIGA».")
                    }
                    null -> Unit
                }
                if (portUpdate != null) TextButton(onClick = { savePorts.launch("miga-control-ports.miga-ports") }) {
                    Text("Сохранить обновление портов")
                }
                }
                if (section == AdminSection.ADMINS) {
                HorizontalDivider()
                OutlinedButton(enabled = !busy, onClick = {
                    run("invite_issue", id = nextIssueId()) { value ->
                        val result = value as JSONObject
                        val invitation = AdminInvitation(profile.endpoint, result.getString("id"), result.getString("token"), result.getLong("expires"))
                        invitationFile.put(invitationRef, invitationBinding, invitation.encode(), replace = true)
                        issued = invitation
                        activeInvitations = null
                        selectedInvitation = invitation.id
                        localOps.edit().remove(issueKey).commit()
                        requests = emptyList()
                    }
                }) { Text("Пригласить администратора") }
                val available = activeInvitations
                val selected = available?.firstOrNull { it.optString("id") == selectedInvitation } ?: available?.firstOrNull()
                val selectedId = if (available == null) issued?.id else selected?.getString("id")
                val invitationExpires = if (available == null) issued?.expires
                    else selected?.optLong("expires", 0L)?.takeIf { it > 0 }
                invitationExpires?.let { Text(adminInvitationExpiry(it)) }
                if (available != null && available.size > 1) available.forEachIndexed { index, invitation ->
                    val id = invitation.getString("id")
                    FilterChip(selected = id == selectedId, onClick = {
                        selectedInvitation = id; requests = emptyList(); qr = null
                    }, label = { Text("Приглашение ${index + 1} · Запросов ${invitation.optInt("pending")}") })
                }
                val displayInvitation = if (available == null) issued else selected?.let { item ->
                    if (item.isNull("token")) null else runCatching {
                        AdminInvitation(profile.endpoint, item.getString("id"), item.getString("token"), item.getLong("expires"))
                    }.getOrNull()
                }
                displayInvitation?.let { invitation ->
                    Text("Получатель сможет удалить MIGA и отозвать ваш доступ.")
                    TextButton(onClick = { exportingInvitation = invitation; save.launch("miga-admin.miga") }) { Text("Сохранить файл") }
                    TextButton(onClick = {
                        context.getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText("MIGA", invitation.encode()))
                    }) { Text("Копировать текст") }
                    TextButton(onClick = {
                        context.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND)
                            .setType("text/plain").putExtra(Intent.EXTRA_TEXT, invitation.encode()), "Поделиться приглашением MIGA"))
                    }) { Text("Поделиться приглашением") }
                    TextButton(onClick = { qr = invitationQrBitmap(invitation.encode()) }) { Text("Показать QR-код") }
                }
                selectedId?.let { invitationId ->
                    if (displayInvitation == null) Text("Приглашение выдано другим администратором.")
                    TextButton(enabled = !busy, onClick = {
                        run("invite_pending", JSONObject().put("invitation", invitationId)) { value ->
                            val items = value as JSONArray
                            requests = List(items.length()) { items.getJSONObject(it) }
                            requestsInvitationId = invitationId
                            if (requests.isEmpty()) message = "Ожидающих запросов пока нет"
                        }
                    }) { Text("Проверить запросы") }
                    TextButton(enabled = !busy, onClick = {
                        confirm = "Отменить приглашение?" to {
                            run("invite_cancel", JSONObject().put("invitation", invitationId)) {
                                if (issued?.id == invitationId) {
                                    invitationFile.delete(invitationRef)
                                    issued = null
                                }
                                activeInvitations = activeInvitations?.filterNot { it.getString("id") == invitationId }
                                requests = emptyList(); qr = null
                            }
                        }
                    }) { Text("Отменить приглашение") }
                    requests.filter { requestsInvitationId == invitationId }.forEach { request ->
                        Text(request.getString("label") + " · Код " + request.getString("code"))
                        val requestExpires = request.optLong("expires", 0L).takeIf { it > 0 }
                        Text(requestExpires?.let { adminRequestExpiry(it) } ?: "Срок кода не указан",
                            style = MaterialTheme.typography.bodySmall)
                        for (approve in listOf(true, false)) TextButton(enabled = !busy, onClick = {
                            val code = request.getString("code")
                            val label = if (approve) "Подтвердить полный доступ устройству с кодом $code?"
                                else "Отклонить запрос устройства с кодом $code?"
                            confirm = label to {
                                run("invite_decide", JSONObject().put("request", request.getString("id"))
                                    .put("device", request.getString("device")).put("approve", approve)) {
                                    requests = requests.filterNot { it == request }
                                }
                            }
                        }) { Text(if (approve) "Подтвердить устройство" else "Отклонить") }
                    }
                }
                val (label, action) = list("Администраторы", "grant_list") { administrators = it }
                TextButton(onClick = action, enabled = !busy) { Text(label) }
                administrators.forEach { row ->
                    val id = row.getString("id")
                    Text(row.getString("label"))
                    if (id != profile.grant) TextButton(enabled = !busy, onClick = {
                        confirm = ("Отозвать доступ «" + row.getString("label") + "» на " + profile.endpoint.host + "?") to {
                            run("grant_revoke", JSONObject().put("target", id)) {
                                administrators = administrators.filterNot { it == row }
                            }
                        }
                    }) { Text("Отозвать административный доступ") }
                }
                }
    }
    vpnDraft?.let { draft ->
        var name by remember(draft) { mutableStateOf(draft.getString("name")) }
        var limit by remember(draft) { mutableStateOf(draft.optInt("limit", 1).toString()) }
        val id = draft.optString("id")
        AlertDialog(onDismissRequest = { vpnDraft = null }, title = { Text(if (id.isEmpty()) "Новое VPN-приглашение" else "Настройки VPN-доступа") },
            text = { Column {
                OutlinedTextField(name, { name = it }, label = { Text("Имя") })
                OutlinedTextField(limit, { limit = it }, label = { Text("Лимит подключений, 0 — без лимита") })
            } },
            confirmButton = { TextButton(enabled = !busy && name.isNotBlank() &&
                (id.isNotEmpty() || issuanceReady && !issuanceUnavailable && name.codePointCount(0, name.length) <= 256) &&
                limit.toIntOrNull()?.let { it >= 0 } == true,
                onClick = {
                    vpnDraft = null
                    val requestedName = name
                    val requestedLimit = limit.toInt()
                    if (id.isNotEmpty()) {
                        val input = JSONObject().put("name", requestedName).put("limit", requestedLimit).put("client", id)
                        run("client_update", input) { value ->
                            receipt(value)
                            if (issuance?.clientId == id && (value as JSONObject).optString("state") == "succeeded") {
                                vpnSecret = null
                                issuedClient = null
                                qr = null
                            }
                        }
                    } else if (issuance?.state?.mayHaveCreatedClient == true) {
                        confirm = "Начать новую выдачу? Ранее запрошенный VPN-доступ мог уже быть создан." to {
                            submitVpnIssuance(requestedName, requestedLimit)
                        }
                    } else {
                        submitVpnIssuance(requestedName, requestedLimit)
                    }
                }) { Text("Сохранить") } })
    }
    totalDraft?.let { total ->
        AlertDialog(onDismissRequest = { totalDraft = null }, title = { Text("Общий лимит подключений") },
            text = { OutlinedTextField(total, { totalDraft = it }, label = { Text("От 1 до 512") }) },
            confirmButton = { TextButton(enabled = !busy && total.toIntOrNull() in 1..512, onClick = {
                totalDraft = null
                run("settings_set", JSONObject().put("max_sessions", total.toInt())) { value ->
                    receipt(value)
                    (value as JSONObject).optJSONObject("reply")?.optInt("max_sessions")
                        ?.takeIf { it in 1..512 }?.let { maxSessions = it }
                }
            }) { Text("Применить") } })
    }
    val loadedPorts = portState as? PortSnapshot.Loaded
    if (editingPorts && loadedPorts != null) {
        val digest = loadedPorts.digest
        var first by remember(loadedPorts) { mutableStateOf(loadedPorts.start.toString()) }
        var last by remember(loadedPorts) { mutableStateOf(loadedPorts.end.toString()) }
        var checked by remember(first, last) { mutableStateOf(false) }
        var checkMessage by remember { mutableStateOf("") }
        val start = first.toIntOrNull() ?: 0
        val end = last.toIntOrNull() ?: 0
        val valid = start in 1024..65535 && end in start..65535
        fun parameters() = JSONObject().put("digest", digest).put("start", start).put("end", end)
        AlertDialog(onDismissRequest = { if (!busy) editingPorts = false }, title = { Text("Новый управляющий UDP-диапазон") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("Для применения сначала остановите MIGA. Подключения клиентов прервутся. Для дальнейшего входа обновите их порты.")
                OutlinedTextField(first, { first = it; checkMessage = "" }, label = { Text("Первый порт") })
                OutlinedTextField(last, { last = it; checkMessage = "" }, label = { Text("Последний порт") })
                if (checkMessage.isNotEmpty()) Text(checkMessage)
                TextButton(enabled = valid && !busy, onClick = {
                    run("ports_check", parameters()) { value ->
                        val answer = value as JSONObject
                        val reply = answer.optJSONObject("reply")
                        val check = portCheckResult(answer)
                        checked = check is PortCheck.Accepted
                        checkMessage = portCheckMessage(check)
                        when (check) {
                            is PortCheck.Accepted -> {
                                serviceStateUnknown = false
                                serviceActive = false
                                onService(false)
                            }
                            is PortCheck.Running -> {
                                serviceStateUnknown = false
                                serviceActive = true
                                onService(true)
                            }
                            is PortCheck.Rejected -> {
                                if (reply != null && reply.has("active") && portActive(reply) == null) {
                                    serviceStateUnknown = true
                                    serviceActive = null
                                    onService(null)
                                }
                            }
                        }
                        if (reply != null && reply.optString("status") == "error" &&
                            reply.optString("reason") == "stale") {
                            message = checkMessage
                            portState = null
                            editingPorts = false
                        }
                    }
                }) { Text("Проверить занятость и резерв") }
            } },
            confirmButton = { TextButton(enabled = checked && !busy, onClick = {
                val values = parameters()
                editingPorts = false
                confirm = "Применить UDP $start–$end?" to {
                    run("ports_apply", values) { value ->
                        receipt(value)
                        val answer = value as JSONObject
                        message = portOperationMessage(PortOperation.APPLY, answer) ?: message
                        val reply = answer.optJSONObject("reply")
                        if (reply != null && reply.optString("status") == "applied") {
                            portUpdate = reply.optJSONObject("update")
                            portState = null
                        } else if (reply != null && (reply.optString("status") == "rollback_failed" ||
                                reply.optString("status") == "error" && reply.optString("reason") == "stale")) {
                            portState = null
                        }
                    }
                }
            }) { Text("Применить") } },
            dismissButton = { TextButton(onClick = { editingPorts = false }, enabled = !busy) { Text("Закрыть") } })
    }
    confirm?.let { (title, action) ->
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text(title) },
            confirmButton = { TextButton(onClick = { confirm = null; action() }) { Text("Подтвердить") } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Отмена") } })
    }
    qr?.let { image ->
        AlertDialog(onDismissRequest = { qr = null }, title = { Text("QR административного приглашения") },
            text = { Image(image.asImageBitmap(), "QR административного приглашения") },
            confirmButton = { TextButton(onClick = { qr = null }) { Text("Закрыть") } })
    }
}

internal fun invitationQrBitmap(value: String): Bitmap {
    val size = 600
    val matrix = QRCodeWriter().encode(value, BarcodeFormat.QR_CODE, size, size)
    val pixels = IntArray(size * size) { index ->
        if (matrix[index % size, index / size]) android.graphics.Color.BLACK else android.graphics.Color.WHITE
    }
    return Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
}
