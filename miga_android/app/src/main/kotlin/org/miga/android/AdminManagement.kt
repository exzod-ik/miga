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

@Composable
internal fun AdminProfileScreen(profile: AdminProfile, model: MigaViewModel, initial: AdminSection?,
                                name: String?, sshAddress: String? = null, onService: (Boolean?) -> Unit = {},
                                onNavigate: () -> Unit = {}, onClose: () -> Unit) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val scope = rememberCoroutineScope()
    val client = remember(profile) { AdminClient(context, profile.endpoint) }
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
    var servicePresent by remember { mutableStateOf<Boolean?>(null) }
    var accessRevoked by remember { mutableStateOf(false) }
    val localOps = remember { context.getSharedPreferences("miga_admin_local_operations", 0) }
    val issueKey = profile.grant + "/issue"
    val removalKey = profile.grant + "/remove"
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
    var vpnDraft by remember { mutableStateOf<JSONObject?>(null) }
    var vpnSecret by remember { mutableStateOf<String?>(null) }
    var totalDraft by remember { mutableStateOf<String?>(null) }
    var portStatus by remember { mutableStateOf<JSONObject?>(null) }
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
    fun run(operation: String, values: JSONObject = JSONObject(), id: String = adminOperationId(), apply: (Any) -> Unit = {}) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val result = client.call(operation, values.put("actor", profile.grant), id)
                accessRevoked = false
                message = "Управление доступно"
                apply(result)
            } catch (error: CancellationException) { throw error }
            catch (error: AdminCommandFailure) {
                accessRevoked = error.reason == "access_denied"
                message = if (accessRevoked) "Доступ отозван" else "VPS отклонил команду"
            }
            catch (_: Exception) { message = "Результат неизвестен" }
            finally { busy = false }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = exportingInvitation?.encode()?.encodeToByteArray()
        exportingInvitation = null
        if (uri != null && bytes != null) scope.launch {
            try { withContext(Dispatchers.IO) { checkNotNull(context.contentResolver.openOutputStream(uri)).use { it.write(bytes) } } }
            catch (error: CancellationException) { throw error }
            catch (_: Exception) { message = "Не удалось сохранить приглашение" }
        }
    }
    val receipt: (Any) -> Unit = { value ->
        val answer = value as JSONObject
        val reply = answer.optJSONObject("reply")
        if (answer.optString("state") == "succeeded") when (reply?.optString("status")) {
            "installed" -> {
                servicePresent = true
                serviceActive = reply.optBoolean("active")
                onService(serviceActive)
            }
            "clean", "removed" -> {
                servicePresent = false
                serviceActive = null
                onService(null)
            }
        }
        message = when (answer.getString("state")) {
            "succeeded" -> when {
                reply?.optString("status") == "removed" -> "MIGA удалена с VPS"
                reply?.has("active") == true -> if (reply.optBoolean("active")) "MIGA работает" else "MIGA остановлена"
                else -> "Команда выполнена"
            }
            "accepted" -> "Команда принята"
            "failed" -> if (reply?.optString("status") == "partial") "Удаление завершилось частично" else "VPS отклонил команду"
            else -> "Результат неизвестен"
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
        null -> if (servicePresent == false) "MIGA не установлена" else "Служба MIGA не проверена"
    }
    VariantIdentity(name ?: profile.endpoint.host, sshAddress ?: profile.endpoint.host,
        if (busy) "Выполняем действие…" else service,
        listOf("Порт управления" to profile.endpoint.port.toString()))
    if (message.isNotEmpty()) Text(message,
        color = if (accessRevoked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
    if (accessRevoked) {
        Text("Откройте новое приглашение для повторного доступа.")
        return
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
                    VariantRow("Проверить состояние службы", enabled = !busy) { run("server_inspect", apply = receipt) }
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
                                check(localOps.edit().putString(removalKey, id).commit())
                                removalId = id
                                run("server_remove", JSONObject().put("token", token), id, receipt)
                            }
                        } else receipt(value)
                    }
                }) { Text("Удалить MIGA с VPS") }
                removalId?.let { id ->
                    TextButton(enabled = !busy, onClick = {
                        run("server_remove_receipt", JSONObject().put("operation_id", id), apply = receipt)
                    }) { Text("Проверить результат удаления") }
                }
                }
                if (section == AdminSection.ACCESS) {
                OutlinedButton(enabled = !busy, onClick = {
                    run("client_list", JSONObject().put("after", JSONObject.NULL)) { value ->
                        val answer = value as JSONObject
                        val result = answer.optJSONObject("reply")
                        val clients = result?.optJSONArray("clients") ?: return@run receipt(value)
                        vpnClients = List(clients.length()) { clients.getJSONObject(it) }
                        nextClient = result.optString("next").takeUnless { it == "null" || it.isEmpty() }
                    }
                }) { Text("Обновить список доступов") }
                if (vpnClients != null) {
                    TextButton(onClick = { vpnDraft = JSONObject().put("name", "").put("limit", 1) }) {
                        Text("Новое приглашение VPN")
                    }
                    vpnClients.orEmpty().forEach { row ->
                        VariantIdentity(row.getString("name"), "Подключений: " + row.optInt("sessions"),
                            "Лимит: " + row.optInt("limit").let { if (it == 0) "без лимита" else it.toString() })
                        TextButton(onClick = { vpnDraft = row }) { Text("Изменить имя и лимит") }
                        for ((caption, op) in listOf("Отключить сессии" to "client_disconnect", "Отозвать VPN-доступ" to "client_revoke")) {
                            TextButton(enabled = !busy, onClick = {
                                confirm = (caption + " · " + row.getString("name")) to {
                                    run(op, JSONObject().put("client", row.getString("id")), apply = receipt)
                                }
                            }) { Text(caption) }
                        }
                    }
                    nextClient?.let { cursor ->
                        TextButton(enabled = !busy, onClick = {
                            run("client_list", JSONObject().put("after", cursor)) { value ->
                                val reply = (value as JSONObject).optJSONObject("reply")
                                val page = reply?.optJSONArray("clients") ?: return@run receipt(value)
                                vpnClients = vpnClients.orEmpty() + List(page.length()) { page.getJSONObject(it) }
                                nextClient = reply.optString("next").takeUnless { it == "null" || it.isEmpty() }
                            }
                        }) { Text("Показать ещё") }
                    }
                    TextButton(enabled = !busy, onClick = {
                        run("settings_get") { value ->
                            val reply = (value as JSONObject).optJSONObject("reply")
                            totalDraft = reply?.optInt("max_sessions")?.takeIf { it in 1..512 }?.toString()
                        }
                    }) { Text("Общий лимит подключений") }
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
                OutlinedButton(enabled = !busy, onClick = {
                    run("ports_read") { value ->
                        receipt(value)
                        portStatus = (value as JSONObject).optJSONObject("reply")
                        portUpdate = portStatus?.optJSONObject("update")
                    }
                }) { Text("Прочитать порты MIGA") }
                portStatus?.let { ports ->
                    Text("Текущий UDP: " + ports.optInt("start") + "–" + ports.optInt("end"))
                    Text(if (ports.optBoolean("active")) "Служба работает" else "Служба остановлена")
                    if (ports.optString("status") == "pending") {
                        TextButton(enabled = !busy && !ports.optBoolean("active"), onClick = {
                            run("ports_recover", apply = receipt)
                        }) { Text("Восстановить порты после обрыва") }
                    } else {
                        TextButton(enabled = !busy && ports.optBoolean("canchange"), onClick = { editingPorts = true }) {
                            Text("Проверить новый диапазон")
                        }
                        TextButton(enabled = !busy && ports.optBoolean("active"), onClick = {
                            run("ports_probe", apply = receipt)
                        }) { Text("Проверить UDP с VPS") }
                    }
                    TextButton(enabled = !busy && ports.optBoolean("active") && ports.optInt("start") >= 1024, onClick = {
                        busy = true
                        scope.launch {
                            try {
                                val valid = withContext(Dispatchers.IO) { probeDeviceUdp(context, profile.endpoint.host, ports.getInt("start")) }
                                message = if (valid) "UDP-ответ получен с этого устройства" else "Ответ UDP не совпал"
                            } catch (error: CancellationException) { throw error }
                            catch (_: Exception) { message = "Нет подтверждённого UDP-ответа с этого устройства" }
                            finally { busy = false }
                        }
                    }) { Text("Проверить UDP с этого устройства") }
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
            confirmButton = { TextButton(enabled = !busy && name.isNotBlank() && limit.toIntOrNull()?.let { it >= 0 } == true,
                onClick = {
                    vpnDraft = null
                    val input = JSONObject().put("name", name).put("limit", limit.toInt())
                    run(if (id.isEmpty()) "client_add" else "client_update",
                        if (id.isEmpty()) input else input.put("client", id)) { value ->
                        receipt(value)
                        val invite = (value as JSONObject).optJSONObject("reply")?.optString("invitation")
                        if (!invite.isNullOrEmpty()) vpnSecret = invite
                    }
                }) { Text("Сохранить") } })
    }
    totalDraft?.let { total ->
        AlertDialog(onDismissRequest = { totalDraft = null }, title = { Text("Общий лимит подключений") },
            text = { OutlinedTextField(total, { totalDraft = it }, label = { Text("От 1 до 512") }) },
            confirmButton = { TextButton(enabled = !busy && total.toIntOrNull() in 1..512, onClick = {
                totalDraft = null
                run("settings_set", JSONObject().put("max_sessions", total.toInt()), apply = receipt)
            }) { Text("Применить") } })
    }
    if (editingPorts) portStatus?.let { ports ->
        var first by remember(ports) { mutableStateOf(ports.optInt("start").toString()) }
        var last by remember(ports) { mutableStateOf(ports.optInt("end").toString()) }
        var checked by remember(first, last) { mutableStateOf(false) }
        var checkMessage by remember { mutableStateOf("") }
        val start = first.toIntOrNull() ?: 0
        val end = last.toIntOrNull() ?: 0
        val valid = start in 1024..65535 && end in start..65535
        fun parameters() = JSONObject().put("digest", ports.getString("digest")).put("start", start).put("end", end)
        AlertDialog(onDismissRequest = { if (!busy) editingPorts = false }, title = { Text("Новый управляющий UDP-диапазон") },
            text = { Column {
                Text("Для применения сначала остановите MIGA. Подключения клиентов прервутся. Для дальнейшего входа обновите их порты.")
                OutlinedTextField(first, { first = it; checkMessage = "" }, label = { Text("Первый порт") })
                OutlinedTextField(last, { last = it; checkMessage = "" }, label = { Text("Последний порт") })
                if (checkMessage.isNotEmpty()) Text(checkMessage)
                TextButton(enabled = valid && !busy, onClick = {
                    run("ports_check", parameters()) { value ->
                        val reply = (value as JSONObject).optJSONObject("reply")
                        checked = reply?.optString("status") == "checked"
                        checkMessage = if (checked) "Свободно вне диапазона: " + reply?.optInt("free") +
                            " · Требуется: " + reply?.optInt("required")
                            else "Проверка не пройдена: " + reply?.optString("reason").orEmpty()
                    }
                }) { Text("Проверить занятость и резерв") }
            } },
            confirmButton = { TextButton(enabled = checked && !ports.optBoolean("active") && !busy, onClick = {
                val values = parameters()
                editingPorts = false
                confirm = "Применить UDP $start–$end?" to {
                    run("ports_apply", values) { value ->
                        receipt(value)
                        portUpdate = (value as JSONObject).optJSONObject("reply")?.optJSONObject("update")
                        portStatus = null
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
