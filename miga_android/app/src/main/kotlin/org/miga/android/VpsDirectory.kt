package org.miga.android

import android.content.ActivityNotFoundException
import androidx.activity.compose.BackHandler
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.launch
import kotlinx.coroutines.CancellationException
import androidx.compose.ui.text.input.PasswordVisualTransformation
import java.net.URI
import java.util.UUID

private data class Vps(val id: String, val name: String, val host: String, val port: Int, val user: String, val identity: VpnIdentity? = null, val pin: String = "", val verified: Boolean = true) {
    val credentialRef get() = UUID.nameUUIDFromBytes(id.toByteArray(Charsets.UTF_8)).toString()
    fun credentialContext(fingerprint: String) =
        JSONArray(listOf(id, host, port, user, fingerprint.trim().removePrefix("SHA256:"))).toString()
    fun uri() = URI("ssh", user.ifBlank { null }, host, port, null, null, null)
    fun json() = JSONObject().put("id", id).put("name", name).put("host", host).put("port", port).put("user", user).put("pin", pin).put("verified", verified).apply {
        identity?.let { put("vpnHost", it.host); put("vpnKey", it.publicKey) }
    }
}

internal fun vpsPortDraft(saved: Int?): String = saved?.toString() ?: "22"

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
                                     onOpen: (String) -> Unit, canDelete: Boolean,
                                     onDelete: (String, Boolean) -> Unit) {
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
    fun save(next: List<Vps>) {
        store.edit().putString("servers", JSONArray(next.map { it.json() }).toString()).apply()
        rows = next
    }
    var edit by rememberSaveable { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    var verifying by remember { mutableStateOf<Vps?>(null) }
    var replacePassword by remember { mutableStateOf(false) }
    var credentialRevision by remember { mutableIntStateOf(0) }
    var bindingsRevision by remember { mutableIntStateOf(0) }
    val bindings = remember(bindingsRevision, selectedId) { AdminProfiles(context).list() }
    val kitAvailable = remember { context.assets.list("admin-server")?.isNotEmpty() == true }
    var requestedAction by remember { mutableStateOf<Pair<String, suspend (VpsAccess.Connection) -> Unit>?>(null) }
    var opening by remember { mutableStateOf<String?>(null) }
    var removing by remember { mutableStateOf<Vps?>(null) }
    val connections = remember { mutableStateMapOf<String, VpsAccess.Connection>() }
    val outcomes = remember { mutableStateMapOf<String, String>() }
    val services = remember { mutableStateMapOf<String, Boolean>() }
    DisposableEffect(Unit) { onDispose { connections.values.forEach { it.close() } } }
    fun runWithSsh(row: Vps, label: String, action: suspend (VpsAccess.Connection) -> Unit) {
        if (opening != null || verifying != null) return
        opening = row.id
        scope.launch {
            try {
                val current = connections[row.id]?.takeIf { it.connected }
                if (current != null) {
                    check(current.identity == row.identity) { "Идентичность VPS изменилась" }
                    action(current)
                } else {
                    val credential = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        try { passwords.read(row.credentialRef, row.credentialContext(row.pin)) }
                        catch (_: SecretUnavailable) { null }
                    }
                    if (credential == null) {
                        requestedAction = label to action
                        verifying = row
                    } else {
                        outcomes[row.id] = "Проверяем права MIGA…"
                        val session = VpsAccess.connect(row.host, row.port, row.user, row.pin, credential) {}
                        try {
                            check(session.identity == row.identity) { session.status }
                            connections.put(row.id, session)?.close()
                            action(session)
                        } catch (error: Exception) {
                            connections.remove(row.id, session)
                            session.close()
                            throw error
                        }
                    }
                }
            } catch (error: CancellationException) { throw error }
            catch (error: Exception) { outcomes[row.id] = error.message ?: "Команда не выполнена" }
            finally { opening = null }
        }
    }
    var preview by remember { mutableStateOf<Pair<Vps, ServerQr>?>(null) }
    var working by remember { mutableStateOf(false) }
    var revision by remember { mutableIntStateOf(0) }
    var message by remember { mutableStateOf("") }
    var identities by remember(saved.profiles) { mutableStateOf<Map<String, VpnIdentity>?>(null) }
    LaunchedEffect(saved.profiles) {
        try { identities = model.vpnIdentities(saved.profiles) }
        catch (ex: CancellationException) { throw ex }
        catch (ex: Exception) { model.report(ex) }
    }
    if (selectedId == null) {
        OutlinedButton(onClick = { edit = "" }, modifier = Modifier.fillMaxWidth()) { Text("Добавить VPS по SSH") }
        Text("Нужны адрес VPS и данные SSH.", style = MaterialTheme.typography.bodyMedium)
    }
    LaunchedEffect(selectedId, rows) {
        if (selectedId != null && rows.none { it.id == selectedId }) onSelect(null)
    }
    rows.filter { selectedId == null || it.id == selectedId }.forEach { row -> key(row.id) {
        var menu by remember { mutableStateOf(false) }
        val expanded = selectedId == row.id
        var sshDetails by rememberSaveable(selectedId) { mutableStateOf(false) }
        var serviceDetails by rememberSaveable(selectedId) { mutableStateOf(false) }
        var delegatedSection by rememberSaveable(selectedId) { mutableStateOf<AdminSection?>(null) }
        var installManagement by remember { mutableStateOf(false) }
        var choose by remember { mutableStateOf(false) }
        var install by remember { mutableStateOf(false) }
        var deleting by remember { mutableStateOf<ServerProfile?>(null) }
        fun requestDelete(profile: ServerProfile) {
            scope.launch {
                try {
                    if (model.administers(profile.id)) deleting = profile
                    else onDelete(profile.id, MigaVpnService.current?.usesProfile(profile.id) == true)
                } catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { model.report(ex) }
            }
        }
        val matches = saved.profiles.filter { profile -> row.identity != null && identities?.get(profile.id) == row.identity }
        val identity = row.identity
        val connection = connections[row.id]
        val management = bindings.singleOrNull { row.verified && identity?.publicKey == it.endpoint.installation }
        val discovered = connection?.connected == true && identity != null && identity == connection.identity
        val clean = connection?.connected == true && connection.status.contains("Есть права на установку")
        val active = services[row.id] ?: connection?.serviceActive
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
            replacePassword = change
            verifying = row
        }
        fun checkService() {
            if (identity == null || !row.verified) {
                openSsh()
            } else runWithSsh(row, "Проверить состояние службы") { session ->
                services[row.id] = session.currentStatus(identity).getBoolean("active")
                outcomes[row.id] = session.status
            }
        }
        fun recover(installFirst: Boolean) {
            if (identity == null || !discovered || management != null) return
            runWithSsh(row, "Восстановить управление") { session ->
                if (installFirst) check(session.installAdmin(context, identity).getString("state") == "installed")
                val (endpoint, grant) = session.enrollAdmin(context, row.host, identity)
                AdminProfiles(context).save(endpoint, grant)
                bindingsRevision++
                outcomes[row.id] = "Управление восстановлено"
            }
        }
        val pending = remember(identity, revision) { identity?.let(model::pendingDevice) }
        LaunchedEffect(matches.map { it.id }, pending, working) {
            if (!working && matches.isNotEmpty() && pending != null && identity != null) {
                try { model.finishDevice(identity); revision++ }
                catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { model.report(ex) }
            }
        }
        val offer = identity != null && identities != null && matches.isEmpty() &&
            (connection?.let { it.connected && it.ready && it.identity == identity } == true || pending != null)
        val action = if (pending == null) "Подключить это устройство" else "Продолжить добавление"
        fun issue() {
            menu = false
            if (working || !offer) return
            working = true
            scope.launch {
                try { preview = row to model.deviceInvitation(identity, connection) }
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
        if (expanded && delegatedSection != null && management != null) {
            key(delegatedSection) {
                AdminProfileScreen(management, model, delegatedSection, row.name, sshAddress = row.host + ":" + row.port,
                    onService = { if (it == null) services.remove(row.id) else services[row.id] = it }
                ) { delegatedSection = null; onNavigate() }
            }
        } else if (expanded) {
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
            val managementState = when {
                management != null -> "Привязано"
                discovered -> "Требуется восстановление"
                else -> "Не настроено"
            }
            val overview = when {
                sshDetails -> listOf("SSH" to sshState)
                serviceDetails -> listOf("Служба MIGA" to serviceState)
                else -> listOf("Служба MIGA" to serviceState, "Управление" to managementState, "SSH" to sshState)
            }
            VariantIdentity(row.name, row.host + ":" + row.port, details = overview)
            if (sshDetails) {
                VariantPanel {
                    VariantRow("Пользователь SSH", row.user.ifBlank { "По умолчанию" })
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Пароль SSH", if (hasCredential) "Сохранён на этом устройстве" else "Не сохранён")
                }
                outcomes[row.id]?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                VariantPanel {
                    VariantRow("Редактировать реквизиты") { edit = row.id }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    if (hasCredential) {
                        VariantRow("Изменить пароль SSH", enabled = opening == null && verifying == null) { openSsh(change = true) }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    if (connection?.connected == true) VariantRow("Отключить SSH") {
                        connections.remove(row.id)?.close()
                        outcomes.remove(row.id)
                        services.remove(row.id)
                    } else VariantRow("Подключиться по SSH", enabled = opening == null && verifying == null) { openSsh() }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    VariantRow("Открыть в SSH-клиенте") {
                        try { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(row.uri().toASCIIString()))) }
                        catch (_: ActivityNotFoundException) { message = "На устройстве нет приложения для SSH-ссылок" }
                        catch (_: SecurityException) { message = "Android запретил открыть SSH-клиент" }
                    }
                }
            } else if (serviceDetails) {
                outcomes[row.id]?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                VariantPanel {
                    VariantRow("Проверить состояние службы", enabled = opening == null && verifying == null) { checkService() }
                    if (clean && kitAvailable) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow("Установить MIGA", enabled = opening == null) { install = true }
                    }
                }
            } else {
                outcomes[row.id]?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (management != null) VariantPanel {
                    listOf(AdminSection.ACCESS, AdminSection.PORTS, AdminSection.ADMINS).forEachIndexed { index, item ->
                        if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow(item.title, symbol = item.symbol) { delegatedSection = item; onNavigate() }
                    }
                } else if (discovered) {
                    VariantPanel {
                        VariantRow("Найдена установка MIGA", "Настройки и доступы сохранятся.")
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        VariantRow("Восстановить управление", enabled = opening == null && verifying == null) { recover(false) }
                        if (kitAvailable) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            VariantRow("Установить службу управления MIGA", enabled = opening == null) { installManagement = true }
                        }
                    }
                } else if (clean && kitAvailable) {
                    VariantPanel { VariantRow("Установить MIGA", "На VPS пока нет MIGA.", enabled = opening == null) { install = true } }
                } else {
                    VariantPanel { VariantRow("Подключиться по SSH", enabled = opening == null && verifying == null) { openSsh() } }
                }
                if (offer) Button(onClick = { issue() }, enabled = !working, modifier = Modifier.fillMaxWidth()) { Text(action) }
                VariantPanel {
                    VariantRow("Действия службы", symbol = "↻") {
                        if (management != null) delegatedSection = AdminSection.SERVICE else serviceDetails = true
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
                        val status = if (connection?.connected == true) "SSH подключён" else "Не проверен"
                        VariantRow(row.name, row.host + ":" + row.port + " · " + status) { onSelect(row.id) }
                    }
                }
            Box {
                IconButton({ menu = true }, Modifier.semantics { contentDescription = "Действия VPS ${row.name}" }) { Text("⋮") }
                if (menu) QuickDialog("Действия с VPS", row.name + " · " + row.host + ":" + row.port + " · " + row.user,
                    { menu = false }) {
                    QuickAction("Открыть управление") { menu = false; onSelect(row.id) }
                    if (offer) QuickAction(action, !working) { issue() }
                    if (matches.isNotEmpty()) {
                        QuickAction("Открыть в Туннеле") {
                            menu = false
                            onOpen((matches.find { it.id == saved.primaryVpnProfile?.id } ?: matches.first()).id)
                        }
                        QuickAction("Удалить подключение с этого устройства", canDelete, destructive = true) {
                            menu = false
                            if (matches.size == 1) requestDelete(matches.single()) else choose = true
                        }
                    }
                    if (connection?.connected != true && outcomes[row.id]?.contains("Проверяем") != true) QuickAction("Подключиться по SSH") { menu = false; openSsh() }
                    QuickAction("Редактировать VPS") { menu = false; edit = row.id }
                    QuickAction("Убрать VPS с этого устройства", destructive = true) { menu = false; removing = row }
                }
            }
            }
        }
        if (installManagement) AlertDialog(onDismissRequest = { installManagement = false },
            title = { Text("Установить службу управления MIGA?") },
            text = { Text("VPN-служба и выданные доступы сохранятся.") },
            confirmButton = { TextButton(onClick = { installManagement = false; recover(true) }) { Text("Установить") } },
            dismissButton = { TextButton(onClick = { installManagement = false }) { Text("Отмена") } })
        if (install && connection != null) {
            var publicHost by remember(row.id) { mutableStateOf(row.host) }
            AlertDialog(onDismissRequest = { if (opening == null) install = false },
                title = { Text("Установить MIGA · " + row.name) },
                text = { OutlinedTextField(publicHost, { publicHost = it }, enabled = opening == null,
                    label = { Text("Публичный IPv4 VPS") }) },
                confirmButton = { TextButton(enabled = opening == null && publicHost.isNotBlank(), onClick = {
                    opening = row.id
                    scope.launch {
                        try {
                            check(connection.installAdmin(context, null, publicHost).getString("state") == "installed")
                            val newIdentity = connection.verifiedIdentity()
                            val (endpoint, grant) = connection.enrollAdmin(context, row.host, newIdentity)
                            AdminProfiles(context).save(endpoint, grant)
                            bindingsRevision++
                            save(rows.map { if (it.id == row.id) it.copy(identity = newIdentity, verified = true) else it })
                            outcomes[row.id] = "MIGA установлена"
                            connections.remove(row.id)?.close()
                            install = false
                        } catch (error: CancellationException) { throw error }
                        catch (_: Exception) {
                            outcomes[row.id] = "Установка не подтверждена. Перепроверьте состояние VPS"
                            install = false
                        } finally { opening = null }
                    }
                }) { Text("Установить") } },
                dismissButton = { TextButton(enabled = opening == null, onClick = { install = false }) { Text("Отмена") } })
        }
        if (choose) QuickDialog("Какое подключение удалить?", row.name, { choose = false }) {
            matches.forEach { profile ->
                QuickAction(profile.name + " · " + profile.address + " · " + profile.id.take(8)) {
                    choose = false; requestDelete(profile)
                }
            }
        }
        deleting?.let { profile ->
            val disconnect = remember(profile.id) { MigaVpnService.current?.usesProfile(profile.id) == true }
            LocalDeleteDialog(profile, disconnect, { deleting = null }, onDelete)
        }
        HorizontalDivider()
    } }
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
        var pin by remember(row.id) { mutableStateOf(row.pin) }
        var password by remember(row.id) { mutableStateOf("") }
        var rememberPassword by remember(row.id) { mutableStateOf(replacePassword) }
        var changingPassword by remember(row.id) { mutableStateOf(replacePassword) }
        val hasPassword by produceState<Boolean?>(null, row.id, pin) {
            value = null
            value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                try { passwords.read(row.credentialRef, row.credentialContext(pin)); true }
                catch (_: SecretUnavailable) { false }
            }
        }
        val useStored = hasPassword == true && !changingPassword && pin == row.pin
        var busy by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!busy) { verifying = null; requestedAction = null } },
            title = { Text("Подключиться по SSH · ${row.name}") },
            text = { Column {
                requestedAction?.first?.let { Text("После входа: " + it) }
                Text("Введите отпечаток SSH-хоста из доверенного источника и пароль для ${row.uri().rawAuthority}.")
                OutlinedTextField(pin, { pin = it }, label = { Text("SHA256 SSH-хоста") }, singleLine = true, enabled = !busy && requestedAction == null)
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
            confirmButton = { TextButton(enabled = !busy && pin.isNotBlank() && hasPassword != null && (useStored || password.isNotBlank()), onClick = {
                busy = true
                scope.launch {
                    try {
                        val credential = if (useStored) kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                            passwords.read(row.credentialRef, row.credentialContext(pin))
                        } else password
                        val session = VpsAccess.connect(row.host, row.port, row.user, pin, credential) {
                            outcomes[row.id] = "SSH подключён · Проверяем права MIGA…"
                        }
                        val pendingCommand = requestedAction
                        try {
                            if (pendingCommand != null) check(session.identity == row.identity) { session.status }
                            if (!useStored && !session.status.contains("Не удалось")) {
                                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                    if (rememberPassword) passwords.put(row.credentialRef, row.credentialContext(pin), credential, replace = true)
                                    else passwords.delete(row.credentialRef)
                                }
                            }
                        } catch (e: Exception) { session.close(); throw e }
                        connections.put(row.id, session)?.close()
                        credentialRevision++
                        services.remove(row.id)
                        outcomes[row.id] = session.status
                        save(rows.map { if (it.id == row.id) row.copy(identity = session.identity ?: row.identity, pin = pin.trim(), verified = session.identity != null) else it })
                        if (pendingCommand != null) pendingCommand.second(session)
                        verifying = null
                        requestedAction = null
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) {
                        if (changingPassword) {
                            error = e.message ?: "Не удалось заменить пароль SSH"
                            return@launch
                        }
                        connections.remove(row.id)?.close()
                        services.remove(row.id)
                        save(rows.map { if (it.id == row.id) row.copy(verified = false) else it })
                        outcomes[row.id] = "Не удалось подключиться по SSH · " + (e.message ?: "Ошибка соединения")
                        verifying = null
                        requestedAction = null
                    } finally { password = ""; busy = false }
                }
            }) { Text("Подключиться") } },
            dismissButton = { TextButton({ verifying = null; requestedAction = null }, enabled = !busy) { Text("Отмена") } })
    }
    removing?.let { row ->
        AlertDialog(onDismissRequest = { removing = null }, title = { Text("Удалить «${row.name}» из списка на устройстве?") },
            confirmButton = { TextButton({ passwords.delete(row.credentialRef); connections.remove(row.id)?.close(); save(rows.filterNot { it.id == row.id }); removing = null }) { Text("Удалить") } },
            dismissButton = { TextButton({ removing = null }) { Text("Отмена") } })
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
                if (row != null && row.uri() != value.uri()) { passwords.delete(row.credentialRef); connections.remove(row.id)?.close(); outcomes.remove(row.id) }
                val updated = if (row != null && row.uri() == value.uri()) value.copy(identity = row.identity, pin = row.pin, verified = row.verified) else value
                save(if (row == null) rows + updated else rows.map { if (it.id == updated.id) updated else it })
                edit = null
                outcomes[updated.id] = "Реквизиты SSH сохранены"
                if (row == null) onSelect(updated.id)
            }) { Text("Сохранить") } }, dismissButton = { TextButton({ edit = null }) { Text("Отмена") } })
    } }
}
