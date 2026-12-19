package org.miga.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.time.Instant
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID

internal class AdminOperationIds(
    private val namespace: String = "",
    private val read: (suspend (String) -> String?)? = null,
    private val write: (suspend (String, String?) -> Unit)? = null,
) {
    private val firstAttemptRejections = setOf(
        "invalid_request", "invalid_request_id", "invalid_role", "invalid_limit", "invalid_id",
        "unknown_operation", "unknown_scope", "permission_denied", "server_not_running",
        "client_not_found", "client_revoked", "client_add_failed", "client_update_failed", "client_revoke_failed",
        "session_not_found", "admin_busy", "operation_history_full", "request_conflict",
        "revision_required", "revision_conflict", "invalid_dns_server", "invalid_log_level",
        "settings_update_busy", "dns_reconcile_pending", "control_port_recovery_required",
        "config_read_failed", "config_write_failed", "dns_apply_failed", "probe_busy", "probe_unavailable",
        "control_ports_too_narrow", "control_ports_unchanged", "control_ports_busy", "control_ports_check_failed",
        "control_port_occupied", "control_ports_session_reserve", "control_port_unavailable", "control_ports_entry_unavailable",
    )
    private val pending = mutableMapOf<String, String>()
    private val lock = Mutex()

    private fun digest(value: String) =
        Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(value.encodeToByteArray()))

    suspend fun <T> send(key: String, errorCode: (T) -> String, execute: suspend (UUID) -> T): T =
        send(key, errorCode, "", key, execute)

    suspend fun <T> send(key: String, errorCode: (T) -> String, initiator: String, command: String,
                         execute: suspend (UUID) -> T): T = lock.withLock {
        val journalKey = digest("$namespace\n$key")
        val signature = digest("$initiator\n$command")
        val previous = pending[journalKey] ?: read?.invoke(journalKey)
        if (previous != null && previous.substringBefore(':') != signature) throw AdministrationError("admin_retry_mismatch")
        val id = previous?.substringAfter(':')?.let(UUID::fromString) ?: UUID.randomUUID()
        if (previous == null) {
            val encoded = "$signature:$id"
            write?.invoke(journalKey, encoded)
            pending[journalKey] = encoded
        }
        suspend fun clear() {
            write?.invoke(journalKey, null)
            pending.remove(journalKey)
        }
        val response = try { execute(id) }
        catch (failure: AdministrationPreflightError) {
            if (previous == null) clear()
            throw failure
        }
        val error = errorCode(response)
        if (error.isEmpty() || error == "probe_expired" || (previous == null && error in firstAttemptRejections))
            clear()
        response
    }
}

private class ProfileAdministration(private val pending: AdminOperationIds, private val access: () -> AdministrationAccess,
                                    private val isCurrent: (AdministrationRoute) -> Boolean) {
    private fun activeRoute(): AdministrationRoute {
        val route = access().route ?: throw AdministrationPreflightError("admin_route_unavailable")
        requireAdministrationRoute { isCurrent(route) }
        return route
    }

    suspend fun request(scope: String, operation: String, fields: JSONObject = JSONObject(), mutation: Boolean = false,
                        route: AdministrationRoute = activeRoute()): JSONObject {
        val command = JSONObject(fields.toString()).put("operation", operation)
        if (scope != "client") command.put("scope", scope)
        val canonical = JSONObject()
        command.keys().asSequence().sorted().forEach { key -> canonical.put(key, command.get(key)) }
        val validate = { isCurrent(route) }
        requireAdministrationRoute(validate)
        val response = if (mutation) pending.send("$scope/$operation", { it.adminError() },
            route.initiator, canonical.toString()) { id -> route.request(id, command, validate) }
        else route.request(UUID.randomUUID(), command, validate)
        val code = if (mutation) response.adminError() else response.optString("error")
        if (code.isNotEmpty()) throw AdministrationError(code)
        return response
    }

    private fun JSONObject.adminError(): String = optString("error").ifEmpty {
        if (optBoolean("ok") || has("versioned_invitation") || has("revision") ||
            (has("id") && (has("port") || has("state")))) "" else "unrecognized_result"
    }

    suspend fun rows(scope: String, property: String): List<JSONObject> {
        val route = activeRoute()
        val result = mutableListOf<JSONObject>()
        val cursors = mutableSetOf<String>()
        var after: String? = null
        do {
            val fields = JSONObject()
            after?.let { fields.put("after", it) }
            val page = request(scope, "list", fields, route = route)
            val rows = page.getJSONArray(property)
            repeat(rows.length()) { result.add(rows.getJSONObject(it)) }
            after = if (page.isNull("next")) null else page.getString("next")
            check(after == null || (cursors.size < 512 && cursors.add(after)))
        } while (after != null)
        return result
    }

    suspend fun verifyUdp(context: Context): Boolean {
        val route = activeRoute()
        val ticket = request("udp_probe", "prepare", mutation = true, route = route)
        return route.checkUdp(context, ticket) { isCurrent(route) }
    }

    suspend fun beginControlPorts(context: Context, fields: JSONObject, started: (String) -> Unit): String {
        val route = activeRoute()
        val result = request("control_ports", "begin", fields, mutation = true, route = route)
        val id = result.getString("id")
        started(id)
        result.optJSONObject("ticket")?.let {
            if (!route.checkUdp(context, it, confirmEntry = true) { isCurrent(route) })
                throw AdministrationError("control_ports_check_failed")
        }
        return id
    }
}

private fun adminMessage(error: Throwable): String = when ((error as? AdministrationError)?.code) {
    "permission_denied" -> "Для управления нужна действующая роль администратора сервера."
    "client_not_found", "client_revoked" -> "Приглашение больше недоступно. Обновите список приглашений."
    "revision_conflict" -> "Данные на сервере изменились. Обновите их перед повторным редактированием."
    "session_not_ready", "session_changed", "profile_not_configured" -> "Дождитесь активного VPN-сеанса для выбранного сервера."
    "session_admin_unsupported", "invalid_request" -> "Для этой команды нужна поддержка администрирования в текущем сеансе."
    "admin_retry_mismatch" -> "Исход предыдущей команды неизвестен. Для повтора восстановите её исходный канал, учётную запись и параметры."
    "admin_route_unavailable", "admin_route_changed" -> "Дождитесь подтверждения доступа через текущий канал."
    "identity_changed" -> "Ключ сервера изменился. Проверьте VPS."
    "server_not_running" -> "Служба MIGA остановлена."
    "admin_response_unavailable", "admin_connection_unavailable", "admin_send_failed" -> "Служба недоступна по текущему каналу."
    "admin_path_mtu_too_small", "admin_payload_too_large" -> "Текущий MTU слишком мал для запроса управления."
    "physical_network_unavailable" -> "Нет доступной физической сети для проверки UDP."
    "admin_timeout", "operation_outcome_unknown" -> "Сервер не подтвердил результат команды."
    "invalid_dns_server" -> "Введите IPv4-адрес сервера DNS."
    "invalid_invitation_name" -> "Введите имя приглашения длиной до 256 байт."
    "invalid_limit" -> "Проверьте лимит подключений."
    "probe_expired" -> "Время проверки UDP истекло. Запустите её снова."
    "dns_apply_failed", "dns_reconcile_pending" -> "Сервер не подтвердил применение DNS. Обновите состояние службы."
    "invalid_control_range" -> "Введите диапазон портов от 1024 до 65535."
    "control_ports_too_narrow" -> "Новый диапазон должен содержать минимум три порта UDP."
    "control_ports_unchanged" -> "Этот диапазон уже действует."
    "control_ports_busy", "settings_update_busy" -> "На сервере уже выполняется изменение конфигурации."
    "control_port_occupied", "control_port_unavailable" -> "Один из портов занят или недоступен."
    "control_ports_session_reserve" -> "Недостаточно свободных портов для рабочих сеансов."
    "control_ports_entry_unavailable", "control_ports_check_failed" -> "Сервер не смог подготовить проверку нового входа."
    "control_ports_operation_not_found", "control_ports_update_unavailable" -> "Обновите состояние. Пакет операции пока недоступен."
    "response_too_large" -> "Текущий маршрут не позволяет получить ответ управления. Выберите сеть с большим MTU."
    else -> "Команда управления не выполнена."
}

private fun clientName(row: JSONObject): String = when {
    row.has("name") -> row.getString("name")
    row.has("name_b64") -> Base64.getUrlDecoder().decode(row.getString("name_b64")).toString(Charsets.UTF_8)
    else -> "Имя недоступно"
}

internal class AdministrationScreenState {
    val busy = mutableStateOf(false)
    val error = mutableStateOf("")
    val details = mutableStateOf("")
    val tab = mutableIntStateOf(0)
    val clients = mutableStateOf<List<JSONObject>?>(null)
    val sessions = mutableStateOf(emptyList<JSONObject>())
    val selected = mutableStateOf<JSONObject?>(null)
    val name = mutableStateOf("")
    val clientLimit = mutableStateOf("1")
    val admin = mutableStateOf(false)
    val settings = mutableStateOf<JSONObject?>(null)
    val dns = mutableStateOf("")
    val log = mutableStateOf("")
    val maxSessions = mutableStateOf("")
    val issued = mutableStateOf<String?>(null)
    val issuedForAdmin = mutableStateOf(false)
    val controlPorts = mutableStateOf<JSONObject?>(null)
    val firstPort = mutableStateOf("")
    val lastPort = mutableStateOf("")
    val pendingPorts = mutableStateOf<String?>(null)
    val packageId = mutableStateOf<String?>(null)
    val exportPackage = mutableStateOf<String?>(null)
}

@Composable
internal fun ServerAdministrationDialog(card: AdministrationCard, access: AdministrationAccess,
                                        model: MigaViewModel, isCurrent: (AdministrationRoute) -> Boolean, onClose: () -> Unit) {
    val context = LocalContext.current
    val latestAccess by rememberUpdatedState(access)
    val latestProfiles by rememberUpdatedState(card.profiles)
    val liveRoute by rememberUpdatedState(isCurrent)
    val controller = remember(card.id) {
        ProfileAdministration(model.adminOperations(card.id), { latestAccess }) { liveRoute(it) }
    }
    val state = remember(card.id) { model.administrationScreen(card.id) }
    val scope = rememberCoroutineScope()
    var busy by state.busy
    var error by state.error
    var details by state.details
    var routingReport by remember(card.id, access.route?.initiator) { mutableStateOf<String?>(null) }
    var tab by state.tab
    var clients by state.clients
    var sessions by state.sessions
    var selected by state.selected
    var name by state.name
    var clientLimit by state.clientLimit
    var admin by state.admin
    var settings by state.settings
    var dns by state.dns
    var log by state.log
    var maxSessions by state.maxSessions
    var issued by state.issued
    var issuedForAdmin by state.issuedForAdmin
    var confirmation by remember { mutableStateOf<Pair<String, suspend () -> Unit>?>(null) }
    var controlPorts by state.controlPorts
    var firstPort by state.firstPort
    var lastPort by state.lastPort
    var pendingPorts by state.pendingPorts
    var packageId by state.packageId
    var exportPackage by state.exportPackage

    val savePorts = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val output = exportPackage
        exportPackage = null
        if (uri != null && output != null) scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    checkNotNull(context.contentResolver.openOutputStream(uri)).bufferedWriter().use { it.write(output) }
                }
            } catch (failure: CancellationException) { throw failure }
            catch (_: Exception) { error = "Не удалось сохранить обновление портов." }
        }
    }

    fun edit(row: JSONObject?) {
        selected = row
        name = row?.let(::clientName) ?: ""
        clientLimit = row?.optLong("limit")?.toString() ?: "1"
        admin = row?.optString("role") == "admin"
    }
    fun applySettings(value: JSONObject) {
        settings = value
        dns = value.getString("dns_server")
        log = value.getString("log_level")
        maxSessions = value.getInt("max_sessions").toString()
    }
    suspend fun loadClients() {
        clients = controller.rows("client", "clients")
        val id = selected?.optString("id")
        if (id != null) edit(clients.orEmpty().firstOrNull { it.optString("id") == id })
    }
    suspend fun perform(action: suspend () -> Unit) {
        if (busy) return
        busy = true
        error = ""
        try { action() }
        catch (failure: CancellationException) { throw failure }
        catch (failure: Exception) { error = adminMessage(failure) }
        finally { busy = false }
    }
    fun run(action: suspend () -> Unit) { scope.launch { perform(action) } }
    fun portFields(): JSONObject {
        val first = firstPort.toIntOrNull()
        val last = lastPort.toIntOrNull()
        if (first == null || last == null || first < 1024 || last !in first..65535)
            throw AdministrationError("invalid_control_range")
        return JSONObject().put("first_port", first).put("last_port", last)
    }
    suspend fun readPorts() {
        val result = controller.request("control_ports", "get")
        controlPorts = result
        val range = result.getJSONArray("control_ports")
        firstPort = range.getInt(0).toString()
        lastPort = range.getInt(1).toString()
        pendingPorts = result.optString("pending_id").ifEmpty { null }
        packageId = result.optString("package_id").ifEmpty { null }
    }
    suspend fun readPortPackage(id: String) =
        controller.request("control_ports", "package", JSONObject().put("id", id)).toString()
    suspend fun applyPortPackage(id: String) {
        val text = readPortPackage(id)
        val update = withContext(Dispatchers.IO) { PortUpdate.parse(text) }
        val targets = model.portTargets(update).map { it.id }.toSet()
        for (profile in latestProfiles.filter { it.id in targets }) model.applyOnlinePorts(profile.id, text)
    }
    suspend fun waitForPorts(id: String) {
        val deadline = SystemClock.elapsedRealtime() + 35000
        while (true) {
            val state = controller.request("control_ports", "status", JSONObject().put("id", id)).getString("state")
            if (state == "committed" || state == "rolled_back") {
                pendingPorts = null
                readPorts()
                if (state == "committed") {
                    packageId = id
                    details = "Новый диапазон подтверждён. Подписанный пакет готов."
                    if (latestProfiles.isNotEmpty()) applyPortPackage(id)
                } else details = "Смена отменена. Прежний диапазон действует."
                return
            }
            if (SystemClock.elapsedRealtime() >= deadline) {
                details = "Смена ещё обрабатывается. Проверьте исход операции."
                return
            }
            delay(600)
        }
    }
    LaunchedEffect(access.route?.initiator) {
        if (access.route != null && clients == null) perform { loadClients() }
    }
    Dialog(onDismissRequest = { if (!busy) onClose() }) {
        Surface(shape = MaterialTheme.shapes.large) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Управление сервером", style = MaterialTheme.typography.titleLarge)
                Text(card.name, style = MaterialTheme.typography.bodyMedium)
                Text(access.description, style = MaterialTheme.typography.bodySmall)
                val visibleTab = if (!access.ports && tab == 4) 0 else tab
                if (access.route != null) {
                    PrimaryScrollableTabRow(selectedTabIndex = visibleTab, edgePadding = 0.dp) {
                        val tabs = listOf("Приглашения", "Сеансы", "Проверка", "Настройки") +
                            if (access.ports) listOf("Порты") else emptyList()
                        tabs.forEachIndexed { index, label ->
                            Tab(visibleTab == index, enabled = !busy, onClick = {
                                tab = index
                                details = ""
                                when (index) {
                                    1 -> run { sessions = controller.rows("session", "sessions") }
                                    3 -> run { applySettings(controller.request("settings", "get")) }
                                    4 -> run { readPorts() }
                                }
                            }, text = { Text(label) })
                        }
                    }
                }
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
                Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (access.route != null) when (visibleTab) {
                        0 -> {
                            OutlinedButton({ run { loadClients() } }, enabled = !busy) { Text("Обновить приглашения") }
                            clients.orEmpty().forEach { row ->
                                TextButton({ edit(row) }, enabled = !busy && !row.has("name_unavailable")) {
                                    val role = when (row.optString("role")) {
                                        "admin" -> "администратор"
                                        "user" -> "пользователь"
                                        else -> "роль недоступна"
                                    }
                                    Text("${clientName(row)} · $role · сеансов ${row.optInt("sessions")}")
                                }
                            }
                            HorizontalDivider()
                            Text(if (selected == null) "Новое приглашение" else "Изменение приглашения")
                            OutlinedTextField(name, { name = it }, enabled = !busy, singleLine = true, label = { Text("Имя") })
                            OutlinedTextField(clientLimit, { clientLimit = it }, enabled = !busy, singleLine = true,
                                label = { Text("Лимит (0 — общий)") })
                            Row {
                                Checkbox(admin, { admin = it }, enabled = !busy)
                                Text("Администратор", Modifier.padding(top = 12.dp))
                            }
                            Button(onClick = { run {
                                val row = selected
                                val count = clientLimit.toLongOrNull()?.takeIf { it in 0..4294967295L }
                                    ?: throw AdministrationError("invalid_limit")
                                if (name.isBlank() || name.toByteArray().size > 256 || '\u0000' in name)
                                    throw AdministrationError("invalid_invitation_name")
                                val role = if (admin) "admin" else "user"
                                val fields = JSONObject()
                                if (row == null || name != clientName(row)) fields.put("name", name)
                                if (row == null || count != row.getLong("limit")) fields.put("limit", count)
                                if (row == null || role != row.optString("role")) fields.put("role", role)
                                if (fields.length() == 0) return@run
                                if (row != null) {
                                    fields.put("id", row.getString("id"))
                                    if (row.has("revision")) fields.put("revision", row.getLong("revision"))
                                }
                                val reply = controller.request("client", if (row == null) "add" else "update", fields, true)
                                if (row == null) {
                                    issued = reply.getString("versioned_invitation")
                                    issuedForAdmin = admin
                                }
                                loadClients()
                            } }, enabled = !busy) { Text(if (selected == null) "Выдать приглашение" else "Сохранить") }
                            val row = selected
                            if (row != null) {
                                OutlinedButton({ edit(null) }, enabled = !busy) { Text("Новое приглашение") }
                                OutlinedButton({
                                    confirmation = "Отключить сеансы для выбранного приглашения?" to suspend {
                                        controller.request("client", "disconnect", JSONObject().put("id", row.getString("id")), true)
                                        loadClients()
                                    }
                                }, enabled = !busy) { Text("Отключить сеансы") }
                                OutlinedButton({
                                    confirmation = "Отозвать выбранное приглашение?" to suspend {
                                        val fields = JSONObject().put("id", row.getString("id"))
                                        if (row.has("revision")) fields.put("revision", row.getLong("revision"))
                                        controller.request("client", "revoke", fields, true)
                                        loadClients()
                                    }
                                }, enabled = !busy) { Text("Отозвать") }
                            }
                        }
                        1 -> {
                            OutlinedButton({ run { sessions = controller.rows("session", "sessions") } }, enabled = !busy) {
                                Text("Обновить сеансы")
                            }
                            if (sessions.isEmpty() && !busy) Text("Открытых сеансов нет.")
                            sessions.forEach { row ->
                                Text("${row.getString("client_id")} · ${row.getString("protocol")} · " +
                                    if (row.optString("state") == "active") "активен" else "ожидает подключения")
                                OutlinedButton({
                                    confirmation = "Отключить выбранный сеанс?" to suspend {
                                        controller.request("session", "disconnect", JSONObject().put("id", row.getString("id")), true)
                                        sessions = controller.rows("session", "sessions")
                                    }
                                }, enabled = !busy) { Text("Отключить") }
                            }
                        }
                        2 -> {
                            OutlinedButton({ run {
                                val state = controller.request("server", "status")
                                val version = state.getString("version")
                                details = "Версия $version. Сеансов ${state.getInt("sessions")} из ${state.getInt("max_sessions")}."
                            } }, enabled = !busy) { Text("Состояние и версия") }
                            OutlinedButton({ run {
                                val network = controller.request("server", "network")
                                details = "Интерфейс ${network.getString("interface")}\n" +
                                    "Ошибки UDP (приём / отправка): ${network.getLong("udp_receive_errors")} / ${network.getLong("udp_send_errors")}\n" +
                                    "Ошибки TUN (чтение / запись): ${network.getLong("tun_read_errors")} / ${network.getLong("tun_write_errors")}"
                            } }, enabled = !busy) { Text("Проверить сеть") }
                            OutlinedButton({ run {
                                val time = controller.request("server", "time")
                                val ntp = if (time.isNull("ntp_synchronized")) "недоступна"
                                    else if (time.getBoolean("ntp_synchronized")) "подтверждена" else "не подтверждена"
                                val request = when (time.optString("sync_request")) {
                                    "running" -> " Синхронизация запущена."
                                    "failed" -> " Команда синхронизации завершилась с ошибкой."
                                    "requested" -> " Команда синхронизации выполнена."
                                    else -> ""
                                }
                                details = "${Instant.ofEpochSecond(time.getLong("unix_time"))}\nСинхронизация NTP $ntp.$request"
                            } }, enabled = !busy) { Text("Проверить время") }
                            OutlinedButton({
                                confirmation = "Запустить синхронизацию часов на сервере?" to suspend {
                                    controller.request("server", "sync_time", mutation = true)
                                    details = "Запрос принят. Для проверки обновите состояние часов."
                                }
                            }, enabled = !busy) { Text("Синхронизировать время") }
                            OutlinedButton({ run {
                                details = if (controller.verifyUdp(context)) "Сервер и клиент обменялись проверенными UDP-пакетами."
                                    else "Ответ UDP не получен."
                            } }, enabled = !busy) { Text("Проверить UDP") }
                            if (details.isNotEmpty()) Text(details)
                            val ssh = access.route as? AdministrationRoute.Ssh
                            OutlinedButton({
                                if (ssh != null) run {
                                    routingReport = null
                                    routingReport = ssh.connection.routingReport(context, ssh.identity) { liveRoute(ssh) }
                                }
                            }, enabled = !busy && ssh != null) {
                                Text(if (routingReport == null) "Проверить маршрутизацию" else "Повторить проверку")
                            }
                            if (ssh == null) Text("Для проверки маршрутизации подключитесь по SSH.")
                            routingReport?.let { report ->
                                Text("Маршрутизация на VPS", style = MaterialTheme.typography.titleMedium)
                                OutlinedButton({
                                    val clip = ClipData.newPlainText("Маршрутизация MIGA", report)
                                    clip.description.extras = PersistableBundle().apply {
                                        putBoolean("android.content.extra.IS_SENSITIVE", true)
                                    }
                                    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
                                }, enabled = !busy) { Text("Скопировать отчёт") }
                                val lines = remember(report) { report.lines() }
                                LazyColumn(Modifier.heightIn(max = 320.dp).horizontalScroll(rememberScrollState())) {
                                    items(lines.size) { Text(lines[it], softWrap = false, style = MaterialTheme.typography.bodySmall) }
                                }
                            }
                        }
                        4 -> {
                            OutlinedButton({ run { readPorts() } }, enabled = !busy) { Text("Обновить диапазон") }
                            val original = controlPorts
                            if (original != null) {
                                val range = original.getJSONArray("control_ports")
                                Text("Действующий диапазон ${range.getInt(0)}–${range.getInt(1)}")
                                OutlinedTextField(firstPort, { firstPort = it.take(5) }, enabled = !busy,
                                    singleLine = true, label = { Text("Первый порт") })
                                OutlinedTextField(lastPort, { lastPort = it.take(5) }, enabled = !busy,
                                    singleLine = true, label = { Text("Последний порт") })
                                OutlinedButton({ run {
                                    val checked = controller.request("control_ports", "check", portFields())
                                    details = "Диапазон доступен. Резерв для сеансов ${checked.getInt("available")}."
                                } }, enabled = !busy) { Text("Проверить диапазон") }
                                OutlinedButton({
                                    confirmation = "Сменить управляющие порты после проверки нового входа?" to suspend {
                                        val fields = portFields().put("revision", original.getLong("revision"))
                                        val id = controller.beginControlPorts(context, fields) { pendingPorts = it }
                                        waitForPorts(id)
                                    }
                                }, enabled = !busy) { Text("Сменить диапазон") }
                                pendingPorts?.let { id ->
                                    OutlinedButton({ run { waitForPorts(id) } }, enabled = !busy) { Text("Проверить исход") }
                                }
                                packageId?.let { id ->
                                    if (card.profiles.isNotEmpty()) {
                                        OutlinedButton({ run { applyPortPackage(id) } }, enabled = !busy) { Text("Обновить профили") }
                                    }
                                    OutlinedButton({ run {
                                        exportPackage = readPortPackage(id)
                                        savePorts.launch("miga-control-ports.miga-ports")
                                    } }, enabled = !busy) { Text("Сохранить пакет") }
                                }
                            }
                            if (details.isNotEmpty()) Text(details)
                        }
                        3 -> {
                            OutlinedButton({ run { applySettings(controller.request("settings", "get")) } }, enabled = !busy) {
                                Text("Обновить настройки")
                            }
                            val original = settings
                            if (original != null) {
                                OutlinedTextField(dns, { dns = it }, enabled = !busy, singleLine = true,
                                    label = { Text("Сервер DNS (IPv4)") })
                                var showLevels by remember { mutableStateOf(false) }
                                Box {
                                    OutlinedButton({ showLevels = true }, enabled = !busy) { Text("Журналирование: $log") }
                                    DropdownMenu(showLevels, { showLevels = false }) {
                                        listOf("none", "error", "warning", "info", "debug").forEach { level ->
                                            DropdownMenuItem(text = { Text(level) }, onClick = { log = level; showLevels = false })
                                        }
                                    }
                                }
                                OutlinedTextField(maxSessions, { maxSessions = it }, enabled = !busy, singleLine = true,
                                    label = { Text("Максимум сеансов") })
                                Button(onClick = { run {
                                    val count = maxSessions.toIntOrNull()?.takeIf { it in 1..512 }
                                        ?: throw AdministrationError("invalid_limit")
                                    val fields = JSONObject().put("revision", original.getLong("revision"))
                                    if (dns.trim() != original.getString("dns_server")) fields.put("dns_server", dns.trim())
                                    if (log != original.getString("log_level")) fields.put("log_level", log)
                                    if (count != original.getInt("max_sessions")) fields.put("max_sessions", count)
                                    if (fields.length() > 1) {
                                        applySettings(controller.request("settings", "set", fields, true))
                                        details = "Настройки применены и сохранены."
                                    }
                                } }, enabled = !busy) { Text("Применить") }
                            }
                            if (details.isNotEmpty()) Text(details)
                        }
                    }
                }
                TextButton(onClose, enabled = !busy) { Text("Закрыть") }
            }
        }
    }
    confirmation?.let { (message, action) ->
        AlertDialog(onDismissRequest = { confirmation = null }, text = { Text(message) },
            confirmButton = { TextButton({ confirmation = null; run(action) }) { Text("Подтвердить") } },
            dismissButton = { TextButton({ confirmation = null }) { Text("Отмена") } })
    }
    issued?.let { invitation ->
        AlertDialog(onDismissRequest = { issued = null }, title = { Text("Приглашение выдано") },
            text = { Text(if (issuedForAdmin) "Приглашение даёт право администрировать сервер. Передавайте его только получателю."
                else "Передавайте приглашение только получателю.") },
            confirmButton = { TextButton({
                val code = ClipData.newPlainText("Приглашение MIGA", invitation)
                code.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
                context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(code)
                issued = null
            }) { Text("Скопировать") } },
            dismissButton = { TextButton({ issued = null }) { Text("Закрыть") } })
    }
}
