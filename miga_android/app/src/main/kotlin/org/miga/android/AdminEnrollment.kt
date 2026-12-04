package org.miga.android

import android.content.Context
import android.content.SharedPreferences
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import org.json.JSONObject

internal data class PendingAdminRequest(val endpoint: AdminEndpoint, val requestId: String) {
    init { require(requestId.matches(Regex("[0-9a-f]{32}"))) }
}

internal class PendingAdminRequests(context: Context) {
    private val prefs = context.getSharedPreferences("miga_admin_pending", 0)

    fun list(): List<PendingAdminRequest> = prefs.all.values.mapNotNull {
        runCatching {
            val json = JSONObject(it as String)
            PendingAdminRequest(AdminEndpoint.parse(json), json.getString("request"))
        }.getOrNull()
    }.sortedBy { it.endpoint.host }

    fun observe() = prefs.observeValues(::list)

    fun save(request: PendingAdminRequest) = synchronized(changes) {
        val data = request.endpoint.json().put("request", request.requestId)
        check(prefs.edit().putString(request.endpoint.installation, data.toString()).commit())
    }

    fun remove(request: PendingAdminRequest) = synchronized(changes) {
        if (list().contains(request)) check(prefs.edit().remove(request.endpoint.installation).commit())
    }

    fun finish(answer: AdminEnrollmentStatus, profiles: AdminProfiles, requirePending: Boolean = true): Boolean = synchronized(changes) {
        if (requirePending && !list().contains(answer.request)) return@synchronized false
        when (answer) {
            is AdminEnrollmentStatus.Waiting -> return@synchronized false
            is AdminEnrollmentStatus.Approved -> profiles.save(answer.request.endpoint, answer.grant)
            is AdminEnrollmentStatus.Closed -> Unit
        }
        remove(answer.request)
        true
    }

    private companion object { val changes = Any() }
}

internal fun <T> SharedPreferences.observeValues(read: () -> T) = callbackFlow {
    val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> trySend(read()) }
    registerOnSharedPreferenceChangeListener(listener)
    trySend(read())
    awaitClose { unregisterOnSharedPreferenceChangeListener(listener) }
}.distinctUntilChanged()

internal sealed interface AdminEnrollmentStatus {
    val request: PendingAdminRequest
    data class Waiting(override val request: PendingAdminRequest, val code: String, val expires: Long?) : AdminEnrollmentStatus
    data class Approved(override val request: PendingAdminRequest, val grant: String) : AdminEnrollmentStatus
    data class Closed(override val request: PendingAdminRequest, val state: String) : AdminEnrollmentStatus
}

internal suspend fun AdminClient.checkEnrollment(request: PendingAdminRequest, operation: String = "invite_status"): AdminEnrollmentStatus = try {
    val payload = call(operation, JSONObject().put("request", request.requestId)) as JSONObject
    readEnrollmentStatus(request.endpoint, payload, request.requestId)
} catch (error: AdminCommandFailure) {
    if (error.reason in setOf("request_not_found", "installation_removed")) AdminEnrollmentStatus.Closed(request, error.reason)
    else throw error
}

internal fun readEnrollmentStatus(endpoint: AdminEndpoint, body: JSONObject, expected: String? = null): AdminEnrollmentStatus {
    val request = PendingAdminRequest(endpoint, body.getString("id"))
    require(expected == null || expected == request.requestId)
    return when (val state = body.getString("state")) {
        "pending" -> AdminEnrollmentStatus.Waiting(request, body.getString("code").also {
            require(it.matches(Regex("[0-9]{8}")))
        }, body.optLong("expires", 0L).takeIf { it > 0 })
        "approved" -> AdminEnrollmentStatus.Approved(request, body.getString("grant_id").also {
            require(it.matches(Regex("[0-9a-f]{32}")))
        })
        "rejected", "revoked", "closed", "expired", "superseded", "cancelled" -> AdminEnrollmentStatus.Closed(request, state)
        else -> throw IllegalArgumentException("Неизвестное состояние запроса")
    }
}

internal fun adminEnrollmentCodeExpiry(expires: Long?, zone: java.time.ZoneId = java.time.ZoneId.systemDefault()): String =
    if (expires == null) "Срок кода не указан"
    else "Код действует до " + adminLocalDateTime(expires, zone) + " (не более 10 минут)"

@Composable
internal fun AdminEnrollmentScreen(
    invitation: AdminInvitation?,
    resumed: PendingAdminRequest?,
    onBack: () -> Unit,
    onPending: (PendingAdminRequest) -> Unit,
    onOpened: (AdminProfile) -> Unit
) {
    val endpoint = resumed?.endpoint ?: invitation?.endpoint ?: return
    val context = LocalContext.current.applicationContext
    val client = remember(endpoint) { AdminClient(context, endpoint) }
    val requests = remember { PendingAdminRequests(context) }
    val profiles = remember { AdminProfiles(context) }
    val scope = rememberCoroutineScope()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var pending by remember(endpoint, invitation?.id) { mutableStateOf(resumed) }
    var state by remember(endpoint, invitation?.id) { mutableStateOf<AdminEnrollmentStatus?>(null) }
    var busy by remember { mutableStateOf(false) }
    var retry by remember { mutableIntStateOf(0) }
    var problem by remember { mutableStateOf("") }
    var forget by remember { mutableStateOf(false) }
    val latestOnPending by rememberUpdatedState(onPending)
    val latestOnOpened by rememberUpdatedState(onOpened)
    BackHandler { if (!busy) onBack() }

    suspend fun accept(answer: AdminEnrollmentStatus, submitted: Boolean = false) {
        when (answer) {
            is AdminEnrollmentStatus.Waiting -> {
                val changed = pending != answer.request
                if (changed) {
                    withContext(Dispatchers.IO) { requests.save(answer.request) }
                }
                state = answer
                pending = answer.request
                if (changed) latestOnPending(answer.request)
            }
            is AdminEnrollmentStatus.Approved -> {
                val saved = withContext(Dispatchers.IO) { requests.finish(answer, profiles, requirePending = !submitted) }
                if (!saved && withContext(Dispatchers.IO) { profiles.list().none { it.endpoint == endpoint && it.grant == answer.grant } }) return
                latestOnOpened(AdminProfile(endpoint, answer.grant))
            }
            is AdminEnrollmentStatus.Closed -> {
                withContext(Dispatchers.IO) { requests.finish(answer, profiles, requirePending = !submitted) }
                state = answer
                pending = null
            }
        }
    }

    fun failure(error: Exception) = when ((error as? AdminCommandFailure)?.reason) {
        "invalid_invitation", "invitation_unavailable", "invitation_expired" ->
            "Приглашение недоступно. Попросите администратора проверить его или прислать новое."
        "installation_removed" -> "Установка MIGA на этом VPS удалена."
        "request_not_found" -> "В этом VPS запрос больше не найден."
        else -> "Нет ответа от VPS. Проверьте соединение и повторите проверку."
    }

    suspend fun submit(invite: AdminInvitation) {
        busy = true
        problem = ""
        try {
            val answer = client.call("invite_submit", JSONObject().put("invitation", invite.id)
                .put("token", invite.token).put("label", "Мой телефон")) as JSONObject
            accept(readEnrollmentStatus(endpoint, answer), submitted = true)
        } catch (error: CancellationException) { throw error }
        catch (error: Exception) { problem = failure(error) }
        finally { busy = false }
    }

    LaunchedEffect(invitation?.id, resumed?.requestId) {
        if (invitation != null && pending == null && state == null && !busy) submit(invitation)
    }

    LaunchedEffect(lifecycle, pending?.requestId, retry, busy, forget) {
        val request = pending ?: return@LaunchedEffect
        if (busy || forget) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                try {
                    val answer = client.checkEnrollment(request)
                    accept(answer)
                    problem = ""
                    if (answer !is AdminEnrollmentStatus.Waiting) break
                    delay(2500)
                } catch (error: CancellationException) { throw error }
                catch (error: Exception) {
                    problem = failure(error)
                    delay(5000)
                }
            }
        }
    }

    Header("Администрирование VPS", onBack = { if (!busy) onBack() })
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(endpoint.host, style = MaterialTheme.typography.titleLarge)
            Text("Административный доступ MIGA", style = MaterialTheme.typography.bodyMedium)
        }
    }
    val waiting = state as? AdminEnrollmentStatus.Waiting
    val closed = state as? AdminEnrollmentStatus.Closed
    when {
        pending != null -> {
            Text("Подтвердите на устройстве администратора", style = MaterialTheme.typography.titleMedium)
            if (waiting != null) {
                Text("Код этого телефона", style = MaterialTheme.typography.labelLarge)
                Text(waiting.code, style = MaterialTheme.typography.headlineLarge)
                Text(adminEnrollmentCodeExpiry(waiting.expires), style = MaterialTheme.typography.bodySmall)
            } else Text("Проверяем состояние запроса…")
            Text("Попросите администратора, который выдал приглашение, сверить этот код и подтвердить устройство в MIGA.")
            Text("Попросите администратора открыть своё приглашение. После подтверждения управление откроется здесь автоматически.")
            OutlinedButton(onClick = { retry++ }, enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text("Проверить сейчас")
            }
            val request = pending
            OutlinedButton(onClick = {
                if (request == null) return@OutlinedButton
                busy = true
                scope.launch {
                    try {
                        accept(client.checkEnrollment(request, "invite_request_cancel"))
                        problem = ""
                    } catch (error: CancellationException) { throw error }
                    catch (_: Exception) { forget = true }
                    finally { busy = false }
                }
            }, enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Отменить запрос") }
            Text("Можно закрыть экран и продолжить через «Серверы → Управление VPS».")
        }
        closed != null -> {
            Text(when (closed.state) {
                "expired" -> "Срок запроса истёк"
                "revoked" -> "Административный доступ отозван"
                "superseded" -> "Приглашение уже использовано на другом устройстве"
                "cancelled" -> "Запрос отменён"
                "rejected" -> "Администратор отклонил запрос"
                "installation_removed", "request_not_found" -> "Запрос больше недоступен"
                else -> "Запрос закрыт"
            }, style = MaterialTheme.typography.titleMedium)
            Text("Чтобы попробовать снова, откройте действующее приглашение от администратора.")
            Button(onClick = onBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("К списку VPS") }
        }
        invitation != null -> {
            Text("Добавить управление на этот телефон", style = MaterialTheme.typography.titleMedium)
            Text("Администратор сверит код, который появится после отправки, и подтвердит устройство.")
            Button(enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp), onClick = {
                scope.launch { submit(invitation) }
            }) { Text(if (busy) "Отправляем…" else "Повторить отправку") }
        }
    }
    if (forget) AlertDialog(onDismissRequest = { forget = false },
        title = { Text("Не удалось отменить запрос на VPS") },
        text = { Text("Можно удалить запись с этого телефона. Запрос на сервере может остаться доступен администратору.") },
        dismissButton = { TextButton(onClick = { forget = false }) { Text("Оставить запись") } },
        confirmButton = { TextButton(onClick = {
            val request = pending ?: return@TextButton
            busy = true
            scope.launch {
                try {
                    withContext(Dispatchers.IO) { requests.remove(request) }
                    onBack()
                } catch (error: CancellationException) { throw error }
                catch (error: Exception) { problem = failure(error); forget = false }
                finally { busy = false }
            }
        }, enabled = !busy) { Text("Удалить с телефона") } })
    if (problem.isNotEmpty()) Text(problem, color = MaterialTheme.colorScheme.error)
}
