package org.miga.android

import android.content.Context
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

    fun save(request: PendingAdminRequest) {
        val data = request.endpoint.json().put("request", request.requestId)
        check(prefs.edit().putString(request.endpoint.installation, data.toString()).commit())
    }

    fun remove(request: PendingAdminRequest) {
        check(prefs.edit().remove(request.endpoint.installation).commit())
    }
}

internal sealed interface AdminEnrollmentStatus {
    data class Waiting(val request: PendingAdminRequest, val code: String) : AdminEnrollmentStatus
    data class Approved(val request: PendingAdminRequest, val grant: String) : AdminEnrollmentStatus
    data class Closed(val request: PendingAdminRequest, val state: String) : AdminEnrollmentStatus
}

internal fun readEnrollmentStatus(endpoint: AdminEndpoint, body: JSONObject, expected: String? = null): AdminEnrollmentStatus {
    val request = PendingAdminRequest(endpoint, body.getString("id"))
    require(expected == null || expected == request.requestId)
    return when (val state = body.getString("state")) {
        "pending" -> AdminEnrollmentStatus.Waiting(request, body.getString("code").also {
            require(it.matches(Regex("[0-9]{8}")))
        })
        "approved" -> AdminEnrollmentStatus.Approved(request, body.getString("grant_id").also {
            require(it.matches(Regex("[0-9a-f]{32}")))
        })
        "rejected", "revoked", "closed", "expired", "superseded", "cancelled" -> AdminEnrollmentStatus.Closed(request, state)
        else -> throw IllegalArgumentException("Неизвестное состояние запроса")
    }
}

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
    val latestOnPending by rememberUpdatedState(onPending)
    val latestOnOpened by rememberUpdatedState(onOpened)
    BackHandler { if (!busy) onBack() }

    suspend fun accept(answer: AdminEnrollmentStatus) {
        when (answer) {
            is AdminEnrollmentStatus.Waiting -> {
                if (pending != answer.request) {
                    withContext(Dispatchers.IO) { requests.save(answer.request) }
                    latestOnPending(answer.request)
                }
                state = answer
                pending = answer.request
            }
            is AdminEnrollmentStatus.Approved -> {
                withContext(Dispatchers.IO) {
                    profiles.save(endpoint, answer.grant)
                    requests.remove(answer.request)
                }
                latestOnOpened(AdminProfile(endpoint, answer.grant))
            }
            is AdminEnrollmentStatus.Closed -> {
                withContext(Dispatchers.IO) { requests.remove(answer.request) }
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

    LaunchedEffect(lifecycle, pending?.requestId, retry) {
        val request = pending ?: return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                try {
                    val payload = client.call("invite_status", JSONObject().put("request", request.requestId)) as JSONObject
                    val answer = readEnrollmentStatus(endpoint, payload, request.requestId)
                    accept(answer)
                    problem = ""
                    if (answer !is AdminEnrollmentStatus.Waiting) break
                    delay(2500)
                } catch (error: CancellationException) { throw error }
                catch (error: Exception) {
                    val reason = (error as? AdminCommandFailure)?.reason
                    if (reason == "request_not_found" || reason == "installation_removed") {
                        accept(AdminEnrollmentStatus.Closed(request, reason))
                        break
                    }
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
            } else Text("Проверяем состояние запроса…")
            Text("Попросите администратора, который выдал приглашение, сверить этот код и подтвердить устройство в MIGA.")
            Text("На Android администратор открывает выданное приглашение и нажимает «Проверить запросы». Управление откроется здесь автоматически.")
            OutlinedButton(onClick = { retry++ }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text("Проверить сейчас")
            }
            Text("Можно закрыть экран и продолжить через «Серверы → Управление VPS».")
        }
        closed != null -> {
            Text(when (closed.state) {
                "expired" -> "Срок запроса истёк"
                "revoked" -> "Административный доступ отозван"
                "superseded" -> "Приглашение уже использовано на другом устройстве"
                "cancelled" -> "Администратор отменил приглашение"
                "installation_removed", "request_not_found" -> "Запрос больше недоступен"
                else -> "Запрос закрыт"
            }, style = MaterialTheme.typography.titleMedium)
            Text("Чтобы попробовать снова, откройте действующее приглашение от администратора.")
            Button(onClick = onBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("К списку VPS") }
        }
        invitation != null -> {
            Text("Добавить управление на этот телефон", style = MaterialTheme.typography.titleMedium)
            Text("Отправьте запрос. Администратор сверит код, который появится здесь, и подтвердит устройство.")
            Button(enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp), onClick = {
                busy = true
                problem = ""
                scope.launch {
                    try {
                        val answer = client.call("invite_submit", JSONObject()
                            .put("invitation", invitation.id).put("token", invitation.token)
                            .put("label", "Мой телефон")) as JSONObject
                        accept(readEnrollmentStatus(endpoint, answer))
                    } catch (error: CancellationException) { throw error }
                    catch (error: Exception) { problem = failure(error) }
                    finally { busy = false }
                }
            }) { Text(if (busy) "Отправляем…" else "Отправить запрос с телефона") }
        }
    }
    if (problem.isNotEmpty()) Text(problem, color = MaterialTheme.colorScheme.error)
}
