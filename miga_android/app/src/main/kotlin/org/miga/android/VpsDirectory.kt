package org.miga.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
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
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.launch
import kotlinx.coroutines.CancellationException
import androidx.compose.ui.text.input.PasswordVisualTransformation
import java.net.URI
import java.util.UUID

private data class Vps(val id: String, val name: String, val host: String, val port: Int, val user: String, val identity: VpnIdentity? = null, val pin: String = "") {
    fun uri() = URI("ssh", user.ifBlank { null }, host, port, null, null, null)
    fun json() = JSONObject().put("id", id).put("name", name).put("host", host).put("port", port).put("user", user).put("pin", pin).apply {
        identity?.let { put("vpnHost", it.host); put("vpnKey", it.publicKey) }
    }
}

@Composable internal fun VpsDirectory() {
    val context = LocalContext.current
    val store = remember { context.getSharedPreferences("vps_directory", 0) }
    var rows by remember {
        val array = JSONArray(store.getString("servers", "[]"))
        mutableStateOf(List(array.length()) { index -> array.getJSONObject(index).let {
            Vps(it.getString("id"), it.getString("name"), it.getString("host"), it.getInt("port"), it.getString("user"),
                if (it.has("vpnKey")) VpnIdentity(it.getString("vpnHost"), it.getString("vpnKey")) else null, it.optString("pin"))
        } })
    }
    fun save(next: List<Vps>) {
        store.edit().putString("servers", JSONArray(next.map { it.json() }).toString()).apply()
        rows = next
    }
    var edit by rememberSaveable { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    var verifying by remember { mutableStateOf<Vps?>(null) }
    var removing by remember { mutableStateOf<Vps?>(null) }
    var message by remember { mutableStateOf("") }
    if (rows.isEmpty()) Text("Список VPS пуст")
    rows.forEach { row -> key(row.id) {
        var menu by remember { mutableStateOf(false) }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(row.name, style = MaterialTheme.typography.titleMedium)
                Text(row.uri().rawAuthority)
                if (row.identity != null) Text("Права MIGA подтверждены", style = MaterialTheme.typography.bodySmall)
            }
            Box {
                IconButton({ menu = true }, Modifier.semantics { contentDescription = "Действия VPS ${row.name}" }) { Text("⋮") }
                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem(text = { Text("Открыть в SSH-клиенте") }, onClick = {
                        menu = false
                        try { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(row.uri().toASCIIString()))) }
                        catch (_: ActivityNotFoundException) { message = "На устройстве нет приложения для SSH-ссылок" }
                        catch (_: SecurityException) { message = "Android запретил открыть SSH-клиент" }
                    })
                    DropdownMenuItem(text = { Text("Проверить права MIGA") }, onClick = { menu = false; verifying = row })
                    DropdownMenuItem(text = { Text("Изменить") }, onClick = { menu = false; edit = row.id })
                    DropdownMenuItem(text = { Text("Удалить из списка") }, onClick = { menu = false; removing = row })
                }
            }
        }
        HorizontalDivider()
    } }
    Button(onClick = { edit = "" }) { Text("Добавить VPS") }
    if (message.isNotEmpty()) Text(message)
    verifying?.let { row ->
        var pin by remember(row.id) { mutableStateOf(row.pin) }
        var password by remember(row.id) { mutableStateOf("") }
        var busy by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!busy) verifying = null },
            title = { Text("Проверить права на ${row.name}") },
            text = { Column {
                Text("Введите отпечаток SSH-хоста из доверенного источника и пароль для ${row.uri().rawAuthority}.")
                OutlinedTextField(pin, { pin = it }, label = { Text("SHA256 SSH-хоста") }, singleLine = true, enabled = !busy)
                OutlinedTextField(password, { password = it }, label = { Text("Пароль на эту проверку") },
                    singleLine = true, enabled = !busy, visualTransformation = PasswordVisualTransformation())
                if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = !busy && pin.isNotBlank() && password.isNotBlank(), onClick = {
                busy = true
                scope.launch {
                    try {
                        val proof = VpsAccess.verify(row.host, row.port, row.user, pin, password)
                        save(rows.map { if (it.id == row.id) row.copy(identity = proof, pin = pin.trim()) else it })
                        verifying = null
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) {
                        save(rows.map { if (it.id == row.id) row.copy(identity = null) else it })
                        error = e.message ?: "Проверка не выполнена"
                    } finally { password = ""; busy = false }
                }
            }) { Text("Проверить") } },
            dismissButton = { TextButton({ verifying = null }, enabled = !busy) { Text("Отмена") } })
    }
    removing?.let { row ->
        AlertDialog(onDismissRequest = { removing = null }, title = { Text("Удалить «${row.name}» из списка на устройстве?") },
            confirmButton = { TextButton({ save(rows.filterNot { it.id == row.id }); removing = null }) { Text("Удалить") } },
            dismissButton = { TextButton({ removing = null }) { Text("Отмена") } })
    }
    edit?.let { id -> key(id) {
        val row = rows.find { it.id == id }
        var name by rememberSaveable { mutableStateOf(row?.name.orEmpty()) }
        var host by rememberSaveable { mutableStateOf(row?.host.orEmpty()) }
        var port by rememberSaveable { mutableStateOf(row?.port?.toString() ?: "22") }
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
                val updated = if (row != null && row.uri() == value.uri()) value.copy(identity = row.identity, pin = row.pin) else value
                save(if (row == null) rows + updated else rows.map { if (it.id == updated.id) updated else it })
                edit = null
            }) { Text("Сохранить") } }, dismissButton = { TextButton({ edit = null }) { Text("Отмена") } })
    } }
}
