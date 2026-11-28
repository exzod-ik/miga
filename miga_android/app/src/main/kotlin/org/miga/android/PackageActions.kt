package org.miga.android

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun PackageActions(saved: SavedSettings, locked: Boolean, model: MigaViewModel,
    adding: Boolean = false, externalFile: android.net.Uri? = null,
    onFinish: () -> Unit = {}, onFileConsumed: () -> Unit = {}) {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf("") }
    var exporting by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var pack by remember { mutableStateOf<UserPackage?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = model.pendingPackageExport
        model.pendingPackageExport = null
        if (uri != null && bytes == null) message = "Повторите экспорт после перезапуска приложения"
        if (uri != null && bytes != null) scope.launch {
            busy = true
            try {
                withContext(Dispatchers.IO) { requireNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(bytes) } }
                message = "Пакет сохранён"
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { message = "Не удалось записать файл целиком. Повторите экспорт." }
            finally { busy = false }
        }
    }
    suspend fun read(uri: android.net.Uri) {
        pack = null
        busy = true
        try {
            pack = withContext(Dispatchers.IO) {
                require(uri.scheme == "content")
                requireNotNull(resolver.openInputStream(uri)).use(UserPackageCodec::read)
            }
            message = ""
        } catch (ex: CancellationException) { throw ex }
        catch (_: Exception) { message = "Не удалось прочитать файл .miga. Проверьте формат, доступ и размер (до 1 МиБ)." }
        finally { busy = false }
    }
    val open = rememberLauncherForActivityResult(OpenMigaDocument()) { uri ->
        if (uri != null) scope.launch { read(uri) }
    }
    LaunchedEffect(externalFile) {
        if (externalFile != null) {
            read(externalFile)
            onFileConsumed()
        }
    }
    if (adding) {
        Button(onClick = { open.launch(arrayOf("*/*")) }, enabled = !busy && !locked,
            modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) { Text("Открыть файл .miga") }
    } else Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { open.launch(arrayOf("*/*")) }, enabled = !busy && !locked) { Text("Импорт .miga") }
        OutlinedButton(onClick = { exporting = true }, enabled = !busy && saved.profiles.isNotEmpty()) { Text("Экспорт .miga") }
    }
    if (message.isNotEmpty()) Text(message)
    if (exporting) {
        var selected by remember { mutableStateOf(setOfNotNull(saved.activeProfileId ?: saved.profiles.firstOrNull()?.id)) }
        var access by remember { mutableStateOf(emptySet<String>()) }
        var review by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!busy) exporting = false },
            title = { Text(if (review) "Проверить состав файла" else "Выбрать серверы") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                if (!review) TextButton(onClick = { selected = saved.profiles.map { it.id }.toSet() }) { Text("Выбрать все") }
                saved.profiles.filter { !review || it.id in selected }.forEach { profile ->
                    if (!review) {
                        Option("${profile.name} · ${profile.address}:${profile.firstPort}–${profile.lastPort}", profile.id in selected) { checked ->
                            selected = if (checked) selected + profile.id else selected - profile.id
                            if (!checked) access = access - profile.id
                        }
                        if (profile.id in selected && !profile.requiresInvitation)
                            Option("Включить текущее приглашение", profile.id in access) {
                                access = if (it) access + profile.id else access - profile.id
                            }
                    } else {
                        Text(profile.name, style = MaterialTheme.typography.titleMedium)
                        Text("${profile.address} · UDP ${profile.firstPort}–${profile.lastPort}")
                        Text(if (profile.id in access) "Настройки и копия доступа" else "Только настройки")
                        Text("Приложения: ${saved.assignments.values.count { it == profile.id }}, " +
                            "IPv4: ${saved.ipv4Rules.count { it.profileId == profile.id }}, домены: ${saved.domainRules.count { it.profileId == profile.id }}")
                    }
                }
                if (review) {
                    val primary = saved.full.profileId ?: saved.activeProfileId
                    saved.profiles.find { it.id == primary && it.id in selected }?.let {
                        Text("Основной сервер: ${it.name}. Режим: " + if (saved.full.enabled) "полный" else "по правилам")
                    }
                }
                if (access.isNotEmpty()) Text("Файл содержит действующий доступ в открытом виде. Получатель делит лимит подключений и отзыв с владельцем приглашения.")
                if (error.isNotEmpty()) Text(error)
            } },
            confirmButton = { TextButton(enabled = selected.isNotEmpty() && !busy, onClick = {
                if (!review) review = true else scope.launch {
                    busy = true
                    try {
                        model.pendingPackageExport = withContext(Dispatchers.IO) { model.exportPackage(selected, access) }
                        save.launch("miga-user.miga")
                        exporting = false
                    } catch (ex: CancellationException) { throw ex }
                    catch (_: Exception) { model.pendingPackageExport = null; error = "Не удалось подготовить выбранные профили" }
                    finally { busy = false }
                }
            }) { Text(if (review) "Сохранить файл" else "Предпросмотр") } },
            dismissButton = { TextButton(enabled = !busy, onClick = { if (review) review = false else exporting = false }) {
                Text(if (review) "Назад" else "Отмена")
            } })
    }
    pack?.let { incoming ->
        var replace by remember(incoming) { mutableStateOf(false) }
        var routing by remember(incoming) { mutableStateOf(saved.profiles.isEmpty() && incoming.routing != null) }
        key(incoming, replace, routing, saved) {
            var preview by remember { mutableStateOf<PackagePreview?>(null) }
            var error by remember { mutableStateOf("") }
            LaunchedEffect(Unit) {
                try { preview = withContext(Dispatchers.IO) { model.previewPackage(incoming, replace, routing) } }
                catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { error = ex.message ?: "Не удалось проверить файл" }
            }
            AlertDialog(onDismissRequest = { if (!busy) pack = null }, title = { Text("Предпросмотр импорта") },
                text = { LazyColumn(Modifier.heightIn(max = 480.dp)) {
                    item {
                        Text("Область файла", style = MaterialTheme.typography.titleMedium)
                        incoming.servers.forEach { server ->
                            Text("${server.name} · ${server.host}:${server.first}–${server.last}")
                        }
                        Option(if (incoming.legacy) "Заменить текущее приглашение при конфликте"
                            else "Заменить правила только перечисленных серверов", replace, !busy) { replace = it }
                        if (incoming.routing != null) Option("Применить основной сервер и режим из файла", routing, !busy) { routing = it }
                        if (!replace) Text("Дополнение сохраняет локальные назначения при конфликте.")
                        if (incoming.servers.any { it.invitation != null }) Text("В файле есть копия клиентского доступа с общим лимитом и отзывом.")
                        if (error.isNotEmpty()) Text(error)
                        if (preview == null && error.isEmpty()) Text("Проверяем изменения…")
                    }
                    items(preview?.changes.orEmpty()) { Text(it) }
                } },
                confirmButton = { TextButton(enabled = preview != null && !busy && !locked, onClick = {
                    val p = preview ?: return@TextButton
                    busy = true
                    model.applyPackage(p, { busy = false; pack = null; message = "Импорт завершён"; onFinish() },
                        { busy = false; error = it })
                }) { Text(if (replace) "Подтвердить замену" else "Применить дополнение") } },
                dismissButton = { TextButton(enabled = !busy, onClick = { pack = null }) { Text("Отмена") } })
        }
    }
}

@Composable private fun Option(label: String, checked: Boolean, enabled: Boolean = true, change: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = checked, onCheckedChange = change, enabled = enabled)
        Text(label)
    }
}
