package org.miga.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.os.PersistableBundle
import androidx.compose.foundation.Image
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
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
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private class SharedAccess(val invitation: String, val qr: Bitmap)

@Composable
internal fun PackageActions(saved: SavedSettings, locked: Boolean, model: MigaViewModel,
    adding: Boolean = false, externalFile: android.net.Uri? = null,
    onFinish: () -> Unit = {}, onFileConsumed: () -> Unit = {},
    onAdminInvitation: (AdminInvitation) -> Unit, adminOnly: Boolean = false, startWithQr: Boolean = false) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf("") }
    var exporting by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var pack by remember { mutableStateOf<UserPackage?>(null) }
    var qrSource by remember { mutableStateOf(startWithQr) }
    var qrError by remember { mutableStateOf("") }
    var pastedInput by remember { mutableStateOf<String?>(null) }
    var pasteError by remember { mutableStateOf("") }
    var accessQr by remember { mutableStateOf<SharedAccess?>(null) }
    var showShareProfiles by remember { mutableStateOf(false) }
    val accessProfiles = saved.vpnProfiles
    fun showAccess(profile: ServerProfile) {
        scope.launch {
            busy = true
            try {
                accessQr = withContext(Dispatchers.IO) {
                    val invitation = model.exportInvitation(profile.id)
                    SharedAccess(invitation, invitationQrBitmap(invitation))
                }
                message = ""
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { message = "Не удалось показать QR текущего доступа" }
            finally { busy = false }
        }
    }
    val saveQr = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("image/png")) { uri ->
        val image = accessQr?.qr
        if (uri != null && image == null) message = "Откройте QR ещё раз, чтобы сохранить изображение"
        if (uri != null && image != null) scope.launch {
            busy = true
            try {
                withContext(Dispatchers.IO) {
                    requireNotNull(resolver.openOutputStream(uri, "wt")).use {
                        check(image.compress(Bitmap.CompressFormat.PNG, 100, it))
                    }
                }
                message = "Изображение QR сохранено"
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { message = "Не удалось сохранить изображение QR" }
            finally { busy = false }
        }
    }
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
    suspend fun recognize(text: String, qr: Boolean = false) {
        val isAdmin = text.startsWith("miga-admin1:")
        require(!qr || isAdmin || text.startsWith("miga2:"))
        if (isAdmin) onAdminInvitation(withContext(Dispatchers.IO) { AdminInvitation.parse(text) })
        else {
            require(!adminOnly)
            pack = withContext(Dispatchers.IO) { UserPackageCodec.parse(text) }
        }
        message = ""
    }
    suspend fun read(uri: android.net.Uri) {
        pack = null
        busy = true
        try {
            val (text, image) = withContext(Dispatchers.IO) {
                require(uri.scheme == "content")
                requireNotNull(resolver.openInputStream(uri)).buffered().use { stream ->
                    val isImage = resolver.getType(uri)?.startsWith("image/") == true || hasQrImageHeader(stream)
                    if (isImage) readInvitationQrImage(stream).trim() to true
                    else UserPackageCodec.readText(stream) to false
                }
            }
            recognize(text, qr = image)
        } catch (ex: CancellationException) { throw ex }
        catch (_: com.google.zxing.ReaderException) { message = "На изображении не найден QR-код MIGA." }
        catch (_: Exception) { message = if (adminOnly) "Нужно административное приглашение MIGA." else "Не удалось распознать данные MIGA. Проверьте содержимое файла." }
        finally { busy = false }
    }
    fun showCameraProblem(text: String) {
        if (qrSource) qrError = text else message = text
    }
    fun readQr(decode: suspend () -> String) {
        scope.launch {
            busy = true
            try {
                recognize(withContext(Dispatchers.IO) { decode() }.trim(), qr = true)
                qrSource = false
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { showCameraProblem("QR-код VPN или административного приглашения не распознан.") }
            finally { busy = false }
        }
    }
    val camera = rememberLauncherForActivityResult(ScanContract()) { result ->
        val text = result.contents
        if (text != null) readQr { text }
        else showCameraProblem("Камера не считала код. Можно открыть изображение.")
    }
    fun scanFromCamera() {
        qrError = ""
        if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            showCameraProblem("Камера недоступна. Можно открыть изображение.")
        } else try {
            camera.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setBeepEnabled(false).setOrientationLocked(false))
        } catch (_: android.content.ActivityNotFoundException) {
            showCameraProblem("Камера недоступна. Можно открыть изображение.")
        }
    }
    val qrImage = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) readQr { readInvitationQrImage(resolver, uri) }
    }
    fun saveSettings(ids: Set<String>, onReady: () -> Unit, onFailure: () -> Unit) {
        scope.launch {
            busy = true
            try {
                model.pendingPackageExport = withContext(Dispatchers.IO) { model.exportPackage(ids, emptySet()) }
                save.launch("miga-user.miga")
                onReady()
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { model.pendingPackageExport = null; onFailure() }
            finally { busy = false }
        }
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
        val action = Modifier.fillMaxWidth().heightIn(min = 48.dp)
        if (adminOnly) Text("Откройте приглашение для телефона. На ПК его можно показать через «Поделиться админкой».")
        Button(onClick = { open.launch(arrayOf("*/*")) }, enabled = !busy, modifier = action) {
            Text("Открыть файл")
        }
        OutlinedButton(onClick = { pastedInput = ""; pasteError = "" }, enabled = !busy,
            modifier = action) { Text("Вставить текст") }
        OutlinedButton(onClick = { qrError = ""; qrSource = true }, enabled = !busy,
            modifier = action) { Text("Считать QR-код") }
    } else {
        val action = Modifier.fillMaxWidth().heightIn(min = 48.dp)
        Column {
            OutlinedButton(onClick = { open.launch(arrayOf("*/*")) }, enabled = !busy, modifier = action) {
                Text("Открыть файл MIGA")
            }
            Text("Приглашение или настройки.", style = MaterialTheme.typography.bodyMedium)
        }
        OutlinedButton(enabled = !busy, modifier = action, onClick = {
            qrError = ""
            qrSource = true
        }) { Text("Считать QR-код") }
        OutlinedButton(enabled = !busy && accessProfiles.isNotEmpty(), modifier = action, onClick = {
            val profile = accessProfiles.singleOrNull()
            if (profile != null) showAccess(profile) else showShareProfiles = true
        }) { Text("Поделиться VPN-доступом") }
        OutlinedButton(onClick = {
            val onlyProfile = saved.profiles.singleOrNull()
            if (onlyProfile == null) exporting = true
            else saveSettings(setOf(onlyProfile.id), {}, { message = "Не удалось подготовить настройки" })
        }, enabled = !busy && saved.profiles.isNotEmpty(), modifier = action) { Text("Поделиться настройками") }
    }
    if (qrSource) {
        AlertDialog(onDismissRequest = { if (!busy) qrSource = false },
            title = { Text("Считать QR-код") },
            text = { Column {
                TextButton(enabled = !busy, onClick = ::scanFromCamera) { Text("С камеры") }
                TextButton(enabled = !busy, onClick = {
                    qrError = ""
                    qrImage.launch(arrayOf("image/*"))
                }) { Text("Из изображения") }
                if (qrError.isNotEmpty()) Text(qrError)
            } },
            confirmButton = { TextButton(enabled = !busy, onClick = { qrSource = false }) { Text("Отмена") } })
    }
    pastedInput?.let { text ->
        AlertDialog(onDismissRequest = { if (!busy) pastedInput = null },
            title = { Text("Вставить текст") },
            text = { Column {
                OutlinedTextField(text, {
                    pastedInput = it.take(UserPackageCodec.MAX_BYTES)
                    pasteError = ""
                }, label = { Text("Данные MIGA") }, maxLines = 4,
                    visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                TextButton(onClick = {
                    val clipboard = context.getSystemService(ClipboardManager::class.java)
                    pastedInput = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text
                        ?.toString()?.take(UserPackageCodec.MAX_BYTES).orEmpty()
                    pasteError = if (pastedInput.isNullOrBlank()) "В буфере обмена нет текста" else ""
                }, enabled = !busy) { Text("Вставить из буфера") }
                if (pasteError.isNotEmpty()) Text(pasteError)
            } },
            confirmButton = { TextButton(enabled = !busy && text.isNotBlank(), onClick = {
                scope.launch {
                    busy = true
                    try {
                        require(text.encodeToByteArray().size <= UserPackageCodec.MAX_BYTES)
                        recognize(text.removePrefix("\uFEFF").trim())
                        pastedInput = null
                    } catch (ex: CancellationException) { throw ex }
                    catch (_: Exception) { pasteError = "Не удалось распознать данные MIGA" }
                    finally { busy = false }
                }
            }) { Text("Предпросмотр") } },
            dismissButton = { TextButton(enabled = !busy, onClick = { pastedInput = null }) { Text("Отмена") } })
    }
    if (showShareProfiles) {
        AlertDialog(onDismissRequest = { showShareProfiles = false },
            title = { Text("Выберите один VPN-профиль") },
            text = { LazyColumn(Modifier.heightIn(max = 460.dp)) {
                items(accessProfiles, key = { it.id }) { profile ->
                    TextButton(onClick = {
                        showShareProfiles = false
                        showAccess(profile)
                    }, modifier = Modifier.fillMaxWidth()) { Text("${profile.name} · ${profile.address}") }
                }
            } },
            confirmButton = { TextButton(onClick = { showShareProfiles = false }) { Text("Отмена") } })
    }
    accessQr?.let { shared ->
        AlertDialog(onDismissRequest = { if (!busy) accessQr = null },
            title = { Text("QR текущего VPN-доступа") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                Image(shared.qr.asImageBitmap(), "QR текущего VPN-доступа",
                    modifier = Modifier.fillMaxWidth().aspectRatio(1f), filterQuality = FilterQuality.None)
                Text("Копия использует тот же лимит подключений и действует до отзыва общего доступа.")
                TextButton(enabled = !busy, onClick = {
                    val clipboard = context.getSystemService(ClipboardManager::class.java)
                    val clip = ClipData.newPlainText("MIGA", shared.invitation)
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean("android.content.extra.IS_SENSITIVE", true)
                    }
                    clipboard.setPrimaryClip(clip)
                    message = "Приглашение скопировано"
                }) { Text("Копировать текст") }
                TextButton(enabled = !busy, onClick = {
                    model.pendingPackageExport = shared.invitation.encodeToByteArray()
                    save.launch("miga-vpn.miga")
                }) { Text("Сохранить файл .miga") }
            } },
            confirmButton = { TextButton(enabled = !busy, onClick = { saveQr.launch("miga-vpn-qr.png") }) {
                Text("Сохранить изображение")
            } },
            dismissButton = { TextButton(enabled = !busy, onClick = { accessQr = null }) { Text("Закрыть") } })
    }
    if (message.isNotEmpty()) Text(message)
    if (exporting) {
        var selected by remember { mutableStateOf(emptySet<String>()) }
        var error by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!busy) exporting = false },
            title = { Text("Поделиться настройками") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                TextButton(onClick = { selected = saved.profiles.map { it.id }.toSet() }, enabled = !busy) { Text("Выбрать все") }
                saved.profiles.forEach { profile ->
                    Option("${profile.name} · ${profile.address}:${profile.firstPort}–${profile.lastPort}",
                        profile.id in selected, !busy) { checked ->
                        selected = if (checked) selected + profile.id else selected - profile.id
                    }
                }
                if (error.isNotEmpty()) Text(error)
            } },
            confirmButton = { TextButton(enabled = selected.isNotEmpty() && !busy, onClick = {
                saveSettings(selected, { exporting = false }, { error = "Не удалось подготовить выбранные профили" })
            }) { Text("Сохранить файл") } },
            dismissButton = { TextButton(enabled = !busy, onClick = { exporting = false }) { Text("Отмена") } })
    }
    pack?.let { incoming ->
        var replace by remember(incoming) { mutableStateOf(false) }
        var routing by remember(incoming) { mutableStateOf(saved.profiles.isEmpty() && incoming.routing != null) }
        var manual by remember(incoming) { mutableStateOf(false) }
        var suggestions by remember(incoming, saved) { mutableStateOf<Map<String, ImportTarget?>?>(null) }
        var suggestionsError by remember(incoming, saved) { mutableStateOf("") }
        var choices by remember(incoming) { mutableStateOf(emptyMap<String, ImportTarget>()) }
        LaunchedEffect(incoming, saved) {
            try { suggestions = withContext(Dispatchers.IO) { model.suggestPackageTargets(incoming) } }
            catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { suggestionsError = "Не удалось сопоставить профили" }
        }
        val targets = if (manual) choices else suggestions
        val ready = incoming.servers.all { targets?.get(it.id) != null }
        key(incoming, replace, routing, saved, manual, targets) {
            var preview by remember { mutableStateOf<PackagePreview?>(null) }
            var error by remember { mutableStateOf("") }
            LaunchedEffect(Unit) {
                if (!ready) return@LaunchedEffect
                try { preview = withContext(Dispatchers.IO) {
                    model.previewPackage(incoming, replace, routing, choices.takeIf { manual })
                } }
                catch (ex: CancellationException) { throw ex }
                catch (ex: Exception) { error = ex.message ?: "Не удалось проверить файл" }
            }
            AlertDialog(onDismissRequest = { if (!busy) pack = null }, title = { Text("Предпросмотр импорта") },
                text = { LazyColumn(Modifier.heightIn(max = 480.dp)) {
                    item {
                        Text("Сопоставление профилей", style = MaterialTheme.typography.titleMedium)
                        Column(Modifier.selectableGroup()) {
                            ImportMode("Автоматически", !manual, !busy) { manual = false }
                            ImportMode("Вручную", manual, !busy) {
                                if (!manual && choices.isEmpty()) choices = suggestions.orEmpty().mapNotNull { (id, target) ->
                                    target?.let { id to it }
                                }.toMap()
                                manual = true
                            }
                        }
                        Text("Область применения", style = MaterialTheme.typography.titleMedium)
                        Column(Modifier.selectableGroup()) {
                            ImportMode("Дополнить мои настройки", !replace, !busy) { replace = false }
                            ImportMode("Заменить настройки профилей из файла", replace, !busy) { replace = true }
                        }
                        if (!manual && suggestions?.values?.any { it == null } == true)
                            Text("Есть неоднозначные профили. Выберите цели вручную.")
                        if (suggestionsError.isNotEmpty()) Text(suggestionsError)
                    }
                    items(incoming.servers, key = { it.id }) { source ->
                        ImportProfileDestination(source, incoming.servers, saved.profiles, targets?.get(source.id),
                            manual && !busy) { choices = choices + (source.id to it) }
                    }
                    item {
                        Text(when {
                            !replace -> "При конфликте сохранятся ваши назначения."
                            incoming.legacy -> "При конфликте заменится только приглашение этого профиля."
                            else -> "Правила заменятся только у выбранных целевых профилей."
                        })
                        incoming.routing?.let { settings ->
                            val primary = incoming.servers.first { it.id == settings.primary }.name
                            val mode = if (settings.split) "по правилам" else "полный"
                            Text("Основной профиль в файле: $primary. Режим: $mode.")
                            Option("Применить основной профиль и режим из файла", routing, !busy) { routing = it }
                        } ?: Text("Основной профиль и режим сохранятся.")
                        if (incoming.servers.any { it.invitation != null }) Text("В файле есть копия клиентского доступа с общим лимитом и отзывом.")
                        if (error.isNotEmpty()) Text(error)
                        if (preview == null && error.isEmpty() && (ready || suggestions == null && !manual))
                            Text("Проверяем изменения…")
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

@Composable
private fun ImportProfileDestination(source: SharedServer, sources: List<SharedServer>, profiles: List<ServerProfile>,
    target: ImportTarget?, editable: Boolean, onChange: (ImportTarget) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val label = when (target) {
        is ImportTarget.Local -> profiles.firstOrNull { it.id == target.id }?.name ?: "Цель недоступна"
        is ImportTarget.New -> "Новый профиль · " + sources.first { it.id == target.id }.name
        null -> "Выберите цель"
    }
    Text("${source.name} · ${source.host}:${source.first}–${source.last}")
    if (!editable) Text("→ $label") else Box {
        OutlinedButton(onClick = { expanded = true }) { Text(label) }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            profiles.forEach { profile ->
                DropdownMenuItem(text = { Text("${profile.name} · ${profile.address}") }, onClick = {
                    onChange(ImportTarget.Local(profile.id))
                    expanded = false
                })
            }
            sources.forEach { row ->
                DropdownMenuItem(text = { Text("Новый профиль · ${row.name}") }, onClick = {
                    onChange(ImportTarget.New(row.id))
                    expanded = false
                })
            }
        }
    }
}

@Composable
private fun ImportMode(label: String, selected: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
        .heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        RadioButton(selected = selected, onClick = null, enabled = enabled)
        Text(label)
    }
}

@Composable private fun Option(label: String, checked: Boolean, enabled: Boolean = true, change: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = checked, onCheckedChange = change, enabled = enabled)
        Text(label)
    }
}
