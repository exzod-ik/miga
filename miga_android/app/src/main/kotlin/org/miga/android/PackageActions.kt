package org.miga.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.os.PersistableBundle
import androidx.compose.foundation.Image
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private class SharedAccess(val invitation: String, val qr: Bitmap)

private fun copyInvitationToClipboard(context: Context, invitation: String) {
    val clip = ClipData.newPlainText("MIGA", invitation)
    clip.description.extras = PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    }
    checkNotNull(context.getSystemService(ClipboardManager::class.java)).setPrimaryClip(clip)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun PackageActions(saved: SavedSettings, locked: Boolean, model: MigaViewModel,
    adding: Boolean = false, replacing: ServerProfile? = null, sharing: ServerProfile? = null,
    importingAdmin: Boolean = false,
    externalFile: android.net.Uri? = null, onNewServer: (() -> Unit)? = null,
    onFinish: () -> Unit = {}, onFileConsumed: () -> Unit = {}) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf("") }
    var tab by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var pack by remember { mutableStateOf<UserPackage?>(null) }
    var qrSource by remember { mutableStateOf(false) }
    var qrError by remember { mutableStateOf("") }
    var pastedInput by remember { mutableStateOf<String?>(null) }
    var pasteError by remember { mutableStateOf("") }
    var accessQr by remember { mutableStateOf<SharedAccess?>(null) }
    val theme by model.theme.collectAsState()
    fun closeAccess() {
        accessQr = null
        onFinish()
    }
    fun showAccess(profile: ServerProfile) {
        scope.launch {
            busy = true
            try {
                accessQr = withContext(Dispatchers.IO) {
                    val invitation = model.exportInvitation(profile.id, profile.secretRef.takeIf { profile.hiddenFromRoutes })
                    SharedAccess(invitation, invitationQrBitmap(invitation))
                }
                message = ""
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { message = "Не удалось показать QR текущего доступа" }
            finally { busy = false }
        }
    }
    LaunchedEffect(sharing?.id) { sharing?.let(::showAccess) }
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
        require(!qr || protocols.recognizes(text))
        val incoming = withContext(Dispatchers.IO) { UserPackageCodec.parse(text) }
        if (importingAdmin && incoming.servers.singleOrNull()?.invitation == null) {
            message = "Выберите файл с одним приглашением MIGA."
            return
        }
        if (replacing == null) pack = incoming else {
            val invitation = requireNotNull(incoming.servers.singleOrNull()?.invitation)
            model.importInvitation(replacing.id, replacing.name, invitation, onFinish, { message = it })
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
        catch (_: Exception) { message = "Не удалось распознать данные MIGA. Проверьте содержимое файла." }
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
            catch (_: Exception) { showCameraProblem("QR-код VPN-приглашения не распознан.") }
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
    fun saveSettings(outgoing: UserPackage) {
        scope.launch {
            busy = true
            try {
                model.pendingPackageExport = withContext(Dispatchers.IO) {
                    UserPackageCodec.encode(outgoing).also { UserPackageCodec.read(it.inputStream()) }
                }
                save.launch("miga-user.miga")
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) {
                model.pendingPackageExport = null
                message = "Не удалось подготовить выбранные данные"
            }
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
    if (sharing != null) {
        if (!busy && accessQr == null && message.isNotEmpty()) AlertDialog(onDismissRequest = ::closeAccess,
            title = { Text("Поделиться доступом") }, text = { Text(message) },
            confirmButton = { TextButton(::closeAccess) { Text("Закрыть") } })
    } else if (adding) {
        val action = Modifier.fillMaxWidth().heightIn(min = 48.dp)
        if (onNewServer != null) OutlinedButton(onClick = onNewServer, enabled = !busy, modifier = action) {
            Text("Новый сервер")
        }
        Button(onClick = { open.launch(arrayOf("*/*")) }, enabled = !busy, modifier = action) {
            Text(if (replacing == null) "Приглашение" else "Открыть файл…")
        }
        if (replacing != null || importingAdmin) OutlinedButton(onClick = { pastedInput = ""; pasteError = "" }, enabled = !busy,
            modifier = action) { Text("Вставить текст…") }
        OutlinedButton(onClick = { qrError = ""; qrSource = true }, enabled = !busy,
            modifier = action) { Text(if (replacing == null) "Добавить по QR" else "QR-код…") }
    } else {
        PrimaryTabRow(selectedTabIndex = tab, indicator = {
            TabRowDefaults.PrimaryIndicator(Modifier.tabIndicatorOffset(tab, matchContentSize = true),
                color = MaterialTheme.colorScheme.primary)
        }) {
            Tab(tab == 0, { tab = 0; message = "" }, text = { Text("Импорт") })
            Tab(tab == 1, { tab = 1; message = "" }, text = { Text("Экспорт") })
        }
        if (tab == 0) Button(onClick = { open.launch(arrayOf("*/*")) }, enabled = !busy && !locked) {
            Text("Выбрать файл…")
        } else {
            val available = remember(saved, theme) { saved.exportablePackage(theme) }
            var selection by remember(available) { mutableStateOf(available.allSelected()) }
            ExchangeOptions(available, selection, !busy && !locked) { selection = it }
            Button(onClick = { saveSettings(available.select(selection)) },
                enabled = !selection.isEmpty && !busy && !locked) { Text("Выгрузить") }
        }
    }

    if (qrSource) {
        AlertDialog(onDismissRequest = { if (!busy) qrSource = false },
            title = { Text("Добавить по QR") },
            text = { Column {
                TextButton(enabled = !busy, onClick = ::scanFromCamera) { Text("С камеры") }
                TextButton(enabled = !busy, onClick = {
                    qrError = ""
                    qrImage.launch(arrayOf("image/*"))
                }) { Text("Изображение QR…") }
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
            }) { Text("Продолжить") } },
            dismissButton = { TextButton(enabled = !busy, onClick = { pastedInput = null }) { Text("Отмена") } })
    }
    accessQr?.let { shared ->
        AlertDialog(onDismissRequest = { if (!busy) closeAccess() },
            title = { Text("Поделиться доступом") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                Image(shared.qr.asImageBitmap(), "QR-код приглашения",
                    modifier = Modifier.fillMaxWidth().aspectRatio(1f), filterQuality = FilterQuality.None)
                Text("Копия использует тот же лимит подключений и действует до отзыва общего доступа.")
                TextButton(enabled = !busy, onClick = {
                    copyInvitationToClipboard(context, shared.invitation)
                    message = "Приглашение скопировано"
                }) { Text("Копировать текст") }
                TextButton(enabled = !busy, onClick = {
                    model.pendingPackageExport = shared.invitation.encodeToByteArray()
                    save.launch("miga-vpn.miga")
                }) { Text("Сохранить файл .miga") }
                TextButton(enabled = !busy, onClick = { saveQr.launch("miga-vpn-qr.png") }) {
                    Text("Сохранить изображение")
                }
                TextButton(enabled = !busy, onClick = ::closeAccess) { Text("Закрыть") }
            } },
            confirmButton = {})
    }
    if (sharing == null && message.isNotEmpty()) Text(message)
    if (adding || tab == 0) pack?.let { incoming ->
        if (importingAdmin) {
            val source = incoming.servers.single()
            AlertDialog(onDismissRequest = { if (!busy) pack = null },
                title = { Text("Импорт приглашения") },
                text = { Text("Добавить «${source.name}» в администрирование?") },
                confirmButton = { TextButton(enabled = !busy && !locked, onClick = {
                    busy = true
                    scope.launch {
                        try {
                            model.importAdministrativeInvitation(source.name, checkNotNull(source.invitation))
                            pack = null
                            onFinish()
                        } catch (ex: CancellationException) { throw ex }
                        catch (ex: Exception) { pack = null; model.report(ex) }
                        finally { busy = false }
                    }
                }) { Text("Импортировать") } },
                dismissButton = { TextButton({ pack = null }, enabled = !busy) { Text("Отмена") } })
        } else {
            ImportOptions(incoming, saved, theme, model, busy || locked, embedded = !adding,
                onSaved = { pack = null; message = "Данные добавлены к изменениям"; onFinish() },
                onDismiss = { pack = null })
        }
    }
}

@Composable
private fun ImportOptions(incoming: UserPackage, saved: SavedSettings, theme: ThemeChoice, model: MigaViewModel,
                          locked: Boolean, embedded: Boolean, onSaved: () -> Unit, onDismiss: () -> Unit) {
    var selection by remember(incoming) { mutableStateOf(incoming.allSelected()) }
    val selected = remember(incoming, selection) { incoming.select(selection) }
    var manual by remember(incoming) { mutableStateOf(emptyMap<String, ImportTarget>()) }
    var working by remember { mutableStateOf(false) }
    var error by remember(selected, saved) { mutableStateOf("") }
    var suggestions by remember(selected, saved) { mutableStateOf<Map<String, ImportTarget?>?>(null) }
    val targets = suggestions?.mapValues { (id, target) -> manual[id] ?: target }
    var preview by remember(selected, saved, targets) { mutableStateOf<PackagePreview?>(null) }
    LaunchedEffect(selected, saved) {
        if (selection.isEmpty) return@LaunchedEffect
        try { suggestions = withContext(Dispatchers.IO) { model.suggestPackageTargets(selected) } }
        catch (ex: CancellationException) { throw ex }
        catch (ex: Exception) { error = ex.message ?: "Не удалось сопоставить серверы" }
    }
    LaunchedEffect(selected, saved, targets) {
        if (targets == null || targets.values.any { it == null }) return@LaunchedEffect
        error = ""
        try {
            preview = withContext(Dispatchers.IO) {
                model.previewPackage(selected, false, selection.routing,
                    targets.mapValues { requireNotNull(it.value) }.takeIf {
                        selected.servers.any { row -> row.id in manual }
                    })
            }
        }
        catch (ex: CancellationException) { throw ex }
        catch (ex: Exception) { error = ex.message ?: "Не удалось проверить файл" }
    }
    val enabled = !locked && !working
    val content: @Composable () -> Unit = {
        if (!incoming.legacy) ExchangeOptions(incoming, selection, enabled) { selection = it }
        if (incoming.platform == "windows" && incoming.servers.any { it.apps.isNotEmpty() })
            Text("Правила для EXE применяются в Windows.")
        if (selection.settings && incoming.platform == "windows")
            Text("Из настроек программы Windows переносится тема.")
        selected.servers.filter { targets?.get(it.id) == null && suggestions != null || it.id in manual }.forEach { row ->
            ImportDestination(row, saved.profiles, targets?.get(row.id), enabled) { target ->
                manual = manual + (row.id to target)
            }
        }
        Text("Предпросмотр изменений", style = MaterialTheme.typography.titleMedium)
        if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        else if (selection.isEmpty) Text("Выберите, что импортировать.")
        else if (targets?.values?.any { it == null } == true) Text("Укажите, к каким серверам применить данные.")
        else if (preview == null) Text("Проверяем изменения…")
        else {
            val imported = selected.settings?.theme
            val current = checkNotNull(preview)
            if (imported != null && imported != theme) Text("Тема: ${themeLabel(theme)} → ${themeLabel(imported)}")
            current.changes.forEach { Text(it) }
            if (current.changes.isEmpty() && (imported == null || imported == theme)) Text("Конфигурация не изменится.")
        }
    }
    val save: @Composable () -> Unit = {
        val current = preview
        val imported = selected.settings
        val changed = current != null && (current.before != current.after || imported?.theme?.let { it != theme } == true)
        Button(onClick = {
            val plan = preview ?: return@Button
            working = true
            val applyMode = selected.routing?.let { targets?.get(it.primary) !is ImportTarget.Skip } == true
            model.applyPackage(plan, { working = false; onSaved() }, { working = false; error = it },
                hasImportedMode = applyMode, importedTheme = imported?.theme)
        }, enabled = enabled && changed) { Text("Сохранить") }
    }
    if (embedded) {
        content()
        save()
    } else AlertDialog(onDismissRequest = { if (!working) onDismiss() }, title = { Text("Предпросмотр импорта") },
        text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            content()
        } }, confirmButton = save,
        dismissButton = { TextButton(onDismiss, enabled = !working) { Text("Отмена") } })
}

@Composable
private fun ImportDestination(source: SharedServer, profiles: List<ServerProfile>, target: ImportTarget?,
                              enabled: Boolean, onChange: (ImportTarget) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val label = when (target) {
        is ImportTarget.Local -> profiles.firstOrNull { it.id == target.id }?.name ?: "Сервер недоступен"
        is ImportTarget.New -> "Добавить сервер"
        is ImportTarget.Skip -> "Пропустить"
        null -> "Выбрать сервер"
    }
    Text("${source.name} · ${source.host}")
    Box {
        OutlinedButton(onClick = { expanded = true }, enabled = enabled) { Text(label) }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            profiles.forEach { profile ->
                DropdownMenuItem(text = { Text("${profile.name} · ${profile.address}") }, onClick = {
                    onChange(ImportTarget.Local(profile.id))
                    expanded = false
                })
            }
            DropdownMenuItem(text = { Text(if (source.routesOnly) "Пропустить" else "Добавить сервер") }, onClick = {
                onChange(if (source.routesOnly) ImportTarget.Skip(source.id) else ImportTarget.New(source.id))
                expanded = false
            })
        }
    }
}

@Composable
private fun ExchangeOptions(pack: UserPackage, selection: PackageSelection, enabled: Boolean,
                            onChange: (PackageSelection) -> Unit) {
    val all = remember(pack) { pack.allSelected() }
    val rules = remember(pack) { pack.selectableRules().groupBy { it.server } }
    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        TextButton({ onChange(all) }, enabled = enabled && selection != all) { Text("Выбрать всё") }
        TextButton({ onChange(PackageSelection()) }, enabled = enabled && !selection.isEmpty) { Text("Снять всё") }
    }
    if (all.settings) Option("Настройки программы", selection.settings, enabled) {
        onChange(selection.copy(settings = it))
    }
    if (all.servers.isNotEmpty()) {
        Option("Серверы", selection.servers == all.servers, enabled) {
            onChange(selection.copy(servers = if (it) all.servers else emptySet()))
        }
        Column(Modifier.padding(start = 16.dp)) {
            pack.servers.filterNot { it.routesOnly }.forEach { row ->
                Option("${row.name} · ${row.host}", row.id in selection.servers, enabled) {
                    onChange(selection.copy(servers = if (it) selection.servers + row.id else selection.servers - row.id))
                }
            }
        }
    }
    if (all.routing || all.rules.isNotEmpty()) {
        Option("Маршруты", selection.routing == all.routing && selection.rules == all.rules, enabled) {
            onChange(selection.copy(routing = it && all.routing, rules = if (it) all.rules else emptySet()))
        }
        Column(Modifier.padding(start = 16.dp)) {
            pack.routing?.let {
                Option("Режим маршрутизации (полный/раздельный) и основной сервер", selection.routing, enabled) {
                    onChange(selection.copy(routing = it))
                }
            }
            pack.servers.forEach { row ->
                rules[row.id].orEmpty().forEach { rule ->
                    Option("${rule.value} → ${row.name}", rule in selection.rules, enabled) {
                        onChange(selection.copy(rules = if (it) selection.rules + rule else selection.rules - rule))
                    }
                }
            }
        }
    }
}

private fun themeLabel(theme: ThemeChoice) = when (theme) {
    ThemeChoice.SYSTEM -> "системная"
    ThemeChoice.LIGHT -> "светлая"
    ThemeChoice.DARK -> "тёмная"
}

@Composable private fun Option(label: String, checked: Boolean, enabled: Boolean = true, change: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = checked, onCheckedChange = change, enabled = enabled)
        Text(label)
    }
}

private fun invitationQrBitmap(value: String): Bitmap {
    val size = 600
    val matrix = QRCodeWriter().encode(value, BarcodeFormat.QR_CODE, size, size)
    val pixels = IntArray(size * size) { index ->
        if (matrix[index % size, index / size]) android.graphics.Color.BLACK else android.graphics.Color.WHITE
    }
    return Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
}
