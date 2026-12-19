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
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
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

private fun Context.exportVps(): List<Vps> = try {
    getSharedPreferences("vps_directory", 0).savedVps()
} catch (_: org.json.JSONException) {
    emptyList()
}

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
    onFirstSaved: () -> Unit = {},
    externalFile: android.net.Uri? = null, onNewServer: (() -> Unit)? = null, onResumeVps: ((String) -> Unit)? = null,
    onFinish: () -> Unit = {}, onFileConsumed: () -> Unit = {}) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf("") }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var origin by remember { mutableStateOf("") }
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
    suspend fun recognize(text: String, qr: Boolean = false, source: String = "Из буфера") {
        require(!qr || protocols.recognizes(text))
        val incoming = withContext(Dispatchers.IO) { UserPackageCodec.parse(text) }
        if (importingAdmin && incoming.servers.singleOrNull()?.invitation == null) {
            message = "Выберите файл с одним приглашением MIGA."
            return
        }
        origin = if (qr) "QR-код" else source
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
            recognize(text, qr = image, source = "Файл .miga")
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
                    model.exportSelection(saved, outgoing)
                }
                save.launch("miga-user.miga")
            } catch (ex: CancellationException) { throw ex }
            catch (error: Exception) {
                model.pendingPackageExport = null
                message = (error as? ExportConflict)?.message ?: "Не удалось подготовить выбранные данные"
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
        val enabled = !busy && !locked
        val file = { open.launch(arrayOf("*/*")) }
        val qr = { qrError = ""; qrSource = true }
        fun paste() {
            pasteError = ""
            if (replacing != null || importingAdmin) pastedInput = "" else {
                val input = context.getSystemService(ClipboardManager::class.java).primaryClip
                    ?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString().orEmpty()
                if (input.isBlank()) {
                    pastedInput = ""
                    pasteError = "В буфере обмена нет текста"
                } else scope.launch {
                    busy = true
                    try {
                        require(input.length <= UserPackageCodec.MAX_BYTES)
                        recognize(input.removePrefix("\uFEFF").trim())
                    } catch (ex: CancellationException) { throw ex }
                    catch (_: Exception) {
                        pasteError = "Не удалось распознать данные MIGA"
                        pastedInput = ""
                    }
                    finally { busy = false }
                }
            }
        }
        if (replacing != null || importingAdmin) {
            val action = Modifier.fillMaxWidth().heightIn(min = 48.dp)
            Button(file, action, enabled = enabled) { Text(if (replacing == null) "Файл .miga" else "Открыть файл…") }
            OutlinedButton(::paste, action, enabled = enabled) { Text("Вставить текст…") }
            OutlinedButton(qr, action, enabled = enabled) { Text("QR-код") }
        } else {
            val choices = if (onResumeVps != null) {
                val directory by model.vpnDirectoryProfiles.collectAsState()
                remember(context, directory) {
                    val removed = context.getSharedPreferences("vps_directory", 0).removedAdministrationProfiles()
                    savedConnections(context.exportVps(), directory, removed)
                }
            } else emptyList()
            ConnectionChoices(enabled, file, ::paste, qr, onNewServer, choices) { choice ->
                when (choice) {
                    is SavedConnection.Ssh -> onResumeVps?.invoke(choice.server.id)
                    is SavedConnection.Profile -> {
                        busy = true
                        scope.launch {
                            try {
                                model.restoreRouteProfile(choice.profile.id, choice.identity)
                                onFirstSaved()
                            } catch (ex: CancellationException) { throw ex }
                            catch (ex: Exception) { model.report(ex) }
                            finally { busy = false }
                        }
                    }
                }
            }
        }
    } else {
        PrimaryTabRow(selectedTabIndex = tab, indicator = {
            TabRowDefaults.PrimaryIndicator(Modifier.tabIndicatorOffset(tab, matchContentSize = true),
                color = MaterialTheme.colorScheme.primary)
        }) {
            Tab(tab == 0, { tab = 0; message = "" }, text = { Text("Импорт") })
            Tab(tab == 1, { tab = 1; message = "" }, text = { Text("Экспорт") })
        }
        if (tab == 0) {
            Button({ open.launch(arrayOf("*/*")) }, enabled = !busy && !locked) { Text("Выбрать файл…") }
            if (pack == null) Text("После выбора файла можно отметить серверы, правила и настройки для импорта.",
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else {
            val available = remember(saved, theme) { saved.exportablePackage(theme) }
            var selection by rememberSaveable(available, stateSaver = listSaver<PackageSelection, Any>(
                save = { available.saveSelection(it) }, restore = available::restoreSelection
            )) { mutableStateOf(available.allSelected()) }
            ExchangeOptions(available, selection, !busy && !locked, saved) { selection = it }
            Button(onClick = { saveSettings(available.select(selection)) }, modifier = Modifier.fillMaxWidth(),
                enabled = !selection.isEmpty && !busy && !locked) { Text("Выгрузить .miga") }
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
        } else if (incoming.legacy && saved.routeProfiles.isEmpty() && model.committedSettings().routeProfiles.isEmpty()) {
            val source = incoming.servers.single()
            AlertDialog(onDismissRequest = { if (!busy) pack = null },
                title = { Text("Добавить сервер?") },
                text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (source.name != source.host) Text(source.name, style = MaterialTheme.typography.titleMedium)
                    Text("${source.host} · UDP ${source.first}–${source.last} · $origin")
                    Text("Сервер сразу сохранится в «Моих серверах».")
                } },
                confirmButton = {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton({ pack = null }, Modifier.weight(1f), enabled = !busy) { Text("Нет") }
                        Button(modifier = Modifier.weight(1f), enabled = !busy && !locked, onClick = {
                            busy = true
                            model.acceptFirstInvitation(source.name, checkNotNull(source.invitation),
                                { busy = false; pack = null; onFirstSaved() },
                                { busy = false; pack = null; message = it })
                        }) { Text("Да") }
                    }
                })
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
        }, enabled = enabled && changed) { Text("Импортировать") }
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
                            export: SavedSettings? = null,
                            onChange: (PackageSelection) -> Unit) {
    val all = remember(pack) { pack.allSelected() }
    val rules = remember(pack) { pack.selectableRules().groupBy { it.server } }
    Text("Содержимое файла .miga", style = MaterialTheme.typography.titleMedium)
    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        TextButton({ onChange(all) }, enabled = enabled && selection != all) { Text("Выбрать всё") }
        TextButton({ onChange(PackageSelection()) }, enabled = enabled && !selection.isEmpty) { Text("Снять всё") }
    }
    if (all.servers.isNotEmpty()) VariantPanel {
        Option("Серверы · ${selection.servers.size} / ${all.servers.size}", selection.servers == all.servers, enabled) {
            onChange(selection.copy(servers = if (it) all.servers else emptySet()))
        }
        if (export != null) Text("Получатель сможет подключаться по вашим приглашениям с теми же правами, включая административные. Передавайте файл только тем, кому доверяете.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Column(Modifier.padding(start = 16.dp)) {
            val profiles = remember(export) { export?.profiles?.associateBy { it.id } }
            pack.servers.filterNot { it.routesOnly }.forEach { row ->
                val name = if (row.name == row.host) row.host else "${row.name} · ${row.host}"
                val profile = profiles?.get(row.id)
                val suffix = when {
                    profile?.requiresInvitation == true -> " · без приглашения"
                    profile?.hiddenFromRoutes == true -> " · только управление"
                    else -> ""
                }
                Option(name + suffix, row.id in selection.servers, enabled) {
                    onChange(selection.copy(servers = if (it) selection.servers + row.id else selection.servers - row.id))
                }
            }
        }
    }
    val library = export?.library
    val groups = remember(library, rules) {
        if (library == null) emptyList() else pack.servers.flatMap { row ->
            library.lists.filter { it.source.isEmpty() && it.id in library.assignments[row.id].orEmpty() }
                .map { ExportList("${row.id}:${it.id}", "${it.name} → ${row.name}", it.exportRules(rules[row.id].orEmpty())) }
                .filter { it.rules.isNotEmpty() }
        }
    }
    if (all.routing || all.rules.isNotEmpty()) VariantPanel {
        Option("Маршруты", selection.allRoutesSelected(all), enabled) {
            onChange(selection.routes(all, it))
        }
        if (all.routing) Option("Режим и основной сервер", selection.routing, enabled) {
            onChange(selection.copy(routing = it))
        }
        if (all.rules.isNotEmpty()) Option("Правила · ${selection.rules.size} / ${all.rules.size}",
            selection.allRulesSelected(all), enabled) {
            onChange(selection.copy(rules = if (it) all.rules else emptySet(), excludedLists = emptySet()))
        }
        if (groups.isNotEmpty()) {
            Text("Локальные списки", Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.titleSmall)
            Text("В файл попадут правила по серверам без названий списков. Списки из каталога не передаются.",
                Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.bodySmall)
            groups.forEach { group ->
                val count = group.rules.count { it in selection.rules }
                Option("${group.label} ($count/${group.rules.size})", selection.includes(group), enabled) {
                    onChange(selection.selectList(groups, group, it))
                }
            }
        }
        pack.servers.forEach { row ->
            val group = rules[row.id].orEmpty()
            if (group.isNotEmpty()) key(row.id) {
                var expanded by remember { mutableStateOf(false) }
                val count = group.count { it in selection.rules }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(count == group.size, enabled = enabled, onCheckedChange = {
                        onChange(selection.selectRules(groups, group.toSet(), it))
                    })
                    TextButton({ expanded = !expanded }) {
                        Text("${row.name} · $count / ${group.size} " + if (expanded) "▴" else "▾")
                    }
                }
                if (expanded) Column(Modifier.padding(start = 16.dp)) {
                    group.forEach { rule ->
                        Option(rule.value, rule in selection.rules, enabled) {
                            onChange(selection.selectRules(groups, setOf(rule), it))
                        }
                    }
                }
            }
        }
    }
    if (all.settings) Option("Настройки программы", selection.settings, enabled) {
        onChange(selection.copy(settings = it))
    }
    val lists = groups.count(selection::includes)
    Text("Выбрано: серверов — ${selection.servers.size}" +
        (if (groups.isEmpty()) "" else " · списков — $lists") + " · правил — ${selection.rules.size}",
        style = MaterialTheme.typography.bodySmall)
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
