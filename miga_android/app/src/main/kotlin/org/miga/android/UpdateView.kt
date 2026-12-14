package org.miga.android

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*
import java.text.DateFormat
import java.util.Date

internal class UpdateView(private val context: Context, private val scope: CoroutineScope) {
    private val prefs = context.updatePrefs
    private val current = context.packageManager.getPackageInfo(context.packageName,0).versionName.orEmpty()
    private var automatic by mutableStateOf(prefs.getBoolean("automatic",true))
    private var preload by mutableStateOf(prefs.getBoolean("preload",false))
    private var source by mutableStateOf(context.rulesSource())
    private var last by mutableLongStateOf(prefs.getLong("last",0L))
    private var available by mutableStateOf<AppUpdate?>(null)
    private var dialog by mutableStateOf(false)
    private var message by mutableStateOf("")
    private var progress by mutableIntStateOf(-1)
    private var job by mutableStateOf<Job?>(null)
    val busy get() = job != null

    init {
        if (prefs.getString("source",null) == source)
            available = runCatching { AppUpdate.parse(prefs.getString("body","").orEmpty(), current) }.getOrNull()
                ?.takeUnless { prefs.getString("skip","") == it.version }
        else resetSource()
    }

    fun resetSource() {
        source = context.rulesSource()
        last = 0
        available = null
        dialog = false
        message = ""
        prefs.edit().putString("source",source).remove("last").remove("skip").remove("body").apply()
    }

    private fun run(silent: Boolean, block: suspend () -> Unit) {
        if (busy) return
        val task = scope.launch(start = CoroutineStart.LAZY) {
            try { block() }
            catch (failure: CancellationException) { message = "Загрузка прервана"; throw failure }
            catch (failure: Exception) {
                message = if (silent) "" else if (failure is IllegalStateException) failure.message.orEmpty()
                else "Не удалось получить обновление. Проверьте подключение и адрес источника."
            } finally { progress = -1; job = null }
        }
        job = task
        task.start()
    }

    private suspend fun prepare(item: AppUpdate) = item.prepare(context) {
        progress = it
        message = if (it < 0) "Проверяем APK…" else "Загружено $it%"
    }.also { message = "APK проверен и готов к установке" }

    private fun checkRelease(manual: Boolean) = run(!manual) {
        message = "Проверяем обновления…"
        last = System.currentTimeMillis()
        prefs.edit().putLong("last",last).apply()
        require(RuleList.validSource(source))
        val browser = CatalogBrowser(context)
        val body = try { browser.load("$source/api.php?action=update&platform=android") }
            finally { browser.close() }
        val release = AppUpdate.parse(body,current)
        prefs.edit().putString("body",body).apply()
        available = release?.takeIf { manual || it.version != prefs.getString("skip","") }
        message = if (release == null) "Новых версий нет" else ""
        if (available != null && release != null) {
            if (manual) dialog = true
            if (preload) prepare(release)
        }
    }

    @Composable
    fun Panel() {
        VariantPanel {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Проверять обновления раз в сутки", Modifier.weight(1f))
                    Switch(automatic, { automatic = it; prefs.edit().putBoolean("automatic",it).apply() })
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Скачивать обновления автоматически", Modifier.weight(1f))
                    Switch(preload, { preload = it; prefs.edit().putBoolean("preload",it).apply() })
                }
                if (last > 0) Text("Последняя проверка " + DateFormat.getDateTimeInstance(DateFormat.SHORT,DateFormat.SHORT).format(Date(last)))
                if (message.isNotEmpty()) Text(message)
                if (progress >= 0) LinearProgressIndicator(progress = { progress / 100f }, modifier = Modifier.fillMaxWidth())
                Row {
                    if (busy) TextButton({ job?.cancel() }) { Text("Отмена") }
                    else TextButton({ checkRelease(true) }) { Text("Проверить обновления") }
                }
                available?.let { Button({ dialog = true }) { Text("Доступна версия " + it.version) } }
            }
        }
    }

    @Composable
    fun Observe(snack: SnackbarHostState, offerApply: Boolean, canInstall: () -> Boolean, apply: () -> Unit) {
        val ready by rememberUpdatedState(canInstall)
        LaunchedEffect(automatic, source) {
            if (automatic && !current.endsWith("-qa")) while (isActive) {
                if (System.currentTimeMillis() - last !in 0L until 86400000L) checkRelease(false)
                delay(60000)
            }
        }
        LaunchedEffect(available) {
            val item = available ?: return@LaunchedEffect
            if (automatic && !dialog && snack.showSnackbar("Доступна M.I.G.A. " + item.version, "Подробнее",
                    duration = SnackbarDuration.Long) == SnackbarResult.ActionPerformed) dialog = true
        }
        val item = available
        fun install() {
            if (item == null || !ready()) return
            run(false) {
                message = "Подготавливаем обновление…"
                val file = prepare(item)
                check(source == context.rulesSource())
                message = "Ожидаем установки Android…"
                item.install(context,file,ready)
                message = ""
                dialog = false
            }
        }
        var requestedHash by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf<String?>(null) }
        val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            val requested = requestedHash
            requestedHash = null
            if (item == null || requested != item.hash) return@rememberLauncherForActivityResult
            dialog = true
            if (context.packageManager.canRequestPackageInstalls()) install()
            else message = "Установка из этого источника не разрешена"
        }
        if (item == null || !dialog) return
        AlertDialog(onDismissRequest = { if (!busy) dialog = false },
            title = { Text("Обновление M.I.G.A. " + item.version) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Установлена $current · " + "%.1f МБ".format(item.size / 1048576.0))
                    if (item.changes.isNotBlank()) Text(item.changes)
                    Text("Во время установки VPN временно отключится.")
                    if (!ready()) Text("Примените изменения и дождитесь завершения текущих операций.")
                    if (message.isNotBlank()) Text(message)
                    if (progress >= 0) LinearProgressIndicator(progress = { progress / 100f })
                }
            },
            confirmButton = {
                if (busy) TextButton({ job?.cancel() }) { Text("Отмена") }
                else if (offerApply) TextButton({ dialog = false; apply() }) { Text("Применить изменения") }
                else if (!ready()) TextButton({},enabled = false) { Text("Обновить") }
                else Button({
                    if (context.packageManager.canRequestPackageInstalls()) install()
                    else runCatching {
                        requestedHash = item.hash
                        permission.launch(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.parse("package:" + context.packageName)))
                    }.onFailure { requestedHash = null; message = "Настройки установки недоступны" }
                }) { Text("Обновить") }
            },
            dismissButton = {
                if (!busy) Row {
                    TextButton({
                        prefs.edit().putString("skip",item.version).apply()
                        dialog = false
                        available = null
                        message = "Версия пропущена"
                    }) { Text("Пропустить") }
                    TextButton({ dialog = false }) { Text("Позже") }
                }
            })
    }
}
