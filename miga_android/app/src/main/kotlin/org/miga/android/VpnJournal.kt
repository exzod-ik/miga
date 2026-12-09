package org.miga.android

import android.app.Application
import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import java.io.File
import java.io.IOException
import java.time.Instant

private enum class JournalLevel(val label: String) { OFF("Выключено"), ERRORS("Ошибки"), EVENTS("События") }

class MigaApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            VpnState.status.map { it.phase }.distinctUntilChanged().collect { phase ->
                try { VpnJournal.record(this@MigaApplication, phase) }
                catch (_: IOException) { /* A full disk must not interrupt the VPN. */ }
            }
        }
    }
}

private object VpnJournal {
    private fun prefs(context: Context) = context.getSharedPreferences("vpn_diagnostics", Context.MODE_PRIVATE)
    fun level(context: Context) = JournalLevel.entries.find { it.name == prefs(context).getString("level", null) } ?: JournalLevel.ERRORS
    fun setLevel(context: Context, value: JournalLevel) { prefs(context).edit().putString("level", value.name).apply() }

    @Synchronized fun record(context: Context, phase: Phase) {
        when (level(context)) {
            JournalLevel.OFF -> return
            JournalLevel.ERRORS -> if (phase !in setOf(Phase.UNAVAILABLE, Phase.REVOKED, Phase.NO_RESPONSE, Phase.NETWORK_LOST, Phase.PARTIAL)) return
            JournalLevel.EVENTS -> Unit
        }
        val file = File(context.noBackupFilesDir, "vpn-events.log")
        if (file.length() >= 32768) {
            val retained = file.readLines().takeLast(300)
            file.writeText(retained.joinToString("\n", postfix = "\n"))
        }
        file.appendText("${Instant.now()}  ${phase.name}\n")
    }

    @Synchronized fun read(context: Context): String {
        val file = File(context.noBackupFilesDir, "vpn-events.log")
        return if (file.exists()) file.readLines().asReversed().joinToString("\n") else ""
    }
}

@Composable internal fun JournalControls() {
    val context = LocalContext.current.applicationContext
    var level by remember { mutableStateOf(VpnJournal.level(context)) }
    var warmup by remember { mutableStateOf(udpWarmupConfig(context)) }
    var editingWarmup by remember { mutableStateOf<UdpWarmupConfig?>(null) }
    var open by remember { mutableStateOf(false) }
    var content by remember { mutableStateOf("") }
    var pendingLevel by remember { mutableStateOf<JournalLevel?>(null) }
    Text("Журнал и логирование", style = MaterialTheme.typography.titleMedium)
    VariantPanel {
        VariantRow("Уровень логирования", level.label, onClick = { pendingLevel = level })
        HorizontalDivider()
        VariantRow("Подготовка UDP-пути (LTE): ${warmupLabel(warmup)}",
            "Эксперимент; настраивается без пересборки, применится при следующем подключении или смене сети",
            onClick = { editingWarmup = warmup })
        HorizontalDivider()
        VariantRow("Открыть журнал", onClick = { open = true })
    }
    pendingLevel?.let { chosen ->
        AlertDialog(onDismissRequest = { pendingLevel = null }, title = { Text("Уровень логирования") },
            text = { Column {
                JournalLevel.entries.forEach { item ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        .selectable(item == chosen, role = Role.RadioButton, onClick = { pendingLevel = item }),
                        verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(item == chosen, onClick = null)
                        Spacer(Modifier.width(12.dp))
                        Text(item.label)
                    }
                }
            } },
            confirmButton = {
                TextButton(onClick = {
                    VpnJournal.setLevel(context, chosen)
                    level = chosen
                    pendingLevel = null
                }) { Text("Сохранить") }
            },
            dismissButton = { TextButton(onClick = { pendingLevel = null }) { Text("Отмена") } })
    }
    editingWarmup?.let { current ->
        var count by remember(current) { mutableStateOf(current.count) }
        var size by remember(current) { mutableStateOf(current.size.toString()) }
        var fill by remember(current) { mutableStateOf(current.fill.toString(16).padStart(2, '0')) }
        var pause by remember(current) { mutableStateOf(current.pauseMs.toString()) }
        var handshake by remember(current) { mutableStateOf(current.content == 1) }
        AlertDialog(onDismissRequest = { editingWarmup = null },
            title = { Text("Подготовка UDP-пути (LTE)") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Пакетов перед BIND")
                    Row(Modifier.fillMaxWidth()) {
                        listOf(0, 1, 6).forEach { value ->
                            Row(Modifier.weight(1f).heightIn(min = 48.dp)
                                .selectable(count == value, role = Role.RadioButton, onClick = { count = value }),
                                verticalAlignment = Alignment.CenterVertically) {
                                RadioButton(count == value, onClick = null)
                                Spacer(Modifier.width(4.dp))
                                Text(value.toString())
                            }
                        }
                    }
                    OutlinedTextField(value = size, onValueChange = { size = it.filter(Char::isDigit).take(4) },
                        label = { Text("Размер, байт (1–1400)") }, singleLine = true)
                    OutlinedTextField(value = fill,
                        onValueChange = { fill = it.filter { ch -> ch.isDigit() || ch.lowercaseChar() in 'a'..'f' }.take(2) },
                        label = { Text("Заполнение, hex 00–FF") }, singleLine = true)
                    Text("Подтверждены только нули 0x00; другое содержимое ломает эффект (6/120).",
                        style = MaterialTheme.typography.bodySmall,
                        color = if (fill == "00") MaterialTheme.colorScheme.onSurfaceVariant
                        else MaterialTheme.colorScheme.error)
                    if (count > 1) {
                        OutlinedTextField(value = pause, onValueChange = { pause = it.filter(Char::isDigit).take(4) },
                            label = { Text("Пауза между пакетами, мс") }, singleLine = true)
                    }
                    Text("Содержимое")
                    Row(Modifier.fillMaxWidth()) {
                        listOf(false to "Нули 0x00", true to "Handshake").forEach { (value, label) ->
                            Row(Modifier.weight(1f).heightIn(min = 48.dp)
                                .selectable(handshake == value, role = Role.RadioButton, onClick = { handshake = value }),
                                verticalAlignment = Alignment.CenterVertically) {
                                RadioButton(handshake == value, onClick = null)
                                Spacer(Modifier.width(4.dp))
                                Text(label)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val next = UdpWarmupConfig(
                        count = if (count in setOf(0, 1, 6)) count else 6,
                        size = size.toIntOrNull()?.coerceIn(1, 1400) ?: 1000,
                        fill = fill.toIntOrNull(16)?.coerceIn(0, 255) ?: 0,
                        pauseMs = pause.toIntOrNull()?.coerceIn(0, 1000) ?: 150,
                        content = if (handshake) 1 else 0,
                    )
                    setUdpWarmupConfig(context, next)
                    warmup = next
                    editingWarmup = null
                }) { Text("Сохранить") }
            },
            dismissButton = { TextButton(onClick = { editingWarmup = null }) { Text("Отмена") } })
    }
    if (open) {
        LaunchedEffect(Unit) {
            content = withContext(Dispatchers.IO) {
                try { VpnJournal.read(context).ifBlank { "Записей пока нет" } }
                catch (_: IOException) { "Не удалось прочитать журнал" }
            }
        }
        AlertDialog(onDismissRequest = { open = false }, title = { Text("Журнал VPN") },
            text = { Text(content, Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = { TextButton({ open = false }) { Text("Закрыть") } })
    }
}
