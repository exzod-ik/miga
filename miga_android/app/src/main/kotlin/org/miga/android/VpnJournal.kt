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
    var open by remember { mutableStateOf(false) }
    var content by remember { mutableStateOf("") }
    var pendingLevel by remember { mutableStateOf<JournalLevel?>(null) }
    Text("Журнал и логирование", style = MaterialTheme.typography.titleMedium)
    VariantPanel {
        VariantRow("Уровень логирования", level.label, onClick = { pendingLevel = level })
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
