package org.miga.android

import android.app.Application
import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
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
    Text("Уровень логирования", style = MaterialTheme.typography.titleMedium)
    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        JournalLevel.entries.forEach { value -> FilterChip(level == value,
            { VpnJournal.setLevel(context, value); level = value }, label = { Text(value.label) }) }
    }
    OutlinedButton({ open = true }) { Text("Открыть журнал") }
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
