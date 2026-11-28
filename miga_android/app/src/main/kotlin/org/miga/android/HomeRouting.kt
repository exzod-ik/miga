package org.miga.android

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp

@Composable
internal fun HomeRouting(settings: SavedSettings, phase: Phase,
    applying: Boolean, onReconfigure: (FullPreferences?) -> Unit, onAdd: () -> Unit) {
    val profiles = settings.vpnProfiles
    val primary = settings.primaryVpnProfile
    val full = settings.full.enabled
    var menu by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<Pair<String?, Boolean>?>(null) }
    val editable = !applying && (!editsLocked(phase) || tunnelOn(phase))
    val description = stringResource(if (settings.full.strict) R.string.full_scope_strict else R.string.full_scope)
    fun apply(profile: String?, enabled: Boolean) {
        onReconfigure(settings.full.copy(profileId = profile, enabled = enabled))
    }
    fun request(profile: String?, enabled: Boolean) {
        if (tunnelOn(phase) || enabled && !full) pending = profile to enabled
        else apply(profile, enabled)
    }
    Box(Modifier.fillMaxWidth()) {
        val name = primary?.name ?: "Добавить сервер"
        if (profiles.size == 1) Card(Modifier.fillMaxWidth()) {
            Text(name, Modifier.padding(16.dp), style = MaterialTheme.typography.titleMedium)
        } else Card(onClick = { if (profiles.isEmpty()) onAdd() else menu = true },
            enabled = editable, modifier = Modifier.fillMaxWidth()) {
            Row(Modifier.fillMaxWidth().padding(16.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(name, style = MaterialTheme.typography.titleMedium)
                if (profiles.size > 1) Text("▾")
            }
        }
        DropdownMenu(menu, { menu = false }) {
            profiles.forEach { profile -> DropdownMenuItem(text = { Text(profile.name) }, onClick = {
                menu = false
                if (profile.id != primary?.id) request(profile.id, full)
            }) }
        }
    }
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("Раздельное туннелирование", Modifier.weight(1f))
        Switch(!full, onCheckedChange = { request(primary?.id, !it) },
            colors = SwitchDefaults.colors(
                checkedTrackColor = androidx.compose.ui.graphics.Color(0xFF0CF8B7),
                checkedThumbColor = androidx.compose.ui.graphics.Color(0xFF0E1347),
                uncheckedTrackColor = MaterialTheme.colorScheme.surfaceVariant,
                uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
                uncheckedBorderColor = MaterialTheme.colorScheme.onSurfaceVariant),
            enabled = editable && (full || primary != null))
    }
    if (applying) LinearProgressIndicator(Modifier.fillMaxWidth())
    pending?.let { (id, enabled) ->
        AlertDialog(onDismissRequest = { pending = null }, title = { Text(if (tunnelOn(phase)) "Переподключить VPN?" else "Включить полный режим?") },
            text = { Text(listOfNotNull(if (enabled) description else null,
                if (tunnelOn(phase)) "Android заменит локальный маршрут VPN и заново установит связь с сервером." else null).joinToString(" ")) },
            confirmButton = { TextButton(onClick = { pending = null; apply(id, enabled) }) { Text("Применить") } },
            dismissButton = { TextButton(onClick = { pending = null }) { Text("Отмена") } })
    }
}
