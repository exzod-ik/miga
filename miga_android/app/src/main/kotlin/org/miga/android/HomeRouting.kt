package org.miga.android

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
internal fun HomeRouting(settings: SavedSettings, phase: Phase,
    applying: Boolean, onReconfigure: (FullPreferences?) -> Unit, onAdd: () -> Unit) {
    val profiles = settings.vpnProfiles
    val primary = settings.primaryVpnProfile
    val full = settings.full.enabled
    var menu by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<Pair<String?, Boolean>?>(null) }
    val editable = !applying && (!editsLocked(phase) || tunnelOn(phase))
    fun apply(profile: String?, enabled: Boolean) {
        onReconfigure(settings.full.copy(profileId = profile, enabled = enabled))
    }
    fun request(profile: String?, enabled: Boolean) {
        if (tunnelOn(phase) && enabled == full) pending = profile to enabled
        else apply(profile, enabled)
    }
    Box(Modifier.fillMaxWidth()) {
        val name = primary?.name ?: "Добавить сервер"
        VariantPanel {
            VariantRow("Основной профиль", name, enabled = editable, labelStyle = MaterialTheme.typography.bodyMedium,
                onClick = when {
                    profiles.isEmpty() -> onAdd
                    profiles.size > 1 -> ({ menu = true })
                    else -> null
                })
        }
        DropdownMenu(menu, { menu = false }) {
            profiles.forEach { profile -> DropdownMenuItem(text = { Text(profile.name) }, onClick = {
                menu = false
                if (profile.id != primary?.id) request(profile.id, full)
            }) }
        }
    }
    VariantPanel {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val body = MaterialTheme.typography.bodyMedium
            val label = if (LocalDensity.current.fontScale >= 1.75f) body.copy(fontSize = 13.sp, letterSpacing = 0.sp) else body
            val colors = MaterialTheme.colorScheme
            Text("Раздельное туннелирование", Modifier.weight(1f), style = label)
            Switch(!full, onCheckedChange = { request(primary?.id, !it) },
                enabled = editable && (full || primary != null),
                colors = SwitchDefaults.colors(checkedTrackColor = colors.primaryContainer, checkedThumbColor = colors.primary,
                    checkedBorderColor = colors.primary, uncheckedTrackColor = colors.surfaceVariant,
                    uncheckedThumbColor = colors.onSurfaceVariant, uncheckedBorderColor = colors.outline))
        }
    }
    if (applying) LinearProgressIndicator(Modifier.fillMaxWidth())
    pending?.let { (id, enabled) ->
        AlertDialog(onDismissRequest = { pending = null }, title = { Text("Сменить основной сервер?") },
            text = { Text("Android применит выбранный сервер к действующему подключению.") },
            confirmButton = { TextButton(onClick = { pending = null; apply(id, enabled) }) { Text("Применить") } },
            dismissButton = { TextButton(onClick = { pending = null }) { Text("Отмена") } })
    }
}
