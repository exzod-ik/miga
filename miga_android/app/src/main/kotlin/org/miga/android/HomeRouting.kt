package org.miga.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal enum class FirstRuleSource { CREATE, CATALOG }

@Composable
internal fun HomeRouting(settings: SavedSettings, phase: Phase,
    applying: Boolean, directAvailable: Boolean, onEdit: (FullPreferences) -> Unit,
    onFirstRule: (String, FirstRuleSource) -> Unit, onPick: () -> Unit, onAdd: () -> Unit) {
    val profiles = settings.enabledVpnProfiles
    val primary = settings.primaryVpnProfile
    val full = settings.full.enabled
    val editable = !applying && (!editsLocked(phase) || tunnelOn(phase))
    fun request(profile: String?, enabled: Boolean) {
        onEdit(settings.full.copy(profileId = profile, enabled = enabled))
    }
    VariantPanel {
        VariantRow(primary?.name ?: "Добавить сервер", "Основной сервер", enabled = editable,
            leadingIcon = R.drawable.ic_nav_servers, onClick = when {
                profiles.isEmpty() -> onAdd
                profiles.size > 1 -> onPick
                else -> null
            })
    }
    val hasRules = settings.hasRoutingRules(directAvailable)
    val enabled = editable && primary != null
    val split = !full && hasRules
    var showFirstRule by rememberSaveable(primary?.id, enabled, hasRules) { mutableStateOf(false) }
    if (showFirstRule && enabled && !hasRules && primary != null) {
        fun choose(source: FirstRuleSource) {
            showFirstRule = false
            onFirstRule(primary.id, source)
        }
        AlertDialog(onDismissRequest = { showFirstRule = false },
            title = { Text("Раздельное туннелирование") },
            text = { Text("Для раздельного туннелирования нужно хотя бы одно активное правило.") },
            confirmButton = {
                Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilledTonalButton({ choose(FirstRuleSource.CREATE) }, Modifier.fillMaxWidth()) { Text("Создать список") }
                    FilledTonalButton({ choose(FirstRuleSource.CATALOG) }, Modifier.fillMaxWidth()) { Text("Загрузить из каталога") }
                    TextButton({ showFirstRule = false }, Modifier.fillMaxWidth()) { Text("Отмена") }
                }
            })
    }
    Row(Modifier.fillMaxWidth().toggleable(split, enabled = enabled, role = Role.Switch) { checked ->
        if (checked && !hasRules) showFirstRule = true else request(primary?.id, !checked)
    }.padding(horizontal = 12.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        val body = MaterialTheme.typography.bodyMedium
        val label = if (LocalDensity.current.fontScale >= 1.75f) body.copy(fontSize = 13.sp, letterSpacing = 0.sp) else body
        Text("Раздельное туннелирование", Modifier.weight(1f), style = label)
        Switch(split, onCheckedChange = null, enabled = enabled)
    }
}

@Composable
internal fun PrimaryServerPicker(settings: SavedSettings, enabled: Boolean, select: (ServerProfile) -> Unit) {
    if (settings.enabledVpnProfiles.isEmpty()) Text("Нет активных серверов с приглашением")
    else VariantPanel {
        settings.enabledVpnProfiles.forEachIndexed { index, profile ->
            val chosen = profile.id == settings.primaryVpnProfile?.id
            if (index != 0) HorizontalDivider()
            Row(Modifier.fillMaxWidth().selectable(chosen, enabled = enabled, role = Role.RadioButton,
                onClick = { select(profile) }).heightIn(min = 54.dp).padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(painterResource(R.drawable.ic_nav_servers), contentDescription = null)
                Column(Modifier.weight(1f)) {
                    Text(profile.name, fontWeight = FontWeight.SemiBold)
                    Text(profile.address, style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                RadioButton(chosen, onClick = null, enabled = enabled)
            }
        }
    }
}
