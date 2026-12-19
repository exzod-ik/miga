package org.miga.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

internal sealed interface SavedConnection {
    data class Profile(val profile: ServerProfile, val identity: VpnIdentity) : SavedConnection
    data class Ssh(val server: Vps) : SavedConnection
}

internal fun savedConnections(rows: List<Vps>, directory: VpnDirectoryProfiles,
                              removedProfileIds: Set<String> = emptySet()): List<SavedConnection> {
    val profiles = directory.profiles.mapNotNull { profile ->
        if (!profile.hiddenFromRoutes || profile.requiresInvitation || profile.id in removedProfileIds) return@mapNotNull null
        directory.identities[profile.id]?.let { SavedConnection.Profile(profile, it) }
    }
    val identities = profiles.mapTo(mutableSetOf()) { it.identity }
    return profiles + rows.filterNot { it.confirmedIdentity in identities }.map { SavedConnection.Ssh(it) }
}

@Composable
internal fun ConnectionChoices(enabled: Boolean, file: () -> Unit, paste: () -> Unit, qr: () -> Unit, vps: (() -> Unit)?,
                               saved: List<SavedConnection>, resume: (SavedConnection) -> Unit) {
    var page by rememberSaveable { mutableIntStateOf(0) }
    BackHandler(page > 0) { page-- }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        val title = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.SemiBold)
        if (page > 0) TextButton({ page-- }) { Text(if (page == 1) "← К приглашению" else "← Назад") }
        when (page) {
            0 -> {
                if (saved.isNotEmpty()) {
                    Text("Подключение к сохранённому серверу", style = title)
                    VariantPanel {
                        saved.forEachIndexed { index, choice ->
                            if (index > 0) HorizontalDivider()
                            when (choice) {
                                is SavedConnection.Profile -> VariantRow("Подключить это устройство",
                                    "${choice.profile.name} · ${choice.profile.address}", enabled = enabled,
                                    leadingIcon = R.drawable.ic_nav_servers) { resume(choice) }
                                is SavedConnection.Ssh -> VariantRow("Продолжить по SSH",
                                    "${choice.server.name} · ${choice.server.user}@${choice.server.host}:${choice.server.port}",
                                    enabled = enabled, leadingIcon = R.drawable.ic_nav_servers) { resume(choice) }
                            }
                        }
                    }
                }
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("Есть приглашение?", style = title)
                    Text("Выберите, как его открыть.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SourceTile("Файл .miga", R.drawable.ic_invitation_file, enabled, file)
                    SourceTile("Из буфера", R.drawable.ic_invitation_paste, enabled, paste)
                    SourceTile("QR-код", R.drawable.ic_invitation_qr, enabled, qr)
                }
                if (vps != null) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        HorizontalDivider(Modifier.weight(1f))
                        Text("или", Modifier.padding(horizontal = 12.dp))
                        HorizontalDivider(Modifier.weight(1f))
                    }
                    VariantPanel {
                        VariantRow(if (saved.isEmpty()) "У меня есть VPS" else "Добавить другой VPS",
                            "Установить MIGA на свой сервер", enabled = enabled,
                            labelStyle = MaterialTheme.typography.titleMedium,
                            leadingIcon = R.drawable.ic_nav_servers, onClick = vps)
                    }
                    TextButton({ page = 1 }, enabled = enabled) { Text("ⓘ  Где взять сервер?") }
                }
            }
            1 -> {
                Text("Где взять сервер?", style = title)
                VariantPanel {
                    VariantRow("Открыть приглашение", "Попросите администратора MIGA прислать файл, текст или QR-код.", leadingIcon = R.drawable.ic_invitation_file) { page = 0 }
                    HorizontalDivider()
                    VariantRow("Арендовать свой VPS", "Что потребуется для установки MIGA", leadingIcon = R.drawable.ic_nav_servers) { page = 2 }
                }
            }
            else -> {
                Text("Свой сервер", style = title)
                VariantPanel {
                    VariantRow("1. Выберите VPS", "Нужен Linux с публичным IPv4, поддержкой TUN и UDP.")
                    HorizontalDivider()
                    VariantRow("2. Подготовьте доступ по SSH", "Уточните адрес, порт, имя пользователя и пароль. Для установки нужны права root.")
                    HorizontalDivider()
                    VariantRow("3. Установите MIGA", "Сначала проверьте подключение, затем подтвердите установку службы.")
                }
                if (vps != null) Button(vps, Modifier.fillMaxWidth(), enabled = enabled) { Text("У меня есть VPS") }
            }
        }
    }
}

@Composable
private fun RowScope.SourceTile(label: String, image: Int, enabled: Boolean, click: () -> Unit) {
    Surface(onClick = click, modifier = Modifier.weight(1f).fillMaxHeight(), enabled = enabled,
        shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Column(Modifier.padding(vertical = 12.dp, horizontal = 2.dp), horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterVertically)) {
            Icon(painterResource(image), null, tint = MaterialTheme.colorScheme.primary)
            Text(label, style = MaterialTheme.typography.labelLarge, textAlign = TextAlign.Center)
        }
    }
}
