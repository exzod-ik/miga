package org.miga.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import org.json.JSONArray

internal data class VpsInstallAddress(val ip: String, val device: String) {
    val label get() = "$ip · $device"

    companion object {
        private val interfaceName = Regex("[A-Za-z0-9_.:-]{1,15}")

        fun valid(ip: String): Boolean {
            val normalized = try { SessionValidator.endpoint(ip, "1024", "1024").first }
                catch (_: IllegalArgumentException) { return false }
            val first = normalized.substringBefore('.').toInt()
            return normalized == ip && first in 1..223 && first != 127 && !ip.startsWith("169.254.")
        }

        fun parse(links: JSONArray): List<VpsInstallAddress> {
            val choices = mutableSetOf<VpsInstallAddress>()
            for (i in 0 until links.length()) {
                val link = links.optJSONObject(i) ?: continue
                val name = link.optString("ifname", "")
                if (!interfaceName.matches(name) || name == "lo" || name.startsWith("tun")) continue
                val entries = link.optJSONArray("addr_info") ?: continue
                for (j in 0 until entries.length()) {
                    val ip = entries.optJSONObject(j)?.optString("local", "") ?: continue
                    if (valid(ip)) choices.add(VpsInstallAddress(ip, name))
                }
            }
            return choices.groupBy { it.ip }.values.mapNotNull { it.singleOrNull() }.sortedBy { it.device }
        }

        fun initial(choices: List<VpsInstallAddress>, sshHost: String) =
            (choices.singleOrNull() ?: choices.find { it.ip == sshHost })?.ip.orEmpty()
    }
}

@Composable
internal fun VpsInstallDialog(row: Vps, connection: VpsAccess.Connection, busy: Boolean,
                              dismiss: () -> Unit, install: (String) -> Unit) {
    var choices by remember(connection) { mutableStateOf<List<VpsInstallAddress>?>(null) }
    var address by rememberSaveable(row.id, connection) { mutableStateOf("") }
    var menu by remember(connection) { mutableStateOf(false) }
    LaunchedEffect(connection) {
        val list = try { connection.installAddresses() }
            catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { emptyList() }
        if (list.none { it.ip == address }) address = VpsInstallAddress.initial(list, row.host)
        choices = list
    }
    val options = choices
    val selected = options?.find { it.ip == address }
    val valid = selected != null || options?.isEmpty() == true && VpsInstallAddress.valid(address)
    AlertDialog(onDismissRequest = { if (!busy) dismiss() },
        title = { Text("Установка MIGA") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(row.name, style = MaterialTheme.typography.titleMedium)
                when {
                    options == null -> Text("Получение IPv4-адресов сервера…")
                    options.isEmpty() -> {
                        Text("Не удалось получить список адресов. Введите IPv4, назначенный сетевому интерфейсу сервера.")
                        OutlinedTextField(address, { address = it.trim() }, Modifier.fillMaxWidth(), enabled = !busy,
                            label = { Text("IPv4-адрес службы MIGA") }, singleLine = true,
                            isError = address.isNotEmpty() && !valid)
                    }
                    else -> {
                        Text("IPv4-адрес службы MIGA")
                        Box {
                            OutlinedButton({ menu = true }, Modifier.fillMaxWidth(), enabled = !busy) {
                                Text((selected?.label ?: "Выберите адрес") + " ▾")
                            }
                            DropdownMenu(menu, { menu = false }) {
                                options.forEach { item ->
                                    DropdownMenuItem(text = { Text(item.label) }, onClick = {
                                        menu = false
                                        address = item.ip
                                    })
                                }
                            }
                        }
                    }
                }
                Text("На этот адрес будут подключаться клиенты. Через него же их IPv4-трафик будет выходить в интернет.")
            }
        },
        confirmButton = {
            Button(enabled = !busy && valid, onClick = { install(address) }) {
                Text(if (busy) "Установка…" else "Установить службу")
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = dismiss) { Text("Отмена") } })
}
