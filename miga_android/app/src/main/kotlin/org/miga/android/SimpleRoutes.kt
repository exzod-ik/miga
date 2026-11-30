package org.miga.android

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

private val RouteTab.title get() = when (this) {
    RouteTab.APPS -> "Приложения"
    RouteTab.IP -> "IPv4"
    RouteTab.DOMAINS -> "Домены"
}

@Composable
internal fun SimpleRoutes(saved: SavedSettings, catalog: AppCatalogState, locked: Boolean,
    directAvailable: Boolean, model: MigaViewModel, chosen: String?, choose: (String) -> Unit) {
    val profile = saved.profiles.find { it.id == chosen } ?: saved.primaryVpnProfile ?: saved.profiles.firstOrNull()
    if (profile == null) { Text("Сначала добавьте сервер"); return }
    var menu by remember { mutableStateOf(false) }
    Text("Направлять через сервер", style = MaterialTheme.typography.labelLarge)
    Box {
        VariantPanel { VariantRow(profile.name, onClick = { menu = true }) }
        DropdownMenu(menu, { menu = false }) {
            saved.profiles.forEach { DropdownMenuItem(text = { Text(it.name) },
                onClick = { choose(it.id); menu = false }) }
        }
    }
    val prefs = LocalContext.current.getSharedPreferences("route_input", 0)
    var type by rememberSaveable { mutableStateOf(RouteTab.APPS) }
    PrimaryTabRow(type.ordinal) {
        RouteTab.entries.forEach { tab -> Tab(type == tab, { type = tab },
            enabled = directAvailable || tab == RouteTab.APPS, text = {
                val count = when (tab) {
                    RouteTab.APPS -> saved.assignments.values.count { it == profile.id }
                    RouteTab.DOMAINS -> saved.domainRules.count { it.profileId == profile.id }
                    RouteTab.IP -> saved.ipv4Rules.count { it.profileId == profile.id }
                }
                Text("${tab.title} ($count)")
            }) }
    }
    key(profile.id, type) {
        val own = when (type) {
            RouteTab.APPS -> saved.assignments.filterValues { it == profile.id }.keys.toList()
            RouteTab.IP -> saved.ipv4Rules.filter { it.profileId == profile.id }.map { it.expression }
            RouteTab.DOMAINS -> saved.domainRules.filter { it.profileId == profile.id }.map { it.pattern }
        }
        val apps = remember(catalog.apps) { catalog.apps.toMap() }
        fun label(value: String) = if (type == RouteTab.APPS && value in apps) "${apps[value]} · $value" else value
        var query by rememberSaveable { mutableStateOf("") }
        var selected by remember { mutableStateOf(emptySet<String>()) }
        val visible = own.distinct().filter { label(it).contains(query.trim(), true) }
        val checked = selected.intersect(visible.toSet())
        val inputKey = "${profile.id}/${type.name}"
        var input by remember { mutableStateOf(prefs.getString(inputKey, "").orEmpty()) }
        fun setInput(value: String) {
            input = value
            prefs.edit().putString(inputKey, value).apply()
        }
        var adding by rememberSaveable { mutableStateOf(false) }
        var manualApps by rememberSaveable { mutableStateOf(false) }
        var remove by remember { mutableStateOf<Set<String>?>(null) }
        var busy by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf("") }
        var transfer by remember { mutableStateOf<Triple<Set<String>, Boolean, Map<String, String>>?>(null) }
        fun write(values: Set<String>, add: Boolean, clearInput: Boolean, approved: Map<String, String> = emptyMap()) {
            busy = true
            error = ""
            model.editRules(profile.id, type, values, add, {
                if (clearInput) setInput("")
                busy = false; adding = false; remove = null; selected = emptySet()
            }, { busy = false; error = it }, approved)
        }
        fun submit(values: Set<String>, add: Boolean, clearInput: Boolean = false) {
            if (locked || busy || values.isEmpty()) return
            val transfers = try {
                if (add) saved.ruleTransfers(type, values, profile.id) else emptyMap()
            } catch (ex: IllegalArgumentException) {
                error = ex.message ?: "Правило не распознано"
                return
            }
            if (transfers.isEmpty()) write(values, add, clearInput)
            else transfer = Triple(values, clearInput, transfers)
        }
        LazyColumn(Modifier.fillMaxSize()) {
            item {
                val hint = when (type) {
                    RouteTab.APPS -> "Имена пакетов Android"
                    RouteTab.DOMAINS -> "Домены или *.example.org"
                    RouteTab.IP -> "IPv4, CIDR или диапазоны"
                }
                if (type == RouteTab.APPS) {
                    Button({ error = ""; adding = true }, enabled = !locked && !busy,
                        modifier = Modifier.fillMaxWidth()) { Text("Выбрать приложения") }
                    TextButton({ manualApps = !manualApps }) {
                        Text(if (manualApps) "Скрыть ручной ввод" else "Ввести имя пакета вручную")
                    }
                }
                if (type != RouteTab.APPS || manualApps) {
                    OutlinedTextField(input, { if (it.length <= 65536) setInput(it) }, Modifier.fillMaxWidth(),
                        label = { Text(hint) }, supportingText = { Text("По одному в строке или через запятую") }, maxLines = 4)
                    Button(onClick = {
                        val rows = input.split('\n', ',', ';').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
                        submit(rows, true, clearInput = true)
                    }, enabled = !locked && !busy && input.isNotBlank()) { Text("Добавить") }
                }
                OutlinedTextField(query, { query = it; selected = emptySet() }, Modifier.fillMaxWidth(),
                    singleLine = true, label = { Text("Поиск правил") })
                SelectionButtons(query, visible, checked, { selected = it })
                TextButton({ remove = checked }, enabled = checked.isNotEmpty() && !locked && !busy) {
                    Text("Удалить выбранные (${checked.size})")
                }
                TextButton({ remove = own.toSet() }, enabled = own.isNotEmpty() && !locked && !busy) {
                    Text("Удалить все правила этого типа (${own.size})")
                }
                if (error.isNotEmpty() && !adding && remove == null) Text(error)
            }
            if (visible.isEmpty()) item {
                Text(when {
                    query.isNotBlank() -> "Правила не найдены"
                    type == RouteTab.APPS -> "Выберите приложения, которые должны работать через " + profile.name + "."
                    else -> "Правил пока нет. Добавьте адреса для " + profile.name + "."
                })
            }
            items(visible, key = { it }) { value -> RuleChoice(label(value), value in checked) {
                selected = if (value in checked) checked - value else checked + value
            } }
        }
        if (adding) {
            var filter by rememberSaveable { mutableStateOf("") }
            var picks by remember { mutableStateOf(emptySet<String>()) }
            val available = apps.keys.filter { it !in own && label(it).contains(filter.trim(), true) }
            val values = picks.intersect(available.toSet())
            AlertDialog(onDismissRequest = { if (!busy) adding = false }, title = { Text("Добавить · ${profile.name}") },
                text = { Column {
                    OutlinedTextField(filter, { filter = it; picks = emptySet() }, Modifier.fillMaxWidth(),
                        singleLine = true, label = { Text("Поиск приложений") })
                    SelectionButtons(filter, available, values, { picks = it })
                    if (catalog.loading) Text("Загрузка приложений…")
                    if (catalog.error) Text("Не удалось загрузить приложения")
                    LazyColumn(Modifier.heightIn(max = 250.dp)) {
                        items(available, key = { it }) { value ->
                            val owner = saved.profiles.firstOrNull { it.id == saved.assignments[value] }?.name
                            RuleChoice(label(value) + if (owner == null) "" else " · $owner", value in picks) {
                            picks = if (value in picks) picks - value else picks + value
                        } }
                    }
                    if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
                } }, confirmButton = { TextButton({ submit(values, true) }, enabled = values.isNotEmpty() && !locked && !busy) {
                    Text("Добавить (${values.size})")
                } }, dismissButton = { TextButton({ adding = false }, enabled = !busy) { Text("Отмена") } })
        }
        transfer?.let { (values, clearInput, transfers) ->
            RuleTransferDialog(saved.transferDescription(transfers, profile.id),
                onConfirm = { transfer = null; if (!locked && !busy) write(values, true, clearInput, transfers) },
                onCancel = { transfer = null })
        }
        remove?.let { values ->
            AlertDialog(onDismissRequest = { if (!busy) remove = null },
                title = { Text("Удалить правила (${values.size})?") },
                text = { Text("${profile.name} · ${type.title}" + if (error.isEmpty()) "" else "\n$error") },
                confirmButton = { TextButton({ submit(values, false) }, enabled = !locked && !busy) { Text("Удалить") } },
                dismissButton = { TextButton({ remove = null }, enabled = !busy) { Text("Отмена") } })
        }
    }
}

@Composable private fun SelectionButtons(query: String, visible: List<String>, checked: Set<String>,
    select: (Set<String>) -> Unit) {
    Row {
        TextButton({ select(visible.toSet()) }, enabled = visible.size > checked.size) {
            Text(if (query.isBlank()) "Выбрать все" else "Выбрать найденные (${visible.size})")
        }
        TextButton({ select(emptySet()) }, enabled = checked.isNotEmpty()) { Text("Снять выделение") }
    }
}

@Composable private fun RuleChoice(label: String, selected: Boolean, toggle: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = toggle).heightIn(min = 48.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Checkbox(selected, onCheckedChange = null, modifier = Modifier.padding(8.dp))
        Text(label)
    }
}
