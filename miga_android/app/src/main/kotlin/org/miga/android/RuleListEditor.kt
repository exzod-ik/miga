package org.miga.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

@Composable
private fun EditorLayout(header: @Composable (Boolean) -> Unit, content: @Composable ColumnScope.(Boolean) -> Unit) {
    BoxWithConstraints(Modifier.fillMaxSize().padding(12.dp)) {
        if (maxWidth >= 600.dp && maxHeight < 480.dp) {
            Row(Modifier.fillMaxSize(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(.38f).verticalScroll(rememberScrollState())) { header(true) }
                Column(Modifier.weight(.62f).fillMaxHeight()) { content(true) }
            }
        } else {
            Column(Modifier.fillMaxSize()) {
                header(false)
                content(false)
            }
        }
    }
}

@Composable
internal fun ListEditor(list: RuleList, lib: RuleLibrary, profiles: List<ServerProfile>, initial: String?,
    catalog: AppCatalogState, plan: RoutePlan, initialTab: RouteTab?, priorities: (List<Intersection>) -> Unit, dismiss: () -> Unit,
    update: () -> Unit, makeLocal: () -> Unit,
    save: (RuleList, String?, Boolean, Map<Pair<String, RouteTab>, Set<String>>) -> Unit) {
    val readonly = list.source.isNotEmpty()
    var server by remember { mutableStateOf(initial) }
    var active by remember { mutableStateOf(true) }
    var name by remember { mutableStateOf(list.name) }
    val fields = remember { mutableStateListOf(list.apps, list.domains, list.ips) }
    val transfers = remember { mutableStateMapOf<Pair<String, RouteTab>, Set<String>>() }
    val tabs = remember(list) { list.visibleRuleTabs().map { it.ordinal } }
    var tab by remember { mutableIntStateOf(initialTab?.ordinal?.takeIf { it in tabs } ?: tabs.firstOrNull() ?: 0) }
    var search by remember(tab) { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var input by remember(tab) { mutableStateOf<String?>(null) }
    var action by remember(tab) { mutableStateOf("") }
    val checked = remember(tab, action) { mutableStateMapOf<String, Boolean>() }
    val titles = listOf("Приложения", "Домены", "IP")
    val others = lib.lists.filter { it.id != list.id && it.source.isEmpty() }
    val labels = remember(catalog.apps) { catalog.apps.toMap() }
    val transferKey = action to RouteTab.entries[tab]
    val from = others.firstOrNull { it.id == action }
    val candidates = if (from == null) fields[tab]
        else listOf(from.apps, from.domains, from.ips)[tab] - transfers[transferKey].orEmpty()
    val issues = remember(plan, list, tab) { plan.intersections.filter { it.tab.ordinal == tab && it.affects(list.id) }
        .flatMap { row -> row.participants.filter { it.list.id == list.id }.map { it.value to row } }.groupBy({ it.first }, { it.second }) }
    val shared = remember(plan, list, tab) { if (readonly) sharedPriority(fields[tab], issues) else emptyList() }
    val individual = if (shared.isEmpty()) issues else emptyMap()
    fun build() = list.copy(name = name.trim().ifEmpty { "Список" }, apps = fields[0], domains = fields[1], ips = fields[2]).normalized()
    fun switch(mode: String) { action = mode; checked.clear(); search = ""; error = "" }
    fun transfer() {
        fields[tab] = (fields[tab] + checked.keys).distinct()
        transfers[transferKey] = transfers[transferKey].orEmpty() + checked.keys
        switch("")
    }
    val visible = if (tab == 0) emptyList() else candidates.filter { it.contains(search.trim(), true) }
    @Composable fun Commands() {
        if (!readonly) FlowRow(Modifier.fillMaxWidth(), itemVerticalAlignment = Alignment.CenterVertically) {
            TextButton({ if (visible.all { it in checked }) visible.forEach { checked.remove(it) }
                else visible.forEach { checked[it] = true } }) { Text("Выбрать найденные") }
            if (action.isEmpty()) {
                TextButton({ input = fields[tab].joinToString("\n") }) { Text("Редактировать") }
                var menu by remember { mutableStateOf(false) }
                Box {
                    TextButton({ menu = true }, enabled = others.isNotEmpty()) { Text("Перенести из…") }
                    DropdownMenu(menu, { menu = false }) {
                        others.forEach { source -> DropdownMenuItem(text = { Text(source.name) },
                            onClick = { menu = false; switch(source.id) }) }
                    }
                }
                TextButton({ fields[tab] = fields[tab] - checked.keys; checked.clear() }, enabled = checked.isNotEmpty()) {
                    Text("Удалить (${checked.size})")
                }
            } else {
                TextButton({ switch("") }) { Text("Назад") }
                TextButton(::transfer, enabled = checked.isNotEmpty()) { Text("Перенести") }
            }
        }
    }
    Dialog(dismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.imePadding().fillMaxSize()) {
            EditorLayout(header = { sideBySide ->
                Text(if (readonly) "Из каталога · Только чтение" else "Редактор списка",
                    style = MaterialTheme.typography.titleLarge)
                if (readonly) Text(list.name, style = MaterialTheme.typography.titleMedium)
                else OutlinedTextField(name, { name = it.take(100) }, Modifier.fillMaxWidth(), singleLine = true, label = { Text("Название") })
                if (list !in lib.lists) {
                    ListActivation(profiles, server, active, true, "Включить", { server = it }, { active = it })
                }
                if (input == null && action.isEmpty()) RuleAlerts(plan.intersections.filter { it.affects(list.id) && (shared.isEmpty() || it.tab.ordinal != tab) }, true, priorities)
                if (sideBySide && input == null && tab != 0) Commands()
            }) { sideBySide ->
                if (tabs.size > 1) SectionTabs(tabs.map { titles[it] }, tabs.indexOf(tab)) {
                    tab = tabs[it]
                    switch("")
                    input = null
                } else if (tabs.isNotEmpty()) {
                    Text("${titles[tab]} (${fields[tab].size}) · Из каталога · v${list.version}", style = MaterialTheme.typography.bodySmall)
                }
                if (shared.isNotEmpty()) PriorityLink(shared, priorities, common = true)
                if (tabs.isEmpty()) {
                    Text("В списке нет правил", Modifier.weight(1f).padding(vertical = 12.dp))
                } else if (input != null) {
                    OutlinedTextField(input.orEmpty(), { input = it }, Modifier.fillMaxWidth().weight(1f),
                        label = { Text(if (tab == 0) "По одному имени пакета в строке" else "По одному правилу в строке") })
                    Row {
                        TextButton({ input = null; error = "" }) { Text("Отмена") }
                        Button({
                            val old = fields[tab]
                            fields[tab] = input.orEmpty().lines().map(String::trim).filter(String::isNotEmpty)
                            try {
                                val next = build()
                                fields[tab] = listOf(next.apps, next.domains, next.ips)[tab]
                                input = null
                                error = ""
                            } catch (e: IllegalArgumentException) {
                                fields[tab] = old
                                error = e.message ?: "Проверьте правила"
                            }
                        }) { Text("Готово") }
                    }
                } else {
                    if (tab == 0) {
                        key(action) {
                            AppRulePicker(catalog, labels, list.apps, candidates, readonly, from, others,
                                if (from == null) fields[0].toSet() else checked.keys.toSet(), individual, priorities,
                                onChange = { selected ->
                                    if (from == null) fields[0] = selected.toList()
                                    else {
                                        checked.clear()
                                        selected.forEach { checked[it] = true }
                                    }
                                    error = ""
                                },
                                manual = { input = fields[0].joinToString("\n") }, moveFrom = ::switch)
                        }
                    } else {
                        OutlinedTextField(search, { search = it }, Modifier.fillMaxWidth(),
                            label = { Text("Поиск · ${visible.size}") }, singleLine = true)
                        if (!sideBySide) Commands()
                        LazyColumn(Modifier.weight(1f)) {
                            items(visible) { value ->
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (!readonly) Checkbox(value in checked, { if (it) checked[value] = true else checked.remove(value) })
                                    Column(Modifier.padding(vertical = 6.dp)) {
                                        Text(value)
                                        if (action.isEmpty()) PriorityLink(individual[value].orEmpty(), priorities)
                                    }
                                }
                            }
                        }
                    }
                }
                if (input == null) {
                    if (readonly) FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        OutlinedButton(update) { Text("Обновить") }
                        OutlinedButton(makeLocal) { Text("Сделать локальным") }
                    }
                    if (tab == 0 && from != null) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        TextButton({ switch("") }) { Text("Назад") }
                        Button(::transfer, enabled = checked.isNotEmpty()) { Text("Перенести (${checked.size})") }
                    } else Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        TextButton(dismiss) { Text(if (readonly) "Закрыть" else "Отмена") }
                        if (!readonly) Button({
                            try {
                                require(name.isNotBlank() && lib.uniqueName(name.trim(), list.id) == name.trim()) { "Укажите уникальное название" }
                                val result = build()
                                save(result, server, active, transfers.toMap())
                            } catch (e: IllegalArgumentException) { error = e.message ?: "Проверьте правила" }
                        }, enabled = action.isEmpty()) { Text("Сохранить") }
                    }
                }
                if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
            }
        }
    }
}
