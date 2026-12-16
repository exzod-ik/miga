package org.miga.android

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.horizontalScroll
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

private val Context.catalogPreferences get() = getSharedPreferences("rule_catalog", Context.MODE_PRIVATE)

internal fun Context.rulesSource() = RuleCatalog.resolveSource(catalogPreferences.getString("source", null))

@Composable
internal fun RulesSource(locked: Boolean, changed: () -> Unit) {
    val context = LocalContext.current
    var url by rememberSaveable { mutableStateOf(context.rulesSource()) }
    var message by remember { mutableStateOf("") }
    VariantPanel {
        OutlinedTextField(url, { url = it; message = "" }, singleLine = true, enabled = !locked,
            modifier = Modifier.fillMaxWidth().padding(start = 12.dp, top = 10.dp, end = 12.dp),
            label = { Text("Источник правил и обновлений") }, placeholder = { Text("https://") })
        Text("Выбирайте доверенный портал. Он предоставляет правила и ссылки на APK.",
            Modifier.padding(horizontal = 12.dp), style = MaterialTheme.typography.bodySmall)
        TextButton({
            val value = url.trim()
            if (value.isNotEmpty() && !RuleList.validSource(value)) message = "Проверьте HTTPS-адрес"
            else {
                context.catalogPreferences.edit().putString("source", value.trimEnd('/')).apply()
                url = context.rulesSource()
                changed()
                message = if (value.isEmpty()) "Выбран источник по умолчанию" else "Источник сохранён"
            }
        }, enabled = !locked) { Text("Сохранить") }
        if (message.isNotEmpty()) Text(message, Modifier.padding(start = 12.dp, end = 12.dp, bottom = 10.dp),
            style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
internal fun ServerChoice(profiles: List<ServerProfile>, value: String?, filter: Boolean, enabled: Boolean, choose: (String?) -> Unit) {
    var menu by remember { mutableStateOf(false) }
    val options = buildList<Pair<String?, String>> {
        if (filter) add(null to "Все серверы")
        add((if (filter) "" else null) to if (filter) "Без сервера" else "Не назначен")
        profiles.forEach { add(it.id to (it.name + if (it.enabled) "" else " · выключен")) }
    }
    Box {
        OutlinedButton({ menu = true }, enabled = enabled) {
            Text((options.find { it.first == value }?.second ?: "Выберите сервер") + " ▾", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        DropdownMenu(menu, { menu = false }) {
            options.forEach { (id, name) -> DropdownMenuItem(text = { Text(name) }, onClick = { menu = false; choose(id) }) }
        }
    }
}

private class RuleAction(val message: String, val label: String, val run: () -> Unit)
private class ListEdit(val list: RuleList, val tab: RouteTab? = null)
internal val caution: Color @Composable get() =
    if (MaterialTheme.colorScheme.surface.luminance() < .5f) Color(0xFFFCE100) else Color(0xFF9D5D00)

@Composable
internal fun ListActivation(profiles: List<ServerProfile>, server: String?, active: Boolean, enabled: Boolean,
    label: String, assign: (String?) -> Unit, toggle: (Boolean) -> Unit) {
    val pending = active && server == null
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.weight(1f)) { ServerChoice(profiles, server, false, enabled, assign) }
        Row(Modifier.toggleable(active, enabled = enabled, role = Role.Checkbox, onValueChange = toggle).heightIn(min = 48.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Checkbox(active, null, Modifier.padding(horizontal = 10.dp), enabled = enabled,
                colors = if (pending) CheckboxDefaults.colors(checkedColor = MaterialTheme.colorScheme.outline,
                    checkmarkColor = MaterialTheme.colorScheme.surface) else CheckboxDefaults.colors())
            Text(label, style = MaterialTheme.typography.bodyMedium)
        }
    }
    if (pending) Text("Список не действует, пока не выбран сервер.", style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
internal fun RuleListsScreen(saved: SavedSettings, model: MigaViewModel, locked: Boolean, direct: Boolean,
    catalog: AppCatalogState, selected: String?, choose: (String?) -> Unit, add: () -> Unit) {
    val lib = saved.library
    val profiles = saved.routeProfiles
    val filter = selected?.takeIf { id -> id.isEmpty() || profiles.any { it.id == id } }
    val initial = filter?.takeIf(String::isNotEmpty)
    var search by rememberSaveable { mutableStateOf("") }
    var edit by remember { mutableStateOf<ListEdit?>(null) }
    var rename by remember { mutableStateOf<RuleList?>(null) }
    var browse by remember { mutableStateOf(false) }
    var updating by remember { mutableStateOf<RuleList?>(null) }
    var confirm by remember { mutableStateOf<RuleAction?>(null) }
    var resolving by remember { mutableStateOf<RulePriorities?>(null) }
    val plan = remember(saved) { RoutePlan(saved) }
    fun offerConversion(list: RuleList, tab: RouteTab? = null) {
        val local = list.asLocal()
        val after = RoutePlan(saved.copy(library = lib.store(local)))
        confirm = RuleAction("Сделать «${list.name}» локальным и открыть редактор? " +
            "Обновления из каталога прекратятся. Сервер и состояние списка сохранятся." +
            plan.changesTo(after), "Сделать локальным") {
            model.changeLists(onSuccess = {
                resolving = null
                edit = ListEdit(local, tab ?: list.visibleRuleTabs().firstOrNull())
            }) { it.store(local) }
        }
    }
    val entries = lib.lists.filter { list ->
        list.name.contains(search, true) && when (filter) {
            null -> true
            "" -> lib.assignments.values.none { list.id in it }
            else -> list.id in lib.assignments[filter].orEmpty()
        }
    }
    val errors = plan.intersections.filter { it.winner == null }
    OutlinedTextField(search, { search = it }, Modifier.fillMaxWidth(), label = { Text("Поиск по спискам") }, singleLine = true)
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        ServerChoice(profiles, filter, true, true, choose)
        Button({ edit = ListEdit(RuleList()) }, enabled = !locked) { Text("＋ Создать") }
        TextButton({ updating = null; browse = true }, enabled = !locked) { Text("Из каталога…") }
    }
    if (errors.isNotEmpty()) TextButton({ resolving = RulePriorities(errors) }, enabled = !locked) {
        Text("⊗ Конфликт маршрутов · ${errors.size} · Разрешить", color = MaterialTheme.colorScheme.error)
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (profiles.isEmpty()) item { TextButton(add, enabled = !locked) { Text("Добавить подключение") } }
        if (saved.full.enabled) item { Text("Правила действуют в раздельном режиме") }
        if (!direct) item { Text("В этой сборке доступны только правила приложений") }
        if (entries.isEmpty()) item { Text(if (lib.lists.isEmpty()) "Создайте список или импортируйте из каталога" else "Списки не найдены") }
        items(entries, key = { it.id }) { list ->
            val owners = saved.profiles.filter { list.id in lib.assignments[it.id].orEmpty() }
            val owner = owners.firstOrNull { it.enabled && lib.assignments[it.id]?.get(list.id) == true } ?: owners.firstOrNull()
            val active = lib.assignments[owner?.id]?.get(list.id) ?: (list.id in lib.enableWhenAssigned)
            var menu by remember { mutableStateOf(false) }
            fun bind(server: String?, on: Boolean) {
                fun commit() {
                    model.changeLists { it.bind(list.id, server, on) }
                    if (filter != null && filter != server.orEmpty()) choose(null)
                }
                if (owners.size > 1) confirm = RuleAction("Старые назначения: " + owners.joinToString { it.name } +
                    ". Заменить их выбранным назначением?", "Заменить", ::commit)
                else commit()
            }
            val issues = plan.intersections.filter { it.affects(list.id) }
            val local = list.source.isEmpty()
            VariantPanel {
                Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(list.name, style = MaterialTheme.typography.titleMedium)
                            Text((if (local) "Локальный" else "Из каталога · v${list.version}") + " · Правил: ${list.count}",
                                style = MaterialTheme.typography.bodySmall)
                        }
                        Box {
                            IconButton({ menu = true }, enabled = !locked) {
                                Icon(painterResource(R.drawable.ic_more_vert), "Действия списка ${list.name}")
                            }
                            DropdownMenu(menu, { menu = false }) {
                                if (local) {
                                    DropdownMenuItem({ Text("Переименовать") }, { menu = false; rename = list })
                                } else {
                                    DropdownMenuItem({ Text("Обновить") }, { menu = false; updating = list; browse = true })
                                    DropdownMenuItem({ Text("Сделать локальным") }, {
                                        menu = false
                                        offerConversion(list)
                                    })
                                }
                                HorizontalDivider()
                                DropdownMenuItem({ Text("Удалить с устройства") }, {
                                    menu = false
                                    confirm = RuleAction("Удалить «${list.name}» с устройства вместе с назначением?", "Удалить") {
                                        model.changeLists { it.remove(list.id) }
                                    }
                                }, leadingIcon = { Icon(painterResource(R.drawable.ic_trash), null) })
                            }
                        }
                    }
                    if (owners.size > 1) Text("Несколько назначений: " + owners.joinToString { it.name } + ". Выберите один сервер.", color = caution)
                    for ((error, group) in issues.groupBy { it.winner == null }) {
                        TextButton({ resolving = RulePriorities(plan.priorities(list.id, group), list) }, enabled = !locked) {
                            Text((if (error) "⊗ " else "⚠ ") + group.first().message + (if (group.size > 1) " и ещё ${group.size - 1}" else "") +
                                (if (error) " · Разрешить" else ""),
                                textDecoration = if (error) null else TextDecoration.Underline,
                                color = if (error) MaterialTheme.colorScheme.error else caution)
                        }
                    }
                    ListActivation(if (owner?.hiddenFromRoutes == true) profiles + owner else profiles, owner?.id, active,
                        !locked, if (active && owner != null) "Включён" else "Включить",
                        { bind(it, active) }, { bind(owner?.id, it) })
                    TextButton({ edit = ListEdit(list) }, enabled = !locked) { Text(if (local) "Редактировать" else "Просмотр") }
                }
            }
        }
    }
    rename?.let { list ->
        var name by remember(list.id) { mutableStateOf(list.name) }
        val duplicate = lib.lists.any { it.id != list.id && it.name.equals(name.trim(), true) }
        AlertDialog(onDismissRequest = { rename = null }, title = { Text("Переименовать список") },
            text = {
                OutlinedTextField(name, { name = it.take(100) }, singleLine = true, label = { Text("Название") },
                    isError = duplicate, supportingText = { if (duplicate) Text("Такое название уже занято") })
            },
            confirmButton = {
                TextButton({
                    val newName = name.trim()
                    model.changeLists { it.store(list.copy(name = newName)) }
                    rename = null
                    search = ""
                }, enabled = !locked && !duplicate && name.isNotBlank() && name.trim() != list.name) { Text("Сохранить") }
            },
            dismissButton = { TextButton({ rename = null }) { Text("Отмена") } })
    }
    if (browse) CatalogDialog(lib, updating, profiles, initial, { browse = false }, { list, key ->
        model.changeLists(list, key) { it.store(list.copy(name = it.uniqueName(list.name, list.id))) }
        browse = false
    }) { items, server, active ->
        model.importLists(items, server, active)
        if (filter != server.orEmpty()) choose(null)
        search = ""
        browse = false
    }
    edit?.let { request ->
        val list = request.list
        key(list.id, list.source) {
            ListEditor(list, lib, profiles, initial, catalog, plan, request.tab,
                { resolving = RulePriorities(plan.priorities(list.id, it), list) }, { edit = null }) { updated, server, active, transfers ->
                model.changeLists { current ->
                    val next = current.edit(updated, transfers)
                    if (list in lib.lists) next else next.bind(updated.id, server, active)
                }
                if (list !in lib.lists && filter != server.orEmpty()) choose(null)
                search = ""
                edit = null
            }
        }
    }
    resolving?.let { request ->
        val source = request.catalogList
        RulePriorityDialog(request.rows, catalog, locked, { resolving = null },
            makeLocal = if (source == null) null else ({ offerConversion(source, request.affectedTab) })) { choices ->
            model.changeLists { it.applyPriorities(choices) }
            resolving = null
        }
    }
    confirm?.let { action ->
        AlertDialog(onDismissRequest = { confirm = null }, text = { Text(action.message, Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = { TextButton({ action.run(); confirm = null }, enabled = !locked) { Text(action.label) } },
            dismissButton = { TextButton({ confirm = null }) { Text("Отмена") } })
    }
}
