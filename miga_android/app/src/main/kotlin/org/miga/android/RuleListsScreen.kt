package org.miga.android

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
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
internal fun RuleListsScreen(saved: SavedSettings, model: MigaViewModel, locked: Boolean, direct: Boolean,
    routes: Boolean, page: (Boolean) -> Unit, selected: String?, choose: (String) -> Unit,
    manual: (String) -> Unit, add: () -> Unit) {
    val lib = saved.library
    val profiles = saved.routeProfiles
    val target = profiles.find { it.id == selected } ?: saved.primaryVpnProfile ?: profiles.firstOrNull()
    var filter by rememberSaveable { mutableStateOf("") }
    var edit by remember { mutableStateOf<RuleList?>(null) }
    var browse by remember { mutableStateOf(false) }
    var updating by remember { mutableStateOf<RuleList?>(null) }
    var assign by remember(target?.id) { mutableStateOf(false) }
    var confirm by remember { mutableStateOf<RuleAction?>(null) }
    var menu by remember { mutableStateOf(false) }
    val plan = remember(saved) { RoutePlan(saved) }
    val all = remember(saved) { lib.lists + profiles.map(saved::manual) }
    val available = remember(lib, target) { target?.let { lib.availableFor(it.id) }.orEmpty() }
    val assigned = target?.let { lib.assignments[it.id] }.orEmpty()
    val entries = if (!routes) lib.lists.filter { it.name.contains(filter, true) }
        else if (target == null) emptyList() else listOf(saved.manual(target)) + lib.lists.filter { it.id in assigned }

    fun activate(server: ServerProfile, ids: Set<String>) {
        val transfers = lib.transfersTo(server, saved.profiles, ids)
        fun apply() {
            model.changeLists { it.activate(server.id, ids, transfers) }
            assign = false
        }
        if (transfers.isEmpty()) apply()
        else {
            val details = lib.lists.filter { it.id in transfers }.joinToString("\n") {
                "«" + it.name + "» · " + transfers.getValue(it.id).name
            }
            confirm = RuleAction("Перенести активность на сервер «" + server.name + "»?\n\n" + details +
                "\n\nНа прежних серверах эти списки останутся выключенными.", "Перенести", ::apply)
        }
    }
    fun delete(list: RuleList) {
        val note = if (list.source.isEmpty()) "" else " Публикация в каталоге сохранится."
        confirm = RuleAction("Удалить список «" + list.name + "» с устройства и снять его со всех серверов?" + note, "Удалить") {
            model.changeLists { it.remove(list.id) }
            edit = null
        }
    }
    PrimaryTabRow(selectedTabIndex = if (routes) 1 else 0) {
        Tab(!routes, { page(false) }, text = { Text("Списки правил") })
        Tab(routes, { page(true) }, text = { Text("Маршруты") })
    }
    val libraryScroll = rememberLazyListState()
    val routesScroll = rememberLazyListState()
    LazyColumn(state = if (routes) routesScroll else libraryScroll, verticalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(vertical = 8.dp)) {
        item {
            if (!routes) {
                OutlinedTextField(filter, { filter = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    label = { Text("Поиск по спискам") })
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button({ edit = RuleList() }, enabled = !locked) { Text("＋ Создать") }
                    TextButton({ updating = null; browse = true }, enabled = !locked) { Text("Из каталога…") }
                }
                if (entries.isEmpty()) Text(if (lib.lists.isEmpty()) "Создайте список или импортируйте его из каталога."
                    else "Списки не найдены.")
            } else if (target == null) {
                Text("Добавьте сервер, чтобы назначить списки.")
                Button(add, enabled = !locked) { Text("Добавить подключение") }
            } else {
                Text("Сервер", style = MaterialTheme.typography.labelMedium)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Box(Modifier.weight(1f)) {
                        OutlinedButton({ menu = true }, Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 12.dp)) {
                            Text(target.name, Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(" ▾")
                        }
                        DropdownMenu(menu, { menu = false }) {
                            profiles.forEach { p -> DropdownMenuItem(text = { Text(p.name) }, onClick = { choose(p.id); menu = false }) }
                        }
                    }
                    Button({ assign = true }, enabled = !locked && available.isNotEmpty(),
                        contentPadding = PaddingValues(horizontal = 12.dp)) { Text("＋ Добавить список…") }
                }
                val hint = when {
                    lib.lists.isEmpty() -> "На вкладке «Списки правил» создайте список или импортируйте его из каталога."
                    assigned.isEmpty() -> "Нажмите «Добавить список», чтобы выбрать списки для этого сервера."
                    false in assigned.values || target.id in lib.muted -> "Чтобы включить список, отметьте «Активен» и нажмите «Применить изменения»."
                    available.isEmpty() -> "Все списки уже добавлены к этому серверу."
                    else -> ""
                }
                if (hint.isNotEmpty()) Text(hint, style = MaterialTheme.typography.bodySmall)
                if (!target.enabled) Text("Сервер выключен")
                if (saved.full.enabled) Text("Правила действуют в раздельном режиме")
                if (!direct) Text("В этой сборке доступны только правила приложений")
                if (plan.conflicts.isNotEmpty()) {
                    Text("Конфликт маршрутов. Без других совпадений трафик пойдёт напрямую.", color = MaterialTheme.colorScheme.error)
                    TextButton({ confirm = RuleAction(plan.conflicts.joinToString("\n"), "Закрыть") }) { Text("Показать конфликты") }
                }
            }
        }
        items(entries, key = { it.id }) { list ->
            val server = target?.takeIf { routes }
            val isManual = list.id == server?.id
            val other = profiles.find { it.enabled && it != server && lib.assignments[it.id]?.get(list.id) == true }
            VariantPanel {
                Column(Modifier.padding(start = 12.dp, end = 12.dp, top = 10.dp)) {
                    Text(list.name, style = MaterialTheme.typography.titleMedium)
                    Text("Правил · " + list.count + if (list.source.isEmpty()) "" else " · Из каталога · v" + list.version,
                        style = MaterialTheme.typography.bodyMedium)
                    if (!routes) {
                        val warning = remember(all, list) {
                            all.firstNotNullOfOrNull { peer ->
                                if (peer.id == list.id) null else list.overlap(peer)?.let { "⚠ Пересечение с «" + peer.name + "» · " + it }
                            }
                        }
                        if (warning != null) Text(warning, style = MaterialTheme.typography.bodySmall)
                    } else if (other != null) Text("Активен на «" + other.name + "»")
                }
                Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    TextButton({ if (isManual) manual(list.id) else edit = list }, enabled = !locked) { Text("Открыть") }
                    if (!routes && list.source.isNotEmpty()) TextButton({ updating = list; browse = true }, enabled = !locked) { Text("Обновить") }
                    Spacer(Modifier.weight(1f))
                    if (server != null) {
                        val active = if (isManual) server.id !in lib.muted else assigned[list.id] == true
                        Row(Modifier.heightIn(min = 48.dp).toggleable(active, enabled = !locked, role = Role.Checkbox) { checked ->
                            when {
                                isManual -> model.changeLists { it.copy(muted = if (checked) it.muted - server.id else it.muted + server.id) }
                                checked -> activate(server, setOf(list.id))
                                else -> model.changeLists { it.assign(server.id, list.id, false) }
                            }
                        }.padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(active, null, enabled = !locked)
                            Text("Активен", Modifier.padding(start = 6.dp), style = MaterialTheme.typography.labelLarge)
                        }
                    }
                    if (!isManual) {
                        val label = if (server == null) "Удалить список «" + list.name + "» с устройства"
                            else "Убрать список «" + list.name + "» с сервера"
                        IconButton({
                            if (server == null) delete(list)
                            else confirm = RuleAction(label + " «" + server.name + "»? Список останется на устройстве.", "Убрать") {
                                model.changeLists { it.assign(server.id, list.id, null) }
                            }
                        }, enabled = !locked) { Icon(painterResource(R.drawable.ic_trash), label) }
                    }
                }
            }
        }
    }
    if (assign && target != null) AddRuleLists(target, available, { assign = false }) { activate(target, it) }
    fun store(list: RuleList, importKey: String? = null) {
        model.changeLists(list, importKey) { it.store(list) }
        edit = null
        browse = false
    }
    edit?.let { list ->
        EditRules(list, { edit = null }, { store(it) }, if (list !in lib.lists) null else ({ delete(list) }))
    }
    if (browse) CatalogDialog(lib, updating, { browse = false }, ::store)
    confirm?.let { request ->
        AlertDialog(onDismissRequest = { confirm = null }, text = { Text(request.message, Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = { TextButton({ request.run?.invoke(); confirm = null }, enabled = !locked || request.run == null) { Text(request.label) } },
            dismissButton = { if (request.run != null) TextButton({ confirm = null }) { Text("Отмена") } })
    }
}

private class RuleAction(val message: String, val label: String, val run: (() -> Unit)? = null)

@Composable
private fun AddRuleLists(target: ServerProfile, available: List<RuleList>, dismiss: () -> Unit, add: (Set<String>) -> Unit) {
    var selected by remember(available) { mutableStateOf(emptySet<String>()) }
    AlertDialog(onDismissRequest = dismiss, title = { Text("Добавить списки правил") },
        text = {
            LazyColumn {
                item {
                    Text("Выберите списки для сервера «" + target.name + "»")
                    Text(if (target.enabled) "Списки станут активными после нажатия «Применить изменения»."
                        else "Списки будут отмечены как активные. Сервер останется выключенным.",
                        Modifier.padding(vertical = 8.dp), style = MaterialTheme.typography.bodySmall)
                }
                items(available, key = { it.id }) { list ->
                    val checked = list.id in selected
                    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).toggleable(checked, role = Role.Checkbox) {
                        selected = if (it) selected + list.id else selected - list.id
                    }, verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked, null)
                        Column(Modifier.padding(start = 12.dp, top = 6.dp, bottom = 6.dp)) {
                            Text(list.name, style = MaterialTheme.typography.titleSmall)
                            Text("Правил · " + list.count, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        },
        confirmButton = { Button({ add(selected) }, enabled = selected.isNotEmpty()) {
            Text(if (selected.isEmpty()) "Добавить" else "Добавить (" + selected.size + ")")
        } },
        dismissButton = { TextButton(dismiss) { Text("Отмена") } })
}

@Composable
private fun EditRules(list: RuleList, dismiss: () -> Unit, save: (RuleList) -> Unit, remove: (() -> Unit)?) {
    var name by rememberSaveable { mutableStateOf(list.name) }
    val fields = remember { mutableStateListOf(list.apps.joinToString("\n"), list.domains.joinToString("\n"), list.ips.joinToString("\n")) }
    var tab by remember { mutableIntStateOf(0) }
    var error by remember { mutableStateOf("") }
    val titles = listOf("Приложения", "Домены", "IP")
    AlertDialog(onDismissRequest = dismiss, title = { Text(if (remove == null) "Создать список" else "Изменить список") },
        text = { Column(Modifier.verticalScroll(rememberScrollState())) {
            OutlinedTextField(name, { name = it }, label = { Text("Название") }, singleLine = true)
            PrimaryTabRow(tab) {
                titles.forEachIndexed { i, label -> Tab(i == tab, { tab = i }, text = { Text(label) }) }
            }
            OutlinedTextField(fields[tab], { fields[tab] = it }, minLines = 4, maxLines = 8, label = {
                Text(if (tab == 0) "Пакеты Android" else titles[tab])
            }, supportingText = { Text("По одному правилу в строке") })
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
            remove?.let { TextButton(it) { Text("Удалить список…") } }
        } }, confirmButton = { TextButton({
            fun lines(i: Int) = fields[i].lines().map(String::trim).filter(String::isNotEmpty)
            try { save(list.copy(name = name, apps = lines(0), domains = lines(1), ips = lines(2)).normalized()) }
            catch (ex: IllegalArgumentException) { error = ex.message ?: "Проверьте правила" }
        }) { Text("Готово") } }, dismissButton = { TextButton(dismiss) { Text("Отмена") } })
}
