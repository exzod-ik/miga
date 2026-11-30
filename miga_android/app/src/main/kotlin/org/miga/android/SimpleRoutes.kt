package org.miga.android

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
    directAvailable: Boolean, model: MigaViewModel, chosen: String?, choose: (String?) -> Unit,
    status: @Composable () -> Unit, onAdvanced: () -> Unit, onTunnel: (() -> Unit)?) {
    val profile = saved.profiles.find { it.id == chosen }
    if (saved.profiles.isEmpty()) { Text("Сначала добавьте сервер"); return }
    var menu by remember { mutableStateOf(false) }
    val prefs = LocalContext.current.getSharedPreferences("route_input", 0)
    var type by rememberSaveable { mutableStateOf(RouteTab.APPS) }
    fun visibleProfile(id: String) = profile == null || id == profile.id
    val filters: @Composable () -> Unit = {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            status()
            Text("Профиль", style = MaterialTheme.typography.labelLarge)
            Box {
                VariantPanel { VariantRow(profile?.name ?: "Все профили", onClick = { menu = true }) }
                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem(text = { Text("Все профили") }, onClick = { choose(null); menu = false })
                    saved.profiles.forEach { DropdownMenuItem(text = { Text(it.name) },
                        onClick = { choose(it.id); menu = false }) }
                }
            }
            RouteCategories(type, directAvailable, { type = it }) { tab ->
                when (tab) {
                    RouteTab.APPS -> saved.assignments.values.count(::visibleProfile)
                    RouteTab.DOMAINS -> saved.domainRules.count { visibleProfile(it.profileId) }
                    RouteTab.IP -> saved.ipv4Rules.count { visibleProfile(it.profileId) }
                }
            }
        }
    }
    var askTarget by rememberSaveable { mutableStateOf(false) }
    var launchAppPicker by rememberSaveable { mutableStateOf(false) }
    if (profile == null) {
        AllProfileRules(saved, catalog, type, locked, choose, onAdd = { askTarget = true }, filters = filters) {
            RouteFooter(onAdvanced, onTunnel)
        }
        if (askTarget) {
            AlertDialog(onDismissRequest = { askTarget = false }, title = { Text("Направить через") },
                text = { Column(Modifier.heightIn(max = 300.dp).verticalScroll(rememberScrollState())) {
                    saved.profiles.forEach { target ->
                        VariantRow(target.name, onClick = {
                            askTarget = false
                            launchAppPicker = type == RouteTab.APPS
                            choose(target.id)
                        })
                    }
                } },
                confirmButton = { TextButton(onClick = { askTarget = false }) { Text("Отмена") } })
        }
        return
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
        var managingSelection by rememberSaveable { mutableStateOf(false) }
        val visible = own.distinct().filter { label(it).contains(query.trim(), true) }
        val checked = selected.intersect(visible.toSet())
        val inputKey = "${profile.id}/${type.name}"
        var input by remember { mutableStateOf(prefs.getString(inputKey, "").orEmpty()) }
        fun setInput(value: String) {
            input = value
            prefs.edit().putString(inputKey, value).apply()
        }
        var adding by rememberSaveable { mutableStateOf(false) }
        LaunchedEffect(launchAppPicker) {
            if (launchAppPicker) {
                adding = type == RouteTab.APPS && !locked
                launchAppPicker = false
            }
        }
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
            item { filters() }
            item {
                val hint = when (type) {
                    RouteTab.APPS -> "Имена пакетов Android"
                    RouteTab.DOMAINS -> "Домены или *.example.org"
                    RouteTab.IP -> "IPv4, CIDR или диапазоны"
                }
                if (type == RouteTab.APPS) {
                    VariantPrimaryButton("Добавить приложения", { error = ""; adding = true }, enabled = !locked && !busy)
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
                    singleLine = true, label = { Text("Поиск по списку") })
                if (own.isNotEmpty()) TextButton(onClick = { managingSelection = !managingSelection }) {
                    Text(if (managingSelection) "Скрыть управление правилами" else "Выбрать и удалить правила")
                }
                if (own.isNotEmpty() && (managingSelection || checked.isNotEmpty())) {
                    SelectionButtons(query, visible, checked, { selected = it })
                    TextButton({ remove = checked }, enabled = checked.isNotEmpty() && !locked && !busy) {
                        Text("Удалить выбранные (${checked.size})")
                    }
                    TextButton({ remove = own.toSet() }, enabled = own.isNotEmpty() && !locked && !busy) {
                        Text("Удалить все правила этого типа (${own.size})")
                    }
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
            items(visible, key = { it }) { value ->
                RuleChoice(label(value), value in checked, packageName = value.takeIf { type == RouteTab.APPS }) {
                    selected = if (value in checked) checked - value else checked + value
                }
            }
            item { RouteFooter(onAdvanced, onTunnel) }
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
                            val description = label(value) + if (owner == null) "" else " · $owner"
                            RuleChoice(description, value in picks, packageName = value) {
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

@OptIn(ExperimentalLayoutApi::class)
@Composable private fun RouteCategories(type: RouteTab, directAvailable: Boolean, onSelect: (RouteTab) -> Unit,
                                        count: (RouteTab) -> Int) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        RouteTab.entries.forEach { tab ->
            FilterChip(selected = type == tab, enabled = directAvailable || tab == RouteTab.APPS,
                onClick = { onSelect(tab) }, label = { Text("${tab.title} · ${count(tab)}") })
        }
    }
}

@Composable private fun AllProfileRules(saved: SavedSettings, catalog: AppCatalogState, type: RouteTab,
                                      locked: Boolean, choose: (String?) -> Unit, onAdd: () -> Unit,
                                      filters: @Composable () -> Unit,
                                      footer: @Composable () -> Unit) {
    val profiles = remember(saved.profiles) { saved.profiles.associateBy { it.id } }
    val apps = remember(catalog.apps) { catalog.apps.toMap() }
    val rules = when (type) {
        RouteTab.APPS -> saved.assignments.map { (name, id) -> id to name }
        RouteTab.DOMAINS -> saved.domainRules.map { it.profileId to it.pattern }
        RouteTab.IP -> saved.ipv4Rules.map { it.profileId to it.expression }
    }
    var query by rememberSaveable(type) { mutableStateOf("") }
    val visible = rules.filter { (id, value) ->
        value.contains(query.trim(), true) || (type == RouteTab.APPS && apps[value]?.contains(query.trim(), true) == true) ||
            profiles[id]?.name?.contains(query.trim(), true) == true
    }
    LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        item { filters() }
        item {
            VariantPrimaryButton(if (type == RouteTab.APPS) "Добавить приложения" else "Добавить правило",
                onAdd, enabled = !locked)
            if (rules.isNotEmpty()) OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(),
                singleLine = true, label = { Text("Поиск по списку") })
        }
        if (visible.isEmpty()) item { Text(if (query.isBlank()) "Правил пока нет." else "Совпадений нет.") }
        items(visible) { (id, value) ->
            profiles[id]?.let { target ->
                VariantPanel {
                    Row(Modifier.fillMaxWidth().clickable { choose(target.id) }
                        .heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        if (type == RouteTab.APPS) RouteAppIcon(value)
                        Column(Modifier.weight(1f)) {
                            Text(if (type == RouteTab.APPS) apps[value] ?: value else value)
                            Text(target.name, style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text("›", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.titleLarge)
                    }
                }
            }
        }
        if (rules.isNotEmpty()) item {
            Text("Чтобы выбрать и удалить правила, откройте профиль.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        item { footer() }
    }
}

@Composable private fun RouteFooter(onAdvanced: () -> Unit, onTunnel: (() -> Unit)?) {
    Column {
        TextButton(onClick = onAdvanced) { Text("Расширенные настройки") }
        if (onTunnel != null) TextButton(onClick = onTunnel) { Text("К настройке режима в Туннеле") }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable private fun SelectionButtons(query: String, visible: List<String>, checked: Set<String>,
    select: (Set<String>) -> Unit) {
    FlowRow {
        TextButton({ select(visible.toSet()) }, enabled = visible.size > checked.size) {
            Text(if (query.isBlank()) "Выбрать все" else "Выбрать найденные (${visible.size})")
        }
        TextButton({ select(emptySet()) }, enabled = checked.isNotEmpty()) { Text("Снять выделение") }
    }
}

@Composable private fun RuleChoice(label: String, selected: Boolean, packageName: String?, toggle: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(onClick = toggle).heightIn(min = 48.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Checkbox(selected, onCheckedChange = null, modifier = Modifier.padding(8.dp))
        if (packageName != null) {
            RouteAppIcon(packageName)
            Spacer(Modifier.width(8.dp))
        }
        Text(label, Modifier.weight(1f))
    }
}
