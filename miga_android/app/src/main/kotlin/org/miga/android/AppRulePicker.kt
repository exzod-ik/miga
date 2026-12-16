package org.miga.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

internal fun appRuleRows(packages: Collection<String>, labels: Map<String, String>, selected: Set<String>,
    onlySelected: Boolean, search: String): List<String> {
    val query = search.trim()
    val (included, other) = packages.filter {
        (query.isEmpty() || it.contains(query, true) || labels[it]?.contains(query, true) == true)
    }.partition { it in selected }
    return if (onlySelected) included else included + other
}

internal fun changeApps(original: List<String>, selected: Set<String>, apps: Collection<String>, include: Boolean): Set<String> {
    val next = if (include) selected + apps else selected - apps.toSet()
    return original.filterTo(linkedSetOf()) { it in next }.apply { addAll(next) }
}

@Composable
internal fun ColumnScope.AppRulePicker(catalog: AppCatalogState, labels: Map<String, String>, original: List<String>,
    candidates: List<String>, readonly: Boolean, from: RuleList?, others: List<RuleList>, selected: Set<String>,
    issues: Map<String, List<Intersection>>, priorities: (List<Intersection>) -> Unit,
    onChange: (Set<String>) -> Unit, manual: () -> Unit, moveFrom: (String) -> Unit) {
    var search by remember { mutableStateOf("") }
    var onlySelected by remember { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    var sources by remember { mutableStateOf(false) }
    val focus = LocalFocusManager.current
    val editing = !readonly && from == null
    val packages = remember(labels, candidates, editing) {
        if (editing) (labels.keys + original + candidates).toList() else candidates
    }
    val visible = remember(packages, labels, selected, onlySelected, search) {
        appRuleRows(packages, labels, selected, onlySelected, search)
    }
    fun change(apps: Collection<String>, include: Boolean) {
        onChange(changeApps(if (editing) original else emptyList(), selected, apps, include))
    }
    if (from != null) Text("Перенести из «${from.name}»", style = MaterialTheme.typography.titleSmall)
    OutlinedTextField(search, { search = it }, Modifier.fillMaxWidth(), singleLine = true,
        label = { Text("Поиск по названию или пакету") },
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
        keyboardActions = KeyboardActions(onSearch = { focus.clearFocus() }),
        trailingIcon = if (search.isEmpty()) null else ({
            IconButton({ search = "" }, Modifier.semantics { contentDescription = "Очистить поиск" }) {
                Text("×", style = MaterialTheme.typography.headlineSmall)
            }
        }))
    if (!readonly) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically) {
        if (editing) {
            FilterChip(!onlySelected, { onlySelected = false }, label = { Text("Все (${packages.size})") })
            FilterChip(onlySelected, { onlySelected = true }, label = { Text("В списке (${selected.size})") })
        } else Text("Выбрано ${selected.size} из ${packages.size}")
        Spacer(Modifier.weight(1f))
        Box {
            IconButton({ menu = true; focus.clearFocus() }) {
                Icon(painterResource(R.drawable.ic_more_vert), "Действия с приложениями")
            }
            DropdownMenu(menu, { menu = false }) {
                DropdownMenuItem(text = { Text(if (search.isBlank()) "Выбрать все" else "Выбрать найденные (${visible.size})") },
                    enabled = visible.any { it !in selected }, onClick = { menu = false; change(visible, true) })
                DropdownMenuItem(text = { Text(if (search.isBlank()) "Снять все галочки" else "Снять галочки у найденных") },
                    enabled = visible.any { it in selected }, onClick = { menu = false; change(visible, false) })
                if (editing) {
                    HorizontalDivider()
                    DropdownMenuItem(text = { Text("Перенести из списка…") }, enabled = others.any { it.apps.isNotEmpty() },
                        onClick = { menu = false; sources = true })
                    DropdownMenuItem(text = { Text("Редактировать имена пакетов") }, onClick = { menu = false; manual() })
                }
            }
            DropdownMenu(sources, { sources = false }) {
                others.filter { it.apps.isNotEmpty() }.forEach { source ->
                    DropdownMenuItem(text = { Text(source.name) }, onClick = { sources = false; moveFrom(source.id) })
                }
            }
        }
    }
    if (catalog.loading) LinearProgressIndicator(Modifier.fillMaxWidth())
    if (catalog.error) Text("Не удалось загрузить приложения. Сохранённые правила доступны.", color = MaterialTheme.colorScheme.error)
    key(onlySelected, search) {
        LazyColumn(Modifier.weight(1f).fillMaxWidth()) {
            if (visible.isEmpty() && !catalog.loading) item {
                Text(when {
                    search.isNotBlank() -> "Ничего не найдено"
                    onlySelected -> "Список пуст. Откройте «Все» и отметьте приложения."
                    else -> "Нет приложений"
                }, Modifier.padding(vertical = 12.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            items(visible) { pkg ->
                val included = pkg in selected
                val toggle = if (readonly) Modifier else Modifier.toggleable(included, role = Role.Checkbox) {
                    change(listOf(pkg), it)
                }
                Row(Modifier.fillMaxWidth().then(toggle).heightIn(min = 60.dp).padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    RouteAppIcon(pkg, Modifier.size(36.dp))
                    Column(Modifier.weight(1f).padding(horizontal = 10.dp)) {
                        val title = labels[pkg]
                        Text(title ?: pkg, style = MaterialTheme.typography.bodyLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        if (title != null && title != pkg) Text(pkg, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        if (included && from == null) PriorityLink(issues[pkg].orEmpty(), priorities)
                    }
                    if (!readonly) Checkbox(included, onCheckedChange = null)
                }
            }
        }
    }
}
