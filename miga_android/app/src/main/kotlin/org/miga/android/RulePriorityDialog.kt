package org.miga.android

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

@Composable
internal fun PriorityLink(entries: List<Intersection>, open: (List<Intersection>) -> Unit, common: Boolean = false) {
    if (entries.isEmpty()) return
    val conflict = entries.any { it.winner == null }
    val winner = entries.first().winner
    val label = when {
        common && winner != null -> "⚠ Приоритет у списка «${winner.list.name}» · сервер «${winner.profile.name}»"
        common -> "⊗ Разрешить конфликты для всех правил"
        conflict -> "⊗ Разрешить конфликт"
        winner != null && entries.all { it.winner?.profile?.id == winner.profile.id } -> "⚠ Приоритет · ${winner.profile.name}"
        else -> "⚠ Разные серверы"
    }
    Text(label, Modifier.clickable(role = Role.Button) { open(entries) }.padding(vertical = 6.dp),
        style = MaterialTheme.typography.bodySmall, textDecoration = TextDecoration.Underline,
        color = if (conflict) MaterialTheme.colorScheme.error else caution)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RulePriorityDialog(entries: List<Intersection>, catalog: AppCatalogState, locked: Boolean,
    dismiss: () -> Unit, makeLocal: (() -> Unit)? = null, save: (Map<String, String?>) -> Unit) {
    val table = remember(entries) { PriorityTable(entries) }
    val changes = remember(table) { mutableStateMapOf<String, String?>() }
    val labels = remember(catalog.apps) { catalog.apps.toMap() }
    val unresolved = remember(table) { table.rows.filter { it.winner == null }.map { it.entry.key }.toSet() }
    val chosen = table.rows.size - unresolved.size + changes.keys.count { it in unresolved } - changes.values.count { it == null }
    val automatic = remember(table) { table.rows.count { !it.editable } }
    val manual = chosen - automatic
    Dialog(dismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.padding(8.dp).widthIn(max = 820.dp).fillMaxWidth().heightIn(max = 820.dp),
            shape = MaterialTheme.shapes.large) {
            BoxWithConstraints(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                val wide = maxWidth >= 560.dp
                Column {
                    Text(if (!table.editable) "Распределение правил" else "Приоритет правил", style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.padding(vertical = 6.dp))
                    if (table.bulk.isNotEmpty() || manual > 1) {
                        var menu by remember { mutableStateOf(false) }
                        Box {
                            TextButton({ menu = true }, enabled = !locked) { Text("Для нескольких правил ▾") }
                            DropdownMenu(menu, { menu = false }) {
                                table.bulk.forEach { (server, count) ->
                                    DropdownMenuItem(text = {
                                        Column {
                                            Text(server.name)
                                            Caption("Подходит для $count из ${table.rows.size}")
                                        }
                                    }, onClick = {
                                        menu = false
                                        table.chooseAll(server, changes)
                                    })
                                }
                                if (manual > 1) {
                                    if (table.bulk.isNotEmpty()) HorizontalDivider()
                                    DropdownMenuItem(text = { Text("Сбросить ручной выбор ($manual)") },
                                        onClick = { menu = false; table.chooseAll(null, changes) })
                                }
                            }
                        }
                    } else if (!table.editable) {
                        Caption("Локальные списки имеют приоритет над списками из каталога.")
                        Spacer(Modifier.height(8.dp))
                    }
                    if (wide) Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Caption("Правило", Modifier.weight(1.2f))
                        Caption("Сервер", Modifier.weight(1f))
                        Caption("Приоритетный список", Modifier.weight(1.2f))
                    }
                    HorizontalDivider()
                    LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false)) {
                        items(table.rows, key = { it.entry.key }) { row ->
                            val entry = row.entry
                            val app = if (entry.tab == RouteTab.APPS) labels[entry.value] else null
                            val selected = row.current(changes)
                            Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                                if (!wide) RuleTitle(entry.value, app, Modifier.padding(bottom = 4.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp),
                                    verticalAlignment = if (wide) Alignment.CenterVertically else Alignment.Top) {
                                    if (wide) RuleTitle(entry.value, app, Modifier.weight(1.2f))
                                    Column(Modifier.weight(1f)) {
                                        if (!wide) Caption("Сервер")
                                        if (row.editable) {
                                            PriorityPicker(row.options, selected, locked) { row.choose(it, changes) }
                                        } else Text(selected!!.server.name, style = MaterialTheme.typography.bodyMedium)
                                    }
                                    Column(Modifier.weight(1.2f)) {
                                        if (!wide) Caption("Приоритетный список")
                                        if (selected == null) Text("Конфликт", style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.error)
                                        else Text(selected.names, style = MaterialTheme.typography.bodyMedium)
                                    }
                                }
                            }
                            HorizontalDivider()
                        }
                    }
                    val count = if (table.editable) "Выбрано $chosen из ${table.rows.size}" else "Правил: ${table.rows.size}"
                    val separateCount = makeLocal != null && !wide
                    if (separateCount) Caption(count, Modifier.padding(top = 6.dp))
                    Row(Modifier.fillMaxWidth().padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        if (!separateCount) Caption(count, Modifier.weight(1f))
                        FlowRow(modifier = if (separateCount) Modifier.fillMaxWidth() else Modifier,
                            horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.End)) {
                            if (makeLocal != null) TextButton(makeLocal, enabled = !locked && changes.isEmpty()) {
                                Text("Сделать локальным")
                            }
                            TextButton(dismiss) { Text(if (table.editable) "Отмена" else "Закрыть") }
                            if (table.editable) Button({ save(changes.toMap()) }, enabled = changes.isNotEmpty() && !locked) {
                                Text("Сохранить")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Caption(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun RuleTitle(value: String, app: String?, modifier: Modifier) {
    Column(modifier) {
        Text(app ?: value, style = MaterialTheme.typography.titleSmall)
        if (app != null && app != value) Caption(value)
    }
}

@Composable
private fun PriorityPicker(options: List<PriorityTable.Option>, selected: PriorityTable.Option?, locked: Boolean,
    choose: (PriorityTable.Server?) -> Unit) {
    var menu by remember { mutableStateOf(false) }
    Box {
        OutlinedButton({ menu = true }, enabled = !locked, modifier = Modifier.fillMaxWidth(),
            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)) {
            Text((selected?.server?.name ?: "Выбрать") + " ▾", style = MaterialTheme.typography.labelLarge)
        }
        DropdownMenu(menu, { menu = false }) {
            options.forEach { option ->
                DropdownMenuItem(text = {
                    Column {
                        Text(option.server.name)
                        Caption(option.names)
                    }
                }, onClick = { menu = false; choose(option.server) })
            }
            if (selected != null) {
                HorizontalDivider()
                DropdownMenuItem(text = { Text("Сбросить выбор") }, onClick = { menu = false; choose(null) })
            }
        }
    }
}
