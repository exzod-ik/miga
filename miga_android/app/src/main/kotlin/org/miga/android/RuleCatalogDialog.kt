package org.miga.android

import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.CancellationException

@Composable
internal fun CatalogDialog(library: RuleLibrary, before: RuleList?, profiles: List<ServerProfile>, initial: String?,
    dismiss: () -> Unit, save: (RuleList, String?) -> Unit, batch: (List<CatalogItem>, String?, Boolean) -> Unit) {
    val context = LocalContext.current
    val source = before?.source ?: context.rulesSource()
    val browser = remember(context, source) { CatalogBrowser(context) }
    DisposableEffect(browser) { onDispose { browser.close() } }
    var search by remember { mutableStateOf("") }
    var query by remember { mutableStateOf("") }
    var page by remember { mutableIntStateOf(1) }
    var reload by remember { mutableIntStateOf(0) }
    var selectedId by remember { mutableLongStateOf(0L) }
    var previewId by remember { mutableLongStateOf(before?.remoteId ?: 0L) }
    var server by remember { mutableStateOf(initial) }
    var activation by remember { mutableStateOf<Boolean?>(null) }
    val active = activation ?: (server != null)
    val picked = remember { mutableStateMapOf<Long, CatalogItem>() }
    var failure by remember { mutableStateOf("") }
    val next = picked.values.firstOrNull { it.list == null }
    val scroll = rememberScrollState()
    val results = remember(browser, query, page, reload) { CatalogResult() }
    LaunchedEffect(results) {
        if (before == null) {
            selectedId = 0
            scroll.scrollTo(0)
            results.load(browser, source, query, page, 0)
        }
    }
    LaunchedEffect(next?.id, results, results.loading, previewId) {
        if (next == null || previewId != 0L || results.loading) return@LaunchedEffect
        try {
            val item = RuleCatalog.load(browser, source, id = next.id, importing = true).single()
            require(item.list != null)
            if (picked.containsKey(next.id)) picked[next.id] = item
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) {
            picked.remove(next.id)
            failure = "Не удалось загрузить «${next.name}». Выберите список повторно."
        }
    }
    fun back() {
        if (before == null && previewId != 0L) previewId = 0L else dismiss()
    }
    Dialog(onDismissRequest = ::back, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        val focus = LocalFocusManager.current
        fun find() {
            focus.clearFocus()
            query = search.trim()
            page = 1
            reload++
        }
        Surface(Modifier.imePadding().padding(8.dp).widthIn(max = 680.dp).heightIn(max = 720.dp).fillMaxWidth(),
            shape = MaterialTheme.shapes.extraLarge) {
            Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                Text(if (before == null) "Каталог правил" else "Обновление списка",
                    Modifier.padding(vertical = 6.dp), style = MaterialTheme.typography.titleLarge)
                if (previewId != 0L) {
                    val existing = if (before == null) library.localCopy(source, previewId) else null
                    key(previewId) { CatalogPreview(browser, source, previewId, before, existing, ::back) { list, key ->
                        if (before != null) save(list, key) else {
                            picked[previewId] = CatalogItem(previewId, list.name, "", list.version, "", list, key)
                            back()
                        }
                    } }
                } else {
                    Column(Modifier.weight(1f, fill = false).verticalScroll(scroll)) {
                        Text(source, style = MaterialTheme.typography.bodySmall)
                        Row(Modifier.padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(search, { search = it.take(100) }, Modifier.weight(1f),
                                label = { Text("Поиск") }, singleLine = true,
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                                keyboardActions = KeyboardActions(onSearch = { find() }))
                            FilledTonalButton(::find) { Text("Найти") }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Страница $page" + if (results.ready) " · Найдено " + results.rows.size else "",
                                Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                            TextButton({ page-- }, enabled = page > 1 && !results.loading) { Text("←") }
                            TextButton({ page++ }, enabled = results.rows.size == 20) { Text("→") }
                        }
                        when {
                            results.loading -> Text("Загрузка…")
                            results.error != null -> Text(results.error.orEmpty(), color = MaterialTheme.colorScheme.error)
                            else -> {
                                if (results.rows.isNotEmpty()) Text("Выберите строку и нажмите «Просмотр» или коснитесь строки дважды.",
                                    Modifier.padding(bottom = 8.dp), style = MaterialTheme.typography.bodySmall)
                                CatalogTable(results.rows, library, source, selectedId, { focus.clearFocus(); selectedId = it },
                                    { focus.clearFocus(); selectedId = it; previewId = it }, picked.keys) { item ->
                                        failure = ""
                                        if (picked.remove(item.id) == null) picked[item.id] = item
                                    }
                                if (results.rows.isEmpty()) Text("Ничего не найдено", Modifier.padding(vertical = 8.dp))
                            }
                        }
                    }
                    ListActivation(profiles, server, active, true, "Включить", { server = it }, { activation = it })
                    if (failure.isNotEmpty()) Text(failure, color = MaterialTheme.colorScheme.error)
                    Text(if (next != null) "Загрузка…" else "Выбрано списков: ${picked.size} · Правил: ${picked.values.sumOf { it.list?.count ?: 0 }}")
                    Row(Modifier.horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
                        Button({ batch(picked.values.toList(), server, active) }, enabled = picked.isNotEmpty() && next == null) {
                            Text("Импортировать (${picked.size})")
                        }
                        TextButton(dismiss) { Text("Отмена") }
                        TextButton({ previewId = selectedId }, enabled = results.rows.any { it.id == selectedId }) { Text("Просмотр") }
                    }
                }
            }
        }
    }
}

private class CatalogResult {
    var rows by mutableStateOf(emptyList<CatalogItem>())
    var error by mutableStateOf<String?>(null)
    var loading by mutableStateOf(true)
    val ready get() = !loading && error == null

    suspend fun load(browser: CatalogBrowser, source: String, query: String, page: Int, id: Long, before: RuleList? = null, importing: Boolean = false) {
        try {
            val items = RuleCatalog.load(browser, source, query, page, id, importing)
            if (id != 0L) {
                val item = requireNotNull(items.singleOrNull()?.list) { "Список недоступен" }
                require(before == null || item.version >= before.version) { "Получена более старая версия" }
            }
            rows = items
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) { error = e.message ?: "Источник недоступен" }
        finally { loading = false }
    }
}

@Composable
private fun CatalogTable(rows: List<CatalogItem>, library: RuleLibrary, source: String, selectedId: Long, select: (Long) -> Unit, preview: (Long) -> Unit, checked: Set<Long>, toggle: (CatalogItem) -> Unit) {
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val width = maxOf(maxWidth, 390.dp * LocalDensity.current.fontScale)
        Column(Modifier.horizontalScroll(rememberScrollState()).width(width)) {
            CatalogRow(null, MaterialTheme.colorScheme.surfaceVariant)
            rows.forEach { item ->
                val added = remember(library, source, item.id) { library.localCopy(source, item.id) != null }
                val chosen = item.id == selectedId
                val color = if (chosen) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surface
                CatalogRow(item, color, Modifier.semantics { selected = chosen }
                    .combinedClickable(onClick = { select(item.id) }, onDoubleClick = { preview(item.id) },
                        onClickLabel = "Выбрать список"), added = added, checked = item.id in checked, toggle = { toggle(item) })
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun CatalogRow(item: CatalogItem?, color: Color, modifier: Modifier = Modifier, added: Boolean = false, checked: Boolean = false, toggle: () -> Unit = {}) {
    val style = if (item == null) MaterialTheme.typography.labelMedium else MaterialTheme.typography.bodySmall
    val textColor = contentColorFor(color)
    Row(modifier.background(color).fillMaxWidth().heightIn(min = if (item == null) 36.dp else 48.dp).padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically) {
        if (item != null) Checkbox(checked, { toggle() }, enabled = !added) else Spacer(Modifier.width(48.dp))
        Column(Modifier.weight(32f).padding(horizontal = 4.dp)) {
            Text(item?.name ?: "Название", style = style, color = textColor)
            if (added) Text("Уже добавлен", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
        }
        Text(item?.author ?: "Автор", Modifier.weight(19f).padding(horizontal = 4.dp), style = style, color = textColor)
        Text(item?.platformLabel ?: "Платформа", Modifier.weight(32f).padding(horizontal = 4.dp), style = style, color = textColor)
        Text(item?.version?.toString() ?: "Версия", Modifier.weight(17f).padding(horizontal = 4.dp), style = style, color = textColor)
    }
}

@Composable
private fun ColumnScope.CatalogPreview(browser: CatalogBrowser, source: String, id: Long, before: RuleList?, existing: RuleList?, back: () -> Unit, save: (RuleList, String?) -> Unit) {
    val result = remember(browser, id) { CatalogResult() }
    LaunchedEffect(result) { result.load(browser, source, "", 1, id, before, importing = before == null && existing == null) }
    val item = result.rows.singleOrNull()
    val list = item?.list
    Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
        Text(source, style = MaterialTheme.typography.bodySmall)
        if (existing != null) {
            Text("Список уже добавлен как «${existing.name}». Для обновления нажмите «Обновить» в «Списках правил».",
                color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(vertical = 8.dp))
        }
        if (result.loading) Text("Загрузка…")
        result.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        if (item != null && list != null) {
            Text(item.name, Modifier.padding(vertical = 6.dp), style = MaterialTheme.typography.titleMedium)
            Text("Автор · " + item.author)
            Text("Платформа · " + item.platformLabel)
            Text("Версия · " + item.version)
            HorizontalDivider(Modifier.padding(vertical = 8.dp))
            val diff = remember(list, before) {
                fun RuleList.values() = (apps.map { "Приложение · " + it } + domains.map { "Домен · " + it } +
                    ips.map { "IP · " + it }).toSet()
                val old = before?.values().orEmpty()
                val next = list.values()
                ((next - old).map { "+ " + it } + (old - next).map { "− " + it }).joinToString("\n").ifEmpty { "Состав не изменился" }
            }
            Text(diff)
        }
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
        TextButton(back) { Text(if (before == null) "Назад" else "Отмена") }
        if (list != null && existing == null) Button({ if (before == null) save(list, item.importKey) else save(list.copy(id = before.id), null) }) {
            Text(if (before == null) "Выбрать список" else "Обновить")
        }
    }
}
