package org.miga.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.miga.core.ConnectionState

private const val githubUrl = "https://github.com/exzod-ik/miga"
private val activePhases = setOf(Phase.RUNNING, Phase.PARTIAL, Phase.NO_RESPONSE, Phase.REPLIED, Phase.LEGACY_REPLY,
    Phase.NETWORK_LOST, Phase.WAITING, Phase.RETRYING, Phase.BUSY)
internal fun editsLocked(phase: Phase) = phase in activePhases || phase in
    setOf(Phase.PREPARING, Phase.STARTING, Phase.STOPPING)
internal fun tunnelOn(phase: Phase) = phase in activePhases

private enum class Page { TUNNEL, PRIMARY_SERVER, SERVERS, SERVER_DETAILS, VPS, TRANSFER, ROUTES, SETTINGS, DIAGNOSTICS, ABOUT }
internal enum class RouteTab { APPS, DOMAINS, IP }
internal enum class Editor { NONE, ADD, ADD_ADMIN, SERVER, IP, DOMAIN }

@Composable
internal fun MigaApp(model: MigaViewModel, catalog: AppCatalogState, directAvailable: Boolean,
            onStart: () -> Unit, onStop: () -> Unit, onApply: (Boolean) -> Unit, onExit: () -> Unit,
            onDeleteConnection: (String, Boolean) -> Unit, applying: Boolean, applyError: String, onRoutesVisible: (Boolean) -> Unit,
            onThemeApplied: (dark: Boolean) -> Unit,
            externalFile: android.net.Uri? = null, onFileConsumed: () -> Unit = {}) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    val saved by model.settings.collectAsStateWithLifecycle()
    val applied by VpnState.applied.collectAsStateWithLifecycle()
    val status by model.status.collectAsStateWithLifecycle()
    val message by model.message.collectAsStateWithLifecycle()
    val theme by model.theme.collectAsStateWithLifecycle()
    val dirty by model.dirty.collectAsStateWithLifecycle()
    val splitPrompt by model.splitPrompt.collectAsStateWithLifecycle()
    var exitPrompt by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val updates = remember(context) { UpdateView(context,scope) }
    val dark = when (theme) {
        ThemeChoice.SYSTEM -> androidx.compose.foundation.isSystemInDarkTheme()
        ThemeChoice.DARK -> true
        ThemeChoice.LIGHT -> false
    }
    SideEffect { onThemeApplied(dark) }
    val colors = when {
        android.os.Build.VERSION.SDK_INT >= 31 && dark -> dynamicDarkColorScheme(context)
        android.os.Build.VERSION.SDK_INT >= 31 -> dynamicLightColorScheme(context)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }.withMigaBrand(dark)
    var openedProfile by rememberSaveable { mutableStateOf<String?>(null) }
    var pageName by rememberSaveable { mutableStateOf(Page.TUNNEL.name) }
    var settingsReturnPage by rememberSaveable { mutableStateOf(Page.SERVERS.name) }
    var editorName by rememberSaveable { mutableStateOf(Editor.NONE.name) }
    var sshVpsId by rememberSaveable { mutableStateOf<String?>(null) }
    var newSshServer by remember { mutableStateOf(false) }
    var editingId by rememberSaveable { mutableStateOf<String?>(null) }
    var serverDetailsId by rememberSaveable { mutableStateOf<String?>(null) }
    var routeTabName by rememberSaveable { mutableStateOf(RouteTab.APPS.name) }
    var routeProfile by rememberSaveable { mutableStateOf<String?>(null) }
    var routeProfileChosen by rememberSaveable { mutableStateOf(false) }
    var manualOpen by rememberSaveable { mutableStateOf(false) }
    var showAssignments by rememberSaveable { mutableStateOf(false) }
    var conflictPrompt by remember { mutableStateOf<Boolean?>(null) }
    fun applyRules(exit: Boolean) {
        val config = saved
        if (config != null && !config.full.enabled && RoutePlan(config).conflicts.isNotEmpty()) conflictPrompt = exit
        else onApply(exit)
    }
    conflictPrompt?.let { exit ->
        val empty = saved?.let { RoutePlan(it).noRouteAfterConflicts(directAvailable) } == true
        AlertDialog(onDismissRequest = { conflictPrompt = null }, title = { Text("Конфликт маршрутов") },
            text = { Text(if (empty) "После исключения пересечений не останется маршрутов. VPN будет отключён, трафик пойдёт напрямую."
                else "Общие части правил будут пропущены. Без других совпадений трафик пойдёт напрямую.") },
            confirmButton = { TextButton({ conflictPrompt = null; onApply(exit) }) { Text("Применить") } },
            dismissButton = { TextButton({ conflictPrompt = null }) { Text("Отмена") } })
    }
    var advanced by rememberSaveable { mutableStateOf(false) }
    var search by rememberSaveable { mutableStateOf("") }
    var assignedOnly by rememberSaveable { mutableStateOf(false) }
    fun addConnection() {
        editingId = null
        editorName = Editor.ADD.name
    }
    val snack = remember { SnackbarHostState() }
    val serverScroll = rememberScrollState()
    val vpsScroll = rememberScrollState()
    LaunchedEffect(sshVpsId) { vpsScroll.scrollTo(0) }
    val needInvitation = stringResource(R.string.invitation_required)
    val needRoutes = stringResource(R.string.need_routes)
    val needPublicRules = stringResource(R.string.need_public_rules)
    val selectFullServer = stringResource(R.string.select_full_server)
    val startFailed = stringResource(R.string.state_unavailable)
    val githubOpenFailed = stringResource(R.string.github_open_failed)
    val page = Page.valueOf(pageName)
    val editor = Editor.entries.firstOrNull { it.name == editorName } ?: Editor.NONE
    val locked = editsLocked(status.phase)
    val selectedServer = saved?.routeProfiles?.firstOrNull { it.id == serverDetailsId }
    LaunchedEffect(page, selectedServer?.id, saved != null) {
        if (page == Page.SERVER_DETAILS && saved != null && selectedServer == null) pageName = Page.SERVERS.name
    }
    LaunchedEffect(externalFile) {
        if (externalFile != null) {
            pageName = Page.SERVERS.name
            editorName = Editor.ADD.name
            editingId = null
        }
    }
    LaunchedEffect(page, directAvailable) {
        if (page == Page.ROUTES && !directAvailable) routeTabName = RouteTab.APPS.name
    }
    LaunchedEffect(page) { onRoutesVisible(page == Page.ROUTES) }
    BackHandler(enabled = editor == Editor.NONE && page in setOf(Page.SETTINGS, Page.DIAGNOSTICS, Page.ABOUT)) {
        pageName = if (page == Page.SETTINGS) settingsReturnPage else Page.SETTINGS.name
    }
    BackHandler(enabled = editor == Editor.NONE && page == Page.VPS && sshVpsId == null) {
        pageName = Page.SERVERS.name
    }
    BackHandler(enabled = editor == Editor.NONE && page in setOf(Page.PRIMARY_SERVER, Page.SERVER_DETAILS)) {
        pageName = if (page == Page.PRIMARY_SERVER) Page.TUNNEL.name else Page.SERVERS.name
    }
    BackHandler(enabled = dirty && editor == Editor.NONE && page in listOf(Page.TUNNEL, Page.SERVERS, Page.ROUTES, Page.TRANSFER)) {
        if (!applying) exitPrompt = true
    }
    LaunchedEffect(message) { if (message.isNotBlank() && message != "Loading settings") snack.showSnackbar(message) }
    LaunchedEffect(status.phase, status.message) {
        if (status.phase == Phase.UNAVAILABLE) snack.showSnackbar(startFailed)
    }
    MaterialTheme(colorScheme = colors) {
        updates.Observe(snack, dirty && !applying && editor == Editor.NONE, {
            !applying && !model.dirty.value && !model.administrationBusy() && editor == Editor.NONE &&
                model.status.value.phase !in setOf(Phase.STOPPING, Phase.PREPARING, Phase.STARTING)
        }, { if (dirty && !applying) applyRules(false) })
        if (exitPrompt) AlertDialog(onDismissRequest = { exitPrompt = false },
            title = { Text("Применить изменения перед выходом?") },
            confirmButton = { TextButton({ exitPrompt = false; applyRules(true) }) { Text("Применить") } },
            dismissButton = {
                Row {
                    TextButton({ exitPrompt = false; onExit() }) { Text("Выйти без сохранения") }
                    TextButton({ exitPrompt = false }) { Text("Отмена") }
                }
            })
        if (splitPrompt) AlertDialog(onDismissRequest = { model.answerSplit(false) },
            title = { Text("Включить раздельное туннелирование?") },
            text = { Text("Добавлено первое правило маршрутизации.") },
            confirmButton = { TextButton({ model.answerSplit(true) }) { Text("Включить") } },
            dismissButton = { TextButton({ model.answerSplit(false) }) { Text("Отмена") } })
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = colors.background,
            contentColor = colors.onBackground,
            snackbarHost = { SnackbarHost(snack) },
            bottomBar = {
                if (editor == Editor.NONE)
                    BoxWithConstraints {
                        val section = when (page) {
                            Page.VPS, Page.SERVER_DETAILS -> Page.SERVERS
                            Page.PRIMARY_SERVER -> Page.TUNNEL
                            else -> page
                        }
                        val navPages = listOf(Page.TUNNEL, Page.SERVERS, Page.ROUTES, Page.TRANSFER)
                        val perRow = if (maxWidth / LocalDensity.current.fontScale < 200.dp) 2 else 4
                        Column(Modifier.background(colors.surface).windowInsetsPadding(NavigationBarDefaults.windowInsets)) {
                            HorizontalDivider(color = colors.outlineVariant)
                            Button(onClick = { applyRules(false) }, enabled = dirty && !applying,
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 4.dp)) {
                                Text(if (applying) "Применяем…" else "Применить изменения")
                            }
                            navPages.chunked(perRow).forEach { row ->
                                Row(Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 2.dp),
                                    horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                                    row.forEach { item ->
                                        val selected = section == item
                                        val text = if (selected) colors.onSecondaryContainer else colors.onSurfaceVariant
                                        Column(Modifier.weight(1f).heightIn(min = 54.dp).clip(RoundedCornerShape(10.dp))
                                            .background(if (selected) colors.secondaryContainer else Color.Transparent)
                                            .selectable(selected = selected, role = Role.Tab, onClick = { pageName = item.name })
                                            .padding(horizontal = 3.dp, vertical = 3.dp),
                                            verticalArrangement = Arrangement.spacedBy(1.dp, Alignment.CenterVertically),
                                            horizontalAlignment = Alignment.CenterHorizontally) {
                                            Icon(painterResource(pageIcon(item)), null, tint = text, modifier = Modifier.size(18.dp))
                                            Text(if (item == Page.ROUTES) "Маршруты" else pageTitle(item),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = text, textAlign = TextAlign.Center, maxLines = 2,
                                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium)
                                        }
                                    }
                                }
                            }
                        }
                    }
            }
        ) { padding ->
            val base = Modifier.fillMaxSize().padding(padding)
            if (editor in setOf(Editor.ADD, Editor.ADD_ADMIN, Editor.SERVER) && saved != null) {
                fun leave() { onFileConsumed(); editorName = Editor.NONE.name }
                BackHandler { leave() }
                PageColumn(base) {
                    val target = saved!!.profiles.firstOrNull { it.id == editingId }.takeIf { editor == Editor.SERVER }
                    val administration = editor == Editor.ADD_ADMIN
                    Header(when {
                        administration -> "Импорт административного приглашения"
                        target != null -> "Изменить приглашение"
                        else -> "Добавить сервер"
                    }, onBack = ::leave)
                    PackageActions(saved!!, applying, model, adding = true, replacing = target, externalFile = externalFile,
                        importingAdmin = administration,
                        onNewServer = if (!administration && target == null && externalFile == null) ({
                            leave()
                            sshVpsId = null
                            newSshServer = true
                            pageName = Page.VPS.name
                        }) else null,
                        onFinish = {
                            leave()
                            if (target == null) pageName = if (administration) Page.VPS.name else Page.SERVERS.name
                        }, onFileConsumed = onFileConsumed)
                }
            } else if (editor != Editor.NONE && saved != null) {
                EditScreen(editor, editingId, saved!!, applying, model,
                    onClose = { editorName = Editor.NONE.name }, modifier = base)
            } else when (page) {
                Page.TUNNEL -> CenteredTunnelPage(base, onSettings = {
                    settingsReturnPage = Page.TUNNEL.name; pageName = Page.SETTINGS.name
                }) {
                    TunnelScreen(status.phase, saved, applying,
                        onStart = {
                            val settings = saved
                            when {
                                settings == null -> scope.launch { snack.showSnackbar(startFailed) }
                                settings.routeProfiles.isEmpty() -> addConnection()
                                settings.full.enabled -> {
                                    val selected = settings.primaryVpnProfile
                                    when {
                                        selected == null -> scope.launch { snack.showSnackbar(selectFullServer) }
                                        selected.requiresInvitation -> { pageName = Page.SERVERS.name; scope.launch { snack.showSnackbar(needInvitation) } }
                                        else -> onStart()
                                    }
                                }
                                RoutePlan(settings).noRouteAfterConflicts(directAvailable) -> {
                                    pageName = Page.ROUTES.name
                                    showAssignments = true
                                    manualOpen = false
                                    scope.launch { snack.showSnackbar("Устраните конфликты. Нет доступных маршрутов.") }
                                }
                                !settings.hasRoutingRules(directAvailable) -> {
                                    pageName = Page.ROUTES.name
                                    scope.launch { snack.showSnackbar(if (directAvailable)
                                        needPublicRules else needRoutes) }
                                }
                                settings.profiles.any { profile -> profile.requiresInvitation &&
                                    settings.activeLists(profile).any { it.apps.isNotEmpty() || directAvailable &&
                                        (it.ips.isNotEmpty() || it.domains.isNotEmpty()) } } -> {
                                    pageName = Page.SERVERS.name
                                    scope.launch { snack.showSnackbar(needInvitation) }
                                }
                                else -> onStart()
                            }
                        }, onStop = onStop, modifier = Modifier.fillMaxWidth())
                    val shownSettings = applied ?: saved
                    Text(if (applying) "Применяем изменения…" else when (status.phase) {
                        Phase.REPLIED -> if (applied?.full?.enabled == false) "Подключено · Трафик по правилам"
                            else applied?.primaryVpnProfile?.name?.let { "Подключено · " + it } ?: phaseLabel(status.phase)
                        Phase.RUNNING -> "Ожидаем ответа сервера"
                        else -> phaseLabel(status.phase)
                    },
                        Modifier.align(Alignment.CenterHorizontally), textAlign = TextAlign.Center,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    saved?.routeProfiles?.find { it.id == openedProfile && it.id != saved?.primaryVpnProfile?.id }?.let {
                        Text("Открыто подключение: " + it.name, Modifier.align(Alignment.CenterHorizontally))
                    }
                    if (saved?.profiles?.any { it.requiresInvitation } == true) Text(stringResource(R.string.migration_rules_kept))
                    saved?.let { settings ->
                        if (settings.routeProfiles.isEmpty()) {
                            Text("Добавьте приглашение MIGA, чтобы подключиться к VPN.")
                        } else {
                            HomeRouting(settings, status.phase, applying, directAvailable, model::configureRouting,
                                onPick = { pageName = Page.PRIMARY_SERVER.name }, onAdd = ::addConnection)

                        }
                    }
                    if (applyError.isNotEmpty()) Text(applyError, color = MaterialTheme.colorScheme.error)
                    if (applying) LinearProgressIndicator(Modifier.fillMaxWidth())
                    if (shownSettings?.let { it.enabledVpnProfiles.isNotEmpty() && !it.full.enabled } == true) {
                        TextButton(onClick = { pageName = Page.ROUTES.name }) {
                            Text("Выбрать, что направить через VPN")
                        }
                    }
                    shownSettings?.full?.takeIf { it.enabled }?.let { full ->
                        Text(stringResource(if (full.strict) R.string.full_scope_strict else R.string.full_scope))
                    }
                }
                Page.PRIMARY_SERVER -> PageColumn(base) {
                    Header("Основной сервер", onBack = { pageName = Page.TUNNEL.name })
                    saved?.let { settings ->
                        PrimaryServerPicker(settings, !applying && (!locked || tunnelOn(status.phase))) { profile ->
                            if (settings.primaryVpnProfile?.id != profile.id)
                                model.configureRouting(settings.full.copy(profileId = profile.id))
                            pageName = Page.TUNNEL.name
                        }
                    }
                }
                Page.TRANSFER -> PageColumn(base) {
                    Header(pageTitle(page), onSettings = { settingsReturnPage = page.name; pageName = Page.SETTINGS.name })
                    saved?.let { PackageActions(it, applying, model) }
                }
                Page.SERVERS -> PageColumn(base, serverScroll) {
                    Header(pageTitle(page), onSettings = {
                        settingsReturnPage = Page.SERVERS.name
                        pageName = Page.SETTINGS.name
                    })
                    ServerPages(false) { administration ->
                        if (administration) { sshVpsId = null; pageName = Page.VPS.name }
                    }
                    val settings = saved
                    if (settings == null) Text(stringResource(R.string.settings_unavailable))
                    else ServersScreen(settings, status) { id ->
                        serverDetailsId = id
                        pageName = Page.SERVER_DETAILS.name
                    }
                    OutlinedButton(::addConnection, Modifier.fillMaxWidth(), enabled = settings != null && !applying) {
                        Text("Добавить сервер")
                    }
                }
                Page.SERVER_DETAILS -> PageColumn(base) {
                    Header(selectedServer?.name ?: "Настройки сервера", onBack = { pageName = Page.SERVERS.name })
                    val settings = saved
                    val profile = selectedServer
                    if (settings != null && profile != null) key(profile.id) {
                        ServerDetails(settings, profile, applying, model,
                            onEditInvitation = { editingId = profile.id; editorName = Editor.SERVER.name },
                            onAdministration = { sshVpsId = "profile:${profile.id}"; pageName = Page.VPS.name },
                            onRoutes = {
                                routeProfile = profile.id
                                manualOpen = false
                                showAssignments = true
                                routeProfileChosen = true
                                advanced = false
                                pageName = Page.ROUTES.name
                            },
                            onDeleteConnection = onDeleteConnection)
                    } else Text(stringResource(R.string.settings_unavailable))
                }
                Page.VPS -> PageColumn(base, vpsScroll) {
                    if (sshVpsId == null) {
                        Header(pageTitle(Page.SERVERS), onSettings = {
                            settingsReturnPage = Page.VPS.name; pageName = Page.SETTINGS.name
                        })
                        ServerPages(true) { pageName = if (it) Page.VPS.name else Page.SERVERS.name }
                    }
                    val settings = saved
                    if (settings == null) Text(stringResource(R.string.settings_unavailable))
                    else {
                        VpsDirectory(settings, model, selectedId = sshVpsId, onSelect = { sshVpsId = it },
                            createRequested = newSshServer, onCreateShown = { newSshServer = false },
                            onImportInvitation = { editorName = Editor.ADD_ADMIN.name },
                            onNavigate = { scope.launch { vpsScroll.scrollTo(0) } },
                            onOpen = { id -> openedProfile = id; sshVpsId = null; pageName = Page.TUNNEL.name },
                            canEditProfiles = !applying)
                        if (sshVpsId == null) PortUpdateImport(model)
                    }
                }
                Page.ROUTES -> Column(base.imePadding().padding(horizontal = 15.dp, vertical = 12.dp)) {
                    Header(pageTitle(page), onSettings = { settingsReturnPage = Page.ROUTES.name; pageName = Page.SETTINGS.name })
                    if (saved == null) Text(stringResource(R.string.settings_unavailable))
                    else if (!manualOpen || saved!!.routeProfiles.isEmpty()) {
                        RuleListsScreen(saved!!, model, applying, directAvailable, showAssignments, { showAssignments = it },
                            routeProfile, { routeProfile = it; routeProfileChosen = true },
                            { routeProfile = it; routeProfileChosen = true; advanced = false; manualOpen = true }, ::addConnection)
                    } else {
                        BackHandler { manualOpen = false }
                        TextButton({ manualOpen = false }) { Text("← Назад к маршрутам") }
                        val fullMode = (applied ?: saved)?.full?.enabled == true
                        val routeStatus: @Composable () -> Unit = {
                            if (fullMode) Text("Правила действуют в раздельном режиме.")
                            if (tunnelOn(status.phase) && applied?.let { current -> saved?.sameRoutes(current) == false } == true)
                                Text("Есть неприменённые маршруты.", color = MaterialTheme.colorScheme.primary)
                        }
                        if (advanced) TextButton(onClick = { advanced = false }) { Text("Вернуться к простому списку") }
                        if (!advanced) SimpleRoutes(saved!!, catalog, applying, directAvailable, model,
                            if (routeProfileChosen) routeProfile else saved?.primaryVpnProfile?.id ?: saved?.routeProfiles?.firstOrNull()?.id,
                            { routeProfile = it; routeProfileChosen = true }, routeStatus, onAdvanced = { advanced = true },
                            onTunnel = if (fullMode) ({ pageName = Page.TUNNEL.name }) else null)
                        else {
                            routeStatus()
                            RoutesScreen(saved!!, catalog, applying, directAvailable, model, search, { search = it },
                                assignedOnly, { assignedOnly = it },
                                if (directAvailable) RouteTab.valueOf(routeTabName) else RouteTab.APPS,
                                { routeTabName = it.name }, onEdit = { kind, id -> editingId = id; editorName = kind.name },
                                onReloadApps = { onRoutesVisible(true) }, modifier = Modifier.weight(1f))
                        }
                    }
                }
                Page.SETTINGS -> PageColumn(base) {
                    Header(pageTitle(page), onBack = { pageName = settingsReturnPage })
                    RulesSource(applying || updates.busy, updates::resetSource)
                    var themeMenu by remember { mutableStateOf(false) }
                    var connectionDetails by rememberSaveable { mutableStateOf(false) }
                    VariantPanel {
                        Box {
                            VariantRow(stringResource(R.string.theme), themeLabel(theme), enabled = !applying,
                                onClick = { themeMenu = true })
                            DropdownMenu(themeMenu, { themeMenu = false }) {
                                ThemeChoice.entries.forEach { choice ->
                                    DropdownMenuItem(text = { Text(themeLabel(choice)) }, onClick = {
                                        themeMenu = false
                                        model.selectTheme(choice)
                                    }, trailingIcon = {
                                        if (choice == theme) RadioButton(true, onClick = null)
                                    })
                                }
                            }
                        }
                    }
                    saved?.let { settings ->
                        var limitMenu by remember { mutableStateOf(false) }
                        fun label(limit: ProtocolLimit) = if (limit == ProtocolLimit.Automatic)
                            "Максимальная поддерживаемая" else "Не выше ${limit.value}"
                        VariantPanel {
                            Box {
                                VariantRow("Максимальная версия протокола", label(settings.protocolLimit),
                                    enabled = !applying, onClick = { limitMenu = true })
                                DropdownMenu(limitMenu, { limitMenu = false }) {
                                    ProtocolLimit.entries.forEach { limit ->
                                        DropdownMenuItem(text = { Text(label(limit)) }, onClick = {
                                            limitMenu = false
                                            model.setProtocolLimit(limit)
                                        }, trailingIcon = {
                                            if (settings.protocolLimit == limit) RadioButton(true, onClick = null)
                                        })
                                    }
                                }
                            }
                            HorizontalDivider()
                            Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(stringResource(R.string.full_strict), Modifier.weight(1f))
                                Switch(settings.full.strict, model::setStrictFullMode, enabled = !applying,
                                    modifier = Modifier.semantics { contentDescription = "Строгий полный режим" })
                            }
                        }
                    }
                    VariantPanel {
                        VariantRow(stringResource(R.string.diagnostics), "Проверка выбранного подключения",
                            onClick = { pageName = Page.DIAGNOSTICS.name })
                        HorizontalDivider()
                        VariantRow("Параметры соединения", onClick = { connectionDetails = !connectionDetails })
                        if (connectionDetails) Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Системный DNS VPN · 1.1.1.1")
                            Text("MSS · до ${org.miga.core.TunnelPacketLimits.TUNNEL_MAX_MSS} байт. " +
                                "Максимальный объём данных в одном TCP-сегменте.")
                        }
                        HorizontalDivider()
                        VariantRow("О приложении", onClick = { pageName = Page.ABOUT.name })
                    }
                }
                Page.ABOUT -> PageColumn(base) {
                    Header(pageTitle(page), onBack = { pageName = Page.SETTINGS.name })
                    updates.Panel()
                    VariantPanel {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(stringResource(R.string.version,
                                context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()))
                            Text(stringResource(R.string.author_info))
                            Text(stringResource(R.string.license_info))
                        }
                        HorizontalDivider()
                        VariantRow(stringResource(R.string.github_label), githubUrl, onClick = {
                            runCatching { uriHandler.openUri(githubUrl) }
                                .onFailure { scope.launch { snack.showSnackbar(githubOpenFailed) } }
                        })
                    }
                }
                Page.DIAGNOSTICS -> PageColumn(base) {
                    Header(pageTitle(page), onBack = { pageName = Page.SETTINGS.name })
                    VariantPanel {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Состояние", style = MaterialTheme.typography.titleMedium)
                            DiagnosticsScreen(status, saved)
                        }
                    }
                    JournalControls()
                }
            }
        }
    }
}

private fun pageIcon(page: Page) = when (page) {
    Page.TUNNEL -> R.drawable.ic_nav_tunnel
    Page.SERVERS -> R.drawable.ic_nav_servers
    Page.TRANSFER -> R.drawable.ic_nav_share
    else -> R.drawable.ic_nav_routes
}

@Composable private fun pageTitle(page: Page) = when (page) {
    Page.TRANSFER -> "Импорт / Экспорт"
    Page.TUNNEL -> stringResource(R.string.tunnel)
    Page.SERVERS -> stringResource(R.string.servers)
    Page.VPS -> "Администрирование"
    Page.ROUTES -> "Маршрутизация"
    Page.SETTINGS -> stringResource(R.string.settings)
    Page.DIAGNOSTICS -> stringResource(R.string.diagnostics)
    Page.ABOUT -> "О приложении"
    Page.PRIMARY_SERVER -> "Основной сервер"
    Page.SERVER_DETAILS -> "Настройки сервера"
}

@Composable private fun themeLabel(theme: ThemeChoice) = stringResource(when (theme) {
    ThemeChoice.SYSTEM -> R.string.theme_system
    ThemeChoice.DARK -> R.string.theme_dark
    ThemeChoice.LIGHT -> R.string.theme_light
})

@Composable private fun PageColumn(modifier: Modifier, scroll: ScrollState = rememberScrollState(),
                                    content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.imePadding().verticalScroll(scroll).padding(horizontal = 15.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
}

@Composable private fun CenteredTunnelPage(modifier: Modifier, onSettings: () -> Unit,
                                           content: @Composable ColumnScope.() -> Unit) {
    Column(modifier.padding(horizontal = 15.dp, vertical = 12.dp)) {
        Header(stringResource(R.string.tunnel_page_title), onSettings = onSettings)
        BoxWithConstraints(Modifier.fillMaxWidth().weight(1f)) {
            val viewportHeight = maxHeight
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())
                .heightIn(min = viewportHeight).padding(vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterVertically), content = content)
        }
    }
}

@Composable internal fun Header(title: String, onBack: (() -> Unit)? = null, onSettings: (() -> Unit)? = null) {
    val titleStyle = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold)
    Column {
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            if (onBack != null) BackArrow(onClick = onBack)
            if (title == stringResource(R.string.routes)) {
                BasicText(title, Modifier.weight(1f), style = titleStyle.copy(color = LocalContentColor.current),
                    maxLines = 1, autoSize = TextAutoSize.StepBased(14.sp, 22.sp))
            } else Text(title, Modifier.weight(1f), style = titleStyle)
            if (onSettings != null) IconButton(onClick = onSettings, modifier = Modifier.size(48.dp)) {
                Icon(painterResource(R.drawable.ic_settings), contentDescription = stringResource(R.string.settings))
            }
        }
        HorizontalDivider()
    }
}

@Composable internal fun BackArrow(onClick: () -> Unit) {
    IconButton(onClick = onClick, modifier = Modifier.size(48.dp)) {
        Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = stringResource(R.string.back))
    }
}

@Composable private fun TunnelScreen(phase: Phase, saved: SavedSettings?, applying: Boolean,
    onStart: () -> Unit, onStop: () -> Unit, modifier: Modifier = Modifier) {
    val on = tunnelOn(phase)
    val off = phase == Phase.IDLE || phase == Phase.STOPPED
    val confirmed = phase == Phase.REPLIED || phase == Phase.PARTIAL || phase == Phase.LEGACY_REPLY
    val waiting = phase == Phase.PREPARING || phase == Phase.STARTING
    val stopping = phase == Phase.STOPPING
    val label = when {
        stopping -> stringResource(R.string.stopping)
        waiting -> stringResource(R.string.cancel_start)
        on -> "Отключиться"
        else -> "Подключиться"
    }
    val colors = MaterialTheme.colorScheme
    if (!on && !waiting && !stopping && saved?.routeProfiles?.isEmpty() == true) {
        VariantPrimaryButton("Добавить сервер", onStart, enabled = !applying, modifier = modifier)
        return
    }
    BoxWithConstraints(modifier.padding(top = 10.dp, bottom = 5.dp), contentAlignment = Alignment.Center) {
        val diameter = minOf(208.dp, maxWidth - 16.dp).coerceAtLeast(72.dp)
        Surface(onClick = { if (waiting || on) onStop() else onStart() }, enabled = !stopping && !applying,
            modifier = Modifier.size(diameter).semantics { contentDescription = label },
            shape = CircleShape, border = BorderStroke(2.dp, colors.primary),
            color = if (confirmed) colors.primary else colors.surface,
            contentColor = if (confirmed) Color.White else colors.onSurface) {
            Column(Modifier.fillMaxSize().padding(horizontal = 18.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterVertically),
                horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(painterResource(R.drawable.ic_nav_tunnel), contentDescription = null, modifier = Modifier.size(30.dp))
                BasicText(label, style = MaterialTheme.typography.titleLarge.copy(
                    color = LocalContentColor.current, textAlign = TextAlign.Center,
                    fontWeight = if (off) FontWeight.Bold else FontWeight.Normal),
                    maxLines = 2, autoSize = TextAutoSize.StepBased(12.sp, 20.sp))
            }
        }
    }
}

@Composable internal fun LocalDeleteDialog(profile: ServerProfile, disconnect: Boolean, hide: Boolean, close: () -> Unit,
                                          onDeleteConnection: (String, Boolean) -> Unit) {
    AlertDialog(onDismissRequest = close,
        title = { Text("Удалить подключение «${profile.name}»?") },
        text = { Text((if (hide) "При применении изменений подключение исчезнет из списка маршрутов. Приглашение и правила сохранятся."
            else "При применении изменений с устройства удалятся сервер и его правила маршрутизации.") +
            if (disconnect) " Возможно, потребуется переподключение VPN." else "") },
        confirmButton = { TextButton(onClick = {
            close()
            onDeleteConnection(profile.id, disconnect)
        }) { Text("Удалить") } },
        dismissButton = { TextButton(onClick = close) { Text("Отмена") } })
}

@Composable private fun ServerPages(administration: Boolean, select: (Boolean) -> Unit) {
    val selected = if (administration) 1 else 0
    PrimaryTabRow(selectedTabIndex = selected, indicator = {
        TabRowDefaults.PrimaryIndicator(Modifier.tabIndicatorOffset(selected, matchContentSize = true),
            color = MaterialTheme.colorScheme.primary)
    }) {
        Tab(selected = !administration, onClick = { select(false) }, text = { Text("Мои серверы") })
        Tab(selected = administration, onClick = { select(true) }, text = { Text("Администрирование", maxLines = 2) })
    }
}

@Composable private fun ServersScreen(saved: SavedSettings, status: VpnStatus, onOpen: (String) -> Unit) {
    if (saved.routeProfiles.isEmpty()) {
        Text(stringResource(R.string.no_servers))
        return
    }
    VariantPanel {
        saved.routeProfiles.forEachIndexed { index, profile -> key(profile.id) {
            if (index != 0) HorizontalDivider()
            val server = status.servers[profile.id]
            val state = when {
                !profile.enabled -> "Отключён"
                profile.requiresInvitation -> stringResource(R.string.invitation_required)
                server != null && server.refusalReason != 0 -> busyDescription(server.refusalReason, server.retryAfterMs)
                server != null && server.noResponse -> stringResource(R.string.no_server_reply)
                server != null -> connectionLabel(server.state)
                else -> "Активный"
            }
            VariantRow(profile.name, "${profile.address} · $state", leadingIcon = R.drawable.ic_nav_servers,
                onClick = { onOpen(profile.id) })
        } }
    }
}

@Composable private fun ServerDetails(saved: SavedSettings, profile: ServerProfile, applying: Boolean, model: MigaViewModel,
    onEditInvitation: () -> Unit, onAdministration: () -> Unit, onRoutes: () -> Unit,
    onDeleteConnection: (String, Boolean) -> Unit) {
    var name by rememberSaveable(profile.id) { mutableStateOf(profile.name) }
    var sharing by remember { mutableStateOf(false) }
    var more by remember { mutableStateOf(false) }
    var confirmRemoval by remember { mutableStateOf(false) }
    VariantPanel {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(name, { value ->
                if (value.length <= 80) {
                    name = value
                    val sanitized = value.trim()
                    if (sanitized.isNotEmpty())
                        model.renameProfile(profile.id, sanitized, profile.address, {}, {})
                }
            }, Modifier.fillMaxWidth(), enabled = !applying, singleLine = true,
                label = { Text("Название сервера") }, isError = name.isBlank())
            Text(profile.address, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Активный", Modifier.weight(1f))
                Switch(profile.enabled, { model.setServerEnabled(profile.id, it) }, enabled = !applying,
                    modifier = Modifier.semantics { contentDescription = "Активный сервер" })
            }
        }
    }
    VariantPanel {
        val ruleCount = saved.activeLists(profile).sumOf { it.count }
        VariantRow("Правила маршрутизации", "Правил: $ruleCount", leadingIcon = R.drawable.ic_nav_routes, onClick = onRoutes)
        HorizontalDivider()
        VariantRow("Поделиться приглашением", enabled = !applying && !profile.requiresInvitation,
            leadingIcon = R.drawable.ic_nav_share, onClick = { sharing = true })
        HorizontalDivider()
        VariantRow(if (profile.requiresInvitation) "Добавить приглашение" else "Изменить приглашение",
            enabled = !applying, onClick = onEditInvitation)
        if (!profile.requiresInvitation) {
            HorizontalDivider()
            VariantRow("Управление VPS", enabled = !applying, onClick = onAdministration)
        }
    }
    Box {
        TextButton(onClick = { more = true }, enabled = !applying) { Text("Дополнительные действия") }
        DropdownMenu(more, { more = false }) {
            DropdownMenuItem(text = { Text("Удалить подключение с этого устройства") },
                onClick = { more = false; confirmRemoval = true })
        }
    }
    if (sharing) PackageActions(saved, applying, model, sharing = profile, onFinish = { sharing = false })
    if (confirmRemoval) {
        val hide by produceState<Boolean?>(null, profile.id) {
            try { value = model.administers(profile.id) }
            catch (error: kotlinx.coroutines.CancellationException) { throw error }
            catch (error: Exception) { model.report(error); confirmRemoval = false }
        }
        hide?.let { LocalDeleteDialog(profile, MigaVpnService.current?.usesProfile(profile.id) == true,
            it, { confirmRemoval = false }, onDeleteConnection) }
    }
}

@Composable private fun RoutesScreen(saved: SavedSettings, catalog: AppCatalogState, locked: Boolean,
    directAvailable: Boolean, model: MigaViewModel, search: String, onSearch: (String) -> Unit,
    assignedOnly: Boolean, onAssignedOnly: (Boolean) -> Unit, tab: RouteTab, onTab: (RouteTab) -> Unit,
    onEdit: (Editor, String?) -> Unit, onReloadApps: () -> Unit, modifier: Modifier = Modifier) {
    var transferApp by remember { mutableStateOf<Triple<String, String, Map<String, String>>?>(null) }
    transferApp?.let { (app, target, transfers) ->
        RuleTransferDialog(saved.transferDescription(transfers, target),
            onConfirm = { transferApp = null; model.assignPackage(app, target, transfers) },
            onCancel = { transferApp = null })
    }
    val packageManager = LocalContext.current.packageManager
    val sharedUidConflict by produceState(emptySet<String>(), saved.assignments) {
        value = withContext(Dispatchers.IO) {
            val installed = packageManager.getInstalledApplications(0).associate { it.packageName to it.uid }
            val byUid = assignedUidProfiles(saved.assignments, installed)
            saved.assignments.keys.filterTo(mutableSetOf()) { name ->
                installed[name]?.let { uid -> uid in byUid && byUid[uid] == null } == true
            }
        }
    }
    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (locked) Text(stringResource(R.string.stop_to_edit), color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (!directAvailable) Text(stringResource(R.string.direct_unavailable), color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (directAvailable)
            Text(stringResource(R.string.route_priority), color = MaterialTheme.colorScheme.onSurfaceVariant)
        PrimaryTabRow(selectedTabIndex = tab.ordinal, indicator = {
            TabRowDefaults.PrimaryIndicator(Modifier.tabIndicatorOffset(tab.ordinal, matchContentSize = true),
                color = MaterialTheme.colorScheme.primary)
        }) {
            RouteTab.entries.forEach { item -> Tab(selected = item == tab, onClick = { onTab(item) },
                enabled = directAvailable || item == RouteTab.APPS,
                text = { Text(when (item) { RouteTab.APPS -> stringResource(R.string.applications)
                    RouteTab.IP -> stringResource(R.string.ip_rules); RouteTab.DOMAINS -> stringResource(R.string.domains) },
                    color = if (!directAvailable && item != RouteTab.APPS)
                        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f) else Color.Unspecified) }) }
        }
        Surface(
            modifier = Modifier.fillMaxWidth().weight(1f),
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
        ) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                when (tab) {
                    RouteTab.APPS -> {
                        OutlinedTextField(search, onSearch, modifier = Modifier.fillMaxWidth(),
                            label = { Text(stringResource(R.string.search_apps)) }, singleLine = true)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(!assignedOnly, { onAssignedOnly(false) }, label = { Text(stringResource(R.string.available)) })
                            FilterChip(assignedOnly, { onAssignedOnly(true) }, label = { Text(stringResource(R.string.assigned)) })
                        }
                        when {
                            catalog.loading -> {
                                CircularProgressIndicator()
                                Text(stringResource(R.string.loading_apps))
                            }
                            catalog.error -> {
                                Text(stringResource(R.string.apps_load_failed), color = MaterialTheme.colorScheme.error)
                                TextButton(onClick = onReloadApps) { Text(stringResource(R.string.retry)) }
                            }
                            else -> {
                                val visible = catalog.apps.map { it.first }.toSet()
                                val routeIds = saved.routeProfiles.mapTo(HashSet()) { it.id }
                                val shownAssignments = saved.assignments.filterValues { it in routeIds }
                                val unavailable = (shownAssignments.keys - visible).toList()
                                val filtered = catalog.apps.filter { (name, label) ->
                                    (!assignedOnly || name in shownAssignments) &&
                                        (search.isBlank() || name.contains(search, true) || label.contains(search, true))
                                }
                                LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    items(unavailable, key = { "missing:$it" }) { name ->
                                        Row(verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                            RouteAppIcon(name, Modifier.size(40.dp))
                                            Text(stringResource(R.string.unavailable_app, name))
                                        }
                                        TextButton(enabled = !locked, onClick = { model.assignPackage(name, null) }) {
                                            Text(stringResource(R.string.remove_assignment))
                                        }
                                    }
                                    items(filtered, key = { it.first }) { (name, label) ->
                                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Row(verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                                RouteAppIcon(name, Modifier.size(40.dp))
                                                Column {
                                                    Text(label, style = MaterialTheme.typography.titleMedium)
                                                    Text(name, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                                }
                                            }
                                            if (name in sharedUidConflict) Text(stringResource(R.string.shared_uid_conflict),
                                                color = MaterialTheme.colorScheme.error)
                                            ProfileSelector(saved, shownAssignments[name], locked, includeNone = true) {
                                                val transfers = it?.let { target -> saved.ruleTransfers(RouteTab.APPS, setOf(name), target) }.orEmpty()
                                                if (it != null && transfers.isNotEmpty()) transferApp = Triple(name, it, transfers)
                                                else model.assignPackage(name, it)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    RouteTab.IP -> {
                        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            saved.ipv4Rules.filter { rule -> saved.routeProfiles.any { it.id == rule.profileId } }.forEach { rule -> RuleRow(rule.expression, saved.profiles.firstOrNull { it.id == rule.profileId }?.name.orEmpty(),
                            locked, { onEdit(Editor.IP, rule.id) }, { model.deleteIpv4Rule(rule.id) }) }
                            Button(onClick = { onEdit(Editor.IP, null) }, enabled = !locked) { Text(stringResource(R.string.add_rule)) }
                        }
                    }
                    RouteTab.DOMAINS -> {
                        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(stringResource(R.string.domain_note), color = MaterialTheme.colorScheme.onSurfaceVariant)
                            saved.domainRules.filter { rule -> saved.routeProfiles.any { it.id == rule.profileId } }.forEach { rule -> RuleRow(rule.pattern, saved.profiles.firstOrNull { it.id == rule.profileId }?.name.orEmpty(),
                            locked, { onEdit(Editor.DOMAIN, rule.id) }, { model.deleteDomainRule(rule.id) }) }
                            Button(onClick = { onEdit(Editor.DOMAIN, null) }, enabled = !locked) { Text(stringResource(R.string.add_rule)) }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun RuleRow(expression: String, profile: String, locked: Boolean, onEdit: () -> Unit, onDelete: () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text("$expression → $profile")
            Row {
                TextButton(onClick = onEdit, enabled = !locked) { Text(stringResource(R.string.edit)) }
                TextButton(onClick = onDelete, enabled = !locked) { Text(stringResource(R.string.delete)) }
            }
        }
    }
}

@Composable private fun ProfileSelector(saved: SavedSettings, selected: String?, locked: Boolean,
    includeNone: Boolean = false, onSelect: (String?) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(onClick = { expanded = true }, enabled = !locked, modifier = Modifier.heightIn(min = 48.dp)) {
            Text(saved.routeProfiles.firstOrNull { it.id == selected }?.name ?: stringResource(R.string.unassigned))
        }
        DropdownMenu(expanded, onDismissRequest = { expanded = false }) {
            if (includeNone) DropdownMenuItem(text = { Text(stringResource(R.string.unassigned)) }, onClick = { expanded = false; onSelect(null) })
            saved.routeProfiles.forEach { profile -> DropdownMenuItem(text = { Text(profile.name) }, onClick = { expanded = false; onSelect(profile.id) }) }
        }
    }
}

@Composable private fun DiagnosticsScreen(status: VpnStatus, saved: SavedSettings?) {
    Text(stringResource(R.string.local_state, phaseLabel(status.phase)), style = MaterialTheme.typography.titleMedium)
    Text(status.message)
    Text(stringResource(R.string.packet_counts, status.stats.sent, status.stats.received))
    if (status.stats.outboundDelay.samples + status.stats.inboundDelay.samples > 0) {
        Text(stringResource(R.string.tunnel_packet_delay,
            status.stats.outboundDelay.maxNanos / 1_000_000.0, status.stats.outboundDelay.over50Millis,
            status.stats.inboundDelay.maxNanos / 1_000_000.0, status.stats.inboundDelay.over50Millis))
    }
    status.servers.forEach { (id, server) ->
        val name = saved?.profiles?.firstOrNull { it.id == id }?.name ?: id
        Text("$name · ${connectionLabel(server.state)}", style = MaterialTheme.typography.titleMedium)
        if (server.transport.isNotEmpty()) Text(server.transport)
        if (server.refusalReason != 0) Text(busyDescription(server.refusalReason, server.retryAfterMs))
        Text(stringResource(R.string.packet_counts, server.stats.sent, server.stats.received))
        if (server.noResponse) Text(stringResource(R.string.no_server_reply))
    }
    Text(stringResource(R.string.direct_counts, status.directState?.let { connectionLabel(it) } ?: "—", status.direct.sent, status.direct.received))
    Text(stringResource(R.string.direct_details, status.direct.unavailable, status.direct.queueDrops,
        status.direct.rejectedReplies, status.direct.ambiguousOwner, status.direct.serverUnavailable))
    Text(stringResource(R.string.dns_counts, status.dns.pending, status.dns.completed, status.dns.timeouts))
    Text(stringResource(R.string.dns_details, status.dns.auxiliary, status.dns.malformed, status.dns.stale,
        status.dns.active, status.dns.expired, status.dns.ambiguous, status.dns.limits))
    Text(stringResource(R.string.drop_counts, status.stats.malformed + status.inputDrops.malformed, status.stats.fragments,
        status.stats.unknownEndpoint, status.stats.unknownFlow, status.stats.oversized + status.inputDrops.oversized, status.inputDrops.queue,
        status.unknownOwnerDrops, status.stats.encodeDrops))
}

@Composable private fun connectionLabel(state: ConnectionState) = when (state) {
    ConnectionState.WAITING_NETWORK -> stringResource(R.string.state_network_wait)
    ConnectionState.CONNECTING -> stringResource(R.string.state_connecting)
    ConnectionState.RETRYING -> stringResource(R.string.state_retrying)
    ConnectionState.RUNNING -> stringResource(R.string.state_running)
}

@Composable private fun busyDescription(reason: Int, retryAfterMs: Int): String {
    val seconds = (retryAfterMs + 999) / 1000
    return when {
        reason == 2 && seconds > 0 -> stringResource(R.string.invitation_busy_limit, seconds)
        reason == 1 && seconds > 0 -> stringResource(R.string.server_busy_limit, seconds)
        else -> stringResource(R.string.server_busy)
    }
}

@Composable internal fun phaseLabel(phase: Phase) = when (phase) {
    Phase.IDLE, Phase.STOPPED -> stringResource(R.string.tunnel_state_off)
    Phase.PREPARING -> stringResource(R.string.state_preparing)
    Phase.STARTING -> stringResource(R.string.state_connecting)
    Phase.RUNNING -> stringResource(R.string.state_running)
    Phase.REPLIED -> stringResource(R.string.server_replied)
    Phase.LEGACY_REPLY -> stringResource(R.string.legacy_data_replied)
    Phase.PARTIAL -> stringResource(R.string.state_partial)
    Phase.NO_RESPONSE -> stringResource(R.string.no_server_reply)
    Phase.BUSY -> stringResource(R.string.server_busy)
    Phase.NETWORK_LOST, Phase.WAITING -> stringResource(R.string.state_network_wait)
    Phase.RETRYING -> stringResource(R.string.state_retrying)
    Phase.STOPPING -> stringResource(R.string.stopping)
    Phase.UNAVAILABLE -> stringResource(R.string.state_unavailable)
    Phase.REVOKED -> stringResource(R.string.state_revoked)
}
