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
import androidx.compose.foundation.clickable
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.PasswordVisualTransformation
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

private enum class Page { TUNNEL, SERVERS, VPS, TRANSFER, ROUTES, SETTINGS, DIAGNOSTICS, ABOUT }
internal enum class RouteTab { APPS, DOMAINS, IP }
internal enum class Editor { NONE, ADD, ADMIN_ADD, ADMIN_JOIN, ADMIN_VPS, SERVER, IP, DOMAIN }

@Composable
internal fun MigaApp(model: MigaViewModel, catalog: AppCatalogState, directAvailable: Boolean,
            onStart: () -> Unit, onStop: () -> Unit, onReconfigure: (FullPreferences?) -> Unit, onDeleteConnection: (String, Boolean) -> Unit, applying: Boolean, applyError: String, onRoutesVisible: (Boolean) -> Unit,
            modeChangeFrom: SavedSettings? = null,
            externalFile: android.net.Uri? = null, onFileConsumed: () -> Unit = {}) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    val saved by model.settings.collectAsStateWithLifecycle()
    val applied by VpnState.applied.collectAsStateWithLifecycle()
    val status by model.status.collectAsStateWithLifecycle()
    val message by model.message.collectAsStateWithLifecycle()
    val themePreference = remember { ThemePreference(context.applicationContext) }
    val theme by themePreference.choice.collectAsState(initial = ThemeChoice.SYSTEM)
    val scope = rememberCoroutineScope()
    val dark = when (theme) {
        ThemeChoice.SYSTEM -> androidx.compose.foundation.isSystemInDarkTheme()
        ThemeChoice.DARK -> true
        ThemeChoice.LIGHT -> false
    }
    val colors = if (dark) variantDark else variantLight
    var openedProfile by rememberSaveable { mutableStateOf<String?>(null) }
    var pageName by rememberSaveable { mutableStateOf(Page.TUNNEL.name) }
    var settingsReturnPage by rememberSaveable { mutableStateOf(Page.SERVERS.name) }
    var editorName by rememberSaveable { mutableStateOf(Editor.NONE.name) }
    var sshVpsId by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingAdminId by rememberSaveable { mutableStateOf<String?>(null) }
    var openedAdminId by rememberSaveable { mutableStateOf<String?>(null) }
    fun startAdmin(invitation: AdminInvitation) {
        model.incomingAdminInvitation = invitation
        onFileConsumed()
        pendingAdminId = null
        pageName = Page.VPS.name
        editorName = Editor.ADMIN_JOIN.name
    }
    fun openAdmin(profile: AdminProfile) {
        openedAdminId = profile.endpoint.installation
        model.incomingAdminInvitation = null
        pendingAdminId = null
        pageName = Page.VPS.name
        editorName = Editor.ADMIN_VPS.name
    }
    fun resumeAdmin(request: PendingAdminRequest) {
        model.incomingAdminInvitation = null
        pendingAdminId = request.endpoint.installation
        editorName = Editor.ADMIN_JOIN.name
    }
    fun exitAdmin() {
        model.incomingAdminInvitation = null
        pendingAdminId = null
        sshVpsId = null
        openedAdminId = null
        pageName = Page.VPS.name
        editorName = Editor.NONE.name
    }
    var editingId by rememberSaveable { mutableStateOf<String?>(null) }
    var routeTabName by rememberSaveable { mutableStateOf(RouteTab.APPS.name) }
    var routeProfile by rememberSaveable { mutableStateOf<String?>(null) }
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
    val editor = Editor.valueOf(editorName)
    val locked = editsLocked(status.phase)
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
    LaunchedEffect(message) { if (message.isNotBlank() && message != "Loading settings") snack.showSnackbar(message) }
    LaunchedEffect(status.phase, status.message) {
        if (status.phase == Phase.UNAVAILABLE) snack.showSnackbar(startFailed)
    }
    MaterialTheme(colorScheme = colors) {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = colors.background,
            snackbarHost = { SnackbarHost(snack) },
            bottomBar = {
                if (editor == Editor.NONE && (page in listOf(Page.TUNNEL, Page.SERVERS, Page.TRANSFER, Page.ROUTES) ||
                    page == Page.VPS && sshVpsId == null))
                    BoxWithConstraints {
                        val section = if (page == Page.VPS) Page.SERVERS else page
                        val items = listOf(Page.TUNNEL, Page.SERVERS, Page.TRANSFER, Page.ROUTES)
                        val perRow = if (maxWidth / LocalDensity.current.fontScale < 200.dp) 2 else 4
                        Column(Modifier.background(colors.surface).windowInsetsPadding(NavigationBarDefaults.windowInsets)) {
                            HorizontalDivider(color = colors.outlineVariant)
                            items.chunked(perRow).forEach { row ->
                                Row(Modifier.fillMaxWidth().padding(horizontal = 3.dp, vertical = 2.dp)) {
                                    row.forEach { item ->
                                        val selected = section == item
                                        val text = if (selected) colors.primary else colors.onSurfaceVariant
                                        Column(Modifier.weight(1f).heightIn(min = 54.dp).clip(RoundedCornerShape(10.dp))
                                            .background(if (selected) colors.secondaryContainer else colors.surface)
                                            .selectable(selected = selected, role = Role.Tab, onClick = { pageName = item.name })
                                            .padding(horizontal = 3.dp, vertical = 3.dp),
                                            verticalArrangement = Arrangement.spacedBy(1.dp, Alignment.CenterVertically),
                                            horizontalAlignment = Alignment.CenterHorizontally) {
                                            Icon(painterResource(pageIcon(item)), null, tint = text, modifier = Modifier.size(18.dp))
                                            BasicText(pageTitle(item), style = MaterialTheme.typography.labelMedium.copy(
                                                color = text, textAlign = TextAlign.Center, fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium), maxLines = 1,
                                                autoSize = TextAutoSize.StepBased(8.sp, 12.sp))
                                        }
                                    }
                                }
                            }
                        }
                    }
            }
        ) { padding ->
            val base = Modifier.fillMaxSize().padding(padding)
            if (editor == Editor.ADMIN_JOIN) {
                val invitation = model.incomingAdminInvitation
                val pending = remember(pendingAdminId) {
                    PendingAdminRequests(context).list().firstOrNull { it.endpoint.installation == pendingAdminId }
                }
                if (invitation == null && pending == null) LaunchedEffect(Unit) { exitAdmin() }
                else PageColumn(base) {
                    AdminEnrollmentScreen(invitation, pending, ::exitAdmin,
                        onPending = { pendingAdminId = it.endpoint.installation }, onOpened = ::openAdmin)
                }
            } else if (editor == Editor.ADMIN_VPS) {
                val profile = remember(openedAdminId) {
                    AdminProfiles(context).list().firstOrNull { it.endpoint.installation == openedAdminId }
                }
                if (profile == null) LaunchedEffect(Unit) { exitAdmin() }
                else {
                    val adminScroll = rememberScrollState()
                    PageColumn(base, adminScroll) {
                        AdminProfileScreen(profile, model, null, null,
                            onNavigate = { scope.launch { adminScroll.scrollTo(0) } }, onClose = ::exitAdmin)
                    }
                }
            } else if (editor in setOf(Editor.ADD, Editor.ADMIN_ADD) && saved != null) {
                val adminOnly = editor == Editor.ADMIN_ADD
                fun leave() { onFileConsumed(); editorName = Editor.NONE.name }
                BackHandler { leave() }
                PageColumn(base) {
                    Header(if (adminOnly) "Добавить админку" else "Добавить подключение", onBack = ::leave)
                    if (!adminOnly) Text("Откройте приглашение MIGA. Приложение само определит, VPN это или административный доступ.")
                    PackageActions(saved!!, locked, model, adding = true, externalFile = externalFile,
                        onFinish = { leave(); pageName = if (model.settings.value?.primaryVpnProfile != null) Page.TUNNEL.name else Page.SERVERS.name }, onFileConsumed = onFileConsumed,
                        onAdminInvitation = ::startAdmin, adminOnly = adminOnly)
                    if (!adminOnly) OutlinedButton(onClick = { onFileConsumed(); editorName = Editor.SERVER.name },
                        enabled = !locked, modifier = Modifier.fillMaxWidth()) { Text("Ввести приглашение вручную") }
                    if (locked && !adminOnly) Text("Админку можно добавить сейчас. Для изменений VPN-профилей остановите VPN.")
                }
            } else if (editor != Editor.NONE && saved != null) {
                EditScreen(editor, editingId, saved!!, if (editor == Editor.SERVER) locked else applying, model,
                    onClose = { editorName = Editor.NONE.name }, modifier = base)
            } else when (page) {
                Page.TUNNEL -> PageColumn(base) {
                    Header(stringResource(R.string.tunnel), onSettings = {
                        settingsReturnPage = Page.TUNNEL.name; pageName = Page.SETTINGS.name
                    })
                    TunnelScreen(status.phase, saved, applying,
                        onStart = {
                            val settings = saved
                            when {
                                settings == null -> scope.launch { snack.showSnackbar(startFailed) }
                                settings.vpnProfiles.isEmpty() -> addConnection()
                                settings.full.enabled -> {
                                    val selected = settings.primaryVpnProfile
                                    when {
                                        selected == null -> scope.launch { snack.showSnackbar(selectFullServer) }
                                        selected.requiresInvitation -> { pageName = Page.SERVERS.name; scope.launch { snack.showSnackbar(needInvitation) } }
                                        else -> onStart()
                                    }
                                }
                                settings.assignments.isEmpty() && (!directAvailable ||
                                    settings.ipv4Rules.isEmpty() && settings.domainRules.isEmpty()) -> {
                                    pageName = Page.ROUTES.name
                                    scope.launch { snack.showSnackbar(if (directAvailable)
                                        needPublicRules else needRoutes) }
                                }
                                settings.profiles.any { profile -> profile.requiresInvitation &&
                                    (profile.id in settings.assignments.values || directAvailable &&
                                        (settings.ipv4Rules.any { it.profileId == profile.id } ||
                                            settings.domainRules.any { it.profileId == profile.id })) } -> {
                                    pageName = Page.SERVERS.name
                                    scope.launch { snack.showSnackbar(needInvitation) }
                                }
                                else -> onStart()
                            }
                        }, onStop = onStop, dark = dark, modifier = Modifier.fillMaxWidth())
                    val shownSettings = modeChangeFrom ?: applied ?: saved
                    Text(if (modeChangeFrom != null) "Применяем режим VPN…" else when (status.phase) {
                        Phase.REPLIED -> if (applied?.full?.enabled == false) "Подключено · Трафик по правилам"
                            else applied?.primaryVpnProfile?.name?.let { "Подключено · " + it } ?: phaseLabel(status.phase)
                        Phase.RUNNING -> "Ожидаем ответа сервера"
                        else -> phaseLabel(status.phase)
                    },
                        Modifier.align(Alignment.CenterHorizontally), textAlign = TextAlign.Center,
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (modeChangeFrom == null && status.phase == Phase.REPLIED) Color(if (dark) 0xFFA3E9BF else 0xFF11603D)
                            else MaterialTheme.colorScheme.onSurfaceVariant)
                    val legacyChoices by MigaVpnService.legacyChoices.collectAsStateWithLifecycle()
                    (applied ?: saved)?.profiles?.filter { it.id in legacyChoices }?.forEach { profile ->
                        Text("Сервер «" + profile.name + "» пока не подтвердил подключение.")
                        OutlinedButton(onClick = { MigaVpnService.current?.tryLegacy(profile.id) },
                            enabled = !applying) { Text("Подключиться к серверу прежней версии") }
                    }
                    saved?.profiles?.find { it.id == openedProfile && it.id != saved?.primaryVpnProfile?.id }?.let {
                        Text("Открыто подключение: " + it.name, Modifier.align(Alignment.CenterHorizontally))
                    }
                    if (saved?.profiles?.any { it.requiresInvitation } == true) Text(stringResource(R.string.migration_rules_kept))
                    saved?.let { settings ->
                        if (settings.vpnProfiles.isEmpty()) {
                            Text("Добавьте приглашение MIGA, чтобы подключиться к VPN.")
                        } else {
                            HomeRouting(shownSettings ?: settings, status.phase, applying, onReconfigure,
                                onAdd = { addConnection() })
                            if (!(shownSettings ?: settings).full.enabled) TextButton(onClick = { pageName = Page.ROUTES.name }) {
                                Text("Выбрать, что направить через VPN")
                            }
                        }
                    }
                    if (tunnelOn(status.phase) && applied?.let { current -> saved?.sameRoutes(current) == false } == true) {
                        HorizontalDivider()
                        OutlinedButton(onClick = { onReconfigure(null) }, enabled = !applying,
                            modifier = Modifier.align(Alignment.CenterHorizontally)) {
                            Text(if (applying) "Применяем…" else "Применить изменения")
                        }
                        if (applyError.isNotEmpty()) Text(applyError, color = MaterialTheme.colorScheme.error)
                    }
                    shownSettings?.full?.takeIf { it.enabled && modeChangeFrom == null }?.let { full ->
                        Text(stringResource(if (full.strict) R.string.full_scope_strict else R.string.full_scope))
                    }
                }
                Page.TRANSFER -> PageColumn(base) {
                    Header(pageTitle(page), onSettings = { settingsReturnPage = page.name; pageName = Page.SETTINGS.name })
                    saved?.let { PackageActions(it, locked, model, onAdminInvitation = ::startAdmin) }
                }
                Page.SERVERS -> PageColumn(base, serverScroll) {
                    Header(pageTitle(page), onSettings = {
                        settingsReturnPage = Page.SERVERS.name
                        pageName = Page.SETTINGS.name
                    })
                    VariantPrimaryButton("Добавить подключение", ::addConnection, enabled = saved != null)
                    VariantPanel {
                        VariantRow("Управление VPS", "Админка MIGA и серверы по SSH", symbol = "▤",
                            onClick = { pageName = Page.VPS.name })
                    }
                    Text("Профили VPN", style = MaterialTheme.typography.titleMedium)
                    val settings = saved
                    if (settings == null) Text(stringResource(R.string.settings_unavailable))
                    else ServersScreen(settings, status, locked, applied != null,
                        onEdit = { id -> editingId = id; editorName = Editor.SERVER.name },
                        model = model,
                        onRoutes = { id -> routeProfile = id; advanced = false; pageName = Page.ROUTES.name },
                        onDeleteConnection = onDeleteConnection, changing = applying)
                }
                Page.VPS -> PageColumn(base, vpsScroll) {
                    if (sshVpsId == null) {
                        Header(pageTitle(page), onBack = { pageName = Page.SERVERS.name })
                        AdminVpsList(onAdd = { editorName = Editor.ADMIN_ADD.name },
                            onOpen = { openAdmin(it) }, onResume = ::resumeAdmin)
                        HorizontalDivider()
                        Text("Серверы по SSH", style = MaterialTheme.typography.titleMedium)
                    }
                    val settings = saved
                    if (settings == null) Text(stringResource(R.string.settings_unavailable))
                    else {
                        VpsDirectory(settings, model, selectedId = sshVpsId, onSelect = { sshVpsId = it },
                            onNavigate = { scope.launch { vpsScroll.scrollTo(0) } },
                            onOpen = { id -> openedProfile = id; sshVpsId = null; pageName = Page.TUNNEL.name },
                            canDelete = !applying && (!locked || tunnelOn(status.phase) && applied != null),
                            onDelete = onDeleteConnection)
                        if (sshVpsId == null) AdminPortsImport(model)
                    }
                }
                Page.ROUTES -> Column(base.padding(20.dp)) {
                    Header(pageTitle(page), onSettings = { settingsReturnPage = Page.ROUTES.name; pageName = Page.SETTINGS.name })
                    if (saved == null) Text(stringResource(R.string.settings_unavailable))
                    else if (saved!!.profiles.isEmpty()) Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        VariantPanel { VariantRow("Нет VPN-профилей", "Добавьте подключение, чтобы назначить правила.") }
                        VariantPrimaryButton("Добавить VPN", ::addConnection)
                    } else {
                        val fullMode = (applied ?: saved)?.full?.enabled == true
                        val routeStatus: @Composable () -> Unit = {
                            if (fullMode) Text("Сейчас выбран полный режим. Эти правила действуют при раздельном туннелировании.")
                            if (tunnelOn(status.phase) && applied?.let { current -> saved?.sameRoutes(current) == false } == true)
                                Text("Есть изменения. Примените их в Туннеле.", color = MaterialTheme.colorScheme.primary)
                        }
                        if (advanced) TextButton(onClick = { advanced = false }) { Text("Вернуться к простому списку") }
                        if (!advanced) SimpleRoutes(saved!!, catalog, applying, directAvailable, model, routeProfile,
                            { routeProfile = it }, routeStatus, onAdvanced = { advanced = true },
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
                    var themeChoice by rememberSaveable { mutableStateOf<ThemeChoice?>(null) }
                    VariantPanel {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Соединение", style = MaterialTheme.typography.titleMedium)
                            saved?.let { settings ->
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(settings.full.strict, model::setStrictFullMode, enabled = !locked)
                                    Text(stringResource(R.string.full_strict))
                                }
                            }
                            Text("Системный DNS VPN · 1.1.1.1")
                            Text("MSS · до ${org.miga.core.TunnelPacketLimits.TUNNEL_MAX_MSS} байт. " +
                                "Максимальный объём данных в одном TCP-сегменте.")
                        }
                    }
                    VariantPanel { VariantRow(stringResource(R.string.diagnostics), onClick = { pageName = Page.DIAGNOSTICS.name }) }
                    VariantPanel {
                        VariantRow(stringResource(R.string.theme), themeLabel(theme), onClick = { themeChoice = theme })
                    }
                    VariantPanel { VariantRow("О приложении", onClick = { pageName = Page.ABOUT.name }) }
                    themeChoice?.let { choice ->
                        AlertDialog(onDismissRequest = { themeChoice = null }, title = { Text(stringResource(R.string.theme)) },
                            text = { Column {
                                ThemeChoice.entries.forEach { item ->
                                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                        .selectable(item == choice, role = Role.RadioButton, onClick = { themeChoice = item }),
                                        verticalAlignment = Alignment.CenterVertically) {
                                        RadioButton(item == choice, onClick = null)
                                        Spacer(Modifier.width(12.dp))
                                        Text(themeLabel(item))
                                    }
                                }
                            } },
                            confirmButton = { TextButton(onClick = {
                                themeChoice = null
                                scope.launch { themePreference.save(choice) }
                            }) { Text("Сохранить") } },
                            dismissButton = { TextButton(onClick = { themeChoice = null }) { Text("Отмена") } })
                    }
                }
                Page.ABOUT -> PageColumn(base) {
                    Header(pageTitle(page), onBack = { pageName = Page.SETTINGS.name })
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
    Page.TRANSFER -> "Обмен"
    Page.TUNNEL -> stringResource(R.string.tunnel)
    Page.SERVERS -> stringResource(R.string.servers)
    Page.VPS -> "Управление VPS"
    Page.ROUTES -> "Маршруты"
    Page.SETTINGS -> stringResource(R.string.settings)
    Page.DIAGNOSTICS -> stringResource(R.string.diagnostics)
    Page.ABOUT -> "О приложении"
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

@Composable internal fun Header(title: String, onBack: (() -> Unit)? = null, onSettings: (() -> Unit)? = null) {
    val titleStyle = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold)
    Column {
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
            if (onBack != null) BackArrow(onClick = onBack)
            if (title == stringResource(R.string.routes) || title == AdminSection.ADMINS.title) {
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
    onStart: () -> Unit, onStop: () -> Unit, dark: Boolean, modifier: Modifier = Modifier) {
    val on = tunnelOn(phase)
    val off = phase == Phase.IDLE || phase == Phase.STOPPED
    val waiting = phase == Phase.PREPARING || phase == Phase.STARTING
    val stopping = phase == Phase.STOPPING
    val label = when {
        stopping -> stringResource(R.string.stopping)
        waiting -> stringResource(R.string.cancel_start)
        on -> "Выключить"
        else -> "Подключить"
    }
    val colors = MaterialTheme.colorScheme
    if (!on && !waiting && !stopping && saved?.vpnProfiles?.isEmpty() == true) {
        VariantPrimaryButton("Добавить сервер", onStart, enabled = !applying, modifier = modifier)
        return
    }
    BoxWithConstraints(modifier.padding(top = 10.dp, bottom = 5.dp), contentAlignment = Alignment.Center) {
        val diameter = minOf(236.dp, maxWidth - 16.dp).coerceAtLeast(72.dp)
        val outline = if (on || !dark) colors.primary else colors.outlineVariant
        val dashed = off && !dark
        val ring = if (dashed) Modifier.drawWithContent {
            drawContent()
            val width = 2.dp.toPx()
            drawCircle(outline, radius = (size.minDimension - width) / 2,
                style = Stroke(width = width,
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(5.dp.toPx(), 4.dp.toPx()))))
        } else Modifier
        if (on) Box(Modifier.size(diameter + 12.dp).background(colors.secondaryContainer, CircleShape))
        Surface(onClick = { if (waiting || on) onStop() else onStart() }, enabled = !stopping && !applying,
            modifier = Modifier.size(diameter).then(ring).semantics { contentDescription = label },
            shape = CircleShape, border = if (dashed) null else BorderStroke(2.dp, outline),
            color = colors.surfaceVariant, contentColor = if (on || !dark) colors.primary else colors.onSurface) {
            val visual = if (on) Modifier.background(Brush.radialGradient(
                if (dark) listOf(Color(0xFF214442), Color(0xFF152626)) else listOf(Color(0xFFF0FBF8), Color(0xFFC7E8DF))
            )) else Modifier
            Column(Modifier.fillMaxSize().clip(CircleShape).then(visual).padding(horizontal = 18.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterVertically),
                horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(painterResource(R.drawable.ic_nav_tunnel), contentDescription = null, modifier = Modifier.size(30.dp))
                BasicText(label, style = MaterialTheme.typography.titleLarge.copy(
                    color = LocalContentColor.current, textAlign = TextAlign.Center,
                    fontWeight = if (off) FontWeight.Bold else FontWeight.Normal),
                    maxLines = if (waiting) 2 else 1, autoSize = TextAutoSize.StepBased(12.sp, if (off) 18.sp else 22.sp))
            }
        }
    }
}

@Composable internal fun LocalDeleteDialog(profile: ServerProfile, disconnect: Boolean, close: () -> Unit,
                                          onDeleteConnection: (String, Boolean) -> Unit) {
    AlertDialog(onDismissRequest = close,
        title = { Text("Удалить подключение «${profile.name}»?") },
        text = { Text("С устройства удалятся это подключение и его правила маршрутизации, включая черновые. " +
            "MIGA на VPS и административный доступ сохранятся." + if (disconnect) " VPN отключится." else "") },
        confirmButton = { TextButton(onClick = {
            close()
            onDeleteConnection(profile.id, disconnect)
        }) { Text("Удалить") } },
        dismissButton = { TextButton(onClick = close) { Text("Отмена") } })
}

@Composable private fun ServersScreen(saved: SavedSettings, status: VpnStatus, locked: Boolean, hasAppliedSettings: Boolean,
    onEdit: (String) -> Unit, model: MigaViewModel, onRoutes: (String) -> Unit,
    onDeleteConnection: (String, Boolean) -> Unit, changing: Boolean) {
    val scope = rememberCoroutineScope()
    if (locked) Text(stringResource(R.string.stop_to_edit), color = MaterialTheme.colorScheme.onSurfaceVariant)
    if (saved.profiles.isEmpty()) Text(stringResource(R.string.no_servers))
    if (saved.profiles.any { it.requiresInvitation }) Text(stringResource(R.string.migration_rules_kept))
    saved.profiles.forEach { profile -> key(profile.id) {
        val policyStore = androidx.compose.ui.platform.LocalContext.current.getSharedPreferences("login_policy", 0)
        var deleteWarning by remember { mutableStateOf<Boolean?>(null) }
        var checking by remember { mutableStateOf(false) }
        var menu by remember { mutableStateOf(false) }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) {
                val server = status.servers[profile.id]
                val secondary = when {
                    profile.requiresInvitation -> stringResource(R.string.invitation_required)
                    server != null && locked && server.refusalReason != 0 ->
                        busyDescription(server.refusalReason, server.retryAfterMs)
                    server != null && locked -> if (server.noResponse) stringResource(R.string.no_server_reply) else connectionLabel(server.state)
                    else -> null
                }
                val main = " · Основной".takeIf { profile.id == saved.primaryVpnProfile?.id }.orEmpty()
                VariantPanel {
                    VariantRow(profile.name, listOfNotNull(
                        profile.address + " · UDP " + profile.firstPort + "–" + profile.lastPort + main, secondary
                    ).joinToString("\n"), onClick = { menu = true })
                }
            }
            Box {
                IconButton(onClick = { menu = true }, modifier = Modifier.semantics { contentDescription = "Меню профиля ${profile.name}" }) { Text("⋮") }
                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem(text = { Text(stringResource(if (profile.requiresInvitation) R.string.enter_invitation else R.string.edit)) },
                        enabled = !locked, onClick = { menu = false; onEdit(profile.id) })
                    DropdownMenuItem(text = { Text("Использовать вход без сверки часов") },
                        enabled = !locked && !profile.requiresInvitation, onClick = {
                            menu = false
                            scope.launch {
                                try { policyStore.edit().remove("verified-legacy/" + model.loginPolicyKey(profile.id)).apply() }
                                catch (e: kotlinx.coroutines.CancellationException) { throw e }
                                catch (e: Exception) { model.report(e) }
                            }
                        })
                    DropdownMenuItem(text = { Text("Посмотреть правила маршрутизации") },
                        onClick = { menu = false; onRoutes(profile.id) })
                    DropdownMenuItem(text = { Text("Удалить подключение с этого устройства") },
                        enabled = !checking && !changing && (!locked || tunnelOn(status.phase) && hasAppliedSettings),
                        onClick = {
                            menu = false
                            checking = true
                            scope.launch {
                                try {
                                    val admin = model.administers(profile.id)
                                    val disconnect = MigaVpnService.current?.usesProfile(profile.id) == true
                                    if (admin) deleteWarning = disconnect else onDeleteConnection(profile.id, disconnect)
                                } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                                catch (e: Exception) { model.report(e) }
                                finally { checking = false }
                            }
                        })
                }
            }
        }
        deleteWarning?.let { disconnect ->
            LocalDeleteDialog(profile, disconnect, { deleteWarning = null }, onDeleteConnection)
        }
    } }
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
        PrimaryTabRow(selectedTabIndex = tab.ordinal) {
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
                                val unavailable = (saved.selectedPackages - visible)
                                    .filter { !assignedOnly || it in saved.assignments }
                                val filtered = catalog.apps.filter { (name, label) ->
                                    (!assignedOnly || name in saved.assignments) &&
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
                                            ProfileSelector(saved, saved.assignments[name], locked, includeNone = true) {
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
                            saved.ipv4Rules.forEach { rule -> RuleRow(rule.expression, saved.profiles.firstOrNull { it.id == rule.profileId }?.name.orEmpty(),
                            locked, { onEdit(Editor.IP, rule.id) }, { model.deleteIpv4Rule(rule.id) }) }
                            Button(onClick = { onEdit(Editor.IP, null) }, enabled = !locked) { Text(stringResource(R.string.add_rule)) }
                        }
                    }
                    RouteTab.DOMAINS -> {
                        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(stringResource(R.string.domain_note), color = MaterialTheme.colorScheme.onSurfaceVariant)
                            saved.domainRules.forEach { rule -> RuleRow(rule.pattern, saved.profiles.firstOrNull { it.id == rule.profileId }?.name.orEmpty(),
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
            Text(saved.profiles.firstOrNull { it.id == selected }?.name ?: stringResource(R.string.unassigned))
        }
        DropdownMenu(expanded, onDismissRequest = { expanded = false }) {
            if (includeNone) DropdownMenuItem(text = { Text(stringResource(R.string.unassigned)) }, onClick = { expanded = false; onSelect(null) })
            saved.profiles.forEach { profile -> DropdownMenuItem(text = { Text(profile.name) }, onClick = { expanded = false; onSelect(profile.id) }) }
        }
    }
}

@Composable private fun DiagnosticsScreen(status: VpnStatus, saved: SavedSettings?) {
    Text(stringResource(R.string.local_state, phaseLabel(status.phase)), style = MaterialTheme.typography.titleMedium)
    Text(status.message)
    Text(stringResource(R.string.packet_counts, status.stats.sent, status.stats.received))
    status.servers.forEach { (id, server) ->
        val name = saved?.profiles?.firstOrNull { it.id == id }?.name ?: id
        Text("$name · ${connectionLabel(server.state)}", style = MaterialTheme.typography.titleMedium)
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
    Text(stringResource(R.string.drop_counts, status.stats.malformed, status.stats.fragments,
        status.stats.unknownEndpoint, status.stats.unknownFlow, status.stats.oversized, status.stats.queueDrops,
        status.unknownOwnerDrops))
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
