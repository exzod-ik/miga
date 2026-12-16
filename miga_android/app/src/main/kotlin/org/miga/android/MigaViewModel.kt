package org.miga.android

import android.app.Application
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.compose.runtime.mutableStateMapOf
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

class MigaViewModel(application: Application) : AndroidViewModel(application) {
    private val savedStore = DataStoreSettings(application)
    private val secretStore = KeystoreSecretStore(application)
    private val persistent = SettingsRepository(savedStore, secretStore) {
        VpnState.status.value.phase in setOf(Phase.PREPARING, Phase.STARTING, Phase.RUNNING, Phase.PARTIAL,
            Phase.NO_RESPONSE, Phase.REPLIED, Phase.LEGACY_REPLY, Phase.NETWORK_LOST, Phase.WAITING, Phase.RETRYING, Phase.BUSY, Phase.STOPPING)
    }
    private val editor = SettingsEditor(secretStore)
    private val repository = SettingsRepository(editor, editor) { false }
    private val editLock = Mutex()
    private val catalogImports = CatalogImports()

    private fun deliverImports() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { catalogImports.deliver(getApplication()) }
        }
    }
    private val mutableSettings = MutableStateFlow<SavedSettings?>(null)
    val settings = mutableSettings.asStateFlow()
    private val mutableVpnDirectoryProfiles = MutableStateFlow(VpnDirectoryProfiles())
    internal val vpnDirectoryProfiles = mutableVpnDirectoryProfiles.asStateFlow()
    private val mutableDirty = MutableStateFlow(false)
    internal val dirty = mutableDirty.asStateFlow()
    private val mutableTheme = MutableStateFlow(ThemeChoice.SYSTEM)
    internal val theme = mutableTheme.asStateFlow()
    private val mutableSplitPrompt = MutableStateFlow(false)
    internal val splitPrompt = mutableSplitPrompt.asStateFlow()
    private val directAvailable get() = DirectSupport.available(getApplication())
    private val mutableMessage = MutableStateFlow("Loading settings")
    val message = mutableMessage.asStateFlow()
    val status = VpnState.status
    internal val startCoordinator = StartCoordinator()
    internal var queuedRequestId: Long? = null
    internal var preparedSettings: SessionSettings? = null
    internal val vpsConnections = SshSessionService.connections
    internal val directAdministration = mutableStateMapOf<String, AdministrationRoute.Direct>()
    internal val authenticatingVps = mutableStateMapOf<String, Any>()
    internal val vpsOutcomes = mutableStateMapOf<String, String>()
    private val adminJournal = application.getSharedPreferences("server_admin_operations", 0)
    private val lifecycleStorage = application.getSharedPreferences("vps_lifecycle_operations", 0)
    internal val lifecycleJournal = VpsLifecycleJournal(lifecycleStorage.all.values.filterIsInstance<String>()
        .map(VpsLifecycleAttempt::decode)) { endpointId, attempt ->
        val edit = lifecycleStorage.edit()
        if (attempt == null) edit.remove(endpointId) else edit.putString(endpointId, attempt.encode())
        check(edit.commit()) { "Не удалось сохранить состояние действия со службой" }
    }
    private val adminOperations = mutableMapOf<String, AdminOperationIds>()
    private val administrationScreens = mutableMapOf<String, AdministrationScreenState>()

    internal fun adminOperations(cardId: String) = adminOperations.getOrPut(cardId) {
        AdminOperationIds(cardId, read = { key ->
            withContext(Dispatchers.IO) { adminJournal.getString(key, null) }
        }, write = { key, value ->
            withContext(NonCancellable + Dispatchers.IO) {
                val edit = adminJournal.edit()
                if (value == null) edit.remove(key) else edit.putString(key, value)
                check(edit.commit()) { "Не удалось сохранить состояние команды управления" }
            }
        })
    }
    internal fun administrationBusy() = administrationScreens.values.any { it.busy.value }

    internal fun administrationScreen(cardId: String) = administrationScreens.getOrPut(cardId, ::AdministrationScreenState)
    internal fun closeAdministration(cardId: String) { administrationScreens.remove(cardId) }

    override fun onCleared() {
        directAdministration.values.toList().forEach { it.transport.close() }
        super.onCleared()
    }

    internal suspend fun connectHiddenAdministration(id: String, identity: VpnIdentity) {
        val target = checkNotNull(persistent.administrationTarget(id)) { "VPN-профиль изменился" }
        check(target.identity == identity) { "VPN-профиль изменился" }
        val profile = persistent.hiddenAdministrationSession(id)
        check(profile.transport != "2.0") { "Для управления сервером через MIGA нужна версия протокола не ниже 2.1." }
        val context = getApplication<Application>()
        val manager = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
        fun physical(network: android.net.Network) = manager.getNetworkCapabilities(network)?.let {
            it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } == true
        val network = manager.activeNetwork?.takeIf(::physical)
            ?: manager.availableNetworks().firstOrNull(::physical)
            ?: error("Нет доступной сети для подключения к серверу")
        var opening: ProtocolTransport? = null
        try {
            withContext(Dispatchers.IO) { opening = protocols.open(context, network, profile, PhysicalPathProbe(context, profile).measure(network)) }
        } catch (error: Throwable) {
            opening?.close()
            throw error
        }
        val transport = checkNotNull(opening)
        val route = AdministrationRoute.Direct(target, transport)
        val reader = viewModelScope.launch(Dispatchers.IO) {
            try {
                while (isActive) {
                    val datagram = transport.receive() ?: break
                    if (datagram.sourceIp == profile.serverIp && datagram.sourcePort == transport.port)
                        transport.decode(datagram.bytes, datagram.sourcePort)
                }
            } catch (error: CancellationException) { throw error }
            catch (_: java.io.IOException) { }
            finally {
                transport.close()
                withContext(NonCancellable + Dispatchers.Main.immediate) {
                    if (directAdministration[identity.cardId] === route) directAdministration.remove(identity.cardId)
                }
            }
        }
        try {
            currentCoroutineContext().ensureActive()
            check(withTimeoutOrNull(12_000) {
                while (!transport.sessionReady()) {
                    check(reader.isActive) { "Соединение с сервером закрыто" }
                    delay(100)
                }
                true
            } == true) { "Сервер не ответил на подключение MIGA" }
            val reply = route.request(java.util.UUID.randomUUID(), JSONObject().put("operation", "capabilities")) { reader.isActive }
            check(reply.optInt("management") == 1) { "Сервер не подтвердил права администратора по этому приглашению" }
            check(persistent.administrationTarget(id) == target && profile.transport == editor.original.protocolLimit.transport &&
                mutableSettings.value?.profiles?.any {
                it.id == id && it.hiddenFromRoutes
            } == true && reader.isActive) { "Скрытый профиль изменился" }
            directAdministration.put(identity.cardId, route)?.transport?.close()
        } catch (error: Throwable) {
            reader.cancel()
            transport.close()
            throw error
        }
    }

    internal fun disconnectHiddenAdministration(cardId: String) {
        directAdministration.remove(cardId)?.transport?.close()
    }

    init { viewModelScope.launch {
        try {
            editLock.withLock {
                val stored = savedStore.read()
                editor.load(stored)
                mutableTheme.value = stored.theme
                publish(routingDefaults(stored.decode()))
            }
            deliverImports()
            mutableMessage.value = ""
        }
        catch (ex: CancellationException) { throw ex }
        catch (ex: Exception) { mutableMessage.value = safeMessage(ex) }
    } }

    private fun safeMessage(ex: Exception): String = when (ex) {
        is org.json.JSONException -> "Server configuration is invalid"
        is SettingsCorrupt, is SecretUnavailable, is IllegalArgumentException, is IllegalStateException ->
            ex.message ?: "Operation failed"
        else -> "Settings could not be saved or loaded (${ex.javaClass.simpleName})"
    }

    fun importInvitation(id: String?, name: String, value: String, onSuccess: () -> Unit, onFailure: (String) -> Unit) {
        change(onSuccess, onFailure) {
            val invitation = parseServerQr(value.trim())
            repository.saveProfile(id, name, invitation.address, invitation.firstPort.toString(),
                invitation.lastPort.toString(), InvitationSecret(invitation.invitation), firstInvitation = true)
        }
    }

    fun renameProfile(id: String, name: String, address: String, onSuccess: () -> Unit, onFailure: (String) -> Unit) =
        change(onSuccess, onFailure) { repository.renameProfile(id, name, address) }

    private val pendingDevices = application.getSharedPreferences("pending_device_issuance", 0)
    private val pendingSecrets = KeystoreSecretStore(application)
    private fun key(identity: VpnIdentity) = identity.host + "/" + identity.publicKey
    internal fun pendingDevice(identity: VpnIdentity) = pendingDevices.getString(key(identity), null)

    internal suspend fun portTargets(update: PortUpdate) = repository.portTargets(update)

    internal suspend fun applyPorts(profileId: String, update: PortUpdate) {
        editLock.withLock { publish(repository.applyPorts(profileId, update)) }
    }

    internal suspend fun applyOnlinePorts(profileId: String, text: String) {
        val update = withContext(Dispatchers.IO) { PortUpdate.parse(text) }
        editLock.withLock {
            withContext(NonCancellable + Dispatchers.Main.immediate) {
                val (saved, profile) = persistent.applyOnlinePorts(profileId, update)
                MigaVpnService.current?.updateControlPorts(profileId, profile, saved)
                publish(editor.updateControlPorts(profileId, saved))
            }
        }
    }

    internal suspend fun deviceInvitation(identity: VpnIdentity, connection: VpsAccess.Connection?): ServerQr {
        val previous = pendingDevice(identity)
        val request = previous ?: java.util.UUID.randomUUID().toString().also {
            check(connection?.connected == true && connection.ready)
            check(pendingDevices.edit().putString(key(identity), it).commit()) { "Не удалось сохранить запрос выдачи" }
        }
        val cached = try { pendingSecrets.get(request) } catch (_: SecretUnavailable) { null }
        val qr = if (cached == null) {
            check(connection?.connected == true && connection.identity == identity && connection.ready) { "Для продолжения подключитесь к этому VPS" }
            connection.issue(getApplication(), request.replace("-", "")).also { pendingSecrets.put(request, InvitationSecret(it.invitation)) }
        } else parseServerQr(cached.invitation)
        check(VpnIdentity(qr.address, qr.publicKey) == identity) { "Приглашение относится к другому VPS" }
        return qr
    }

    internal suspend fun importDevice(name: String, qr: ServerQr) {
        val identity = VpnIdentity(qr.address, qr.publicKey)
        val request = checkNotNull(pendingDevice(identity))
        editLock.withLock {
            publish(repository.saveProfile(null, name, qr.address, qr.firstPort.toString(),
                qr.lastPort.toString(), InvitationSecret(qr.invitation), firstInvitation = true, deviceRequest = request))
        }
    }

    internal suspend fun saveInstalledAdmin(name: String, identity: VpnIdentity, connection: VpsAccess.Connection,
                                            installRequest: java.util.UUID) {
        val request = installRequest.toString()
        check(connection.connected && connection.ready && connection.identity == identity)
        val qr = connection.issue(getApplication(), request.replace("-", ""), admin = true)
        check(isAdminClient(qr.clientId) { command ->
            connection.admin(identity, java.util.UUID.randomUUID(), command) {
                connection.connected && connection.identity == identity
            }
        }) { "Сервер не подтвердил роль выданного приглашения" }
        saveHiddenAdminProfile(name, qr, request)
    }

    internal suspend fun importAdministrativeInvitation(name: String, invitation: String) =
        saveHiddenAdminProfile(name, parseServerQr(invitation), java.util.UUID.randomUUID().toString(), checkDraft = true)

    private suspend fun saveHiddenAdminProfile(name: String, qr: ServerQr, request: String, checkDraft: Boolean = false) {
        editLock.withLock {
            if (checkDraft) {
                val committedRefs = persistent.load().profiles.associate { it.id to it.secretRef }
                val identity = VpnIdentity(qr.address, qr.publicKey)
                val pending = editor.read().decode().profiles.filter {
                    !it.requiresInvitation && it.address == qr.address && committedRefs[it.id] != it.secretRef
                }
                require(pending.none {
                    repository.administrationTarget(it.id)?.let { target ->
                        target.identity == identity && target.clientId == qr.clientId
                    } == true
                }) { "Это приглашение уже добавлено в несохранённые изменения." }
            }
            val committed = persistent.saveProfile(null, name, qr.address, qr.firstPort.toString(),
                qr.lastPort.toString(), InvitationSecret(qr.invitation), deviceRequest = request, hiddenAdmin = true)
            publish(editor.addCommittedProfile(committed, request))
        }
    }

    internal suspend fun restoreRouteProfile(id: String, identity: VpnIdentity) {
        editLock.withLock {
            check(repository.administrationTarget(id)?.identity == identity) { "VPN-профиль изменился" }
            publish(normalize(repository.setRouteVisibility(id, hidden = false)))
        }
    }

    internal suspend fun removeAdministrationInvitations(profiles: List<ServerProfile>): Set<String> = editLock.withLock {
        val draft = editor.read().decode()
        val candidates = draft.profiles.filter {
            it in profiles && draft.administrationOnly(it) && MigaVpnService.current?.usesProfile(it.id) != true
        }.associate { it.id to it.secretRef }
        if (candidates.isEmpty()) return@withLock emptySet()
        val committed = persistent.deleteAdministrationInvitations(candidates) { MigaVpnService.current?.usesProfile(it) != true }
        val retained = committed.profiles.mapTo(HashSet()) { it.id }
        val deleted = candidates.keys - retained
        publish(editor.removeCommittedProfiles(committed, deleted))
        deleted
    }

    internal suspend fun finishDevice(identity: VpnIdentity) {
        val request = pendingDevice(identity) ?: return
        if (committedSettings().profiles.none { it.id == request && !it.requiresInvitation }) return
        pendingSecrets.delete(request)
        check(pendingDevices.edit().remove(key(identity)).commit()) { "Не удалось завершить выдачу" }
    }

    internal suspend fun administers(id: String): Boolean {
        val known = VpsAccess.confirmed(getApplication())
        if (known.isEmpty()) return false
        return repository.invitationIdentity(id) in known
    }

    internal fun deleteConnection(id: String) = change {
        if (administers(id)) repository.setRouteVisibility(id, hidden = true)
        else repository.deleteConnection(id) { true }
    }
    fun setFullMode(enabled: Boolean) = change { repository.setFullMode(enabled) }
    fun setFullProfile(id: String) = change { repository.setFullProfile(id) }
    fun setProtocolLimit(limit: ProtocolLimit) = change { repository.setProtocolLimit(limit) }
    fun setStrictFullMode(strict: Boolean) = change { repository.setStrictFullMode(strict) }
    fun selectProfile(id: String) = change { repository.selectProfile(id) }
    fun togglePackage(name: String) = change { repository.togglePackage(name) }
    fun assignPackage(name: String, profileId: String?, approved: Map<String, String> = emptyMap()) =
        change { repository.assignPackage(name, profileId, approved) }
    fun selectDnsProfile(id: String) = change { repository.selectDnsProfile(id) }
    fun saveDomainRule(id: String?, profileId: String, pattern: String, onSuccess: () -> Unit = {},
                       onFailure: (String) -> Unit = {}, approved: Map<String, String> = emptyMap()) =
        change(onSuccess, onFailure) { repository.saveDomainRule(id, profileId, pattern, approved) }
    fun deleteDomainRule(id: String) = change { repository.deleteDomainRule(id) }
    fun saveIpv4Rule(id: String?, profileId: String, expression: String, onSuccess: () -> Unit,
                     onFailure: (String) -> Unit = {}, approved: Map<String, String> = emptyMap()) = change(onSuccess, onFailure) {
        repository.saveIpv4Rule(id, profileId, expression, approved)
    }
    fun deleteIpv4Rule(id: String) = change { repository.deleteIpv4Rule(id) }

    internal fun configureRouting(mode: FullPreferences) =
        change(offerSplit = false) { repository.configureRouting(mode.profileId, mode.enabled) }

    internal fun setServerEnabled(id: String, enabled: Boolean) = change { repository.setServerEnabled(id, enabled) }

    internal fun editRules(profile: String, type: RouteTab, values: Set<String>, add: Boolean,
                           success: () -> Unit, failure: (String) -> Unit, approved: Map<String, String> = emptyMap()) =
        change(success, failure) { repository.editRules(profile, type, values, add, approved) }

    internal suspend fun exportInvitation(id: String, expectedHiddenSecretRef: String? = null) =
        repository.exportInvitation(id, expectedHiddenSecretRef)
    internal var pendingPackageExport: ByteArray? = null
    internal suspend fun suggestPackageTargets(pack: UserPackage) = repository.suggestPackageTargets(pack)
    internal suspend fun previewPackage(pack: UserPackage, replace: Boolean, routing: Boolean,
        targets: Map<String, ImportTarget>? = null): PackagePreview {
        val preview = repository.previewPackage(pack, replace, routing, targets)
        val normalized = routingDefaults(preview.after)
        val details = if (normalized.full.enabled && !preview.after.full.enabled)
            preview.changes + "Использовать полный режим: нет активных правил" else preview.changes
        return PackagePreview(preview.before, normalized, details, preview.secrets, preview.replacedRefs)
    }
    internal fun applyPackage(preview: PackagePreview, success: () -> Unit, failure: (String) -> Unit,
                              hasImportedMode: Boolean = false, importedTheme: ThemeChoice? = null) =
        change(success, failure, offerSplit = !hasImportedMode) {
            val updated = repository.applyPackage(preview)
            importedTheme?.let(editor::selectTheme)
            updated
        }

    private fun change(onSuccess: () -> Unit = {}, onFailure: (String) -> Unit = {}, offerSplit: Boolean = true,
                       action: suspend () -> SavedSettings) {
        if (mutableSettings.value == null) return
        viewModelScope.launch {
            try {
                editLock.withLock {
                    val previous = checkNotNull(mutableSettings.value)
                    val updated = normalize(action())
                    currentCoroutineContext().ensureActive()
                    publish(updated)
                    if (!updated.hasRoutingRules(directAvailable)) mutableSplitPrompt.value = false
                    else if (offerSplit && !previous.hasRoutingRules(directAvailable) && updated.full.enabled)
                        mutableSplitPrompt.value = true
                }
                mutableMessage.value = ""
                onSuccess()
            } catch (ex: CancellationException) { throw ex }
            catch (ex: Exception) { val reason = safeMessage(ex); mutableMessage.value = reason; onFailure(reason) }
        }
    }

    internal fun changeLists(list: RuleList? = null, importKey: String? = null, onSuccess: () -> Unit = {},
                             update: (RuleLibrary) -> RuleLibrary) = change(onSuccess = onSuccess) {
        val updated = repository.changeLists(update)
        if (list != null && importKey != null) catalogImports.stage(list, importKey)
        updated
    }

    internal fun importLists(items: List<CatalogItem>, server: String?, active: Boolean) = change {
        val updated = repository.changeLists { library ->
            items.fold(library) { lib, item ->
                val list = requireNotNull(item.list)
                lib.store(list.copy(name = lib.uniqueName(list.name))).bind(list.id, server, active)
            }
        }
        items.forEach { item -> item.importKey?.let { catalogImports.stage(requireNotNull(item.list), it) } }
        updated
    }

    private fun routingDefaults(settings: SavedSettings): SavedSettings {
        val pending = settings.profiles.firstOrNull { it.id == settings.full.profileId && it.enabled && it.requiresInvitation }
        val primary = pending?.id ?: settings.primaryVpnProfile?.id
        val enabled = primary != null && (settings.full.enabled || !settings.hasRoutingRules(directAvailable))
        if (settings.full.enabled == enabled && settings.full.profileId == primary) return settings
        return settings.copy(full = settings.full.copy(enabled = enabled, profileId = primary))
    }

    private suspend fun normalize(settings: SavedSettings): SavedSettings {
        val updated = routingDefaults(settings.unified())
        if (updated != settings) editor.write(SettingsCodec.encode(updated), updated.full)
        return updated
    }

    private suspend fun publish(settings: SavedSettings) {
        directAdministration.filterValues { route ->
            val before = mutableSettings.value?.profiles?.find { it.id == route.target.profileId }
            settings.profiles.none { it.id == route.target.profileId && it.hiddenFromRoutes && it == before }
        }.keys.forEach(::disconnectHiddenAdministration)
        mutableVpnDirectoryProfiles.value = mutableVpnDirectoryProfiles.value.refresh(settings.profiles) { id ->
            try { repository.invitationIdentity(id) }
            catch (_: SecretUnavailable) { null }
            catch (_: IllegalArgumentException) { null }
        }
        mutableSettings.value = settings
        mutableTheme.value = editor.theme
        mutableDirty.value = settings != routingDefaults(editor.original) || editor.theme != editor.originalTheme
    }

    internal fun answerSplit(enable: Boolean) {
        mutableSplitPrompt.value = false
        if (enable) settings.value?.let { configureRouting(it.full.copy(enabled = false)) }
    }

    internal fun selectTheme(choice: ThemeChoice) {
        viewModelScope.launch {
            try {
                editLock.withLock {
                    editor.saveTheme(choice, savedStore::writeTheme)
                    mutableTheme.value = choice
                    mutableSettings.value?.let { publish(it) }
                }
                if (mutableSettings.value != null) mutableMessage.value = ""
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { mutableMessage.value = "Не удалось сохранить тему приложения." }
        }
    }

    internal fun discardChanges() {
        viewModelScope.launch {
            editLock.withLock {
                editor.discard()
                catalogImports.discard()
                mutableSplitPrompt.value = false
                publish(routingDefaults(editor.original))
            }
        }
    }

    internal suspend fun applyEdits(updateVpn: suspend (SavedSettings) -> (suspend () -> Unit)?) {
        editLock.withLock {
            if (!mutableDirty.value) return
            val changes = editor.changes()
            require(changes.after.full.enabled || RoutePlan(changes.after).conflicts.isEmpty()) { "Разрешите конфликты в списках правил" }
            val rollback = updateVpn(changes.after)
            try {
                val importedTheme = editor.theme.takeIf { it != editor.originalTheme }
                persistent.applyPackage(changes, allowDuringSession = true, theme = importedTheme)
            } catch (e: Exception) {
                rollback?.invoke()
                throw e
            }
            if (changes.before.protocolLimit.transport != changes.after.protocolLimit.transport)
                directAdministration.keys.toList().forEach(::disconnectHiddenAdministration)
            editor.load(StoredSettings(SettingsCodec.encode(changes.after), changes.after.full, editor.theme))
            publish(changes.after)
            val imports = catalogImports.committed(changes.after.library.lists)
            if (imports.isNotEmpty()) {
                withContext(NonCancellable) { runCatching { catalogImports.enqueue(getApplication(), imports) } }
                deliverImports()
            }
            val requests = pendingDevices.all.values.filterIsInstance<String>().toSet()
            for (profile in changes.after.vpnProfiles.filter { it.id in requests }) {
                val invitation = changes.secrets[profile.secretRef]?.invitation ?: continue
                runCatching {
                    val qr = parseServerQr(invitation)
                    finishDevice(VpnIdentity(qr.address, qr.publicKey))
                }.onFailure { error -> if (error is Exception) report(error) }
            }
        }
    }

    internal fun committedSettings(): SavedSettings = routingDefaults(editor.original)

    suspend fun snapshot(availablePackages: Set<String>, source: SavedSettings? = null,
                         committed: Boolean = false): SessionSettings =
        (if (committed) persistent else repository).snapshot(availablePackages, directAvailable, source)
    fun report(ex: Exception) { mutableMessage.value = safeMessage(ex) }
}
