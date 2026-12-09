package org.miga.android

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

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
    private val mutableSettings = MutableStateFlow<SavedSettings?>(null)
    val settings = mutableSettings.asStateFlow()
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

    init { viewModelScope.launch {
        try {
            editLock.withLock {
                val stored = savedStore.read()
                editor.load(stored)
                mutableTheme.value = stored.theme
                publish(routingDefaults(stored.decode()))
            }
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

    internal suspend fun vpnIdentities(profiles: List<ServerProfile>): Map<String, VpnIdentity> =
        profiles.filterNot { it.requiresInvitation }.associate { it.id to checkNotNull(repository.invitationIdentity(it.id)) }

    private val pendingDevices = application.getSharedPreferences("pending_device_issuance", 0)
    private val pendingSecrets = KeystoreSecretStore(application)
    private fun key(identity: VpnIdentity) = identity.host + "/" + identity.publicKey
    internal fun pendingDevice(identity: VpnIdentity) = pendingDevices.getString(key(identity), null)

    internal suspend fun portTargets(update: PortUpdate) = repository.portTargets(update)

    internal suspend fun applyPorts(profileId: String, update: PortUpdate) {
        editLock.withLock { publish(repository.applyPorts(profileId, update)) }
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
            connection.issue(request.replace("-", "")).also { pendingSecrets.put(request, InvitationSecret(it.invitation)) }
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

    internal fun deleteConnection(id: String) = change { repository.deleteConnection(id) { true } }
    fun setFullMode(enabled: Boolean) = change { repository.setFullMode(enabled) }
    fun setFullProfile(id: String) = change { repository.setFullProfile(id) }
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

    internal suspend fun exportInvitation(id: String) = repository.exportInvitation(id)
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

    private fun routingDefaults(settings: SavedSettings): SavedSettings {
        val pending = settings.profiles.firstOrNull { it.id == settings.full.profileId && it.enabled && it.requiresInvitation }
        val primary = pending?.id ?: settings.primaryVpnProfile?.id
        val enabled = primary != null && (settings.full.enabled || !settings.hasRoutingRules(directAvailable))
        if (settings.full.enabled == enabled && settings.full.profileId == primary) return settings
        return settings.copy(full = settings.full.copy(enabled = enabled, profileId = primary))
    }

    private suspend fun normalize(settings: SavedSettings): SavedSettings {
        val updated = routingDefaults(settings)
        if (updated != settings) editor.write(SettingsCodec.encode(updated), updated.full)
        return updated
    }

    private fun publish(settings: SavedSettings) {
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
                    mutableSettings.value?.let(::publish)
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
                mutableSplitPrompt.value = false
                publish(routingDefaults(editor.original))
            }
        }
    }

    internal suspend fun applyEdits(updateVpn: suspend (SavedSettings) -> (suspend () -> Unit)?) {
        editLock.withLock {
            if (!mutableDirty.value) return
            val changes = editor.changes()
            val rollback = updateVpn(changes.after)
            try {
                val importedTheme = editor.theme.takeIf { it != editor.originalTheme }
                persistent.applyPackage(changes, allowDuringSession = true, theme = importedTheme)
            } catch (e: Exception) {
                rollback?.invoke()
                throw e
            }
            editor.load(StoredSettings(SettingsCodec.encode(changes.after), changes.after.full, editor.theme))
            publish(changes.after)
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
