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
import kotlinx.coroutines.CompletableDeferred

class MigaViewModel(application: Application) : AndroidViewModel(application) {
    private val repository = SettingsRepository(DataStoreSettings(application), KeystoreSecretStore(application)) {
        VpnState.status.value.phase in setOf(Phase.PREPARING, Phase.STARTING, Phase.RUNNING, Phase.PARTIAL,
            Phase.NO_RESPONSE, Phase.REPLIED, Phase.LEGACY_REPLY, Phase.NETWORK_LOST, Phase.WAITING, Phase.RETRYING, Phase.BUSY, Phase.STOPPING)
    }
    private val mutableSettings = MutableStateFlow<SavedSettings?>(null)
    val settings = mutableSettings.asStateFlow()
    private val mutableMessage = MutableStateFlow("Loading settings")
    val message = mutableMessage.asStateFlow()
    val status = VpnState.status
    internal val startCoordinator = StartCoordinator()
    internal var queuedRequestId: Long? = null
    internal var preparedSettings: SessionSettings? = null
    internal var incomingAdminInvitation: AdminInvitation? = null

    init { viewModelScope.launch {
        try { mutableSettings.value = repository.load(); mutableMessage.value = "" }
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
        mutableSettings.value = repository.applyPorts(profileId, update)
    }

    internal suspend fun loginPolicyKey(id: String) = repository.loginPolicyKey(id)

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
        mutableSettings.value = repository.saveProfile(null, name, qr.address, qr.firstPort.toString(),
            qr.lastPort.toString(), InvitationSecret(qr.invitation), firstInvitation = true, deviceRequest = request)
        finishDevice(identity)
    }

    internal suspend fun finishDevice(identity: VpnIdentity) {
        val request = pendingDevice(identity) ?: return
        pendingSecrets.delete(request)
        check(pendingDevices.edit().remove(key(identity)).commit()) { "Не удалось завершить выдачу" }
    }

    internal suspend fun administers(id: String): Boolean {
        val known = VpsAccess.confirmed(getApplication())
        if (known.isEmpty()) return false
        return repository.invitationIdentity(id) in known
    }

    internal suspend fun deleteConnection(id: String) {
        // A crash can leave a committed device profile with an outstanding receipt.
        // Ordinary local deletion must still work when the invitation secret is unavailable.
        pendingDevices.all.entries.firstOrNull { it.value == id }?.let { entry ->
            pendingSecrets.delete(id)
            check(pendingDevices.edit().remove(entry.key).commit()) { "Не удалось завершить выдачу" }
        }
        val updated = repository.deleteConnection(id) {
            val service = MigaVpnService.current
            VpnState.applied.value != null && service != null && !service.usesProfile(id)
        }
        val raw = getApplication<Application>().getSharedPreferences("route_input", 0).edit()
        RouteTab.entries.forEach { raw.remove("$id/${it.name}") }
        raw.apply()
        MigaVpnService.current?.forgetUnusedProfile(id)
        mutableSettings.value = updated
    }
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

    internal suspend fun configureRouting(profile: String?, full: Boolean) {
        mutableSettings.value = repository.configureRouting(profile, full)
    }

    internal suspend fun confirmMode(mode: FullPreferences) {
        mutableSettings.value = try { repository.confirmMode(mode) }
        catch (e: Exception) {
            // A storage failure may arrive after the write was committed.
            repository.load().takeIf { it.full == mode } ?: throw e
        }
    }

    internal fun editRules(profile: String, type: RouteTab, values: Set<String>, add: Boolean,
                           success: () -> Unit, failure: (String) -> Unit, approved: Map<String, String> = emptyMap()) =
        change(success, failure) { repository.editRules(profile, type, values, add, approved) }

    internal suspend fun exportInvitation(id: String) = repository.exportInvitation(id)
    internal var pendingPackageExport: ByteArray? = null
    internal suspend fun exportPackage(ids: Set<String>, access: Set<String>) = repository.exportPackage(ids, access)
    internal suspend fun suggestPackageTargets(pack: UserPackage) = repository.suggestPackageTargets(pack)
    internal suspend fun previewPackage(pack: UserPackage, replace: Boolean, routing: Boolean,
        targets: Map<String, ImportTarget>? = null) = repository.previewPackage(pack, replace, routing, targets)
    internal fun applyPackage(preview: PackagePreview, success: () -> Unit, failure: (String) -> Unit) =
        change(success, failure) { repository.applyPackage(preview) }

    private fun change(onSuccess: () -> Unit = {}, onFailure: (String) -> Unit = {},
                       action: suspend () -> SavedSettings) {
        if (mutableSettings.value == null) return
        viewModelScope.launch {
            try {
                val updated = action()
                currentCoroutineContext().ensureActive()
                mutableSettings.value = updated
                mutableMessage.value = "Saved"
                onSuccess()
            } catch (ex: CancellationException) { throw ex }
            catch (ex: Exception) { val reason = safeMessage(ex); mutableMessage.value = reason; onFailure(reason) }
        }
    }

    suspend fun snapshot(availablePackages: Set<String>, source: SavedSettings? = null): SessionSettings =
        repository.snapshot(availablePackages, DirectSupport.available(getApplication()), source)
    fun report(ex: Exception) { mutableMessage.value = safeMessage(ex) }
}
