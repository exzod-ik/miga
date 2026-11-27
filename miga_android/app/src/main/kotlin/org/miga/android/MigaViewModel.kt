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
            Phase.NO_RESPONSE, Phase.REPLIED, Phase.NETWORK_LOST, Phase.WAITING, Phase.RETRYING, Phase.STOPPING)
    }
    private val mutableSettings = MutableStateFlow<SavedSettings?>(null)
    val settings = mutableSettings.asStateFlow()
    private val mutableMessage = MutableStateFlow("Loading settings")
    val message = mutableMessage.asStateFlow()
    val status = VpnState.status
    internal val startCoordinator = StartCoordinator()
    internal var queuedRequestId: Long? = null
    internal var preparedSettings: SessionSettings? = null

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
                invitation.lastPort.toString(), InvitationSecret(invitation.invitation))
        }
    }

    fun renameProfile(id: String, name: String, address: String, onSuccess: () -> Unit, onFailure: (String) -> Unit) =
        change(onSuccess, onFailure) { repository.renameProfile(id, name, address) }

    fun deleteProfile(id: String) = change { repository.deleteProfile(id) }
    fun setFullMode(enabled: Boolean) = change { repository.setFullMode(enabled) }
    fun setFullProfile(id: String) = change { repository.setFullProfile(id) }
    fun setStrictFullMode(strict: Boolean) = change { repository.setStrictFullMode(strict) }
    fun selectProfile(id: String) = change { repository.selectProfile(id) }
    fun togglePackage(name: String) = change { repository.togglePackage(name) }
    fun assignPackage(name: String, profileId: String?) = change { repository.assignPackage(name, profileId) }
    fun selectDnsProfile(id: String) = change { repository.selectDnsProfile(id) }
    fun saveDomainRule(id: String?, profileId: String, pattern: String, onSuccess: () -> Unit = {},
                       onFailure: (String) -> Unit = {}) =
        change(onSuccess, onFailure) { repository.saveDomainRule(id, profileId, pattern) }
    fun deleteDomainRule(id: String) = change { repository.deleteDomainRule(id) }
    fun saveIpv4Rule(id: String?, profileId: String, expression: String, onSuccess: () -> Unit,
                     onFailure: (String) -> Unit = {}) = change(onSuccess, onFailure) {
        repository.saveIpv4Rule(id, profileId, expression)
    }
    fun deleteIpv4Rule(id: String) = change { repository.deleteIpv4Rule(id) }

    internal var pendingPackageExport: ByteArray? = null
    internal suspend fun exportPackage(ids: Set<String>, access: Set<String>) = repository.exportPackage(ids, access)
    internal suspend fun previewPackage(pack: UserPackage, replace: Boolean, routing: Boolean) =
        repository.previewPackage(pack, replace, routing)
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

    suspend fun snapshot(availablePackages: Set<String>): SessionSettings =
        repository.snapshot(availablePackages, DirectSupport.available(getApplication()))
    fun report(ex: Exception) { mutableMessage.value = safeMessage(ex) }
}
