package org.miga.android

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal data class AppCatalogState(
    val apps: List<Pair<String, String>> = emptyList(),
    val loading: Boolean,
    val error: Boolean = false,
)

class MainActivity : ComponentActivity() {
    private val model by viewModels<MigaViewModel>()
    private val appsState = mutableStateOf(AppCatalogState(loading = true))
    private val scannedServer = mutableStateOf<String?>(null)
    private val qrScanner = registerForActivityResult(ScanContract()) { result ->
        scannedServer.value = result.contents
    }
    private var catalogJob: Job? = null
    private val applyError = mutableStateOf("")
    private val applying = mutableStateOf(false)
    private var startJob: Job? = null
    private val permission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val id = model.startCoordinator.vpnResult() ?: return@registerForActivityResult
        if (result.resultCode == RESULT_OK) startServiceIfSafe(id)
        else if (model.startCoordinator.finish(id)) {
            model.preparedSettings = null
            VpnState.update(Phase.IDLE, "VPN permission was declined")
        }
    }

    private var externalFile = mutableStateOf<android.net.Uri?>(null)

    private fun receiveFile(intent: Intent?) {
        val uri = when (intent?.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> androidx.core.content.IntentCompat.getParcelableExtra(intent,
                Intent.EXTRA_STREAM, android.net.Uri::class.java)
            else -> null
        }
        externalFile.value = uri?.takeIf { it.scheme == "content" }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        receiveFile(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        receiveFile(intent)
        setContent {
            MigaApp(model, appsState.value, DirectSupport.available(this),
                onStart = { prepareStart() }, onStop = ::stopRequested,
                onDeleteConnection = ::deleteConnection, onReconfigure = ::reconfigure, applying = applying.value, applyError = applyError.value,
                onRoutesVisible = ::routesVisible,
                onScanServer = {
                    qrScanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                        .setPrompt(getString(R.string.scan_server_prompt)).setBeepEnabled(false)
                        .setOrientationLocked(false))
                }, scannedServer = scannedServer.value,
                onScanConsumed = { scannedServer.value = null }, externalFile = externalFile.value,
                onFileConsumed = { externalFile.value = null; setIntent(Intent(Intent.ACTION_MAIN)) })
        }
    }

    private fun routesVisible(visible: Boolean) {
        catalogJob?.cancel()
        if (!visible) {
            appsState.value = AppCatalogState(loading = true)
            return
        }
        appsState.value = AppCatalogState(loading = true)
        catalogJob = lifecycleScope.launch {
            try {
                appsState.value = AppCatalogState(apps = withContext(Dispatchers.IO) { catalog() }, loading = false)
            } catch (ex: CancellationException) { throw ex }
            catch (_: Exception) { appsState.value = AppCatalogState(loading = false, error = true) }
        }
    }

    override fun onDestroy() {
        catalogJob?.cancel()
        val pending = if (!isChangingConfigurations || startJob?.isActive == true)
            model.startCoordinator.cancel() else null
        if (pending != null) {
            startJob?.cancel()
            model.preparedSettings = null
            PendingSession.discard(pending)
            VpnState.update(Phase.IDLE, "VPN start cancelled")
        }
        super.onDestroy()
    }

    private fun catalog(): List<Pair<String, String>> {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return packageManager.queryIntentActivities(launcher, 0)
            .map { it.activityInfo.packageName to it.loadLabel(packageManager).toString() }
            .distinctBy { it.first }.sortedBy { it.second.lowercase() }
    }

    private suspend fun prepareSnapshot(source: SavedSettings): SessionSettings {
        val installed = withContext(Dispatchers.IO) {
            if (source.full.enabled || source.assignments.isEmpty()) emptySet()
            else packageManager.getInstalledApplications(0).mapTo(HashSet()) { it.packageName }
        }
        return model.snapshot(installed, source)
    }

    private fun deleteConnection(id: String, warned: Boolean) {
        if (applying.value) return
        applying.value = true
        lifecycleScope.launch {
            try {
                val inUse = MigaVpnService.current?.usesProfile(id) == true
                check(inUse == warned) { "Состояние VPN изменилось. Повторите удаление." }
                if (inUse) {
                    stopRequested()
                    val status = kotlinx.coroutines.withTimeoutOrNull(15000) {
                        VpnState.status.first { !editsLocked(it.phase) }
                    }
                    check(status?.phase == Phase.STOPPED) { "Остановка VPN не подтверждена" }
                }
                model.deleteConnection(id)
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { model.report(e) }
            finally { applying.value = false }
        }
    }

    // Null mode applies the draft. Changing mode or primary uses the last confirmed rules.
    private fun reconfigure(mode: FullPreferences?) {
        if (applying.value) return
        val saved = model.settings.value ?: return
        val live = VpnState.applied.value
        if (live == null && (editsLocked(VpnState.status.value.phase) || mode == null)) return
        applyError.value = ""
        applying.value = true
        lifecycleScope.launch {
            try {
                if (live == null) {
                    if (mode != null) model.configureRouting(mode.profileId, mode.enabled)
                    return@launch
                }
                val source = if (mode == null) saved.copy(full = live.full)
                    else saved.withRoutesFrom(live).copy(full = mode)
                // Check missing apps, credentials and empty split routes before releasing a working TUN.
                val next = prepareSnapshot(source)
                check(VpnState.applied.value === live && tunnelOn(VpnState.status.value.phase)) { "Состояние VPN изменилось" }
                val service = checkNotNull(MigaVpnService.current) { "Служба VPN недоступна" }
                val previous = service.replace(live, next)
                if (mode != null) {
                    withContext(kotlinx.coroutines.NonCancellable) {
                        try { model.confirmMode(mode) }
                        catch (e: Exception) {
                            service.replace(source, previous)
                            throw e
                        }
                    }
                }
            } catch (ex: CancellationException) { throw ex }
            catch (ex: Exception) {
                applyError.value = ex.message ?: "Не удалось применить настройки VPN"
                if (mode != null) model.report(ex)
            }
            finally { applying.value = false }
        }
    }

    private fun prepareStart() {
        val id = model.startCoordinator.begin() ?: return
        VpnState.update(Phase.PREPARING, "Checking session settings")
        startJob = lifecycleScope.launch {
            try {
                val settings = model.startCoordinator.prepare(id) {
                    prepareSnapshot(requireNotNull(model.settings.value))
                } ?: return@launch
                model.preparedSettings = settings
                val request = VpnService.prepare(this@MainActivity)
                if (!model.startCoordinator.isCurrent(id)) return@launch
                if (request == null) startServiceIfSafe(id) else {
                    VpnState.update(Phase.PREPARING, "Waiting for VPN permission")
                    model.startCoordinator.expectVpnResult(id)
                    permission.launch(request)
                }
            } catch (ex: CancellationException) {
                if (model.startCoordinator.isCurrent(id)) throw ex
            } catch (ex: Exception) {
                model.startCoordinator.forgetVpnResult(id)
                if (model.startCoordinator.finish(id)) {
                    model.preparedSettings = null
                    model.report(ex)
                    VpnState.update(Phase.UNAVAILABLE, "Could not prepare VPN")
                }
            }
        }
    }

    private fun startServiceIfSafe(id: Long) {
        if (!model.startCoordinator.isCurrent(id)) return
        try {
            if (VpnService.prepare(this) != null) {
                if (model.startCoordinator.finish(id)) {
                    model.preparedSettings = null
                    VpnState.update(Phase.IDLE, "VPN permission is required")
                }
                return
            }
            val settings = model.preparedSettings ?: error("Session settings are unavailable")
            if (!model.startCoordinator.isCurrent(id)) return
            VpnState.update(Phase.STARTING, "Starting local tunnel")
            PendingSession.put(id, settings)
            model.queuedRequestId = id
            ContextCompat.startForegroundService(this, Intent(this, MigaVpnService::class.java)
                .putExtra(MigaVpnService.EXTRA_REQUEST_ID, id))
            model.preparedSettings = null
            model.startCoordinator.finish(id)
        } catch (ex: Exception) {
            PendingSession.discard(id)
            if (model.queuedRequestId == id) model.queuedRequestId = null
            if (model.startCoordinator.finish(id)) {
                model.preparedSettings = null
                VpnState.update(Phase.UNAVAILABLE, "Could not start VPN")
                model.report(ex)
            }
        }
    }

    private fun stopRequested() {
        val preparingOnly = VpnState.status.value.phase == Phase.PREPARING
        val pending = model.startCoordinator.cancel()
        startJob?.cancel()
        startJob = null
        model.preparedSettings = null
        pending?.let(PendingSession::discard)
        model.queuedRequestId?.let(PendingSession::discard)
        model.queuedRequestId = null
        if (preparingOnly) VpnState.update(Phase.STOPPED, "Stopped by user")
        else startService(Intent(this, MigaVpnService::class.java).setAction(MigaVpnService.ACTION_STOP))
    }
}
