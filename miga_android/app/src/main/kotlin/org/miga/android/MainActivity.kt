package org.miga.android

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import androidx.lifecycle.lifecycleScope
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
        enableEdgeToEdge()
        val systemBars = WindowCompat.getInsetsController(window, window.decorView)
        setContent {
            MigaApp(model, appsState.value, DirectSupport.available(this),
                onStart = { prepareStart() }, onStop = ::stopRequested,
                onDeleteConnection = { id, _ -> model.deleteConnection(id) }, onApply = ::applySettings,
                onExit = ::finish, applying = applying.value, applyError = applyError.value,
                onRoutesVisible = ::routesVisible,
                onThemeApplied = { dark ->
                    systemBars.isAppearanceLightStatusBars = !dark
                    systemBars.isAppearanceLightNavigationBars = !dark
                },
                externalFile = externalFile.value,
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
        val installed = packageManager.getInstalledApplications(0)
        val launchable = packageManager.queryIntentActivities(launcher, 0).mapTo(hashSetOf()) { it.activityInfo.packageName }
        return installed.filter { RuleList.validPackage(it.packageName) }
            .map { it.packageName to it.loadLabel(packageManager).toString().ifBlank { it.packageName } }
            .sortedWith(compareBy({ it.first !in launchable }, { it.second.lowercase() }, { it.first }))
    }

    private suspend fun prepareSnapshot(source: SavedSettings, committed: Boolean = false): SessionSettings {
        val installed = withContext(Dispatchers.IO) {
            if (source.full.enabled || source.assignments.isEmpty() && source.library.lists.none { it.apps.isNotEmpty() }) emptySet()
            else packageManager.getInstalledApplications(0).mapTo(HashSet()) { it.packageName }
        }
        return model.snapshot(installed, source, committed)
    }

    private fun applySettings(exit: Boolean) {
        if (applying.value) return
        applyError.value = ""
        applying.value = true
        lifecycleScope.launch {
            try {
                withContext(kotlinx.coroutines.NonCancellable) {
                    model.applyEdits { next -> updateVpn(next) }
                }
                if (exit) finish()
            } catch (ex: CancellationException) { throw ex }
            catch (ex: Exception) {
                applyError.value = ex.message ?: "Не удалось применить настройки VPN"
                model.report(ex)
            }
            finally { applying.value = false }
        }
    }

    private suspend fun updateVpn(next: SavedSettings): (suspend () -> Unit)? {
        val live = VpnState.applied.value
        if (live == null) {
            check(!editsLocked(VpnState.status.value.phase)) { "Дождитесь завершения операции VPN." }
            return null
        }
        if (live.full == next.full && live.sameRoutes(next) &&
            live.routeProfiles.map { it.copy(name = "") } == next.routeProfiles.map { it.copy(name = "") }) return null
        require(next.full.enabled || RoutePlan(next).conflicts.isEmpty()) { "Разрешите конфликты в списках правил" }
        if (next.enabledVpnProfiles.isEmpty()) {
            stopRequested()
            val stopped = kotlinx.coroutines.withTimeoutOrNull(15000) { VpnState.status.first { !editsLocked(it.phase) } }
            check(stopped?.phase == Phase.STOPPED) { "Остановка VPN не подтверждена." }
            return { prepareStart(allowDirty = true) }
        }
        val prepared = prepareSnapshot(next)
        val service = checkNotNull(MigaVpnService.current) { "Служба VPN недоступна." }
        val previous = service.replace(live, prepared)
        return { service.replace(next, previous) }
    }

    private fun prepareStart(allowDirty: Boolean = false) {
        if (model.dirty.value && !allowDirty) {
            model.report(IllegalStateException("Сначала примените изменения."))
            return
        }
        val id = model.startCoordinator.begin() ?: return
        VpnState.update(Phase.PREPARING, "Checking session settings")
        startJob = lifecycleScope.launch {
            try {
                val settings = model.startCoordinator.prepare(id) {
                    prepareSnapshot(model.committedSettings(), committed = true)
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
