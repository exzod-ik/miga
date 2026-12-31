package org.miga.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.miga.core.ConnectionController
import org.miga.core.ConnectionOwnerResolver
import org.miga.core.ConnectionState
import org.miga.core.MultiTunnelEngine
import org.miga.core.PublicRoutes
import org.miga.core.RetryScheduler
import org.miga.core.ServerTransport
import org.miga.core.StaticIpv4RuleSet
import org.miga.core.StatsTaskScheduler
import org.miga.core.TunnelPacketLimits
import java.io.Closeable
import java.net.InetAddress
import java.util.UUID
import java.util.concurrent.ThreadLocalRandom

class MigaVpnService : VpnService() {
    private val main = Handler(Looper.getMainLooper())
    private var tun: ParcelFileDescriptor? = null
    private var engine: MultiTunnelEngine? = null
    private var auxiliaryDnsTcp: AuxiliaryDnsTcpClient? = null
    private var eventDispatcher: ServerEventDispatcher? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var probeScope: CoroutineScope? = null
    private val physicalPaths = mutableMapOf<Network, Map<String, PhysicalPath?>>()
    private val controllers = linkedMapOf<String, ConnectionController<Network, Connection>>()
    private val transports = mutableMapOf<String, ProtocolTransport>()
    private var directController: ConnectionController<Network, Connection>? = null
    private var captureMode = CaptureMode.ASSIGNED_APPS
    private var replyCheck: Runnable? = null
    @Volatile private var generation = 0L
    private val shutdownState = org.miga.core.SessionShutdown<SessionSettings>()
    private var stopPhase = Phase.STOPPED
    private var stopMessage = ""
    private var captureGeneration = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopSession(); return START_NOT_STICKY }
        val requestId = intent?.getLongExtra(EXTRA_REQUEST_ID, -1L) ?: -1L
        if (shutdownState.stopping) {
            PendingSession.take(requestId)?.let(shutdownState::enqueue)
            return START_NOT_STICKY
        }
        if (tun != null || controllers.isNotEmpty()) {
            PendingSession.discard(requestId)
            return START_NOT_STICKY
        }
        val settings = PendingSession.take(requestId)
        if (settings == null) { stopSelf(startId); return START_NOT_STICKY }
        startSession(settings)
        return START_NOT_STICKY
    }

    private fun startSession(settings: SessionSettings) {
        try { install(settings) }
        catch (ex: Exception) {
            shutdown(Phase.UNAVAILABLE, "VPN startup failed: ${ex.javaClass.simpleName}")
        }
    }

    private var installed: SessionSettings? = null

    internal fun usesProfile(id: String) = installed?.profiles?.containsKey(id) == true

    internal fun adminTarget(profileId: String, expected: VpnIdentity): VpnAdminTarget? {
        val target = installed?.profiles?.get(profileId)?.adminTarget(profileId) ?: return null
        return target.takeIf { it.identity == expected && transports[profileId]?.sessionReady() == true }
    }

    private fun administrationTransport(target: VpnAdminTarget): ProtocolTransport? =
        transports[target.profileId]?.takeIf {
            current === this && adminTarget(target.profileId, target.identity) == target
        }

    internal suspend fun requestSessionAdmin(target: VpnAdminTarget, operation: UUID, command: JSONObject,
                                             isCurrent: () -> Boolean): JSONObject {
        val payload = command.toString().toByteArray(Charsets.UTF_8)
        return withContext(Dispatchers.Main.immediate) {
            requireAdministrationRoute(isCurrent)
            val transport = administrationTransport(target)
                ?: throw AdministrationPreflightError("session_not_ready")
            val response = withContext(Dispatchers.IO) { transport.requestSessionAdmin(operation, payload, isCurrent) }
            if (administrationTransport(target) !== transport)
                throw AdministrationError("session_changed")
            response
        }
    }

    internal suspend fun checkAdministrationUdp(target: VpnAdminTarget, ticket: JSONObject, confirmEntry: Boolean,
                                                isCurrent: () -> Boolean): Boolean =
        withContext(Dispatchers.Main.immediate) {
            requireAdministrationRoute(isCurrent)
            val transport = administrationTransport(target) ?: throw AdministrationError("session_changed")
            val confirmed = withContext(Dispatchers.IO) { transport.checkAdministrationUdp(ticket, confirmEntry, isCurrent) }
            if (administrationTransport(target) !== transport) throw AdministrationError("session_changed")
            confirmed
        }

    internal fun updateControlPorts(profileId: String, profile: ServerSession, saved: SavedSettings) {
        val previous = installed ?: return
        if (!previous.profiles.containsKey(profileId)) return
        transports[profileId]?.setControlPorts(profile)
        installed = previous.withControlPorts(profileId, profile, saved)
        VpnState.applied(saved)
    }

    internal fun forgetUnusedProfile(id: String) {
        val previous = installed ?: return
        installed = previous.withoutUnusedProfile(id)
        VpnState.applied(installed?.source)
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_ON) transports.values.forEach { it.screenOn() }
        }
    }

    override fun onCreate() {
        super.onCreate()
        registerReceiver(screenReceiver, IntentFilter(Intent.ACTION_SCREEN_ON))
        current = this
    }

    internal fun replace(expected: SavedSettings, next: SessionSettings): SessionSettings {
        check(Looper.myLooper() == Looper.getMainLooper())
        val previous = checkNotNull(installed) { "VPN отключён" }
        check(previous.source === expected && tun != null) { "Сессия уже изменилась" }
        if (mayKeepTransport(previous, next)) {
            replaceKeepingTransport(previous, next)
            return previous
        }
        try {
            install(next)
        } catch (ex: Exception) {
            if (installed !== previous) {
                release(keepForeground = true)
                try { install(previous) }
                catch (rollback: Exception) {
                    release()
                    VpnState.update(Phase.UNAVAILABLE, "Не удалось восстановить VPN")
                    stopSelf()
                    throw IllegalStateException("VPN отключён. Восстановить прежний маршрут не удалось.", rollback)
                }
            }
            throw IllegalStateException("Изменения не применены. Действует прежняя конфигурация VPN.", ex)
        }
        return previous
    }

    private data class PreparedCapture(val builder: Builder, val uidProfiles: Map<Int, String?>)

    private fun prepareCapture(settings: SessionSettings): PreparedCapture {
        val builder = Builder().setSession("M.I.G.A.").setMtu(TunnelPacketLimits.TUN_MTU)
            .setBlocking(false).addAddress("10.254.83.2", 32).addDnsServer("1.1.1.1")
            .setUnderlyingNetworks(null)
        val full = settings.captureMode == CaptureMode.FULL_PUBLIC_IPV4
        val strict = full && settings.strictFullMode
        builder.addAddress("fd53:4d49:4741:1::2", 128)
        if (strict) builder.addRoute("::", 0) else builder.addRoute("2000::", 3)
        val routes = if (full) PublicRoutes.fullCaptureCidrs(strict) else PublicRoutes.publicCidrs()
        for (route in routes) builder.addRoute(route.address.toAddress(), route.prefix)
        val assignments = settings.assignments
        val installedPackages = if (assignments.isEmpty()) emptyMap()
            else packageManager.getInstalledApplications(0).associate { it.packageName to it.uid }
        val captured = assignments.toMutableMap()
        if (settings.captureMode == CaptureMode.ASSIGNED_APPS) {
            captured.keys.retainAll(installedPackages.keys)
            val names = captured.keys.iterator()
            while (names.hasNext()) {
                try { builder.addAllowedApplication(names.next()) }
                catch (_: PackageManager.NameNotFoundException) { names.remove() }
            }
            check(captured.isNotEmpty()) { "Ни одно из выбранных приложений не установлено. Правила сохранены." }
        }
        val uidProfiles = assignedUidProfiles(captured, installedPackages)
        return PreparedCapture(builder, uidProfiles.toMap())
    }

    private fun mayKeepTransport(previous: SessionSettings, next: SessionSettings): Boolean {
        if (!sameSimpleModeTransport(previous, next)) return false
        val id = next.profiles.keys.single()
        return controllers[id]?.let { controller ->
            transportIsReady(id, controller.token)
        } == true
    }

    private fun transportIsReady(id: String, token: Long) =
        controllers[id]?.token == token && transports[id]?.sessionReady() == true

    private fun replaceKeepingTransport(previous: SessionSettings, next: SessionSettings) {
        val oldEngine = checkNotNull(engine)
        val delivery = checkNotNull(eventDispatcher)
        val id = next.profiles.keys.single()
        val token = checkNotNull(controllers[id]).token
        val transport = checkNotNull(transports[id])
        val prepared = prepareCapture(next)
        ++captureGeneration
        runCatching { auxiliaryDnsTcp?.close() }
        auxiliaryDnsTcp = null
        try { oldEngine.close() }
        catch (error: Exception) {
            release()
            VpnState.update(Phase.UNAVAILABLE, "Не удалось остановить предыдущую обработку трафика")
            stopSelf()
            throw IllegalStateException("VPN отключён. Предыдущую обработку трафика остановить не удалось.", error)
        }
        engine = null
        try {
            installCapture(next, prepared, id, token, transport, delivery)
        } catch (error: Exception) {
            try {
                engine?.close()
                engine = null
                installCapture(previous, prepareCapture(previous), id, token, transport, delivery)
            } catch (rollback: Exception) {
                release()
                VpnState.update(Phase.UNAVAILABLE, "Не удалось восстановить VPN")
                stopSelf()
                throw IllegalStateException("VPN отключён. Восстановить прежний маршрут не удалось.", rollback)
            }
            throw IllegalStateException("Изменения не применены. Действует прежняя конфигурация VPN.", error)
        }
    }

    private fun installCapture(settings: SessionSettings, prepared: PreparedCapture, id: String, token: Long,
                               transport: ProtocolTransport, delivery: ServerEventDispatcher) {
        val previousTun = checkNotNull(tun)
        val replacement = prepared.builder.establish() ?: error("VPN TUN was not established")
        tun = replacement
        previousTun.close()
        val created = createEngine(settings, prepared.uidProfiles, delivery)
        created.attach(ServerTransport(id, token, transport.lease(), transport, settings.profiles.getValue(id).serverIp))
        if (settings.domainRules.isNotEmpty()) auxiliaryDnsTcp = AuxiliaryDnsTcpClient(created)
        captureMode = settings.captureMode
        installed = settings
        VpnState.applied(settings.source)
        updateOverall()
    }

    private fun install(settings: SessionSettings) {
        if (settings.captureMode == CaptureMode.PUBLIC_IPV4_RULES)
            check(DirectSupport.available(this)) { "DIRECT native library is missing for this ABI" }
        val prepared = prepareCapture(settings)
        startForeground(NOTIFICATION_ID, notification())
        val replacement = prepared.builder.establish() ?: error("VPN TUN was not established")
        val cleanup = if (tun != null) release(keepForeground = true) else null
        tun = replacement
        check(cleanup == null) { cleanup.orEmpty() }
        val session = ++generation
        captureMode = settings.captureMode
        VpnState.administration?.switchTo(settings.profiles)
        VpnState.begin()
        val manager = getSystemService(ConnectivityManager::class.java)
        val delivery = ServerEventDispatcher(settings.profiles.keys, object : StatsTaskScheduler {
            override fun post(task: Runnable, delayMillis: Long) { main.postDelayed(task, delayMillis) }
            override fun remove(task: Runnable) { main.removeCallbacks(task) }
        }, { id, token, stats ->
            if (generation == session && controllers[id]?.token == token) {
                val noResponse = VpnState.status.value.servers[id]?.noResponse == true
                val priorReplies = VpnState.status.value.servers[id]?.stats?.received ?: 0
                VpnState.updateServerStats(id, stats)
                VpnState.updateServerResponse(id, transports[id]?.dataPathNoResponse(SystemClock.elapsedRealtime()) == true)
                if ((priorReplies == 0L && stats.received > 0) ||
                    noResponse && VpnState.status.value.servers[id]?.noResponse == false) updateOverall()
            }
        }, { id, token ->
            if (generation == session) safeConnectionEvent { controllers[id]?.failed(token) }
        })
        eventDispatcher = delivery
        val created = createEngine(settings, prepared.uidProfiles, delivery)
        if (settings.domainRules.isNotEmpty()) auxiliaryDnsTcp = AuxiliaryDnsTcpClient(created)
        val scheduler = RetryScheduler { delay, task ->
            val runnable = Runnable { task() }
            main.postDelayed(runnable, delay)
            Closeable { main.removeCallbacks(runnable) }
        }
        settings.profiles.forEach { (id, profile) ->
            VpnState.updateServerState(id, ConnectionState.WAITING_NETWORK)
            controllers[id] = ConnectionController(scheduler,
                { base -> ThreadLocalRandom.current().nextLong(-base / 5, base / 5 + 1) },
                { network: Network -> network.networkHandle },
                { network: Network, token: Long -> openTransport(id, profile, network, session, token) },
                { state, _ -> if (generation == session) {
                    VpnState.updateServerState(id, state)
                    updateOverall()
                } },
                rebind = { network: Network, token: Long -> rebindTransport(id, network, token, force = false) },
                recover = { network: Network, token: Long -> rebindTransport(id, network, token, force = true) },
                networkLossGraceMillis = 3_000, retireAsync = ::retireConnection)
        }
        if (settings.captureMode == CaptureMode.PUBLIC_IPV4_RULES) {
            VpnState.updateDirectState(ConnectionState.WAITING_NETWORK)
            directController = ConnectionController(scheduler,
                { base -> ThreadLocalRandom.current().nextLong(-base / 5, base / 5 + 1) },
                { network: Network -> network.networkHandle },
                { network: Network, token: Long -> openDirect(network, created, session, token) },
                { state, _ -> if (generation == session) {
                    VpnState.updateDirectState(state)
                    updateOverall()
                } }, retireAsync = ::retireConnection)
        }
        val seen = mutableSetOf<Network>()
        val ranks = mutableMapOf<Network, Int>()
        val pending = mutableMapOf<Network, Job>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        probeScope = scope
        fun measure(network: Network) {
            if (network in pending) return
            val profiles = (installed ?: settings).profiles
            val job = scope.launch(start = CoroutineStart.LAZY) {
                val paths = measurePhysicalPaths(profiles) { profile ->
                    PhysicalPathProbe(this@MigaVpnService, profile).measure(network)
                }
                pending.remove(network)
                val currentRank = ranks[network] ?: return@launch
                if (generation != session || network !in seen) return@launch
                physicalPaths[network] = paths
                safeConnectionEvent {
                    controllers.forEach { (id, controller) ->
                        controller.available(network, currentRank)
                        if (controller.activeNetwork == network && transports[id]?.updatePhysicalPath(network, paths[id]) == true)
                            controller.failed(controller.token)
                    }
                }
            }
            pending[network] = job
            job.start()
        }
        fun forget(network: Network) {
            pending.remove(network)?.cancel()
            ranks.remove(network)
            physicalPaths.remove(network)
            controllers.values.forEach { it.lost(network) }
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { if (generation == session) seen.add(network) }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (generation == session && network in seen) safeConnectionEvent {
                    val priority = rank(caps)
                    directController?.available(network, priority)
                    if (priority == null) forget(network) else {
                        ranks[network] = priority
                        pending.remove(network)?.cancel()
                        measure(network)
                    }
                }
            }
            override fun onLost(network: Network) {
                if (generation == session) {
                    seen.remove(network)
                    safeConnectionEvent {
                        forget(network)
                        directController?.lost(network)
                    }
                }
            }
        }
        val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        show(Phase.WAITING, "Waiting for a physical network")
        manager.registerNetworkCallback(request, callback, main)
        networkCallback = callback
        replyCheck = object : Runnable {
            override fun run() {
                if (generation != session) return
                val now = SystemClock.elapsedRealtime()
                safeConnectionEvent {
                    ranks.keys.forEach(::measure)
                    controllers.forEach { (id, controller) ->
                        val transport = transports[id] ?: return@forEach
                        if (transport.checkDataPath(now)) {
                            controller.failed(controller.token)
                        }
                        VpnState.updateTransport(id, transports[id]?.transportStatus().orEmpty())
                        VpnState.updateServerResponse(id, transports[id]?.dataPathNoResponse(now) == true)
                        val refusal = transport.refusal()
                        VpnState.updateServerRefusal(id, refusal?.reason ?: 0, refusal?.retryAfterMs ?: 0)
                    }
                }
                if (generation != session) return
                engine?.let {
                    VpnState.updateInputDrops(it.inputDrops)
                    VpnState.addUnknownOwnerDrops(it.unknownOwnerDrops)
                    VpnState.updateDirectCounters(it.directCounters)
                    VpnState.updateDnsCounters(it.dnsCounters)
                }
                updateOverall()
                main.postDelayed(this, 5_000)
            }
        }.also { main.postDelayed(it, 5_000) }
        installed = settings
        VpnState.applied(settings.source)
    }

    private fun createEngine(settings: SessionSettings, uidProfiles: Map<Int, String?>,
                             delivery: ServerEventDispatcher): MultiTunnelEngine {
        val capture = ++captureGeneration
        val full = settings.captureMode == CaptureMode.FULL_PUBLIC_IPV4
        val manager = getSystemService(ConnectivityManager::class.java)
        val duplicate = ParcelFileDescriptor.dup(tun!!.fileDescriptor)
        val device = try { TunPacketDevice(duplicate) } catch (ex: Exception) { duplicate.close(); throw ex }
        val adapter = AndroidConnectionOwnerResolver(manager)
        val resolver = ConnectionOwnerResolver { flow -> adapter.ownerUid(flow) }
        val created = MultiTunnelEngine(device, resolver, uidProfiles, "",
            { SystemClock.elapsedRealtime() },
            delivery::offerStats,
            delivery::offerFailure,
            { main.post {
                if (captureGeneration == capture) shutdown(Phase.UNAVAILABLE, "VPN TUN failed")
            } },
            rules = StaticIpv4RuleSet(if (settings.captureMode == CaptureMode.PUBLIC_IPV4_RULES)
                settings.ipv4Rules else emptyList()),
            allowDirect = settings.captureMode == CaptureMode.PUBLIC_IPV4_RULES,
            domainRules = org.miga.core.DomainRuleSet(if (settings.captureMode == CaptureMode.PUBLIC_IPV4_RULES)
                settings.domainRules else emptyList(), skipConflicts = true),
            fullProfileId = if (full) settings.profiles.keys.single() else null,
            exchangeEcho = { request -> exchangeDirectEcho(this, request) },
            auxiliaryDnsTcp = { query -> auxiliaryDnsTcp?.submit(query) })
        engine = created
        created.start()
        return created
    }

    internal fun readyPath3(id: String): Pair<Network, Long>? =
        transports[id]?.readyPath3()?.takeIf { it.first == controllers[id]?.activeNetwork }

    private fun rebindTransport(id: String, network: Network, token: Long, force: Boolean): Boolean {
        val transport = transports[id] ?: return false
        if (controllers[id]?.token != token) return false
        if (engine?.readerAlive(id, token) != true) return false
        val path = physicalPaths[network]?.get(id)
        if (!force && !transport.updatePhysicalPath(network, path)) return true
        if (!transport.sessionReady() && transport.refusal() == null) return false
        return try {
            transport.rebind(network, path)
            true
        } catch (ex: Exception) {
            false
        }
    }

    private class Connection(val detach: () -> Closeable) : Closeable {
        override fun close() = detach().close()
    }

    private val retiring = mutableSetOf<java.util.concurrent.FutureTask<Unit>>()

    private fun retireConnection(connection: Connection, complete: () -> Unit) {
        val session = generation
        val resource = connection.detach()
        val task = java.util.concurrent.FutureTask<Unit> { resource.close() }
        retiring.add(task)
        cleanupScope.launch {
            task.run()
            main.post {
                retiring.remove(task)
                if (generation == session) safeConnectionEvent {
                    task.get()
                    complete()
                }
            }
        }
    }

    private fun openTransport(id: String, profile: ServerSession, network: Network,
                              session: Long, token: Long): Connection {
        val transport = protocols.open(this, network, profile, physicalPaths[network]?.get(id))
        try {
            val server = ServerTransport(id, token, transport.lease(), transport, profile.serverIp)
            check(generation == session)
            eventDispatcher?.advance(id, token)
            checkNotNull(engine).attach(server)
            transports[id] = transport
            return Connection {
                val reader = if (generation == session) {
                    transports.remove(id, transport)
                    engine?.retireServer(id, token)
                } else null
                Closeable {
                    try { reader?.close() }
                    finally { transport.close() }
                }
            }
        } catch (ex: Exception) {
            transport.close()
            throw ex
        }
    }

    private fun openDirect(network: Network, created: MultiTunnelEngine,
                           session: Long, token: Long): Connection {
        val stack = HevDirectPacketStack(this, network,
            { bytes -> created.offerDirectResponse(token, bytes) },
            { main.post {
                if (generation == session && directController?.token == token)
                    safeConnectionEvent { directController?.failed(token) }
            } })
        try {
            check(generation == session)
            created.attachDirect(stack, token)
            return Connection { created.retireDirect(token) ?: Closeable {} }
        } catch (ex: Exception) { stack.close(); throw ex }
    }

    private fun updateOverall() {
        val servers = VpnState.status.value.servers
        val states = servers.values.map { it.state }
        val noReply = servers.values.count { it.noResponse }
        val busy = servers.values.count { it.refusalReason != 0 }
        val authenticated = servers.count { (id, server) ->
            server.state == ConnectionState.RUNNING && transports[id]?.dataPathReady() == true
        }
        val legacy = servers.count { (id, server) ->
            server.state == ConnectionState.RUNNING && transports[id]?.legacyDataPathActive() == true
        }
        val directState = VpnState.status.value.directState
        val directReady = captureMode != CaptureMode.PUBLIC_IPV4_RULES || directState == ConnectionState.RUNNING
        val phase = when {
            !directReady && authenticated + legacy > 0 -> Phase.PARTIAL
            !directReady && directState == ConnectionState.RETRYING -> Phase.RETRYING
            !directReady -> Phase.WAITING
            states.isEmpty() -> Phase.RUNNING
            states.all { it == ConnectionState.WAITING_NETWORK } -> Phase.WAITING
            servers.isNotEmpty() && busy == servers.size && authenticated + legacy == 0 -> Phase.BUSY
            states.all { it == ConnectionState.RUNNING } && noReply == states.size -> Phase.NO_RESPONSE
            states.all { it == ConnectionState.RUNNING } && noReply > 0 -> Phase.PARTIAL
            authenticated == servers.size -> Phase.REPLIED
            authenticated + legacy == servers.size -> Phase.LEGACY_REPLY
            authenticated + legacy > 0 -> Phase.PARTIAL
            states.all { it == ConnectionState.RUNNING } -> Phase.RUNNING
            states.any { it == ConnectionState.RUNNING } -> Phase.RUNNING
            states.any { it == ConnectionState.RETRYING } -> Phase.RETRYING
            else -> Phase.STARTING
        }
        val running = states.count { it == ConnectionState.RUNNING }
        val message = "$running/${states.size} local transports running; $authenticated authenticated; $noReply without valid replies; $busy busy" +
            if (captureMode == CaptureMode.PUBLIC_IPV4_RULES) "; DIRECT ${directState ?: "waiting"}" else ""
        if (VpnState.status.value.phase != phase || VpnState.status.value.message != message) show(phase, message)
    }

    private fun safeConnectionEvent(action: () -> Unit) {
        try { action() } catch (ex: Exception) {
            shutdown(Phase.UNAVAILABLE, "Connection cleanup failed: ${ex.javaClass.simpleName}")
        }
    }

    private fun rank(caps: NetworkCapabilities?): Int? {
        if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 1
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
            else -> null
        }
    }

    private fun show(phase: Phase, message: String) {
        if (VpnState.status.value.phase != phase) Log.i("MigaVpnState", "phase=$phase $message")
        VpnState.update(phase, message)
        startForeground(NOTIFICATION_ID, notification())
    }

    override fun onRevoke() {
        if (Looper.myLooper() != main.looper) {
            main.post { onRevoke() }
            return
        }
        if (current !== this) return
        if (updatePrefs.contains("resume")) updatePrefs.edit().remove("resume").apply()
        shutdown(Phase.REVOKED, "VPN permission revoked")
    }

    override fun onDestroy() {
        unregisterReceiver(screenReceiver)
        if (current === this) current = null
        if (!shutdownState.stopping) shutdown(Phase.STOPPED, "VPN stopped")
        super.onDestroy()
    }

    private fun stopSession() {
        if (updatePrefs.contains("resume")) updatePrefs.edit().remove("resume").apply()
        shutdown(Phase.STOPPED, "Stopped by user")
    }

    private fun shutdown(phase: Phase, message: String) {
        if (!shutdownState.stopping || phase == Phase.REVOKED) {
            stopPhase = phase
            stopMessage = message
        }
        if (!shutdownState.begin(phase == Phase.REVOKED)) return
        VpnState.update(Phase.STOPPING, "Stopping")
        val cleanup = detachSession(false)
        cleanupScope.launch {
            val failure = cleanup()
            withContext(Dispatchers.Main.immediate) {
                val next = shutdownState.finish(failure == null && current === this@MigaVpnService)
                if (next != null) {
                    startSession(next)
                    return@withContext
                }
                if (current === this@MigaVpnService || current == null) {
                    if (failure == null) VpnState.update(stopPhase, stopMessage)
                    else VpnState.update(Phase.UNAVAILABLE, failure)
                }
                if (current === this@MigaVpnService) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    private fun release(keepForeground: Boolean = false): String? {
        val result = detachSession(keepForeground)()
        if (!keepForeground) stopForeground(STOP_FOREGROUND_REMOVE)
        return result
    }

    private fun detachSession(keepForeground: Boolean): () -> String? {
        probeScope?.cancel()
        probeScope = null
        physicalPaths.clear()
        installed = null
        VpnState.applied(null)
        generation++
        captureGeneration++
        val problems = mutableListOf<String>()
        val callback = networkCallback
        networkCallback = null
        if (callback != null) runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback) }
            .onFailure { problems.add("network callback ${it.javaClass.simpleName}") }
        replyCheck?.let { main.removeCallbacks(it) }; replyCheck = null
        val oldDns = auxiliaryDnsTcp
        auxiliaryDnsTcp = null
        eventDispatcher?.close()
        eventDispatcher = null
        val outstanding = retiring.toList()
        retiring.clear()
        val resources = controllers.values.mapNotNull { it.retire() }
        controllers.clear()
        transports.clear()
        val oldDirect = directController?.retire()
        directController = null
        val oldEngine = engine
        engine = null
        captureMode = CaptureMode.ASSIGNED_APPS
        VpnState.updateDirectState(null)
        val original = tun
        tun = null
        if (!keepForeground) VpnState.administration?.switchTo(emptyMap())
        return {
            val deadline = org.miga.core.ShutdownDeadline()
            fun closePart(name: String, action: () -> Unit) {
                runCatching(action).onFailure { problems.add("$name ${it.javaClass.simpleName}") }
            }
            outstanding.forEach { task ->
                closePart("retired connection") { task.get(deadline.remainingNanos(), java.util.concurrent.TimeUnit.NANOSECONDS) }
            }
            closePart("transport readers") { oldEngine?.close(deadline) }
            closePart("TUN") { original?.close() }
            closePart("DNS TCP") { oldDns?.close(deadline) }
            closePart("DIRECT") { oldDirect?.close() }
            resources.forEach { resource -> closePart("transport") { resource.close() } }
            if (problems.isEmpty()) null else "Cleanup failed: ${problems.joinToString()}"
        }
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, "M.I.G.A. VPN", NotificationManager.IMPORTANCE_LOW))
        val stop = Intent(this, MigaVpnService::class.java).setAction(ACTION_STOP)
        val pending = PendingIntent.getService(this, 1, stop, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val open = PendingIntent.getActivity(this, 2, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val status = VpnState.status.value
        val active = status.phase in setOf(Phase.RUNNING, Phase.PARTIAL, Phase.NO_RESPONSE, Phase.REPLIED, Phase.LEGACY_REPLY,
            Phase.NETWORK_LOST, Phase.WAITING, Phase.RETRYING, Phase.BUSY)
        val running = status.servers.values.count { it.state == org.miga.core.ConnectionState.RUNNING }
        val summary = if (status.phase == Phase.PARTIAL || status.phase == Phase.NO_RESPONSE)
            getString(R.string.notification_problem, running, status.servers.size)
            else if (status.phase == Phase.BUSY) getString(R.string.server_busy)
            else if (active) getString(R.string.notification_servers, running, status.servers.size)
            else if (status.phase == Phase.UNAVAILABLE) getString(R.string.state_unavailable)
            else getString(R.string.state_connecting)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(if (active) R.string.notification_title else R.string.notification_starting))
            .setContentText(summary)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(Icon.createWithResource(this, android.R.drawable.ic_media_pause), getString(R.string.notification_stop), pending).build())
            .build()
    }

    private fun Int.toAddress(): InetAddress = InetAddress.getByAddress(byteArrayOf(
        (this ushr 24).toByte(), (this ushr 16).toByte(), (this ushr 8).toByte(), toByte()))

    companion object {
        private val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        @Volatile
        internal var current: MigaVpnService? = null
            private set
        const val ACTION_STOP = "org.miga.android.STOP"
        const val EXTRA_REQUEST_ID = "org.miga.android.REQUEST_ID"
        private const val CHANNEL = "miga_vpn"
        private const val NOTIFICATION_ID = 1001
    }
}
