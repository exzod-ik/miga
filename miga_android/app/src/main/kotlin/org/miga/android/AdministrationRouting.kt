package org.miga.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.mutableStateMapOf
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.UUID

internal data class VpnIdentity(val host: String, val publicKey: String) {
    val cardId get() = "miga:$host/$publicKey"
}

internal fun vpsPortDraft(saved: Int?): String = saved?.toString() ?: "22"

internal fun validVpsUser(user: String) = user.matches(Regex("[a-zA-Z0-9._-]{1,64}"))

@Suppress("DEPRECATION")
internal fun ConnectivityManager.availableNetworks(): Array<Network> = allNetworks

internal data class VpnAdminTarget(val profileId: String, val identity: VpnIdentity, val clientId: String)

internal fun ServerSession.adminTarget(id: String): VpnAdminTarget? {
    val (profile, key, client) = loginKey.split('/').takeIf { it.size == 3 } ?: return null
    if (id != profile) return null
    return VpnAdminTarget(id, VpnIdentity(serverAddress, key), client)
}

internal class AdministrationHandoff(
    private val scope: CoroutineScope,
    private val close: (String) -> Unit,
    private val resume: suspend (ServerProfile, VpnAdminTarget) -> Boolean,
) {
    private data class Request(val profile: ServerProfile, val target: VpnAdminTarget)
    private val requested = mutableMapOf<String, Request>()
    private val paused = mutableStateMapOf<String, Request>()
    private val restoring = mutableMapOf<String, Job>()

    fun pending(card: String) = card in paused

    fun connected(profile: ServerProfile, target: VpnAdminTarget) {
        requested[target.identity.cardId] = Request(profile, target)
    }

    fun forget(card: String) {
        requested.remove(card)
        paused.remove(card)
        restoring.remove(card)?.cancel()
    }

    fun retain(profiles: List<ServerProfile>) {
        requested.filterValues { request -> profiles.none {
            it.id == request.profile.id && it.secretRef == request.profile.secretRef && !it.requiresInvitation
        } }.keys.forEach(::forget)
    }

    fun clear() = requested.keys.toList().forEach(::forget)

    fun switchTo(profiles: Map<String, ServerSession>) {
        for ((card, request) in requested.toMap()) {
            val target = request.target
            if (profiles[target.profileId]?.adminTarget(target.profileId) == target) {
                restoring.remove(card)?.cancel()
                if (paused.put(card, request) == null) close(card)
            } else if (card in paused && card !in restoring) {
                val job = scope.launch(start = CoroutineStart.LAZY) {
                    var restored = false
                    try {
                        restored = resume(request.profile, target)
                    } finally {
                        if (restoring[card] === coroutineContext[Job]) {
                            restoring.remove(card)
                            paused.remove(card)
                            if (!restored) requested.remove(card)
                        }
                    }
                }
                restoring[card] = job
                job.start()
            }
        }
    }
}

internal data class VpnDirectoryProfiles(val profiles: List<ServerProfile> = emptyList(),
                                         val identities: Map<String, VpnIdentity> = emptyMap()) {
    suspend fun refresh(next: List<ServerProfile>, resolve: suspend (String) -> VpnIdentity?): VpnDirectoryProfiles {
        if (next == profiles) return this
        val previous = profiles.associateBy { it.id }
        val verified = next.filterNot { it.requiresInvitation }.mapNotNull { profile ->
            val before = previous[profile.id]
            val known = identities[profile.id]?.takeIf { before?.requiresInvitation == false &&
                before.secretRef == profile.secretRef && it.host == profile.address }
            (known ?: resolve(profile.id))?.let { profile.id to it }
        }
        return VpnDirectoryProfiles(next, verified.toMap())
    }
}

internal suspend fun isAdminClient(clientId: String,
                                   request: suspend (JSONObject) -> JSONObject): Boolean {
    val cursors = mutableSetOf<String>()
    var cursor: String? = null
    do {
        val command = JSONObject().put("operation", "list")
        cursor?.let { command.put("after", it) }
        val page = request(command)
        val clients = page.getJSONArray("clients")
        for (index in 0 until clients.length()) {
            val client = clients.getJSONObject(index)
            if (client.getString("id") == clientId) return client.optString("role") == "admin"
        }
        cursor = if (page.isNull("next")) null else page.getString("next")
        check(cursor == null || cursors.add(cursor)) { "Сервер повторил страницу приглашений" }
    } while (cursor != null)
    return false
}

internal fun <T> administrationCandidates(ssh: T?, vpn: List<T>): List<T> =
    if (ssh == null) vpn else listOf(ssh)

internal fun preferredSshEndpoint(endpoints: List<Vps>, preferredId: String?,
                                  active: (Vps) -> Boolean): Vps? {
    val preferred = endpoints.firstOrNull { it.id == preferredId }
    return preferred?.takeIf(active) ?: endpoints.firstOrNull(active) ?: preferred ?: endpoints.firstOrNull()
}

internal data class AdministrationSsh<T : Any>(val endpoint: Vps?, val connection: T?, val checking: Boolean) {
    fun permits(expectedConnection: T?) = !checking && connection === expectedConnection
}

internal fun <T : Any> administrationSsh(endpoints: List<Vps>, preferredId: String?,
                                         connected: (String) -> T?, checking: (String) -> Boolean): AdministrationSsh<T> {
    val endpoint = preferredSshEndpoint(endpoints, preferredId) { connected(it.id) != null || checking(it.id) }
    return AdministrationSsh(endpoint, endpoint?.let { connected(it.id) }, endpoint?.let { checking(it.id) } == true)
}

internal data class AdministrationCard(
    val id: String, val identity: VpnIdentity?, val ssh: List<Vps>, val profiles: List<ServerProfile>,
) {
    val profile get() = profiles.firstOrNull()
    val directProfiles get() = profiles.filter { identity != null && !it.requiresInvitation && it.address == identity.host }
    val name get() = ssh.firstOrNull()?.name ?: checkNotNull(profile).name
    val address get() = identity?.host ?: ssh.firstOrNull()?.host ?: checkNotNull(profile).address
}

internal fun administrationCards(rows: List<Vps>, profiles: List<ServerProfile>,
                                 identities: Map<String, VpnIdentity>,
                                 removedProfileIds: Set<String> = emptySet()): List<AdministrationCard> {
    val ssh = rows.groupBy { it.confirmedIdentity?.cardId ?: it.id }
    val vpn = profiles.mapNotNull { profile -> identities[profile.id]?.let { it to profile } }.groupBy { it.first.cardId }
    val confirmed = (ssh.keys + vpn.keys).map { id ->
        val endpoints = ssh[id].orEmpty()
        val matches = vpn[id].orEmpty()
        AdministrationCard(id, endpoints.firstOrNull()?.confirmedIdentity ?: matches.firstOrNull()?.first,
            endpoints, matches.map { it.second })
    }
    val unconfirmed = profiles.filter { it.id !in identities }.map {
        AdministrationCard("profile:${it.id}", null, emptyList(), listOf(it))
    }
    return (confirmed + unconfirmed).filter { card ->
        card.ssh.isNotEmpty() || card.profiles.any { it.id !in removedProfileIds }
    }
}

internal fun VpnDirectoryProfiles.hasAdministrationCard(profileId: String, rows: List<Vps>, removed: Set<String>) =
    administrationCards(rows, profiles, identities, removed).any { card -> card.profiles.any { it.id == profileId } }

internal fun requireAdministrationRoute(isCurrent: () -> Boolean) {
    if (!isCurrent()) throw AdministrationPreflightError("admin_route_changed")
}

internal sealed interface AdministrationRoute {
    val initiator: String
    val label: String
    suspend fun request(id: UUID, command: JSONObject, isCurrent: () -> Boolean = { true }): JSONObject
    suspend fun checkUdp(context: Context, ticket: JSONObject, confirmEntry: Boolean = false,
                         isCurrent: () -> Boolean = { true }): Boolean

    data class Ssh(val endpoint: Vps, val connection: VpsAccess.Connection,
                   val identity: VpnIdentity) : AdministrationRoute {
        override val initiator = "ssh:${endpoint.credentialContext(endpoint.pin)}"
        override val label = "SSH"
        override suspend fun request(id: UUID, command: JSONObject, isCurrent: () -> Boolean) =
            connection.admin(identity, id, command, isCurrent)
        override suspend fun checkUdp(context: Context, ticket: JSONObject, confirmEntry: Boolean,
                                      isCurrent: () -> Boolean): Boolean {
            requireAdministrationRoute(isCurrent)
            if (connection.verifiedIdentity() != identity) throw AdministrationError("identity_changed")
            val manager = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
            fun physical(caps: NetworkCapabilities?) = caps != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)

            val network = manager.activeNetwork?.takeIf { physical(manager.getNetworkCapabilities(it)) }
                ?: manager.availableNetworks().filter { physical(manager.getNetworkCapabilities(it)) }.maxByOrNull {
                    val caps = manager.getNetworkCapabilities(it)
                    if (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) 1 else 0
                } ?: throw AdministrationError("physical_network_unavailable")
            val server = InetAddress.getByAddress(identity.host.split('.').map { it.toInt().toByte() }.toByteArray())
            return withContext(Dispatchers.IO) {
                checkAdministrationUdp(server, ticket, confirmEntry, isCurrent = isCurrent) { socket: DatagramSocket ->
                    requireAdministrationRoute(isCurrent)
                    val service = MigaVpnService.current
                    check(service == null || service.protect(socket))
                    network.bindSocket(socket)
                }
            }
        }
    }

    data class Vpn(val service: MigaVpnService, val target: VpnAdminTarget) : AdministrationRoute {
        override val initiator = "vpn:${target.clientId}"
        override val label = "Туннель MIGA"
        override suspend fun request(id: UUID, command: JSONObject, isCurrent: () -> Boolean) =
            service.requestSessionAdmin(target, id, command, isCurrent)
        override suspend fun checkUdp(context: Context, ticket: JSONObject, confirmEntry: Boolean, isCurrent: () -> Boolean) =
            service.checkAdministrationUdp(target, ticket, confirmEntry, isCurrent)
    }

    class Direct(val target: VpnAdminTarget, internal val transport: ProtocolTransport) : AdministrationRoute {
        override val initiator = "vpn:${target.clientId}"
        override val label = "MIGA"

        override suspend fun request(id: UUID, command: JSONObject, isCurrent: () -> Boolean): JSONObject =
            withContext(Dispatchers.IO) {
                transport.requestSessionAdmin(id, command.toString().toByteArray(Charsets.UTF_8), isCurrent)
            }

        override suspend fun checkUdp(context: Context, ticket: JSONObject, confirmEntry: Boolean, isCurrent: () -> Boolean) =
            withContext(Dispatchers.IO) { transport.checkAdministrationUdp(ticket, confirmEntry, isCurrent) }
    }
}

internal data class AdministrationAccess(
    val route: AdministrationRoute? = null,
    val channel: String = "Недоступен",
    val role: String = "Не подтверждена",
    val reason: String = "",
    val ports: Boolean = false,
    val checkingTunnel: Boolean = false,
) {
    val description get() = listOf(channel, role, reason).filter { it.isNotEmpty() }.joinToString(" · ")

    fun overview(serviceState: String? = null) = when {
        route is AdministrationRoute.Vpn -> listOf("Подключение" to channel, "Роль" to role, "Управление" to "Доступно")
        serviceState != null -> listOf("Служба MIGA" to serviceState, "Канал управления" to channel, "Роль" to role)
        else -> listOf("Канал" to channel, "Роль" to role)
    }
}

internal fun AdministrationCard.pendingTunnelAccess(activeProfiles: Set<String>) =
    if (identity != null && profiles.any { it.id in activeProfiles })
        AdministrationAccess(channel = "Туннель MIGA", reason = "Проверяем права управления", checkingTunnel = true)
    else AdministrationAccess()

internal data class AdministrationProbe<K, T>(private val source: K, private val result: T) {
    fun forSource(current: K): T? = result.takeIf { source == current }
}

@Composable
internal fun rememberAdministrationAccess(card: AdministrationCard, ssh: AdministrationSsh<VpsAccess.Connection>,
                                          status: VpnStatus, direct: AdministrationRoute.Direct?,
                                          isCurrent: (AdministrationRoute) -> Boolean): AdministrationAccess {
    if (ssh.endpoint?.serviceKeyChanged(ssh.connection?.identity) == true)
        return AdministrationAccess(channel = "SSH", reason = "Ключ сервера изменился")
    val source = Triple(ssh, status.phase to status.servers.keys, direct)
    val cached by produceState<AdministrationProbe<Triple<AdministrationSsh<VpsAccess.Connection>, Pair<Phase, Set<String>>, AdministrationRoute.Direct?>,
        AdministrationAccess>?>(null, source, card) {
        while (true) {
            value = AdministrationProbe(source, resolveAdministrationAccess(card, ssh, direct, isCurrent))
            delay(5000)
        }
    }
    return cached?.forSource(source) ?: if (ssh.checking || ssh.connection != null)
        AdministrationAccess(channel = "SSH", reason = "Проверяем права управления")
    else card.pendingTunnelAccess(status.servers.keys)
}

private suspend fun resolveAdministrationAccess(card: AdministrationCard,
                                                selectedSsh: AdministrationSsh<VpsAccess.Connection>,
                                                direct: AdministrationRoute.Direct?,
                                                isCurrent: (AdministrationRoute) -> Boolean): AdministrationAccess {
    if (selectedSsh.checking) return AdministrationAccess(channel = "SSH", reason = "Проверяем права управления")
    val endpoint = selectedSsh.endpoint
    val connection = selectedSsh.connection
    val identity = card.identity
    val sshActive = endpoint != null && connection?.connected == true
    val ssh = if (sshActive && identity != null && endpoint.confirmedIdentity == identity)
        AdministrationRoute.Ssh(endpoint, checkNotNull(connection), identity) else null
    if (sshActive && ssh == null) return AdministrationAccess(channel = "SSH", reason = checkNotNull(connection).status)
    val service = MigaVpnService.current
    val vpn = if (identity == null || service == null) emptyList() else card.profiles.mapNotNull {
        service.adminTarget(it.id, identity)?.let { target -> AdministrationRoute.Vpn(service, target) }
    }
    var rejected: AdministrationAccess? = null
    for (route in administrationCandidates(ssh, listOfNotNull(direct) + vpn)) {
        val reply = try {
            route.request(UUID.randomUUID(), JSONObject().put("operation", "capabilities")) { isCurrent(route) }
        } catch (cancelled: CancellationException) { throw cancelled }
        catch (error: AdministrationError) { JSONObject().put("error", error.code) }
        catch (_: Exception) { JSONObject().put("error", "admin_connection_unavailable") }
        if (reply.optInt("management") == 1)
            return AdministrationAccess(route, route.label,
                when (route) {
                    is AdministrationRoute.Ssh -> "Администратор по SSH"
                    is AdministrationRoute.Vpn -> "Администратор сервера"
                    is AdministrationRoute.Direct -> "Администратор"
                },
                ports = reply.optInt("control_ports") == 1)
        val code = reply.optString("error")
        val reason = when (code) {
            "permission_denied" -> if (route is AdministrationRoute.Ssh) "Для управления нужны права root через SSH"
                else "Нужна роль администратора"
            "identity_unavailable" -> "Невозможно подтвердить ключ сервера через SSH"
            "identity_changed" -> "Ключ сервера изменился. Проверьте VPS"
            "admin_timeout", "operation_outcome_unknown", "session_changed", "session_not_ready" -> "Сеанс управления не ответил"
            "admin_connection_unavailable", "admin_response_unavailable", "admin_send_failed" ->
                "Служба недоступна по текущему каналу"
            "admin_path_mtu_too_small", "admin_payload_too_large" -> "Текущий MTU слишком мал для запроса управления"
            "admin_route_changed" -> "Проверяем права управления после смены канала"
            "server_not_running" -> "Служба MIGA остановлена"
            else -> "Сервер не поддерживает каталог управления MIGA"
        }
        val failure = AdministrationAccess(channel = route.label,
            role = if (code == "permission_denied" && route !is AdministrationRoute.Ssh) "Пользователь" else "Не подтверждена",
            reason = reason)
        if (rejected == null || failure.role == "Пользователь") rejected = failure
    }
    return rejected ?: AdministrationAccess(reason = when {
        connection?.connected == true && connection.serviceActive == false -> "Служба MIGA остановлена"
        connection?.connected == true -> connection.status
        card.profiles.isEmpty() -> "Подключитесь по SSH"
        card.profiles.all { it.requiresInvitation } -> "Добавьте приглашение к VPN-профилю"
        identity == null -> "Ключ сервера в VPN-профиле недоступен"
        card.profiles.none { it.enabled } -> "VPN-профиль отключён"
        service == null -> "VPN отключён"
        card.profiles.none { service.usesProfile(it.id) } -> "VPN подключён к другому серверу"
        else -> "VPN-сеанс этого сервера ещё не готов"
    })
}
