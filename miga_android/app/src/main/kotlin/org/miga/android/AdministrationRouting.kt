package org.miga.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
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

@Suppress("DEPRECATION")
internal fun ConnectivityManager.availableNetworks(): Array<Network> = allNetworks

internal data class VpnAdminTarget(val profileId: String, val identity: VpnIdentity, val clientId: String)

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

internal open class AdministrationError(val code: String) : Exception()
internal class AdministrationPreflightError(code: String) : AdministrationError(code)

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
        override val label = "MIGA 2.1"
        override suspend fun request(id: UUID, command: JSONObject, isCurrent: () -> Boolean) =
            service.requestSessionAdmin(target, id, command, isCurrent)
        override suspend fun checkUdp(context: Context, ticket: JSONObject, confirmEntry: Boolean, isCurrent: () -> Boolean) =
            service.checkAdministrationUdp(target, ticket, confirmEntry, isCurrent)
    }

    class Direct(val target: VpnAdminTarget, internal val transport: ProtocolV2Transport) : AdministrationRoute {
        override val initiator = "vpn:${target.clientId}"
        override val label = "MIGA 2.1"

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
) {
    val description get() = listOf(channel, role, reason).filter { it.isNotEmpty() }.joinToString(" · ")
}

internal data class AdministrationProbe<K, T>(private val source: K, private val result: T) {
    fun forSource(current: K): T? = result.takeIf { source == current }
}

@Composable
internal fun rememberAdministrationAccess(card: AdministrationCard, ssh: AdministrationSsh<VpsAccess.Connection>,
                                          status: VpnStatus, direct: AdministrationRoute.Direct?,
                                          isCurrent: (AdministrationRoute) -> Boolean): AdministrationAccess {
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
    else AdministrationAccess()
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
                if (route is AdministrationRoute.Ssh) "Администратор по SSH" else "Администратор",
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
            else -> "Сервер не поддерживает каталог управления MIGA 2.1"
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
