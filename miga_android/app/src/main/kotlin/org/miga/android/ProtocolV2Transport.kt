package org.miga.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.util.Log
import java.net.DatagramSocket
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import org.miga.core.DatagramTransport
import org.miga.core.ReceivedDatagram
import org.miga.core.SessionCodec

internal data class SessionRefusal(val reason: Int, val retryAfterMs: Int)

internal class ProtocolV2Transport(private val service: VpnService, initialNetwork: Network, profile: ServerSession, tryLegacy: Boolean = false) : DatagramTransport, SessionCodec {    // Swapped by rebind while the reader is inside receive(), so the reference must be visible
    // across threads; the swap itself happens under the same lock as close().
    @Volatile private var data = DatagramSocket(null)
    @Volatile private var control = DatagramSocket(null)
    private val receiveBuffer = ByteArray(65508)
    private val receivePacket = DatagramPacket(receiveBuffer, receiveBuffer.size)
    private val server = InetAddress.getByAddress(profile.serverAddress.split('.').map { it.toInt().toByte() }.toByteArray())
    private val routeProbePort = profile.firstPort
    private val lock = Any()
    private val serverIp = profile.serverIp
    private val health = DataPathHealth()
    private var handle = 0L
    @Volatile private var closed = false
    private val policy = service.getSharedPreferences("login_policy", 0)
    private val connectivity: ConnectivityManager? = service.getSystemService(ConnectivityManager::class.java)
    private val identity = profile.loginKey
    private val pin = challengePin(identity)
    private val legacy = identity.isNotEmpty() && !policy.getBoolean(pin, false) &&
        (tryLegacy || policy.getBoolean("verified-legacy/" + identity, false))
    private val started = SystemClock.elapsedRealtime()
    private var confirmed = false
    private var droppedEncodes = 0
    private var sendFailures = 0
    private var encodedDatagrams = 0
    private var sentDatagrams = 0
    private var receivedDatagrams = 0
    private var initialProbePath = 0L
    private var retiredPath = 0L
    private var legacyReplyPath = 0L
    private val pathGate = PhysicalPathRebindGate()

    private fun confirmedPort(): Int {
        val activePort = if (handle == 0L) 0 else ProtocolV2Native.port(handle)
        if (activePort != 0 && !confirmed && identity.isNotEmpty()) {
            val edit = policy.edit()
            if (legacy) edit.putBoolean("verified-legacy/" + identity, true)
            else edit.putBoolean(pin, true).remove("verified-legacy/" + identity)
            if (!edit.commit()) return 0
            confirmed = true
        }
        return activePort
    }

    fun sessionReady(): Boolean = synchronized(lock) {
        confirmedPort() != 0 && ProtocolV2Native.ready(handle)
    }

    /** Authenticated pre-session refusal; null means there is nothing to report. */
    fun refusal(): SessionRefusal? = synchronized(lock) {
        if (handle == 0L) return@synchronized null
        val reason = ProtocolV2Native.refusalReason(handle)
        if (reason == 0) return@synchronized null
        SessionRefusal(reason, ProtocolV2Native.refusalRetryAfterMs(handle))
    }

    private fun currentPath(): Long = if (handle == 0L || !ProtocolV2Native.ready(handle)) 0L
        else ProtocolV2Native.probePath(handle).takeUnless { it == retiredPath } ?: 0L

    fun dataPathReady(): Boolean = synchronized(lock) {
        val path = currentPath()
        path != 0L && ProtocolV2Native.authenticatedPath(handle, path, latestDecode = false)
    }

    fun legacyDataPathActive(): Boolean = synchronized(lock) {
        val path = currentPath()
        path != 0L && path == legacyReplyPath
    }

    fun dataPathNoResponse(now: Long): Boolean = synchronized(lock) {
        health.usePath(currentPath())
        health.noResponse(now)
    }

    fun physicalPathChanged(target: Network): Boolean {
        // Runs from the periodic check on the main thread, so it must not wait for a retry: one
        // probe keeps the loop responsive. A transient null leaves the confirmed path untouched
        // and the next periodic check measures again, which is how a short UNKNOWN is retried.
        val observed = physicalEgress(target)
        return synchronized(lock) { pathGate.requiresRebind(observed, SystemClock.elapsedRealtime()) }
    }

    /**
     * Keeps the authenticated session while the underlying network changes: the VPN
     * sockets are recreated on the new network and the native worker re-binds the
     * endpoint with RESUME instead of starting a new session.
     */
    fun rebind(target: Network) {
        check(!closed) { "Retired VPN capture" }
        val freshData = DatagramSocket(null)
        // The second constructor can fail; the first socket must not leak in that case.
        val freshControl = try {
            DatagramSocket(null)
        } catch (error: Throwable) {
            freshData.close()
            throw error
        }
        var previousData: DatagramSocket? = null
        var previousControl: DatagramSocket? = null
        try {
            try { freshData.receiveBufferSize = DATA_RECEIVE_BUFFER_BYTES }
            catch (_: SocketException) { Log.w(TAG, "UDP data receive buffer request rejected") }
            freshData.soTimeout = 150
            for (socket in listOf(freshData, freshControl)) {
                socket.bind(InetSocketAddress(0))
                check(service.protect(socket)) { "VPN socket protection failed" }
                if (BIND_TO_NETWORK) {
                    try {
                        target.bindSocket(socket)
                    } catch (error: Throwable) {
                        Log.w(TAG, "rebind bindSocket failed, using protect-only: ${error.javaClass.simpleName}")
                    }
                }
            }
            val path = measuredPhysicalEgress(target)
            val egress = path?.egress ?: PhysicalEgress.UNKNOWN
            val mobile = egress == PhysicalEgress.CELLULAR
            val warmup = udpWarmupConfig(service)
            // close() frees the native handle under the same lock, so the rebind call and the
            // publication of the new pair must both hold it: a concurrent close must neither
            // delete the handle mid-call nor leave the fresh sockets published after it ran.
            synchronized(lock) {
                check(!closed) { "Retired VPN capture" }
                check(handle != 0L) { "Retired VPN capture" }
                val previousPath = ProtocolV2Native.probePath(handle)
                val rebound = ParcelFileDescriptor.fromDatagramSocket(freshData).use { dataFd ->
                    ParcelFileDescriptor.fromDatagramSocket(freshControl).use { controlFd ->
                        ProtocolV2Native.rebind(handle, dataFd.fd, controlFd.fd, mobile,
                            warmup.count, warmup.size, warmup.fill, warmup.pauseMs, warmup.content)
                    }
                }
                check(rebound) { "Protocol v2 session rebind failed" }
                previousData = data
                previousControl = control
                data = freshData
                control = freshControl
                retiredPath = previousPath
                pathGate.confirm(path)
                health.usePath(0L)
                Log.i(TAG, "UDP sockets rebound to a new network local_port=${freshData.localPort} " +
                    "egress=${egress.label} egress_handle=${path?.networkHandle} mobile=$mobile warmup=${warmupLabel(warmup, mobile)}")
            }
        } catch (error: Throwable) {
            freshData.close()
            freshControl.close()
            throw error
        }
        previousData?.close()
        previousControl?.close()
    }

    fun mayTryLegacy(now: Long): Boolean = synchronized(lock) {
        confirmedPort() == 0 && !closed && !confirmed && !legacy && identity.isNotEmpty() &&
            now - started >= 30_000 && !policy.getBoolean(pin, false)
    }

    // UDP connect selects the route and source address without transmitting a packet. Use a
    // separate socket with the same protection and binding policy, leaving the session sockets
    // unconnected so their endpoints can change during negotiation and resume.
    private fun physicalEgress(target: Network): PhysicalPath? {
        val manager = connectivity ?: return null
        return try {
            val source = protectedRouteSource(target)
            val candidates = manager.allNetworks.mapNotNull { candidate ->
                val caps = manager.getNetworkCapabilities(candidate) ?: return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                val egress = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PhysicalEgress.WIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> PhysicalEgress.ETHERNET
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PhysicalEgress.CELLULAR
                    else -> PhysicalEgress.UNKNOWN
                }
                val link = manager.getLinkProperties(candidate)
                val addresses = link?.linkAddresses?.map { it.address }.orEmpty()
                PhysicalCandidate(candidate.networkHandle, egress, addresses, link?.interfaceName)
            }
            val sourceInterface = source?.let { runCatching { NetworkInterface.getByInetAddress(it)?.name }.getOrNull() }
            observePhysicalPath(candidates, source, sourceInterface)
        } catch (_: Exception) {
            null
        }
    }

    // Opening, rebinding and the periodic path check read the route from one probe.
    // Right after a network switch that probe can return no source before the new
    // interface is configured, so retry briefly instead of freezing UNKNOWN.
    private fun measuredPhysicalEgress(target: Network): PhysicalPath? =
        retryPhysicalMeasurement(PATH_PROBE_ATTEMPTS, PATH_PROBE_RETRY_MILLIS,
            { SystemClock.sleep(it) }) { physicalEgress(target) }

    private fun protectedRouteSource(target: Network): InetAddress? {
        return try {
            val socket = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, 0)
            try {
                ParcelFileDescriptor.dup(socket).use { fd ->
                    if (!service.protect(fd.fd)) return null
                    if (BIND_TO_NETWORK) runCatching { target.bindSocket(fd.fileDescriptor) }
                    Os.connect(fd.fileDescriptor, server, routeProbePort)
                    (Os.getsockname(fd.fileDescriptor) as? InetSocketAddress)?.address
                        ?.takeUnless { it.isAnyLocalAddress }
                }
            } finally {
                Os.close(socket)
            }
        } catch (error: Exception) {
            Log.i(TAG, "UDP route source lookup unavailable (${error.javaClass.simpleName})")
            null
        }
    }

    // The warmup tuple is read here (open) and again in rebind(); count 0 disables it.
    init {
        try {
            try { data.receiveBufferSize = DATA_RECEIVE_BUFFER_BYTES }
            catch (_: SocketException) { Log.w(TAG, "UDP data receive buffer request rejected") }
            data.soTimeout = 150
            for (socket in listOf(data, control)) {
                socket.bind(InetSocketAddress(0))
                check(service.protect(socket)) { "VPN socket protection failed" }
                // A/B: with bindSocket the kernel accepted our datagrams but they never reached
                // the wire, so route through the default network the way WireGuard does.
                if (BIND_TO_NETWORK) {
                    try {
                        initialNetwork.bindSocket(socket)
                    } catch (error: Throwable) {
                        Log.w(TAG, "bindSocket failed, using protect-only: ${error.javaClass.simpleName} ${error.message}")
                    }
                }
            }
            val initialPath = measuredPhysicalEgress(initialNetwork)
            pathGate.confirm(initialPath)
            val egress = initialPath?.egress ?: PhysicalEgress.UNKNOWN
            val mobile = egress == PhysicalEgress.CELLULAR
            val warmup = udpWarmupConfig(service)
            Log.i(TAG, "sockets ready bindToNetwork=$BIND_TO_NETWORK network=$initialNetwork " +
                "egress=${egress.label} egress_handle=${initialPath?.networkHandle} mobile=$mobile warmup=${warmupLabel(warmup, mobile)}")
            val effectiveBuffer = try { data.receiveBufferSize } catch (_: SocketException) { null }
            Log.i(TAG, "UDP data receive buffer requested=$DATA_RECEIVE_BUFFER_BYTES actual=$effectiveBuffer local_port=${data.localPort}")
            ParcelFileDescriptor.fromDatagramSocket(data).use { dataFd ->
                ParcelFileDescriptor.fromDatagramSocket(control).use { controlFd ->
                    handle = ProtocolV2Native.open(profile.invitation, profile.serverIp, dataFd.fd, controlFd.fd,
                        legacy, mobile, warmup.count, warmup.size, warmup.fill, warmup.pauseMs, warmup.content)
                }
            }
            check(handle != 0L) { "Cannot initialize protocol v2" }
        } catch (error: Throwable) { close(); throw error }
    }
    override val port: Int get() = synchronized(lock) { confirmedPort() }
    override fun encode(packet: ByteArray, port: Int): ByteArray? = synchronized(lock) {
        if (handle == 0L) return@synchronized null
        if (ProtocolV2Native.sendStale(handle)) throw SocketException("Tunnel send activity expired")
        val encoded = ProtocolV2Native.encode(handle, packet, port)
        if (encoded != null && encodedDatagrams < 3) {
            encodedDatagrams++
            Log.i(TAG, "encode ok inner=${packet.size} port=$port out=${encoded.size} snapshotPort=${ProtocolV2Native.port(handle)}")
        }
        if (encoded == null && droppedEncodes < 5) {
            droppedEncodes++
            Log.w(TAG, "encode dropped inner=${packet.size} port=$port snapshotPort=${ProtocolV2Native.port(handle)}")
        }
        return encoded
    }
    override fun decode(datagram: ByteArray, port: Int): ByteArray? = synchronized(lock) {
        if (handle == 0L) return@synchronized null
        if (confirmedPort() == 0) return@synchronized null
        val before = currentPath()
        val packet = ProtocolV2Native.decode(handle, datagram, port) ?: return@synchronized null
        val path = currentPath()
        health.usePath(path)
        if (path != 0L && ProtocolV2Native.authenticatedPath(handle, path, latestDecode = true)) health.replied()
        else if (path != 0L && path == before && packet.isNotEmpty() && ProtocolV2Native.legacyPath(handle, path)) {
            legacyReplyPath = path
            health.replied()
        }
        packet.takeUnless { it.isEmpty() }
    }
    override fun send(bytes: ByteArray, destinationPort: Int) {
        try {
            data.send(DatagramPacket(bytes, bytes.size, server, destinationPort))
            if (sentDatagrams < 3) {
                sentDatagrams++
                Log.i(TAG, "send ok port=$destinationPort size=${bytes.size} local=${data.localPort}")
            }
        } catch (error: Throwable) {
            if (sendFailures < 5) {
                sendFailures++
                Log.w(TAG, "send failed port=$destinationPort size=${bytes.size} reason=${error.javaClass.simpleName}")
            }
            throw error
        }
        synchronized(lock) {
            if (handle != 0L) {
                ProtocolV2Native.dataSent(handle, destinationPort)
                val path = currentPath()
                health.usePath(path)
                if (path != 0L) health.sent(SystemClock.elapsedRealtime())
            }
        }
    }
    fun checkDataPath(now: Long): Boolean = synchronized(lock) {
        if (handle == 0L) return@synchronized false
        if (ProtocolV2Native.sendStale(handle)) return@synchronized true
        val path = currentPath()
        health.usePath(path)
        if (path != 0L && path != initialProbePath && confirmedPort() != 0 &&
            ProtocolV2Native.ready(handle) && ProtocolV2Native.sendProbe(handle, path, serverIp)) {
            initialProbePath = path
            health.sent(now)
            return@synchronized false
        }
        if (path == 0L || path != initialProbePath) return@synchronized false
        health.check(now) {
            ProtocolV2Native.sendProbe(handle, path, serverIp).also { if (it) Log.i(TAG, "data probe sent path=$path") }
        }
    }
    override fun receive(): ReceivedDatagram? = receiveUntil { false }

    private fun receiveUntil(retired: () -> Boolean): ReceivedDatagram? {
        val packet = receivePacket
        while (!closed && !retired()) {
            packet.length = receiveBuffer.size
            val socket = data
            try { socket.receive(packet) }
            catch (_: SocketTimeoutException) { continue }
            catch (error: SocketException) {
                if (closed) return null
                // A rebind swaps the socket underneath the reader; retry on the new one.
                if (socket !== data) continue
                throw error
            }
            if (retired()) return null
            if (receivedDatagrams < 5) {
                receivedDatagrams++
                Log.i(TAG, "rx datagram size=${packet.length} from=${packet.address.hostAddress}:${packet.port}")
            }
            val address = packet.address.address
            val ip = if (address.size == 4) address.fold(0) { result, octet ->
                (result shl 8) or (octet.toInt() and 255)
            } else 0
            return ReceivedDatagram(receiveBuffer.copyOf(packet.length), ip, packet.port)
        }
        return null
    }

    /** An engine may end its readership while the controller keeps both VPN sockets open. */
    fun lease(): DatagramTransport = object : DatagramTransport {
        private val retired = AtomicBoolean()
        override fun receive() = receiveUntil(retired::get)
        override fun send(bytes: ByteArray, destinationPort: Int) {
            if (retired.get()) throw SocketException("Retired VPN capture")
            this@ProtocolV2Transport.send(bytes, destinationPort)
        }
        override fun close() { retired.set(true) }
    }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            if (handle != 0L) { confirmedPort(); ProtocolV2Native.close(handle); handle = 0L }
            data.close()
            control.close()
        }
    }
}

private const val TAG = "MigaUdpBuffer"
private const val DATA_RECEIVE_BUFFER_BYTES = 2 * 1024 * 1024
// Bounded retry (3 x 100 ms) for a route probe that returns no source during a handover.
private const val PATH_PROBE_ATTEMPTS = 3
private const val PATH_PROBE_RETRY_MILLIS = 100L
// Default for the mobile-path BIND warmup. One zero-filled 1000-byte datagram is the verified
// working configuration; the dialog keeps 0/1/6 and the count can be raised to 6 for A/B via
// vpn_diagnostics without a rebuild. Defaults: size 1000, fill 0x00, pause 150 ms.
internal const val UDP_PATH_WARMUP = true
private const val UDP_WARMUP_COUNT_KEY = "udp_path_warmup_count"
private const val UDP_WARMUP_SIZE_KEY = "udp_path_warmup_size"
private const val UDP_WARMUP_FILL_KEY = "udp_path_warmup_fill"
private const val UDP_WARMUP_PAUSE_KEY = "udp_path_warmup_pause"
private const val UDP_WARMUP_CONTENT_KEY = "udp_path_warmup_content"

internal data class UdpWarmupConfig(
    val count: Int,
    val size: Int,
    val fill: Int,
    val pauseMs: Int,
    val content: Int,
)

internal fun udpWarmupConfig(context: Context): UdpWarmupConfig {
    val prefs = context.getSharedPreferences("vpn_diagnostics", 0)
    val defaultCount = if (UDP_PATH_WARMUP) 1 else 0
    val rawCount = prefs.getInt(UDP_WARMUP_COUNT_KEY, defaultCount)
    val count = if (!UDP_PATH_WARMUP) 0 else when {
        rawCount <= 0 -> 0
        rawCount == 1 -> 1
        else -> 6
    }
    return UdpWarmupConfig(
        count = count,
        size = prefs.getInt(UDP_WARMUP_SIZE_KEY, 1000).coerceIn(1, 1400),
        fill = prefs.getInt(UDP_WARMUP_FILL_KEY, 0) and 0xFF,
        pauseMs = prefs.getInt(UDP_WARMUP_PAUSE_KEY, 150).coerceIn(0, 1000),
        content = if (prefs.getInt(UDP_WARMUP_CONTENT_KEY, 0) == 1) 1 else 0,
    )
}

internal fun setUdpWarmupConfig(context: Context, config: UdpWarmupConfig) {
    context.getSharedPreferences("vpn_diagnostics", 0).edit()
        .putInt(UDP_WARMUP_COUNT_KEY, config.count.coerceIn(0, 6))
        .putInt(UDP_WARMUP_SIZE_KEY, config.size.coerceIn(1, 1400))
        .putInt(UDP_WARMUP_FILL_KEY, config.fill and 0xFF)
        .putInt(UDP_WARMUP_PAUSE_KEY, config.pauseMs.coerceIn(0, 1000))
        .putInt(UDP_WARMUP_CONTENT_KEY, if (config.content == 1) 1 else 0)
        .apply()
}

internal fun warmupLabel(config: UdpWarmupConfig, enabled: Boolean = true): String =
    if (!enabled || config.count == 0) "выключена"
    else "${config.count}×${config.size} Б" +
        (if (config.count > 1) ", ${config.pauseMs} мс" else "") + ", " +
        (if (config.content == 1) "handshake" else "0x${config.fill.toString(16).padStart(2, '0')}")
// WireGuard routes through the default network with protect() only. Binding to a Network object
// makes sendto succeed while the datagrams are dropped once that object is replaced, so the
// binding is kept behind a switch until the route is proven on a live LTE session.
private const val BIND_TO_NETWORK = false

// SessionValidator builds the key from profile ID, pinned public key and client ID.
internal fun challengePin(loginKey: String) = "challenge/" + loginKey
