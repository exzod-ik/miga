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
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.function.BooleanSupplier
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import org.miga.core.DatagramTransport
import org.miga.core.ReceivedDatagram
import org.miga.core.SessionCodec

internal data class SessionRefusal(val reason: Int, val retryAfterMs: Int)

internal class ProtocolV2Transport(private val context: Context, initialNetwork: Network, initialProfile: ServerSession) : DatagramTransport, SessionCodec {
    private val service = context as? VpnService
    @Volatile private var profile = initialProfile
    @Volatile private var data = DatagramSocket(null)
    @Volatile private var control = DatagramSocket(null)
    private val receiveBuffer = ByteArray(65508)
    private val receivePacket = DatagramPacket(receiveBuffer, receiveBuffer.size)
    private val server = InetAddress.getByAddress(profile.serverAddress.split('.').map { it.toInt().toByte() }.toByteArray())
    private val routeProbePort get() = profile.firstPort
    private val lock = Any()
    private val administrationLock = Mutex()
    private val serverIp = profile.serverIp
    private val health = DataPathHealth()
    private var handle = 0L
    private var boundNetwork = initialNetwork
    @Volatile private var closed = false
    private val policy = context.getSharedPreferences("login_policy", 0)
    private val connectivity: ConnectivityManager? = context.getSystemService(ConnectivityManager::class.java)
    private val identity = profile.loginKey
    private val pin = challengePin(identity)
    private val legacy = profile.protocol != "2.1" && (identity.isEmpty() || !policy.getBoolean(pin, false))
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
        if (activePort != 0 && !confirmed) {
            if (identity.isNotEmpty() && ProtocolV2Native.hasNegotiatedUpgrade(handle)) {
                if (!policy.edit().putBoolean(pin, true).remove("verified-legacy/" + identity).commit()) return 0
            }
            confirmed = true
        }
        return activePort
    }

    fun sessionReady(): Boolean = synchronized(lock) {
        confirmedPort() != 0 && ProtocolV2Native.ready(handle)
    }

    suspend fun requestSessionAdmin(operation: java.util.UUID, command: ByteArray,
                                    isCurrent: () -> Boolean): JSONObject = administrationLock.withLock {
        val dispatch = IntArray(1)
        val authorization = BooleanSupplier(isCurrent)
        val (session, datagramLimit) = synchronized(lock) {
            if (closed || handle == 0L) throw AdministrationPreflightError("session_not_ready")
            val link = connectivity?.getLinkProperties(boundNetwork)
            val mtu = link?.mtu?.takeIf { it > 0 }
                ?: link?.interfaceName?.let { runCatching { NetworkInterface.getByName(it)?.mtu }.getOrNull() }
                ?: 0
            val limit = if (mtu > 0) (mtu - 28).coerceAtLeast(0) else -1
            requireAdministrationRoute(isCurrent)
            ProtocolV2Native.retainAdminSession(handle) to limit
        }
        if (session == 0L) throw AdministrationPreflightError("session_not_ready")
        val response = ProtocolV2Native.sessionAdmin(session, operation.mostSignificantBits, operation.leastSignificantBits,
            datagramLimit, command, authorization, dispatch)
        val parsed = response?.let { runCatching { JSONObject(it.toString(Charsets.UTF_8)) }.getOrNull() }
        sessionAdminReply(dispatch.single(), parsed)
    }

    fun setControlPorts(updated: ServerSession) = synchronized(lock) {
        profile = updated
        if (handle != 0L) ProtocolV2Native.setControlPorts(handle, updated.firstPort, updated.lastPort)
    }

    fun checkAdministrationUdp(ticket: JSONObject, confirmEntry: Boolean, isCurrent: () -> Boolean): Boolean {
        val network = synchronized(lock) { if (closed) return false else boundNetwork }
        return checkAdministrationUdp(server, ticket, confirmEntry, routeProbePort, isCurrent) { socket ->
            requireAdministrationRoute(isCurrent)
            check((service ?: MigaVpnService.current)?.protect(socket) != false)
            network.bindSocket(socket)
        }
    }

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
        val observed = physicalEgress(target)
        return synchronized(lock) { pathGate.requiresRebind(observed, SystemClock.elapsedRealtime()) }
    }

    fun rebind(target: Network) {
        check(!closed) { "Retired VPN capture" }
        val freshData = DatagramSocket(null)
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
                check(service?.protect(socket) ?: true) { "VPN socket protection failed" }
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
            val warmup = udpWarmupConfig(context)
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
                boundNetwork = target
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

    private fun physicalEgress(target: Network): PhysicalPath? {
        val manager = connectivity ?: return null
        return try {
            val source = protectedRouteSource(target)
            val candidates = manager.availableNetworks().mapNotNull { candidate ->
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

    private fun measuredPhysicalEgress(target: Network): PhysicalPath? =
        retryPhysicalMeasurement(PATH_PROBE_ATTEMPTS, PATH_PROBE_RETRY_MILLIS,
            { SystemClock.sleep(it) }) { physicalEgress(target) }

    private fun protectedRouteSource(target: Network): InetAddress? {
        return try {
            val socket = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_DGRAM, 0)
            try {
                ParcelFileDescriptor.dup(socket).use { fd ->
                    if ((service ?: MigaVpnService.current)?.protect(fd.fd) == false) return null
                    if (service == null) target.bindSocket(fd.fileDescriptor)
                    else if (BIND_TO_NETWORK) runCatching { target.bindSocket(fd.fileDescriptor) }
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

    init {
        try {
            try { data.receiveBufferSize = DATA_RECEIVE_BUFFER_BYTES }
            catch (_: SocketException) { Log.w(TAG, "UDP data receive buffer request rejected") }
            data.soTimeout = 150
            for (socket in listOf(data, control)) {
                socket.bind(InetSocketAddress(0))
                check((service ?: MigaVpnService.current)?.protect(socket) != false) { "VPN socket protection failed" }
                if (service == null) initialNetwork.bindSocket(socket)
                else if (BIND_TO_NETWORK) {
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
            val warmup = udpWarmupConfig(context)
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
    override fun decode(datagram: ByteArray, port: Int): ByteArray? = decodePacket(datagram, port, null)

    override fun decode(datagram: ByteArray, port: Int, receivedAtNanos: LongArray): ByteArray? =
        decodePacket(datagram, port, receivedAtNanos)

    private fun decodePacket(datagram: ByteArray, port: Int, receivedAtNanos: LongArray?): ByteArray? = synchronized(lock) {
        if (handle == 0L) return@synchronized null
        if (confirmedPort() == 0) return@synchronized null
        val before = currentPath()
        val packet = ProtocolV2Native.decode(handle, datagram, port, receivedAtNanos) ?: return@synchronized null
        val path = currentPath()
        health.usePath(path)
        if (path != 0L && ProtocolV2Native.authenticatedPath(handle, path, latestDecode = true)) health.replied()
        else if (path != 0L && path == before && packet.isNotEmpty() && ProtocolV2Native.legacyPath(handle, path)) {
            legacyReplyPath = path
            health.replied()
        }
        packet.takeUnless { it.isEmpty() }
    }
    override fun send(bytes: ByteArray, destinationPort: Int) = sendPacket(bytes, destinationPort, null)

    override fun send(bytes: ByteArray, destinationPort: Int, submittedAtNanos: LongArray) =
        sendPacket(bytes, destinationPort, submittedAtNanos)

    private fun sendPacket(bytes: ByteArray, destinationPort: Int, submittedAtNanos: LongArray?) {
        try {
            val packet = DatagramPacket(bytes, bytes.size, server, destinationPort)
            submittedAtNanos?.set(0, System.nanoTime())
            data.send(packet)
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
                if (socket !== data) continue
                throw error
            }
            val receivedAt = System.nanoTime()
            if (retired()) return null
            if (receivedDatagrams < 5) {
                receivedDatagrams++
                Log.i(TAG, "rx datagram size=${packet.length} from=${packet.address.hostAddress}:${packet.port}")
            }
            val address = packet.address.address
            val ip = if (address.size == 4) address.fold(0) { result, octet ->
                (result shl 8) or (octet.toInt() and 255)
            } else 0
            return ReceivedDatagram(receiveBuffer.copyOf(packet.length), ip, packet.port, receivedAt)
        }
        return null
    }

    fun lease(): DatagramTransport = object : DatagramTransport {
        private val retired = AtomicBoolean()
        override fun receive() = receiveUntil(retired::get)
        override fun send(bytes: ByteArray, destinationPort: Int) = sendOnLease(bytes, destinationPort, null)
        override fun send(bytes: ByteArray, destinationPort: Int, submittedAtNanos: LongArray) =
            sendOnLease(bytes, destinationPort, submittedAtNanos)
        private fun sendOnLease(bytes: ByteArray, destinationPort: Int, submittedAtNanos: LongArray?) {
            if (retired.get()) throw SocketException("Retired VPN capture")
            sendPacket(bytes, destinationPort, submittedAtNanos)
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
private const val PATH_PROBE_ATTEMPTS = 3
private const val PATH_PROBE_RETRY_MILLIS = 100L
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
private const val BIND_TO_NETWORK = false

internal fun challengePin(loginKey: String) = "challenge/" + loginKey
