package org.miga.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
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

internal class ProtocolV2Transport(private val context: Context, initialNetwork: Network, initialProfile: ServerSession,
                                   initialPath: PhysicalPath?) : ProtocolTransport {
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
    private val limitToV20 = profile.transport == "2.0"
    private val legacy = limitToV20 || (profile.protocol != "2.1" && (identity.isEmpty() || !policy.getBoolean(pin, false)))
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

    private val v3Pin = "transport3/" + identity
    private val require3 = profile.transport == "3.0" ||
        (profile.transport == "auto" && identity.isNotEmpty() && policy.getBoolean(v3Pin, false))
    private val recovery3 = V3Recovery(SystemClock.elapsedRealtime())
    private var active3: ProtocolV3Path? = null
    private var candidate3: ProtocolV3Path? = null
    private var candidateNetwork: Network? = null
    private var pendingTcp: PendingTcp? = null

    private fun flushTcp(path: ProtocolV3Path, started: Long) {
        val now = SystemClock.elapsedRealtime()
        var sent = 0
        try {
            pendingTcp?.drain(now) { packet ->
                val bytes = path.encode(packet) ?: return@drain
                path.socket.send(DatagramPacket(bytes, bytes.size, server, path.port))
                sent++
            }
        } catch (_: java.io.IOException) {
            Log.w(TAG, "Resume TCP send failed")
        }
        if (sent > 0) health.sent(now)
        Log.i(TAG, "Resume confirmed in ${now - started} ms, deferred TCP sent=$sent")
    }

    private fun activate3() {
        if (handle != 0L) {
            ProtocolV2Native.close(handle)
            handle = 0L
        }
        control.close()
        if (service != null && !BIND_TO_NETWORK && !server.isLoopbackAddress) boundNetwork.bindSocket(data)
        active3 = ProtocolV3Path(profile, data, server)
        confirmed = false
        health.usePath(0L)
    }

    private fun rebind3(target: Network, path: PhysicalPath?, previous: ProtocolV3Path) {
        candidate3?.let {
            if (candidateNetwork == target || !it.awaitingChallenge) return
            candidate3 = null
            candidateNetwork = null
            it.close(false)
        }
        if (target == boundNetwork && connectivity?.getNetworkCapabilities(target) == null) return
        val started = SystemClock.elapsedRealtime()
        val socket = DatagramSocket(null)
        try {
            socket.soTimeout = 150
            socket.receiveBufferSize = DATA_RECEIVE_BUFFER_BYTES
            socket.bind(InetSocketAddress(0))
            check((service ?: MigaVpnService.current)?.protect(socket) != false)
            if (!server.isLoopbackAddress) target.bindSocket(socket)
            val next = ProtocolV3Path(profile, socket, server, previous)
            recovery3.resuming(started)
            candidate3 = next
            candidateNetwork = target
            kotlin.concurrent.thread(name = "MIGA Resume") {
                val buffer = ByteArray(65508)
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    while (true) {
                        synchronized(lock) {
                            if (closed || candidate3 !== next || active3 !== previous) return@thread
                            next.tick()
                            if (next.failed) return@thread
                        }
                        try {
                            packet.length = buffer.size
                            socket.receive(packet)
                        } catch (_: SocketTimeoutException) { continue }
                        if (packet.address != server || packet.port != next.port) continue
                        synchronized(lock) {
                            if (closed || candidate3 !== next || active3 !== previous) return@thread
                            next.receive(buffer.copyOf(packet.length))
                            if (next.generation != 0L) {
                                data = socket
                                active3 = next
                                candidate3 = null
                                candidateNetwork = null
                                boundNetwork = target
                                pathGate.confirm(path)
                                recovery3.resumed(SystemClock.elapsedRealtime())
                                health.replied()
                                health.usePath(next.generation)
                                previous.close(false)
                                flushTcp(next, started)
                                return@thread
                            }
                        }
                    }
                } catch (_: java.io.IOException) {
                    Log.w(TAG, "Resume socket unavailable")
                } finally {
                    synchronized(lock) {
                        if (candidate3 === next) {
                            recovery3.resumeFailed(SystemClock.elapsedRealtime())
                            Log.w(TAG, "MIGA 3.0 Resume failed: ${next.status}, verifying active path")
                            candidate3 = null
                            candidateNetwork = null
                            next.close(false)
                        }
                    }
                }
            }
        } catch (error: Exception) {
            candidate3?.close(false)
            candidate3 = null
            candidateNetwork = null
            socket.close()
            recovery3.resumeFailed(SystemClock.elapsedRealtime())
            Log.w(TAG, "Resume preparation failed")
        }
    }

    private fun confirmedPort(): Int {
        active3?.let { path ->
            if (candidate3?.committing == true || path.generation == 0L) return 0
            if (!confirmed) {
                if (identity.isNotEmpty() && !policy.edit().putBoolean(v3Pin, true).commit()) return 0
                confirmed = true
                Log.i(TAG, "MIGA 3.0 " + path.status)
            }
            return path.port
        }
        val activePort = if (handle == 0L) 0 else ProtocolV2Native.port(handle)
        if (activePort != 0 && !confirmed) {
            if (identity.isNotEmpty() && ProtocolV2Native.hasNegotiatedUpgrade(handle)) {
                if (!policy.edit().putBoolean(pin, true).remove("verified-legacy/" + identity).commit()) return 0
            }
            confirmed = true
        }
        return activePort
    }

    override fun transportStatus(): String = synchronized(lock) {
        val current = candidate3 ?: active3
        if (current != null) {
            val status = current.status
            val message = when {
                status.startsWith("ready/") -> "поколение " + current.generation +
                    if (status.endsWith("/dual")) " · IPv4 + IPv6" else " · IPv4"
                status.startsWith("phase/") -> listOf("запуск", "запрос NONCE", "Allocate", "ChannelBind",
                    "Noise", "привязка", "проба", "Commit", "статус Commit", "готово", "ошибка",
                    "Commit не подтверждён", "закрыто").getOrNull(status.substringAfter('/').toIntOrNull() ?: -1) ?: "подключение"
                else -> status
            }
            "MIGA 3.0 · $message"
        } else if (handle != 0L && ProtocolV2Native.ready(handle)) {
            if (!legacy || ProtocolV2Native.hasNegotiatedUpgrade(handle)) "MIGA 2.1" else "MIGA 2.0"
        } else ""
    }

    override fun sessionReady(): Boolean = synchronized(lock) {
        !recovery3.restart && confirmedPort() != 0 && (active3 != null || ProtocolV2Native.ready(handle))
    }

    override suspend fun requestSessionAdmin(operation: java.util.UUID, command: ByteArray,
                                    isCurrent: () -> Boolean): JSONObject = administrationLock.withLock {
        val path = synchronized(lock) { active3 }
        if (path != null) {
            synchronized(lock) {
                requireAdministrationRoute(isCurrent)
                if (closed || active3 !== path || candidate3 != null || !path.request(operation, command))
                    throw AdministrationPreflightError("session_not_ready")
            }
            val deadline = SystemClock.elapsedRealtime() + 4200
            while (SystemClock.elapsedRealtime() < deadline) {
                kotlinx.coroutines.delay(35)
                val answer = synchronized(lock) {
                    if (closed || active3 !== path || !isCurrent()) throw AdministrationError("operation_outcome_unknown")
                    path.reply()
                }
                if (answer != null) return@withLock JSONObject(answer.toString(Charsets.UTF_8))
            }
            throw AdministrationError("operation_outcome_unknown")
        }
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

    override fun setControlPorts(updated: ServerSession) = synchronized(lock) {
        profile = updated
        if (handle != 0L) ProtocolV2Native.setControlPorts(handle, updated.firstPort, updated.lastPort)
    }

    override fun checkAdministrationUdp(ticket: JSONObject, confirmEntry: Boolean, isCurrent: () -> Boolean): Boolean {
        val network = synchronized(lock) { if (closed) return false else boundNetwork }
        return checkAdministrationUdp(server, ticket, confirmEntry, routeProbePort, isCurrent) { socket ->
            requireAdministrationRoute(isCurrent)
            check((service ?: MigaVpnService.current)?.protect(socket) != false)
            network.bindSocket(socket)
        }
    }

    override fun refusal(): SessionRefusal? = synchronized(lock) {
        if (handle == 0L) return@synchronized null
        val reason = ProtocolV2Native.refusalReason(handle)
        if (reason == 0) return@synchronized null
        SessionRefusal(reason, ProtocolV2Native.refusalRetryAfterMs(handle))
    }

    private fun currentPath(): Long = if (handle == 0L || !ProtocolV2Native.ready(handle)) 0L
        else ProtocolV2Native.probePath(handle).takeUnless { it == retiredPath } ?: 0L

    override fun dataPathReady(): Boolean = synchronized(lock) {
        if (active3 != null) return@synchronized confirmedPort() != 0
        val path = currentPath()
        path != 0L && ProtocolV2Native.authenticatedPath(handle, path, latestDecode = false)
    }

    override fun legacyDataPathActive(): Boolean = synchronized(lock) {
        val path = currentPath()
        path != 0L && path == legacyReplyPath
    }

    override fun dataPathNoResponse(now: Long): Boolean = synchronized(lock) {
        val path = currentPath()
        if (active3 != null) {
            health.usePath(active3!!.generation)
            return@synchronized candidate3 == null && health.noResponse(now, false)
        }
        health.usePath(path)
        val passiveOnly = path != 0L && path != initialProbePath && ProtocolV2Native.legacyPath(handle, path)
        health.noResponse(now, passiveOnly)
    }

    override fun readyPath3(): Pair<Network, Long>? = synchronized(lock) {
        val path = active3 ?: return@synchronized null
        if (closed || candidate3 != null || !confirmed || path.generation == 0L) null
        else boundNetwork to path.generation
    }

    override fun updatePhysicalPath(target: Network, observed: PhysicalPath?): Boolean = synchronized(lock) {
        val now = SystemClock.elapsedRealtime()
        if (active3 != null) {
            val next = candidate3
            if (next != null) candidateNetwork != target && next.awaitingChallenge
            else pathGate.requiresBoundRebind(boundNetwork.networkHandle, target.networkHandle, observed, now)
        } else {
            if (service != null && !BIND_TO_NETWORK && !confirmed && profile.transport == "auto") boundNetwork = target
            pathGate.requiresRebind(observed, now)
        }
    }

    override fun rebind(target: Network, path: PhysicalPath?) {
        check(!closed) { "Retired VPN capture" }
        synchronized(lock) {
            check(!closed)
            active3?.let { rebind3(target, path, it); return }
        }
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

    init {
        try {
            try { data.receiveBufferSize = DATA_RECEIVE_BUFFER_BYTES }
            catch (_: SocketException) { Log.w(TAG, "UDP data receive buffer request rejected") }
            data.soTimeout = 150
            for (socket in if (require3) listOf(data) else listOf(data, control)) {
                socket.bind(InetSocketAddress(0))
                check((service ?: MigaVpnService.current)?.protect(socket) != false) { "VPN socket protection failed" }
                if (service == null && !server.isLoopbackAddress) initialNetwork.bindSocket(socket)
                else if (BIND_TO_NETWORK) {
                    try {
                        initialNetwork.bindSocket(socket)
                    } catch (error: Throwable) {
                        Log.w(TAG, "bindSocket failed, using protect-only: ${error.javaClass.simpleName} ${error.message}")
                    }
                }
            }
            pathGate.confirm(initialPath)
            val egress = initialPath?.egress ?: PhysicalEgress.UNKNOWN
            val mobile = egress == PhysicalEgress.CELLULAR
            val warmup = udpWarmupConfig(context)
            Log.i(TAG, "sockets ready bindToNetwork=$BIND_TO_NETWORK network=$initialNetwork " +
                "egress=${egress.label} egress_handle=${initialPath?.networkHandle} mobile=$mobile warmup=${warmupLabel(warmup, mobile)}")
            val effectiveBuffer = try { data.receiveBufferSize } catch (_: SocketException) { null }
            Log.i(TAG, "UDP data receive buffer requested=$DATA_RECEIVE_BUFFER_BYTES actual=$effectiveBuffer local_port=${data.localPort}")
            if ((limitToV20 || profile.transport == "v2") && identity.isNotEmpty()) policy.edit().remove(v3Pin).apply()
            if (require3) activate3()
            else ParcelFileDescriptor.fromDatagramSocket(data).use { dataFd ->
                ParcelFileDescriptor.fromDatagramSocket(control).use { controlFd ->
                    handle = ProtocolV2Native.open(profile.invitation, profile.serverIp, dataFd.fd, controlFd.fd,
                        legacy, mobile, warmup.count, warmup.size, warmup.fill, warmup.pauseMs, warmup.content,
                        profile.transport == "auto", limitToV20)
                }
            }
            check(active3 != null || handle != 0L) { "Cannot initialize MIGA transport" }
        } catch (error: Throwable) { close(); throw error }
    }
    override val port: Int get() = synchronized(lock) { confirmedPort() }
    override fun encode(packet: ByteArray, port: Int): ByteArray? = synchronized(lock) {
        active3?.let { return@synchronized if (port != 0 && port == confirmedPort()) it.encode(packet) else null }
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
        active3?.let {
            if (port != it.port || candidate3?.committing == true) return@synchronized null
            val ip = it.receive(datagram)
            health.usePath(it.generation)
            if (it.replied() || ip != null) {
                recovery3.replied(SystemClock.elapsedRealtime())
                health.replied()
            }
            return@synchronized ip
        }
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
            active3?.let {
                health.usePath(it.generation)
                health.sent(SystemClock.elapsedRealtime())
            }
            if (handle != 0L) {
                ProtocolV2Native.dataSent(handle, destinationPort)
                val path = currentPath()
                health.usePath(path)
                if (path != 0L) health.sent(SystemClock.elapsedRealtime())
            }
        }
    }
    override fun checkDataPath(now: Long): Boolean = synchronized(lock) {
        active3?.let {
            val generation = it.generation
            if (generation == 0L) return@synchronized it.failed
            if (recovery3.verifying) return@synchronized recovery3.restart
            health.usePath(generation)
            return@synchronized health.check(now) {
                it.queueProbe().also { queued -> if (queued) Log.i(TAG, "MIGA 3.0 data probe queued") }
            }
        }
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
            val socket = synchronized(lock) {
                if (closed || retired()) return null
                if (handle != 0L && ProtocolV2Native.transfer(handle)) activate3()
                active3?.let {
                    val now = SystemClock.elapsedRealtime()
                    pendingTcp?.expire(now)
                    if (confirmed) when (recovery3.check(now)) {
                        V3Recovery.Action.RESTART -> {
                            Log.w(TAG, "MIGA 3.0 recovery expired, opening a new session")
                            return null
                        }
                        V3Recovery.Action.PROBE -> if (it.queueProbe()) {
                            recovery3.probeSent()
                            Log.i(TAG, "MIGA 3.0 recovery probe queued")
                        }
                        else -> Unit
                    }
                    it.tick()
                    if (it.failed) throw SocketException("MIGA 3.0 " + it.status)
                }
                data
            }
            try { socket.receive(packet) }
            catch (_: SocketTimeoutException) { continue }
            catch (error: SocketException) {
                if (closed) return null
                if (socket !== data) continue
                throw error
            }
            val receivedAt = System.nanoTime()
            if (retired()) return null
            if (synchronized(lock) {
                val path3 = active3
                if (closed || socket !== data) true
                else if (path3 == null) false
                else if (packet.address != server || packet.port != path3.port) true
                else if (path3.generation == 0L) {
                    path3.receive(receiveBuffer.copyOf(packet.length))
                    confirmedPort()
                    true
                } else false
            }) continue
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

    override fun lease(): DatagramTransport = object : DatagramTransport {
        private val retired = AtomicBoolean()
        private val deferred = PendingTcp()
        override fun deferTcp(packet: ByteArray): Boolean = synchronized(lock) {
            if (retired.get() || closed || !confirmed || active3 == null) return@synchronized false
            pendingTcp = deferred
            deferred.offer(packet, SystemClock.elapsedRealtime())
        }
        override fun receive() = receiveUntil(retired::get)
        override fun send(bytes: ByteArray, destinationPort: Int) = sendOnLease(bytes, destinationPort, null)
        override fun send(bytes: ByteArray, destinationPort: Int, submittedAtNanos: LongArray) =
            sendOnLease(bytes, destinationPort, submittedAtNanos)
        private fun sendOnLease(bytes: ByteArray, destinationPort: Int, submittedAtNanos: LongArray?) {
            if (retired.get()) throw SocketException("Retired VPN capture")
            sendPacket(bytes, destinationPort, submittedAtNanos)
        }
        override fun close() = synchronized(lock) {
            retired.set(true)
            deferred.clear()
            if (pendingTcp === deferred) pendingTcp = null
        }
    }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            candidate3?.close(false)
            candidate3 = null
            candidateNetwork = null
            pendingTcp?.clear()
            pendingTcp = null
            active3?.close(true)
            active3 = null
            if (handle != 0L) { confirmedPort(); ProtocolV2Native.close(handle); handle = 0L }
            data.close()
            control.close()
        }
    }
}

private const val TAG = "MigaUdpBuffer"
private const val DATA_RECEIVE_BUFFER_BYTES = 2 * 1024 * 1024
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
internal const val BIND_TO_NETWORK = false

internal fun challengePin(loginKey: String) = "challenge/" + loginKey
