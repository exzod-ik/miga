package org.miga.android

import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import java.net.DatagramSocket
import java.net.DatagramPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import org.miga.core.DatagramTransport
import org.miga.core.ReceivedDatagram
import org.miga.core.SessionCodec

internal class ProtocolV2Transport(private val service: VpnService, initialNetwork: Network, profile: ServerSession, tryLegacy: Boolean = false) : DatagramTransport, SessionCodec {
    // Swapped by rebind while the reader is inside receive(), so the reference must be visible
    // across threads; the swap itself happens under the same lock as close().
    @Volatile private var data = DatagramSocket(null)
    @Volatile private var control = DatagramSocket(null)
    @Volatile private var network: Network = initialNetwork
    val currentNetwork: Network get() = network
    private val receiveBuffer = ByteArray(65508)
    private val receivePacket = DatagramPacket(receiveBuffer, receiveBuffer.size)
    private val server = InetAddress.getByAddress(profile.serverAddress.split('.').map { it.toInt().toByte() }.toByteArray())
    private val lock = Any()
    private val serverIp = profile.serverIp
    private val health = DataPathHealth()
    private var handle = 0L
    @Volatile private var closed = false
    private val policy = service.getSharedPreferences("login_policy", 0)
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
            // close() frees the native handle under the same lock, so the rebind call and the
            // publication of the new pair must both hold it: a concurrent close must neither
            // delete the handle mid-call nor leave the fresh sockets published after it ran.
            synchronized(lock) {
                check(!closed) { "Retired VPN capture" }
                check(handle != 0L) { "Retired VPN capture" }
                val rebound = ParcelFileDescriptor.fromDatagramSocket(freshData).use { dataFd ->
                    ParcelFileDescriptor.fromDatagramSocket(freshControl).use { controlFd ->
                        ProtocolV2Native.rebind(handle, dataFd.fd, controlFd.fd)
                    }
                }
                check(rebound) { "Protocol v2 session rebind failed" }
                previousData = data
                previousControl = control
                data = freshData
                control = freshControl
                network = target
            }
        } catch (error: Throwable) {
            freshData.close()
            freshControl.close()
            throw error
        }
        previousData?.close()
        previousControl?.close()
        Log.i(TAG, "UDP sockets rebound to a new network local_port=${freshData.localPort}")
    }

    fun mayTryLegacy(now: Long): Boolean = synchronized(lock) {
        confirmedPort() == 0 && !closed && !confirmed && !legacy && identity.isNotEmpty() &&
            now - started >= 30_000 && !policy.getBoolean(pin, false)
    }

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
                        network.bindSocket(socket)
                    } catch (error: Throwable) {
                        Log.w(TAG, "bindSocket failed, using protect-only: ${error.javaClass.simpleName} ${error.message}")
                    }
                }
            }
            Log.i(TAG, "sockets ready bindToNetwork=$BIND_TO_NETWORK network=$network")
            val effectiveBuffer = try { data.receiveBufferSize } catch (_: SocketException) { null }
            Log.i(TAG, "UDP data receive buffer requested=$DATA_RECEIVE_BUFFER_BYTES actual=$effectiveBuffer local_port=${data.localPort}")
            ParcelFileDescriptor.fromDatagramSocket(data).use { dataFd ->
                ParcelFileDescriptor.fromDatagramSocket(control).use { controlFd ->
                    handle = ProtocolV2Native.open(profile.invitation, profile.serverIp, dataFd.fd, controlFd.fd, legacy)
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
        val packet = ProtocolV2Native.decode(handle, datagram, port) ?: return@synchronized null
        health.replied()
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
                health.sent(SystemClock.elapsedRealtime())
            }
        }
    }
    fun checkDataPath(now: Long): Boolean = synchronized(lock) {
        if (handle == 0L) return@synchronized false
        if (ProtocolV2Native.sendStale(handle)) return@synchronized true
        val generation = ProtocolV2Native.probeGeneration(handle)
        health.check(now, generation) {
            ProtocolV2Native.sendProbe(handle, generation, serverIp)
            Log.i(TAG, "data probe sent generation=$generation")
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
// WireGuard routes through the default network with protect() only. Binding to a Network object
// makes sendto succeed while the datagrams are dropped once that object is replaced, so the
// binding is kept behind a switch until the route is proven on a live LTE session.
private const val BIND_TO_NETWORK = false

// SessionValidator builds the key from profile ID, pinned public key and client ID.
internal fun challengePin(loginKey: String) = "challenge/" + loginKey
