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

internal class ProtocolV2Transport(service: VpnService, val network: Network, profile: ServerSession, tryLegacy: Boolean = false) : DatagramTransport, SessionCodec {
    private val data = DatagramSocket(null)
    private val control = DatagramSocket(null)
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
                network.bindSocket(socket)
            }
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
        ProtocolV2Native.encode(handle, packet, port)
    }
    override fun decode(datagram: ByteArray, port: Int): ByteArray? = synchronized(lock) {
        if (handle == 0L) return@synchronized null
        if (confirmedPort() == 0) return@synchronized null
        val packet = ProtocolV2Native.decode(handle, datagram, port) ?: return@synchronized null
        health.replied()
        packet.takeUnless { it.isEmpty() }
    }
    override fun send(bytes: ByteArray, destinationPort: Int) {
        data.send(DatagramPacket(bytes, bytes.size, server, destinationPort))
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
        health.check(now, generation) { ProtocolV2Native.sendProbe(handle, generation, serverIp) }
    }
    override fun receive(): ReceivedDatagram? = receiveUntil { false }

    private fun receiveUntil(retired: () -> Boolean): ReceivedDatagram? {
        val packet = receivePacket
        while (!closed && !retired()) {
            packet.length = receiveBuffer.size
            try { data.receive(packet) }
            catch (_: SocketTimeoutException) { continue }
            catch (error: SocketException) { if (closed) return null else throw error }
            if (retired()) return null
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

// SessionValidator builds the key from profile ID, pinned public key and client ID.
internal fun challengePin(loginKey: String) = "challenge/" + loginKey
