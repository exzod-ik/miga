package org.miga.android

import android.app.Instrumentation
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Bundle
import androidx.core.content.ContextCompat
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import org.miga.core.ConnectionState

internal class DualStackTunnel(private val test: Instrumentation, private val port: Int) {
    private val app = test.targetContext
    private val profile = "dualstack"
    private val request = 1818L

    suspend fun socketCheck(mode: String, recover: Boolean, stage: (String) -> Unit) {
        check(app.packageName == "org.miga.android.selfhosted.e2e" && mode in listOf("auto", "v2", "3.0"))
        stage("USB")
        val ticket = app.filesDir.resolve("dualstack.ticket").readText().trim()
        check(ticket.matches(Regex("[0-9a-f]{48}")))
        UsbRelay().use { relay ->
            val invitation = relay.open(port, ticket)
            val qr = parseServerQr(invitation)
            check(qr.address == "127.0.0.1" && qr.firstPort == 26010 && qr.lastPort == 26019)
            val server = SessionValidator.server(ServerProfile(profile, profile, qr.address, qr.firstPort,
                qr.lastPort, profile), InvitationSecret(invitation), mode)
            val network = checkNotNull(app.getSystemService(android.net.ConnectivityManager::class.java)?.activeNetwork)
            val transport = protocols.open(app, network, server, null)
            val received = java.util.concurrent.LinkedBlockingQueue<ByteArray>(8)
            val error = AtomicReference<Exception?>()
            val reader = thread(isDaemon = true) {
                try {
                    while (true) {
                        val packet = transport.receive() ?: break
                        if (packet.sourceIp != server.serverIp || packet.sourcePort != transport.port) continue
                        val decoded = transport.decode(packet.bytes, packet.sourcePort) ?: continue
                        check(received.offer(decoded))
                    }
                } catch (failure: Exception) { error.set(failure) }
            }
            try {
                stage("session")
                withTimeout(36000) {
                    while (!transport.sessionReady()) {
                        relay.checkHealth()
                        error.get()?.let { throw it }
                        delay(60)
                    }
                }
                for (round in 0..if (recover) 1 else 0) {
                    if (round == 1) {
                        stage("Resume")
                        transport.rebind(network, null)
                        withTimeout(35000) {
                            while (!transport.transportStatus().contains("поколение 2")) {
                                relay.checkHealth()
                                error.get()?.let { throw it }
                                delay(60)
                            }
                        }
                    }
                    for (v6 in listOf(false, true)) {
                        stage("UDP " + (if (v6) "IPv6" else "IPv4") + " round " + round)
                        val payload = ByteArray(48).also { java.security.SecureRandom().nextBytes(it) }
                        val original = udp(v6, payload)
                        val destination = transport.port
                        val wire = checkNotNull(transport.encode(original, destination))
                        transport.send(wire, destination)
                        val reply = checkNotNull(received.poll(6, java.util.concurrent.TimeUnit.SECONDS))
                        check(reply.size == original.size && reply.takeLast(48) == payload.toList())
                        val address = if (v6) 16 else 4
                        val offset = if (v6) 8 else 12
                        check(reply.sliceArray(offset + address until offset + 2 * address)
                            .contentEquals(original.sliceArray(offset until offset + address)))
                    }
                    delay(400)
                }
            } finally {
                transport.close()
                reader.join(2000)
                check(!reader.isAlive)
            }
        }
    }

    private fun udp(v6: Boolean, payload: ByteArray): ByteArray {
        val from = InetAddress.getByName(if (v6) "fd53:4d49:4741:1::2" else "10.254.83.2").address
        val to = InetAddress.getByName(if (v6) "2001:db8:18:2::9" else "192.88.99.9").address
        val header = if (v6) 40 else 20
        val length = 8 + payload.size
        val packet = java.nio.ByteBuffer.allocate(header + length)
        fun checksum(start: Int, size: Int, initial: Int = 0): Short {
            var sum = initial
            for (i in start until start + size step 2) sum += packet.getShort(i).toInt() and 65535
            while (sum > 65535) sum = (sum and 65535) + (sum ushr 16)
            return sum.inv().toShort()
        }
        if (v6) packet.putInt(0x60000000).putShort(length.toShort()).put(17).put(64)
        else packet.putShort(0x4500).putShort((header + length).toShort()).putInt(0).put(64).put(17).putShort(0)
        packet.put(from).put(to)
        if (!v6) packet.putShort(10, checksum(0, header))
        packet.putShort(31330).putShort(42018.toShort()).putShort(length.toShort()).putShort(0).put(payload)
        val check = checksum(header - from.size * 2, from.size * 2 + length, 17 + length)
        packet.putShort(header + 6, if (check.toInt() == 0) (-1).toShort() else check)
        return packet.array()
    }

    suspend fun run(directServer: Boolean, maximum: String, stage: (String) -> Unit) {
        stage("VPN consent")
        check(app.packageName == "org.miga.android.selfhosted.e2e" && VpnService.prepare(app) == null)
        val stop = app.filesDir.resolve("dualstack.stop")
        check(!stop.exists())
        stage(if (directServer) "public server" else "USB relay")
        val file = app.filesDir.resolve("dualstack.ticket")
        val ticket = file.readText().trim()
        check(file.delete())
        UsbRelay().use { relay ->
            val invitation = if (directServer) ticket else {
                require(ticket.matches(Regex("[0-9a-f]{48}")) && port in 1024..65535)
                relay.open(port, ticket)
            }
            val qr = parseServerQr(invitation)
            check(if (directServer) !qr.address.startsWith("127.") else qr.address == "127.0.0.1")
            check(qr.firstPort == 26010 && qr.lastPort == 26019)
            val server = SessionValidator.server(ServerProfile(profile, profile, qr.address, qr.firstPort,
                qr.lastPort, profile), InvitationSecret(invitation), ProtocolLimit.entries.single { it.value == maximum }.transport)
            val session = SessionSettings(mapOf(profile to server), mapOf("org.miga.android.devicechecks" to profile))
            stage("tunnel establishment")
            PendingSession.put(request, session)
            try {
                ContextCompat.startForegroundService(app, Intent(app, MigaVpnService::class.java)
                    .putExtra(MigaVpnService.EXTRA_REQUEST_ID, request))
                withTimeout(45_000) {
                    while (VpnState.status.value.servers[profile]?.state != ConnectionState.RUNNING) {
                        relay.checkHealth()
                        delay(100)
                    }
                }
                stage("device traffic")
                test.sendStatus(1, Bundle().apply { putString("dualstack", "ready") })
                val manager = checkNotNull(app.getSystemService(ConnectivityManager::class.java))
                var reported = ""
                withTimeout(75_000) {
                    while (!stop.exists()) {
                        relay.checkHealth()
                        val active = manager.activeNetwork
                        val caps = manager.getNetworkCapabilities(active)
                        val network = when {
                            caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) -> null
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                            else -> null
                        }
                        val ready = withContext(Dispatchers.Main) { MigaVpnService.current?.readyPath3(profile) }
                        if (network != null && ready != null && ready.first == active) {
                            val path = "$network/${ready.second}"
                            if (path != reported) {
                                test.sendStatus(1, Bundle().apply { putString("path", path) })
                                reported = path
                            }
                        }
                        delay(100)
                    }
                }
                withTimeout(5_000) {
                    VpnState.status.first { (it.servers[profile]?.stats?.received ?: 0) > 0 }
                }
                relay.checkHealth()
                stage("tunnel shutdown")
            } finally {
                PendingSession.discard(request)
                app.startService(Intent(app, MigaVpnService::class.java).setAction(MigaVpnService.ACTION_STOP))
                withTimeout(15_000) { VpnState.status.first { it.phase == Phase.STOPPED } }
            }
        }
    }
}

private class UsbRelay : Closeable {
    private val loopback = InetAddress.getByName("127.0.0.1")
    private val stream = Socket()
    private val ports = ConcurrentHashMap<Int, DatagramSocket>()
    private val failure = AtomicReference<Exception?>()

    fun checkHealth() {
        failure.get()?.let { throw it }
    }

    private fun worker(task: () -> Unit) = thread(isDaemon = true, name = "MIGA test relay") {
        try {
            task()
        } catch (error: Exception) {
            if (!stream.isClosed) failure.compareAndSet(null, error)
        }
    }

    suspend fun open(port: Int, ticket: String): String {
        stream.tcpNoDelay = true
        stream.soTimeout = 5000
        stream.connect(InetSocketAddress(loopback, port), 3000)
        val input = DataInputStream(stream.getInputStream())
        val output = DataOutputStream(stream.getOutputStream())
        output.writeBytes(ticket)
        val invitation = ByteArray(input.readUnsignedShort().also { require(it in 1..4096) })
        input.readFully(invitation)
        stream.soTimeout = 0
        worker {
            while (!stream.isClosed) {
                val server = input.readUnsignedShort()
                val client = input.readUnsignedShort()
                val size = input.readUnsignedShort()
                require(server >= 1024 && size <= 4096)
                if (size == 0) {
                    check(client == 0 && ports.size < 32 && !ports.containsKey(server))
                    val socket = DatagramSocket(server, loopback)
                    ports[server] = socket
                    if (stream.isClosed) socket.close() else worker { forward(server, socket, output) }
                } else {
                    val packet = ByteArray(size)
                    input.readFully(packet)
                    ports.getValue(server).send(DatagramPacket(packet, size, loopback, client))
                }
            }
        }
        withTimeout(5000) {
            while (!ports.containsKey(26010)) {
                checkHealth()
                delay(50)
            }
        }
        return invitation.decodeToString()
    }

    private fun forward(port: Int, socket: DatagramSocket, output: DataOutputStream) {
        val bytes = ByteArray(4096)
        while (!socket.isClosed) {
            val packet = DatagramPacket(bytes, bytes.size)
            socket.receive(packet)
            if (packet.length == 0) continue
            synchronized(output) {
                output.writeShort(port)
                output.writeShort(packet.port)
                output.writeShort(packet.length)
                output.write(bytes, 0, packet.length)
            }
        }
    }

    override fun close() {
        stream.close()
        ports.values.forEach { it.close() }
    }
}
