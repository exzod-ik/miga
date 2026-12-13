package org.miga.android

import android.app.Instrumentation
import android.content.Intent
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import org.miga.core.ConnectionState

internal class DualStackTunnel(private val test: Instrumentation, private val port: Int) {
    private val app = test.targetContext
    private val profile = "dualstack"
    private val request = 1818L

    suspend fun run(stage: (String) -> Unit) {
        stage("VPN consent")
        check(app.packageName == "org.miga.android.e2e" && VpnService.prepare(app) == null)
        val stop = app.filesDir.resolve("dualstack.stop")
        check(!stop.exists())
        stage("USB relay")
        val ticket = app.filesDir.resolve("dualstack.ticket").readText().trim()
        require(ticket.matches(Regex("[0-9a-f]{48}")) && port in 1024..65535)
        UsbRelay().use { relay ->
            val invitation = relay.open(port, ticket)
            val qr = parseServerQr(invitation)
            check(qr.address == "127.0.0.1" && qr.firstPort == 26010 && qr.lastPort == 26019)
            val server = SessionValidator.server(ServerProfile(profile, profile, qr.address, qr.firstPort,
                qr.lastPort, profile), InvitationSecret(invitation))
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
                withTimeout(75_000) {
                    while (!stop.exists()) {
                        relay.checkHealth()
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
