package org.miga.android.devicechecks

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.SystemClock
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom

class DualStackProbe : Instrumentation() {
    private val random = SecureRandom()
    private val result = Bundle()
    private val local4 = InetAddress.getByName("10.254.83.2")
    private val local6 = InetAddress.getByName("fd53:4d49:4741:1::2")
    private val echo4 = InetAddress.getByName("192.88.99.9")
    private val echo6 = InetAddress.getByName("2001:db8:18:2::9")
    private var stage = "foreground"
    private var continuity = false

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        continuity = arguments?.getString("continuity") == "true"
        start()
    }

    override fun onStart() {
        var activity: Activity? = null
        val code = try {
            activity = startActivitySync(Intent(targetContext, CheckActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            stage = "VPN routes"
            val manager = targetContext.getSystemService(ConnectivityManager::class.java)
            val deadline = SystemClock.elapsedRealtime() + 10_000
            while (!hasRoutes(manager)) {
                check(SystemClock.elapsedRealtime() < deadline)
                Thread.sleep(100)
            }
            if (continuity) {
                stage = "TCP continuity"
                TcpContinuity(this).run(echo4, local4, echo6, local6, result)
            } else {
                echo("v4", echo4, local4)
                dns(1, echo4)
                dns(28, echo6)
                echo("v6", echo6, local6)
            }
            check(hasRoutes(manager))
            Activity.RESULT_OK
        } catch (failure: Exception) {
            result.putString("failed", "$stage (${failure.javaClass.simpleName})")
            Activity.RESULT_CANCELED
        } finally {
            runOnMainSync { activity?.finish() }
        }
        finish(code, result)
    }

    private fun hasRoutes(manager: ConnectivityManager): Boolean {
        val network = manager.activeNetwork ?: return false
        val links = manager.getLinkProperties(network) ?: return false
        return manager.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
            listOf(local4, local6).all { ip -> links.linkAddresses.any { it.address == ip } } &&
            listOf(echo4, echo6).all { ip -> links.routes.any { it.matches(ip) } }
    }

    private fun echo(family: String, address: InetAddress, local: InetAddress) {
        val endpoint = InetSocketAddress(address, 42018)
        for (size in listOf(48, 4096, 1200)) {
            val tcp = size == 4096
            stage = "$family-${if (tcp) "tcp" else "udp"}-$size"
            val payload = ByteArray(size).also(random::nextBytes)
            val reply = if (tcp) Socket().use { socket ->
                socket.soTimeout = 5000
                socket.connect(endpoint, 5000)
                check(socket.localAddress == local)
                socket.getOutputStream().write(payload)
                val bytes = ByteArray(size)
                DataInputStream(socket.getInputStream()).readFully(bytes)
                bytes
            } else exchange(endpoint, local, payload)
            check(reply.contentEquals(payload))
            record(payload)
        }
    }

    private fun exchange(endpoint: InetSocketAddress, local: InetAddress, request: ByteArray): ByteArray =
        DatagramSocket().use { socket ->
            socket.soTimeout = 4000
            socket.connect(endpoint)
            check(socket.localAddress == local)
            socket.send(DatagramPacket(request, request.size))
            val reply = DatagramPacket(ByteArray(2048), 2048)
            socket.receive(reply)
            reply.data.copyOf(reply.length)
        }

    private fun dns(type: Int, expected: InetAddress) {
        stage = if (type == 1) "dns-A" else "dns-AAAA"
        val id = ByteArray(2).also(random::nextBytes)
        val nonce = ByteArray(8).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        val question = "\u0010$nonce\u0007issue18\u0004test".toByteArray() + byteArrayOf(0, 0, type.toByte(), 0, 1)
        val query = id + byteArrayOf(1, 0, 0, 1, 0, 0, 0, 0, 0, 0) + question
        val reply = exchange(InetSocketAddress("1.1.1.1", 53), local4, query)
        val answer = id + byteArrayOf(0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0) + question +
            byteArrayOf(0xc0.toByte(), 12, 0, type.toByte(), 0, 1, 0, 0, 0, 10, 0, expected.address.size.toByte()) +
            expected.address
        check(reply.contentEquals(answer))
        record(query.copyOfRange(id.size, query.size))
    }

    private fun record(bytes: ByteArray) {
        result.putString(stage, MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) })
    }
}
