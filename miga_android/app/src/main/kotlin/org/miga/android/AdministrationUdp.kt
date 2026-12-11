package org.miga.android

import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal fun checkAdministrationUdp(server: InetAddress, ticket: JSONObject, confirmControlEntry: Boolean,
                                    expectedPort: Int? = null, isCurrent: () -> Boolean,
                                    socketFactory: () -> DatagramSocket = { DatagramSocket(null) },
                                    bind: (DatagramSocket) -> Unit): Boolean {
    val entryPort = ticket.getInt(if (confirmControlEntry) "bootstrap_port" else "port")
    val scheduled = if (confirmControlEntry) {
        val values = ticket.getJSONArray("scheduled_ports")
        require(values.length() in 1..2)
        List(values.length()) { values.getInt(it) }
    } else emptyList()
    val id = Base64.getUrlDecoder().decode(ticket.getString("id"))
    val key = Base64.getUrlDecoder().decode(ticket.getString("key"))
    try {
        require(id.size == 16 && key.size == 32 &&
            (if (confirmControlEntry) entryPort in 1024..65535 &&
                scheduled.distinct().size == scheduled.size && scheduled.all { it in 1024..65535 && it != entryPort }
            else entryPort in 1024..65535 && (expectedPort == null || entryPort == expectedPort)))
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        val random = SecureRandom()
        fun tag(direction: Byte, body: ByteArray, previous: ByteArray?): ByteArray {
            mac.update(direction)
            if (previous != null) mac.update(previous)
            mac.update(body, 0, 352)
            return mac.doFinal()
        }
        fun newMessage(direction: Byte, previous: ByteArray?): ByteArray {
            val message = ByteArray(384).also(random::nextBytes)
            id.copyInto(message)
            tag(direction, message, previous).copyInto(message, 352)
            return message
        }
        socketFactory().use { probe ->
            probe.bind(InetSocketAddress(0))
            bind(probe)
            probe.soTimeout = 2500
            fun send(bytes: ByteArray) {
                val packet = DatagramPacket(bytes, bytes.size)
                requireAdministrationRoute(isCurrent)
                probe.send(packet)
            }
            fun exchange(port: Int, direction: Byte, replyDirection: Byte, previous: ByteArray?): ByteArray? {
                probe.connect(server, port)
                val request = newMessage(direction, previous)
                send(request)
                val response = DatagramPacket(ByteArray(request.size + 1), request.size + 1)
                probe.receive(response)
                if (response.length != request.size) return null
                val expected = tag(replyDirection, response.data, request.copyOfRange(352, 384))
                return expected.takeIf { MessageDigest.isEqual(it, response.data.copyOfRange(352, 384)) }
            }
            val ready = exchange(entryPort, if (confirmControlEntry) 2 else 0,
                if (confirmControlEntry) 3 else 1, null) ?: return false
            for (port in scheduled) {
                val path = exchange(port, 4, 5, ready) ?: return false
                val ack = newMessage(6, path)
                repeat(3) {
                    send(ack)
                    if (it < 2) Thread.sleep(50)
                }
            }
            return true
        }
    } catch (_: java.io.IOException) {
        return false
    } finally {
        key.fill(0)
    }
}
