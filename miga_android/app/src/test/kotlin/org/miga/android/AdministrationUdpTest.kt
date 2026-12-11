package org.miga.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketAddress
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class AdministrationUdpTest {
    private val entry = 20001
    private val scheduled = 20002
    private val key = ByteArray(32) { it.toByte() }
    private val encoder = Base64.getUrlEncoder()
    private val baseTicket = JSONObject().put("id", encoder.encodeToString(ByteArray(16)))
        .put("key", encoder.encodeToString(key))

    @Test
    fun checkStopsBeforeFirstProbeWhenChannelChangesAfterBinding() {
        val socket = RecordingSocket(confirm = false)
        var current = true
        val ticket = JSONObject(baseTicket.toString()).put("port", entry)
        val failure = assertThrows(AdministrationPreflightError::class.java) {
            checkAdministrationUdp(InetAddress.getLoopbackAddress(), ticket, false, isCurrent = { current },
                socketFactory = { socket }) { current = false }
        }
        assertEquals("admin_route_changed", failure.code)
        assertEquals(emptyList<Int>(), socket.sentPorts)
    }

    @Test
    fun confirmationChecksPriorityBeforeHelloCheckAndEveryAck() {
        val ticket = JSONObject(baseTicket.toString()).put("bootstrap_port", entry)
            .put("scheduled_ports", JSONArray(listOf(scheduled)))
        val expected = listOf(entry, scheduled, scheduled, scheduled, scheduled)
        for (allow in expected.indices) {
            val socket = RecordingSocket(confirm = true)
            val failure = assertThrows(AdministrationPreflightError::class.java) {
                checkAdministrationUdp(InetAddress.getLoopbackAddress(), ticket, true,
                    isCurrent = { socket.sentPorts.size < allow }, socketFactory = { socket }) {}
            }
            assertEquals("admin_route_changed", failure.code)
            assertEquals(expected.take(allow), socket.sentPorts)
        }
        val socket = RecordingSocket(confirm = true)
        assertEquals(true, checkAdministrationUdp(InetAddress.getLoopbackAddress(), ticket, true,
            isCurrent = { true }, socketFactory = { socket }) {})
        assertEquals(expected, socket.sentPorts)
    }

    private inner class RecordingSocket(private val confirm: Boolean) : DatagramSocket(null as SocketAddress?) {
        val sentPorts = mutableListOf<Int>()
        private var destination = 0
        private var request: ByteArray? = null

        override fun bind(address: SocketAddress?) = Unit
        override fun connect(address: InetAddress?, port: Int) { destination = port }
        override fun setSoTimeout(timeout: Int) = Unit

        override fun send(packet: DatagramPacket) {
            sentPorts.add(destination)
            request = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
        }

        override fun receive(packet: DatagramPacket) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            val direction = if (!confirm) 1 else if (destination == entry) 3 else 5
            mac.update(direction.toByte())
            mac.update(checkNotNull(request).copyOfRange(352, 384))
            val response = ByteArray(384)
            mac.update(response, 0, 352)
            mac.doFinal().copyInto(response, 352)
            packet.setData(response)
        }
    }
}
