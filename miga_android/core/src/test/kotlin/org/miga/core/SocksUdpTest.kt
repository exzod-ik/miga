package org.miga.core

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class SocksUdpTest {
    @Test fun ipv4AndIpv6DatagramsRoundTripAndRejectShortHeaders() {
        for (host in listOf("192.0.2.10", "2001:db8:1:2:3:4:5:6")) {
            val address = InetAddress.getByName(host)
            val bytes = byteArrayOf(0, 0, 0, if (address.address.size == 16) 4 else 1) +
                address.address + byteArrayOf(1, -69, 10, 20, 30)
            val packet = requireNotNull(SocksUdp.decode(bytes, bytes.size))
            assertEquals(address, packet.address)
            assertEquals(443, packet.port)
            assertEquals(3, packet.length)
            assertArrayEquals(bytes, SocksUdp.encode(packet))
            for (length in 0 until packet.offset) assertNull(SocksUdp.decode(bytes, length))
            bytes[2] = 1
            assertNull(SocksUdp.decode(bytes, bytes.size))
        }
    }
}
