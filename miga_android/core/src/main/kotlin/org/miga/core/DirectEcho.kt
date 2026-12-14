package org.miga.core

import org.miga.core.Ipv4Packet.Companion.put16
import org.miga.core.Ipv4Packet.Companion.u16
import org.miga.core.Ipv4Packet.Companion.u8

class DirectEcho private constructor(private val packet: ByteArray, private val header: Int, val ipv6: Boolean) {
    val destination = IpAddress.read(packet, if (ipv6) 24 else 16, ipv6)
    val hopLimit = u8(packet, if (ipv6) 7 else 8)
    val message = packet.copyOfRange(header, packet.size)

    internal fun restore(reply: ByteArray): ByteArray? {
        if (reply.size != message.size || u8(reply, 0) != (if (ipv6) 129 else 0) || u8(reply, 1) != 0) return null
        for (i in 6 until reply.size) if (reply[i] != packet[header + i]) return null
        val result = packet.copyOf()
        val source = if (ipv6) 8 else 12
        val target = if (ipv6) 24 else 16
        packet.copyInto(result, source, target, if (ipv6) 40 else 20)
        packet.copyInto(result, target, source, target)
        reply.copyInto(result, header)
        put16(result, header + 4, u16(packet, header + 4))
        put16(result, header + 2, 0)
        put16(result, header + 2, Checksum.echo(result, header, ipv6))
        if (!ipv6) Checksum.writeIpv4(result, header)
        return result
    }

    companion object {
        internal fun parse(packet: ByteArray): DirectEcho? {
            if (packet.size < 28) return null
            val ipv6 = u8(packet, 0) ushr 4 == 6
            val header = if (ipv6) {
                if (packet.size < 48 || u16(packet, 4) != packet.size - 40 || u8(packet, 6) != 58 ||
                    u8(packet, 7) == 0 || u8(packet, 40) != 128) return null
                40
            } else {
                val length = (u8(packet, 0) and 15) * 4
                if (u8(packet, 0) ushr 4 != 4 || length < 20 || length + 8 > packet.size ||
                    u16(packet, 2) != packet.size || u16(packet, 6) and 0xbfff != 0 ||
                    u8(packet, 8) == 0 || u8(packet, 9) != 1 || u8(packet, length) != 8 ||
                    !Checksum.valid(packet, 0, length)) return null
                length
            }
            if (u8(packet, header + 1) != 0 || Checksum.echo(packet, header, ipv6) != 0) return null
            return DirectEcho(packet, header, ipv6).takeIf { PublicRoutes.isPublic(it.destination) }
        }
    }
}
