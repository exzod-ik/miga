package org.miga.core

import java.net.Inet6Address
import java.net.InetAddress

fun interface Clock { fun elapsedMillis(): Long }

data class IpAddress(val ipv4: Int, val ipv6: Inet6Address? = null) {
    fun inet(): InetAddress = ipv6 ?: InetAddress.getByAddress(ByteArray(4) { (ipv4 ushr (24 - it * 8)).toByte() })

    companion object {
        fun read(bytes: ByteArray, offset: Int, v6: Boolean): IpAddress =
            if (v6) IpAddress(0, Inet6Address.getByAddress(null, bytes.copyOfRange(offset, offset + 16), -1))
            else IpAddress((Ipv4Packet.u16(bytes, offset) shl 16) or Ipv4Packet.u16(bytes, offset + 2))
    }
}

data class FlowKey(val protocol: Int, val source: IpAddress, val sourcePort: Int, val destination: IpAddress, val destinationPort: Int) {
    val sourceIp get() = source.ipv4
    val destinationIp get() = destination.ipv4
    fun reverse() = FlowKey(protocol, destination, destinationPort, source, sourcePort)

    companion object {
        fun from(packet: Ipv4Packet): FlowKey {
            val v6 = packet.ipv6
            return FlowKey(packet.protocol, IpAddress.read(packet.bytes, if (v6) 8 else 12, v6), packet.sourcePort,
                IpAddress.read(packet.bytes, if (v6) 24 else 16, v6), packet.destinationPort)
        }
    }
}
