package org.miga.core

fun interface Clock { fun elapsedMillis(): Long }

data class FlowKey(val protocol: Int, val sourceIp: Int, val sourcePort: Int, val destinationIp: Int, val destinationPort: Int) {
    fun reverse() = FlowKey(protocol, destinationIp, destinationPort, sourceIp, sourcePort)

    companion object {
        fun from(packet: Ipv4Packet): FlowKey {
            val bytes = packet.bytes
            fun address(offset: Int): Int = (Ipv4Packet.u16(bytes, offset) shl 16) or Ipv4Packet.u16(bytes, offset + 2)
            return FlowKey(packet.protocol, address(12), packet.sourcePort, address(16), packet.destinationPort)
        }
    }
}
