package org.miga.core

/** Local TUN policy. This does not claim a measured physical path MTU. */
object TunnelPacketLimits {
    // 1280 keeps the outer IPv4 packet (1324) below the effective path MTU of mobile
    // carriers, where GTP/UDP encapsulation commonly shortens a 1500-byte link to 1400
    // or less. Oversized outer datagrams are silently discarded on those paths.
    const val TUN_MTU = 1280
    const val MAX_INNER_PACKET = TUN_MTU
    // The wire payload adds the 8-byte v2 header and the 8-byte data authentication tag.
    const val MAX_WIRE_PAYLOAD = MAX_INNER_PACKET + 8 + 8
    const val RECEIVE_BUFFER = MAX_WIRE_PAYLOAD + 1 // Sentinel detects oversized datagrams.
    const val OUTER_IPV4_UDP_OVERHEAD = 28
    const val MAX_OUTER_IPV4_PACKET = MAX_WIRE_PAYLOAD + OUTER_IPV4_UDP_OVERHEAD
    const val TUNNEL_MAX_MSS = 1280
}
