#include "PacketTypes.h"
#include <algorithm>

bool ReadSocketPacket(const uint8_t* packet, size_t length, SocketTuple& tuple, bool& syn,
    TcpPacketState* tcp) {
    if (!packet || length < 20) return false;
    const bool v6 = (packet[0] >> 4) == 6;
    if (v6 ? length < 40 : (packet[0] >> 4) != 4) return false;
    const size_t ihl = v6 ? 40 : (packet[0] & 15) * 4;
    const size_t total = v6 ? 40 + (size_t(packet[4]) << 8) + packet[5] : (size_t(packet[2]) << 8) | packet[3];
    if (ihl < 20 || total > length || total < ihl || (!v6 && ((packet[6] & 31) != 0 || packet[7] != 0))) return false;
    const auto protocol = packet[v6 ? 6 : 9];
    if (protocol != 6 && protocol != 17) return false;
    if (total - ihl < (protocol == 6 ? 20u : 8u)) return false;
    if (protocol == 6) {
        const size_t tcpLength = (packet[ihl + 12] >> 4) * 4;
        if (tcpLength < 20 || tcpLength > total - ihl) return false;
    }
    if (protocol == 17) {
        const size_t udpLength = (size_t(packet[ihl + 4]) << 8) | packet[ihl + 5];
        if (udpLength < 8 || udpLength > total - ihl || (v6 && udpLength != total - ihl)) return false;
    }
    const auto ip = [&](size_t offset) {
        return (uint32_t(packet[offset]) << 24) | (uint32_t(packet[offset + 1]) << 16) |
            (uint32_t(packet[offset + 2]) << 8) | packet[offset + 3];
    };
    const auto port = [&](size_t offset) {
        return static_cast<uint16_t>((unsigned(packet[offset]) << 8) | packet[offset + 1]);
    };
    tuple = { protocol, v6 ? 0 : ip(12), port(ihl), v6 ? 0 : ip(16), port(ihl + 2), v6 };
    if (v6) {
        std::copy_n(packet + 8, 16, tuple.local6.begin());
        std::copy_n(packet + 24, 16, tuple.remote6.begin());
    }
    syn = protocol == 6 && (packet[ihl + 13] & 2) != 0;
    if (tcp) {
        *tcp = {};
        if (protocol == 6) *tcp = { ip(ihl + 4), ip(ihl + 8), packet[ihl + 13] };
    }
    return true;
}

bool FlowKey::operator==(const FlowKey& o) const {
    return proto == o.proto && srcIp == o.srcIp && srcPort == o.srcPort &&
        dstIp == o.dstIp && dstPort == o.dstPort && ipv6 == o.ipv6 &&
        (!ipv6 || (src6 == o.src6 && dst6 == o.dst6));
}

FlowKey FlowKey::From(const SocketTuple& tuple) {
    return { tuple.protocol, tuple.localIp, tuple.localPort, tuple.remoteIp, tuple.remotePort, tuple.ipv6, tuple.local6, tuple.remote6 };
}

size_t FlowKeyHash::operator()(const FlowKey& key) const {
    size_t hash = key.proto;
    for (auto value : { key.srcIp, uint32_t(key.srcPort), key.dstIp, uint32_t(key.dstPort) })
        hash ^= std::hash<uint32_t>()(value) + 0x9e3779b9 + (hash << 6) + (hash >> 2);
    if (key.ipv6) {
        for (auto byte : key.src6) hash = (hash ^ byte) * 16777619u;
        for (auto byte : key.dst6) hash = (hash ^ byte) * 16777619u;
    }
    return hash;
}
