#pragma once

#include "AsyncTunnelSender.h"
#include "TunnelRouteCache.h"
#include "runtime/RuntimeTypes.h"

namespace miga::runtime {
struct IpBatch {
    const uint8_t* data;
    size_t size;
    PacketContext address;
    bool direct = false;
    const AsyncTunnelSender::Timing* timing = nullptr;
    size_t count = 1;
    const TunnelRouteCache::Path* path = nullptr;
};

using PacketOutput = std::function<bool(const IpBatch&, AsyncTunnelSender::Completion)>;

inline WINDIVERT_ADDRESS ToWinDivert(const PacketContext& value) {
    WINDIVERT_ADDRESS address{};
    address.Timestamp = value.Timestamp;
    address.Network = {value.Network.IfIdx, value.Network.SubIfIdx};
    address.Outbound = value.Outbound;
    address.Loopback = value.Loopback;
    address.IPv6 = value.IPv6;
    address.IPChecksum = value.IPChecksum;
    address.TCPChecksum = value.TCPChecksum;
    address.UDPChecksum = value.UDPChecksum;
    address.Impostor = value.Impostor;
    address.Sniffed = value.Sniffed;
    return address;
}

inline bool UpdateChecksums(uint8_t* data, UINT length, PacketContext& context) {
    auto address = ToWinDivert(context);
    if (!WinDivertHelperCalcChecksums(data, length, &address, 0)) return false;
    context.IPChecksum = address.IPChecksum != 0;
    context.TCPChecksum = address.TCPChecksum != 0;
    context.UDPChecksum = address.UDPChecksum != 0;
    return true;
}
}
