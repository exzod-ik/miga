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

inline PacketContext FromWinDivert(const WINDIVERT_ADDRESS& value) {
    return {value.Timestamp, {value.Network.IfIdx, value.Network.SubIfIdx},
        value.Outbound != 0, value.Loopback != 0, value.IPv6 != 0,
        value.IPChecksum != 0, value.TCPChecksum != 0, value.UDPChecksum != 0,
        value.Impostor != 0, value.Sniffed != 0};
}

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

inline bool SubmitWinDivert(HANDLE network, AsyncTunnelSender& sender, const IpBatch& batch,
    AsyncTunnelSender::Completion completion) {
    auto address = ToWinDivert(batch.address);
    std::array<WINDIVERT_ADDRESS, 64> fragments;
    if (batch.count > fragments.size() || !batch.count) {
        if (completion) completion(false);
        return false;
    }
    const auto* addresses = &address;
    if (batch.count > 1) {
        std::fill_n(fragments.begin(), batch.count, address);
        addresses = fragments.data();
    }
    if (completion)
        return sender.SendObserved(network, batch.data, batch.size, addresses, batch.count, std::move(completion),
            batch.timing, batch.direct);
    return sender.Send(network, batch.data, batch.size, addresses, batch.count, batch.timing, batch.direct);
}
}
