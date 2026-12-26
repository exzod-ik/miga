#include "../src/WinpkFilter.h"
#include <cassert>
#include <iostream>

using namespace miga::runtime;

static HANDLE adapter = reinterpret_cast<HANDLE>(1);
static DWORD mode;
static bool rejectMode;
static HANDLE eventHandle;
static std::vector<STATIC_FILTER> rules;

BOOL __stdcall GetAdapterMode(HANDLE, PADAPTER_MODE value) {
    assert(value->hAdapterHandle == adapter);
    value->dwFlags = mode;
    return TRUE;
}

BOOL __stdcall SetAdapterMode(HANDLE, PADAPTER_MODE value) {
    if (rejectMode) return FALSE;
    mode = value->dwFlags;
    return TRUE;
}

BOOL __stdcall SetPacketEvent(HANDLE, HANDLE, HANDLE event) {
    eventHandle = event;
    return TRUE;
}

BOOL __stdcall GetPacketFilterTableSize(HANDLE, PDWORD size) {
    *size = static_cast<DWORD>(rules.size());
    return TRUE;
}

BOOL __stdcall SetPacketFilterTable(HANDLE, PSTATIC_FILTER_TABLE value) {
    rules.assign(value->m_StaticFilters, value->m_StaticFilters + value->m_TableSize);
    return TRUE;
}

BOOL __stdcall GetPacketFilterTable(HANDLE, PSTATIC_FILTER_TABLE value) {
    if (value->m_TableSize != rules.size()) return FALSE;
    std::copy(rules.begin(), rules.end(), value->m_StaticFilters);
    return TRUE;
}

BOOL __stdcall ResetPacketFilterTable(HANDLE) {
    rules.clear();
    return TRUE;
}

void __stdcall CloseFilterDriver(HANDLE) {}

static std::vector<unsigned> sent, received;
static bool drained;
static std::vector<uint8_t> wire;
BOOL __stdcall GetAdapterPacketQueueSize(HANDLE, HANDLE, PDWORD queued) {
    *queued = 0;
    return TRUE;
}
BOOL __stdcall ReadPackets(HANDLE, PETH_M_REQUEST request) {
    assert(request->dwPacketsNumber == 64);
    if (drained) return FALSE;
    request->dwPacketsSuccess = 5;
    for (unsigned i = 0; i < 5; ++i) {
        auto& frame = *request->EthPacket[i].Buffer;
        frame.m_dwDeviceFlags = i % 2 ? PACKET_FLAG_ON_RECEIVE : PACKET_FLAG_ON_SEND;
        frame.m_Length = 64;
        auto* bytes = frame.m_IBuffer;
        bytes[0] = static_cast<UCHAR>(i);
        bytes[12] = 8;
        bytes[14] = 0x45;
        bytes[17] = 28;
        bytes[23] = 17;
        bytes[39] = 8;
    }
    return TRUE;
}

BOOL __stdcall SendPacketsToAdapter(HANDLE, PETH_M_REQUEST request) {
    if (request->dwPacketsNumber == 1) {
        auto& frame = *request->EthPacket[0].Buffer;
        wire.assign(frame.m_IBuffer, frame.m_IBuffer + frame.m_Length);
        return TRUE;
    }
    assert(request->dwPacketsNumber == 2);
    for (unsigned i = 0; i < 2; ++i) sent.push_back(request->EthPacket[i].Buffer->m_IBuffer[0]);
    return TRUE;
}

BOOL __stdcall SendPacketsToMstcp(HANDLE, PETH_M_REQUEST request) {
    if (request->dwPacketsNumber == 1) {
        auto& frame = *request->EthPacket[0].Buffer;
        wire.assign(frame.m_IBuffer, frame.m_IBuffer + frame.m_Length);
        return TRUE;
    }
    assert(request->dwPacketsNumber == 2);
    for (unsigned i = 0; i < 2; ++i) received.push_back(request->EthPacket[i].Buffer->m_IBuffer[0]);
    return TRUE;
}

int main() {
    WinpkFilter io;
    mode = MSTCP_FLAG_SENT_LISTEN;
    assert(!io.Bind(adapter, adapter, 7));
    assert(mode == MSTCP_FLAG_SENT_LISTEN && !eventHandle && rules.empty());
    mode = 0;
    rules.emplace_back().m_FilterAction = FILTER_PACKET_DROP;
    assert(!io.Bind(adapter, adapter, 7));
    assert(rules.size() == 1 && rules.front().m_FilterAction == FILTER_PACKET_DROP && !eventHandle && !mode);
    rules.clear();
    rejectMode = true;
    assert(!io.Bind(adapter, adapter, 7));
    assert(!mode && !eventHandle && rules.empty());
    rejectMode = false;
    assert(io.Bind(adapter, adapter, 7));
    assert(mode == (MSTCP_FLAG_SENT_TUNNEL | MSTCP_FLAG_RECV_TUNNEL) && eventHandle);
    assert(rules.size() == 4 && rules.back().m_FilterAction == FILTER_PACKET_PASS);
    assert(rules.front().m_FilterAction == FILTER_PACKET_REDIRECT);
    assert(rules[1].m_FilterAction == FILTER_PACKET_PASS && rules[1].m_NetworkFilter.m_IPv6.m_Protocol == 58);
    unsigned packets = 0;
    assert(io.Read([&](uint8_t* bytes, size_t size, PacketContext address) {
        assert(size == 28 && address.Network.IfIdx == 7);
        if (++packets == 3) return;
        assert(io.Submit({bytes, size, address}, {}));
    }));
    assert(io.Flush());
    assert(packets == 5);
    assert((sent == std::vector<unsigned>{0, 4}));
    assert((received == std::vector<unsigned>{1, 3}));
    PacketContext outer{};
    outer.Outbound = true;
    uint8_t udp[28]{0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 2, 203, 0, 113, 1,
        0xff, 1, 0x10, 0, 0, 8};
    TunnelRouteCache::Path path{htonl(0xc0000202), 3, htonl(0xc0000201)};
    IpBatch datagram{udp, sizeof udp, outer, false, nullptr, 1, &path};
    assert(!io.Submit(datagram, {}));
    path.index = 7;
    path.sourceMac = {2, 1, 2, 3, 4, 5};
    path.nextMac = {2, 6, 7, 8, 9, 10};
    assert(io.Submit(datagram, {}));
    assert(io.Flush());
    std::vector<uint8_t> expected{2, 6, 7, 8, 9, 10, 2, 1, 2, 3, 4, 5, 8, 0};
    expected.insert(expected.end(), udp, udp + sizeof udp);
    assert(wire == expected);
    udp[17] = 9;
    path.index = 8;
    assert(!io.Submit(datagram, {}));
    path.index = 7;
    udp[3] = 29;
    assert(!io.Submit(datagram, {}));
    udp[3] = 28;
    udp[25] = 9;
    assert(!io.Submit(datagram, {}));
    assert(io.Flush() && wire == expected);
    const auto now = Clock::now();
    TunnelRouteCache::Route current{path, 1500, 8, now};
    assert(current.Ready(8, now));
    assert(!current.Ready(9, now));
    assert(!current.Ready(8, now + std::chrono::seconds(5)));
    current.path.nextMac = {};
    assert(!current.Ready(8, now));
    PacketContext reply{};
    reply.Network.IfIdx = 7;
    reply.ethernet.header[12] = 8;
    reply.IPv6 = true;
    uint8_t inner[48]{0x60, 0, 0, 0, 0, 8, 17, 64};
    assert(io.Submit({inner, sizeof inner, reply}, {}));
    assert(io.Flush());
    assert(wire.size() == 62 && wire[12] == 0x86 && wire[13] == 0xdd && wire[14] == 0x60);
    drained = true;
    assert(io.Read([](uint8_t*, size_t, PacketContext) { assert(false); }));
    io.Close();
    assert(!mode && !eventHandle && rules.empty());
    assert(io.Bind(adapter, adapter, 7));
    rules[0].m_FilterAction = FILTER_PACKET_DROP;
    mode = MSTCP_FLAG_RECV_LISTEN;
    io.Close();
    assert(mode == MSTCP_FLAG_RECV_LISTEN && rules[0].m_FilterAction == FILTER_PACKET_DROP);
    std::cout << "WinpkFilter tests passed\n";
}
