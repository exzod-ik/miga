#include "../src/WinDivertPacketIo.h"
#include <iphlpapi.h>
#include "ClientInstance.h"

static IP_ADAPTER_ADDRESSES lanAdapter{}, pppAdapter{};
static std::vector<MIB_IPFORWARD_ROW2> routes;
static bool routeError;
static ULONG TestAddresses(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES rows, PULONG) {
    *rows = lanAdapter;
    return NO_ERROR;
}

inline DWORD TestRoutes(ADDRESS_FAMILY family, PMIB_IPFORWARD_TABLE2* table) {
    if (routeError || family != AF_UNSPEC) return ERROR_NOT_FOUND;
    *table = static_cast<PMIB_IPFORWARD_TABLE2>(std::malloc(sizeof(MIB_IPFORWARD_TABLE2) +
        routes.size() * sizeof(MIB_IPFORWARD_ROW2)));
    (*table)->NumEntries = static_cast<ULONG>(routes.size());
    std::copy(routes.begin(), routes.end(), (*table)->Table);
    return NO_ERROR;
}

#define GetAdaptersAddresses TestAddresses
#define GetIpForwardTable2 TestRoutes
#define FreeMibTable std::free
#include "../src/WinpkFilter.h"
#undef FreeMibTable
#undef GetIpForwardTable2
#undef GetAdaptersAddresses
#include "../src/RouteQueue.h"
#include <cassert>
#include "TunnelDatagram.h"
#include <iostream>

using namespace miga::runtime;

#include "WinpkTableMock.h"

static std::vector<unsigned> sent, received;
static unsigned fastReads, slowReads, fastFrames, slowFrames;
static INTERMEDIATE_BUFFER* borrowed[2][64];
static bool stress;
static bool drained, failAfterFirst;
static std::vector<std::vector<uint8_t>> fragments;
static bool captureFragments;
static std::vector<uint8_t> offloadFrame;
static bool receiveCoalesced;
static std::vector<uint8_t> wire;
BOOL __stdcall ReadPackets(HANDLE, PETH_M_REQUEST request) {
    assert(request->dwPacketsNumber == 64);
    if (stress) {
        const bool slow = request->hAdapterHandle == second;
        if (slow) assert(++slowReads == fastReads);
        else assert(++fastReads == slowReads + 1);
        request->dwPacketsSuccess = slow ? 1 : 64;
        for (unsigned i = 0; i < request->dwPacketsSuccess; ++i) {
            auto& frame = *request->EthPacket[i].Buffer;
            borrowed[slow][i] = &frame;
            frame.m_dwDeviceFlags = i % 2 ? PACKET_FLAG_ON_SEND : PACKET_FLAG_ON_RECEIVE;
            frame.m_Length = 42;
            auto* bytes = frame.m_IBuffer;
            std::fill_n(bytes, 42, uint8_t{});
            bytes[0] = uint8_t(i);
            bytes[1] = uint8_t(slow ? slowReads : fastReads);
            bytes[12] = 8;
            bytes[14] = 0x45;
            bytes[17] = 28;
            bytes[23] = 17;
            bytes[39] = 8;
        }
        return TRUE;
    }
    if (!offloadFrame.empty()) {
        request->dwPacketsSuccess = 1;
        auto& frame = *request->EthPacket[0].Buffer;
        frame.m_dwDeviceFlags = receiveCoalesced ? PACKET_FLAG_ON_RECEIVE : PACKET_FLAG_ON_SEND;
        frame.m_Length = DWORD(14 + offloadFrame.size());
        frame.m_IBuffer[12] = 8;
        frame.m_IBuffer[13] = 0;
        std::copy(offloadFrame.begin(), offloadFrame.end(), frame.m_IBuffer + 14);
        return TRUE;
    }
    if (drained) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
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

static BOOL CheckGroup(PETH_M_REQUEST request, bool outbound) {
    const bool slow = request->hAdapterHandle == second;
    assert(!slow || !outbound);
    assert(request->dwPacketsNumber == (slow ? 1u : 32u));
    for (unsigned i = 0; i < request->dwPacketsNumber; ++i) {
        auto* frame = request->EthPacket[i].Buffer;
        const unsigned position = i * 2 + outbound;
        assert(frame == borrowed[slow][position] && frame->m_IBuffer[0] == position);
        assert(frame->m_IBuffer[1] == uint8_t(slow ? slowReads : fastReads));
        ++(slow ? slowFrames : fastFrames);
    }
    return TRUE;
}

BOOL __stdcall SendPacketsToAdapter(HANDLE, PETH_M_REQUEST request) {
    if (stress) return CheckGroup(request, true);
    if (failAfterFirst) {
        sent.push_back(request->EthPacket[0].Buffer->m_IBuffer[0]);
        return FALSE;
    }
    if (captureFragments) {
        for (unsigned i = 0; i < request->dwPacketsNumber; ++i) {
            auto& frame = *request->EthPacket[i].Buffer;
            fragments.emplace_back(frame.m_IBuffer + 14, frame.m_IBuffer + frame.m_Length);
        }
        return TRUE;
    }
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
    if (stress) return CheckGroup(request, false);
    if (captureFragments) return SendPacketsToAdapter(nullptr, request);
    if (request->dwPacketsNumber == 1) {
        auto& frame = *request->EthPacket[0].Buffer;
        wire.assign(frame.m_IBuffer, frame.m_IBuffer + frame.m_Length);
        return TRUE;
    }
    assert(request->dwPacketsNumber == 2);
    for (unsigned i = 0; i < 2; ++i) received.push_back(request->EthPacket[i].Buffer->m_IBuffer[0]);
    return TRUE;
}

static void RoutePressure() {
    RouteQueue queue;
    const auto now = Clock::time_point{};
    const FlowRoute route{FlowRoute::Kind::Tunnel, 1};
    for (const unsigned length : {28u, 8192u}) {
        const unsigned limit = length == 28 ? 1024 : 512;
        for (unsigned i = 0; i < 4096; ++i) {
            Packet packet{};
            packet.address.Timestamp = i;
            packet.bytes = std::make_shared<std::vector<uint8_t>>(length, uint8_t(i));
            const auto result = queue.Push(packet, route, false, now, false);
            if (i < limit) assert(result == RouteQueue::Result::Queued);
            else assert(result == (length == 28 ? RouteQueue::Result::Packets : RouteQueue::Result::Bytes));
        }
        assert(queue.Pending(1) && queue.size() == limit);
        unsigned finished = 0;
        auto finish = [&](const auto& item, RouteQueue::Result result) {
            assert(item.packet.address.Timestamp == finished && item.packet.bytes->back() == uint8_t(finished));
            assert(result == (length == 28 ? RouteQueue::Result::Ready : RouteQueue::Result::Expired));
            ++finished;
        };
        queue.Drain(now + std::chrono::milliseconds(4999), [](size_t) { return RouteQueue::Result::Queued; }, finish);
        assert(!finished && queue.Pending(1));
        queue.Drain(now + std::chrono::milliseconds(length == 28 ? 4999 : 5000),
            [](size_t) { return RouteQueue::Result::Ready; }, finish);
        assert(finished == limit && queue.empty() && !queue.Pending(1));
    }
}


static MIB_IPFORWARD_ROW2 Route(const IP_ADAPTER_ADDRESSES& device, ADDRESS_FAMILY family, BYTE first, BYTE bits) {
    MIB_IPFORWARD_ROW2 route{};
    route.InterfaceLuid = device.Luid;
    route.InterfaceIndex = device.IfIndex;
    route.ValidLifetime = INFINITE;
    auto& prefix = route.DestinationPrefix;
    prefix.Prefix.si_family = family;
    prefix.PrefixLength = bits;
    if (family == AF_INET) prefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b1 = first;
    else prefix.Prefix.Ipv6.sin6_addr.u.Byte[0] = first;
    return route;
}

static void VpnDiscovery() {
    IP_ADAPTER_UNICAST_ADDRESS address{};
    lanAdapter.FirstUnicastAddress = &address;
    lanAdapter.OperStatus = IfOperStatusUp;
    lanAdapter.IfIndex = 14;
    lanAdapter.Luid.Value = 14;
    lanAdapter.IfType = IF_TYPE_ETHERNET_CSMACD;
    lanAdapter.PhysicalAddressLength = 6;
    lanAdapter.PhysicalAddress[0] = 1;
    lanAdapter.Mtu = 1500;
    pppAdapter = lanAdapter;
    pppAdapter.IfIndex = 52;
    pppAdapter.Luid.Value = 52;
    pppAdapter.IfType = IF_TYPE_PPP;
    pppAdapter.PhysicalAddressLength = 0;
    pppAdapter.Mtu = 1400;
    auto check = [](CaptureState expected) {
        std::vector<WinpkFilter::Binding> devices;
        assert(WinpkFilter::Enumerate(devices) == expected);
        if (expected == CaptureState::Healthy) {
            assert(devices.size() == 1 && devices[0].adapter == adapter);
            assert(devices[0].index == 14 && devices[0].mtu == 1500);
        }
    };
    routes = { Route(lanAdapter, AF_INET, 0, 0) };
    check(CaptureState::Healthy);
    lanAdapter.Next = &pppAdapter;
    routes.push_back(Route(pppAdapter, AF_INET, 10, 8));
    check(CaptureState::Healthy);
    routes.push_back(Route(pppAdapter, AF_INET, 0, 0));
    check(CaptureState::SetupFailed);
    lanAdapter.Ipv4Metric = 10;
    pppAdapter.Ipv4Metric = 5;
    check(CaptureState::SetupFailed);
    routes.back().Metric = 200;
    check(CaptureState::Healthy);
    routes.back() = Route(pppAdapter, AF_INET, 0, 1);
    routes.push_back(Route(pppAdapter, AF_INET, 128, 1));
    check(CaptureState::SetupFailed);
    routes.resize(2);
    for (int first : {0, 64, 128, 192}) routes.push_back(Route(pppAdapter, AF_INET, static_cast<BYTE>(first), 2));
    check(CaptureState::SetupFailed);
    routes.resize(2);
    routes.push_back(Route(pppAdapter, AF_INET6, 0, 0));
    check(CaptureState::SetupFailed);
    routes.back() = Route(pppAdapter, AF_INET6, 0x20, 3);
    check(CaptureState::SetupFailed);
    routes.back() = Route(pppAdapter, AF_INET6, 0xfd, 48);
    check(CaptureState::Healthy);
    routeError = true;
    check(CaptureState::SetupFailed);
    routeError = false;
    pppAdapter.IfType = IF_TYPE_TUNNEL;
    check(CaptureState::SetupFailed);
    pppAdapter.IfType = IF_TYPE_PPP;
    lanAdapter.OperStatus = IfOperStatusDown;
    check(CaptureState::SetupFailed);
    lanAdapter.Next = nullptr;
    check(CaptureState::WaitingNetwork);
    lanAdapter.OperStatus = IfOperStatusUp;
    check(CaptureState::Healthy);
    lanAdapter = pppAdapter = {};
}

#ifndef MIGA_LAB_NO_PASS
static void UdpCaptureTests() {
    WinpkFilter filter;
    assert(filter.Bind(adapter, adapter, 7));
    assert(filter.Refresh({{adapter, 7}, {second, 8}}));
    const auto standard = rules;
    constexpr uint32_t ip = 0xc0000201;
    assert(filter.RequireUdp(ip) && filter.RequireTcp(ip));
    assert(filter.EnableTcpPass() && filter.PassingTcp() && !filter.PassingUdp());
    assert(rules.size() == 12);
    assert(filter.RestoreCapture());
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    assert(filter.EnableSplitPass({true, 49152}) && filter.PassingTcp() && filter.PassingUdp());
    assert(rules.size() == 20);
    assert(!memcmp(&rules[12], standard.data(), standard.size() * sizeof(STATIC_FILTER)));
    for (size_t i = 0; i < 12; ++i) {
        const auto& rule = rules[i];
        assert(rule.m_dwDirectionFlags == PACKET_FLAG_ON_RECEIVE && rule.m_NetworkFilter.m_dwUnionSelector == IPV4);
        assert(rule.m_FilterAction == DWORD(i < 8 ? FILTER_PACKET_REDIRECT : FILTER_PACKET_PASS));
        const auto& net = rule.m_NetworkFilter.m_IPv4;
        if (i < 4) {
            assert(net.m_Protocol == (i < 2 ? IPPROTO_TCP : IPPROTO_UDP));
            assert(net.m_SrcAddress.m_IpSubnet.m_Ip == htonl(ip));
            assert(rule.m_ValidFields == NETWORK_LAYER_VALID);
        } else if (i < 8) {
            assert(net.m_Protocol == IPPROTO_UDP && rule.m_ValidFields == (NETWORK_LAYER_VALID | TRANSPORT_LAYER_VALID));
            assert(rule.m_TransportFilter.m_dwUnionSelector == TCPUDP);
            const auto& ports = rule.m_TransportFilter.m_TcpUdp;
            assert(ports.m_ValidFields == DWORD(i % 2 ? TCPUDP_DEST_PORT : TCPUDP_SRC_PORT));
            const auto& range = i % 2 ? ports.m_DestPort : ports.m_SourcePort;
            assert(range.m_StartRange == (i % 2 ? 49152 : 53) && range.m_StartRange == range.m_EndRange);
        } else {
            assert(net.m_Protocol == (i % 2 ? IPPROTO_UDP : IPPROTO_TCP));
            assert(net.m_ValidFields == IP_V4_FILTER_PROTOCOL && rule.m_ValidFields == NETWORK_LAYER_VALID);
        }
    }
    assert(filter.RequireUdp(ip) && filter.ReleaseUdp(ip) && filter.RequiresUdp(ip));
    assert(filter.ReleaseUdp(ip) && filter.RequireUdp(ip));
    auto now = WinpkRedirects::Clock::now();
    assert(filter.MaintainTcp(now) && rules.size() == 20);
    assert(filter.ReleaseTcp(ip) && filter.MaintainTcp(now) && rules.size() == 18);
    assert(filter.RequiresUdp(ip) && !filter.RequiresTcp(ip));
    assert(filter.RequireTcp(ip) && filter.ReleaseTcp(ip) && filter.ReleaseUdp(ip));
    assert(filter.MaintainTcp(now + std::chrono::seconds(2)) && rules.size() == 16);
    assert(filter.EnableSplitPass({false, 49152}) && rules.size() == 14);
    assert(rules.front().m_TransportFilter.m_TcpUdp.m_ValidFields == TCPUDP_DEST_PORT);
    assert(filter.EnableSplitPass({true, 0}) && rules.size() == 14);
    assert(rules.front().m_TransportFilter.m_TcpUdp.m_ValidFields == TCPUDP_SRC_PORT);
    assert(filter.EnableSplitPass({false, 0}) && rules.size() == 12);
    failSecond = true;
    assert(filter.RequireUdp(ip) && !filter.PassingUdp() && !filter.PassingTcp());
    assert(rules.size() == 8 && filter.RequiresUdp(ip));
    assert(filter.EnableSplitPass({false, 0}) && rules.size() == 14);
    failInstall = true;
    assert(!filter.RequireUdp(ip + 1) && !filter.RequiresUdp(ip + 1));
    failInstall = failSecond = false;
    assert(filter.RestoreCapture() && filter.ReleaseUdp(ip));
#else
    assert(!filter.EnableSplitPass({true, 49152}) && !filter.PassingUdp() && rules.size() == 8);
#endif
    filter.Close();
}

static void RecoveryTests() {
    WinpkFilter filter;
    constexpr uint32_t ip = 0xc0000201;
    assert(filter.Bind(adapter, adapter, 7));
    const auto standard = rules;
    assert(filter.RequireUdp(ip));
    for (bool initial : {true, false}) {
        for (bool mismatch : {true, false}) {
            int writes = 0;
            bool injected = false;
            afterTableWrite = [&] { ++writes; };
            afterTableRead = [&](PSTATIC_FILTER_TABLE value) -> BOOL {
                if (injected || (writes == 0) != initial) return TRUE;
                injected = true;
                if (!mismatch) return FALSE;
                value->m_StaticFilters[value->m_TableSize - 1].m_FilterAction = 0;
                return TRUE;
            };
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
            assert(filter.EnableSplitPass({true, 49152}));
#else
            assert(filter.EnableTcpPass());
#endif
            afterTableRead = {};
            afterTableWrite = {};
            assert(injected && writes == (initial ? 1 : 2));
            assert(!filter.PassingTcp() && !filter.PassingUdp() && filter.RequiresUdp(ip));
            assert(rules.size() == standard.size() && !memcmp(rules.data(), standard.data(), rules.size() * sizeof(STATIC_FILTER)));
        }
    }
    rules.front().m_FilterAction = FILTER_PACKET_PASS;
    assert(filter.RestoreCapture() && rules.front().m_FilterAction == FILTER_PACKET_REDIRECT);
    assert(filter.EnableTcpPass() && filter.PassingTcp());
    afterTableRead = [](PSTATIC_FILTER_TABLE) -> BOOL { return FALSE; };
    assert(!filter.RestoreCapture());
    afterTableRead = {};
    filter.Close();
    assert(rules.empty());
    assert(filter.Bind(adapter, adapter, 7));
    assert(filter.EnableTcpPass() && filter.PassingTcp());
    rules = standard;
    rules.back().m_FilterAction = 0;
    filter.Close();
    assert(rules.size() == standard.size() && rules.back().m_FilterAction == 0);
    rules.clear();
}

static void SplitCaptureTests() {
    WinpkFilter filter;
    assert(filter.Bind(adapter, adapter, 7));
    const auto standard = rules;
    assert(standard.size() == 4 && standard[0].m_FilterAction == FILTER_PACKET_REDIRECT);
    constexpr uint32_t ip = 0xc0000201;
    assert(filter.RequireTcp(ip));
    assert(filter.RequiresTcp(ip) && !filter.RequiresTcp(ip + 1));
    assert(filter.EnableTcpPass() && filter.PassingTcp());
    assert(filter.Check(1) == CaptureState::Healthy);
    assert(rules.size() == 6 && rules[0].m_FilterAction == FILTER_PACKET_REDIRECT);
    assert(rules[0].m_NetworkFilter.m_IPv4.m_SrcAddress.m_IpSubnet.m_Ip == htonl(ip));
    const auto& pass = rules[1];
    assert(pass.m_dwDirectionFlags == PACKET_FLAG_ON_RECEIVE && pass.m_FilterAction == FILTER_PACKET_PASS);
    assert(pass.m_ValidFields == NETWORK_LAYER_VALID && pass.m_NetworkFilter.m_dwUnionSelector == IPV4);
    assert(pass.m_NetworkFilter.m_IPv4.m_ValidFields == IP_V4_FILTER_PROTOCOL &&
        pass.m_NetworkFilter.m_IPv4.m_Protocol == IPPROTO_TCP);
    assert(!memcmp(&rules[2], standard.data(), standard.size() * sizeof(STATIC_FILTER)));
    assert(filter.RequireTcp(ip) && filter.ReleaseTcp(ip) && rules.size() == 6);
    assert(filter.Refresh({{adapter, 7}, {second, 8}}));
    assert(!filter.PassingTcp() && rules.size() == 8);
    assert(filter.EnableTcpPass() && filter.PassingTcp() && rules.size() == 12);
    for (int i = 0; i < 2; ++i) {
        assert(rules[i].m_FilterAction == FILTER_PACKET_REDIRECT);
        assert(rules[i].m_Adapter.QuadPart == reinterpret_cast<uintptr_t>(i ? second : adapter));
        assert(rules[i + 2].m_FilterAction == FILTER_PACKET_PASS);
    }
    assert(filter.ReleaseTcp(ip) && !filter.RequiresTcp(ip));
    assert(filter.MaintainTcp(WinpkRedirects::Clock::now()) && rules.size() == 10);
    assert(filter.RequireTcp(ip + 1) && rules.size() == 12);
    assert(filter.RestoreCapture() && !filter.PassingTcp() && rules.size() == 8);
    assert(filter.RequiresTcp(ip + 1) && filter.EnableTcpPass() && rules.size() == 12);
    for (int i = 0; i < 2; ++i) {
        assert(rules[i].m_FilterAction == FILTER_PACKET_REDIRECT);
        assert(rules[i].m_NetworkFilter.m_IPv4.m_SrcAddress.m_IpSubnet.m_Ip == htonl(ip + 1));
        assert(rules[i + 2].m_FilterAction == FILTER_PACKET_PASS);
    }
    assert(filter.RestoreCapture() && !filter.PassingTcp() && rules.size() == 8);
    failInstall = true;
    assert(filter.EnableTcpPass() && !filter.PassingTcp() && rules.size() == 8);
    failInstall = false;
    assert(filter.EnableTcpPass() && filter.PassingTcp());
    rules[0].m_FilterAction = FILTER_PACKET_PASS;
    assert(filter.Check(2) == CaptureState::Lost);
    assert(filter.RestoreCapture() && filter.Check(3) == CaptureState::Healthy);
    assert(filter.EnableTcpPass() && filter.PassingTcp());
    failAdd = true;
    assert(filter.RequireTcp(ip + 2) && !filter.PassingTcp() && rules.size() == 8);
    assert(filter.ReleaseTcp(ip + 2));
    assert(filter.EnableTcpPass() && filter.PassingTcp());
    failInstall = true;
    assert(!filter.RequireTcp(ip + 3));
    assert(!filter.RestoreCapture());
    failInstall = failAdd = false;
    assert(filter.RestoreCapture() && filter.ReleaseTcp(ip + 1));
    assert(filter.EnableTcpPass() && filter.PassingTcp());
    failInstall = failAdd = true;
    assert(!filter.RequireTcp(ip + 4));
    filter.Close();
    failInstall = failAdd = false;
    assert(rules.empty() && !mode && !secondMode);
}
#endif

static void InstanceTests() {
    const auto name = L"Global\\MIGA.Tests.Client." + std::to_wstring(GetCurrentProcessId());
    {
        ClientInstance first(name.c_str());
        assert(first.Error() == ERROR_SUCCESS);
        ClientInstance secondInstance(name.c_str());
        assert(secondInstance.Error() == ERROR_ALREADY_EXISTS);
        wchar_t path[MAX_PATH]{};
        const auto length = GetModuleFileNameW(nullptr, path, MAX_PATH);
        assert(length && length < MAX_PATH);
        auto command = std::wstring(L"\"") + path + L"\" --instance " + name;
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION child{};
        assert(CreateProcessW(path, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
            nullptr, nullptr, &startup, &child));
        assert(WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0);
        DWORD code = 0;
        assert(GetExitCodeProcess(child.hProcess, &code) && code == ERROR_ALREADY_EXISTS);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    ClientInstance restarted(name.c_str());
    assert(restarted.Error() == ERROR_SUCCESS);
    ClientInstance invalid(L"Global\\MIGA.Tests\\invalid");
    assert(invalid.Error() != ERROR_SUCCESS && invalid.Error() != ERROR_ALREADY_EXISTS);
}

int wmain(int argc, wchar_t** argv) {
    if (argc == 3 && !wcscmp(argv[1], L"--instance"))
        return static_cast<int>(ClientInstance(argv[2]).Error());
    InstanceTests();
#ifndef MIGA_LAB_NO_PASS
    RecoveryTests();
    SplitCaptureTests();
    UdpCaptureTests();
#endif
    VpnDiscovery();
    RoutePressure();
    {
        TunnelRecovery recovery;
        uint64_t now = 50;
        for (auto delay : {1, 2, 5, 10, 20, 30, 30, 30}) {
            recovery.Failed(CaptureState::WaitingNetwork, now);
            now += 1000 * delay;
            assert(!recovery.Due(now - 1));
            assert(recovery.Due(now));
        }
        recovery.Failed(CaptureState::WaitingNetwork, now);
        assert(!recovery.Due(now + 1));
        assert(recovery.Due(now + 1, true));
        recovery.Failed(CaptureState::Conflict, now);
        assert(!recovery.Due(now + 1, true));
        assert(!recovery.Due(now + 600000));
        recovery.Failed(CaptureState::Lost, now);
        recovery.Reset();
        assert(!recovery.Due(now + 600000));
        recovery.Failed(CaptureState::ReaderStopped, now);
        assert(recovery.Due(now + 1000));
    }
    {
        WinpkFilter control;
        assert(control.Bind(adapter, adapter, 7));
        assert(control.Check(1) == CaptureState::Healthy);
        assert(control.Check(60000) == CaptureState::Healthy);
        pendingFrames = 1;
        assert(control.Check(60001) == CaptureState::Healthy);
        pendingFrames = 30;
        assert(control.Check(62001) == CaptureState::ReaderStopped);
        pendingFrames = 0;
        mode = 0;
        assert(control.Check(63001) == CaptureState::Lost);
    }
    uint64_t liveRevision = 1;
    unsigned staleFrames = 0;
    WinpkFilter io([&] { return liveRevision; }, [&] { ++staleFrames; });
    mode = MSTCP_FLAG_SENT_LISTEN;
    assert(!io.Bind(adapter, adapter, 7));
    assert(io.Failure() == CaptureState::Conflict);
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
    failAfterFirst = true;
    sent.clear();
    unsigned failures = 0;
    for (unsigned i = 0; i < 64; ++i) {
        PacketContext direct{};
        direct.Network.IfIdx = 7;
        direct.Outbound = direct.ethernet.outbound = true;
        direct.ethernet.header[0] = uint8_t(i);
        direct.ethernet.header[12] = 8;
        uint8_t data[20]{0x45};
        assert(io.Submit({data, sizeof data, direct}, [&](bool ok) { assert(!ok); ++failures; }));
    }
    assert(!io.Flush() && failures == 64 && io.Flush());
    assert(sent == std::vector<unsigned>{0});
    assert(io.TakeUnconfirmed() == 64 && io.TakeUnconfirmed() == 0);
    failAfterFirst = false;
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
    wire.clear();
    bool rejected = false;
    assert(io.Submit(datagram, [&](bool success) { rejected = !success; }));
    ++liveRevision;
    assert(io.Flush() && wire.empty() && rejected);
    assert(io.Submit(datagram, {}) && io.Flush() && wire == expected);
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    assert(io.RequireUdp(0xcb007101) && io.EnableSplitPass({false, 0}) && io.PassingUdp());
    PacketContext directUdp{};
    directUdp.Network.IfIdx = 7;
    directUdp.Outbound = directUdp.ethernet.outbound = true;
    directUdp.ethernet.header[12] = 8;
    wire.clear();
    rejected = false;
    assert(io.Submit({udp, sizeof udp, directUdp, true}, [&](bool success) { rejected = !success; }));
    ++liveRevision;
    assert(io.Flush() && wire.empty() && rejected);
    const auto beforeStale = staleFrames;
    assert(io.Submit({udp, sizeof udp, directUdp, true}, {}));
    ++liveRevision;
    assert(io.Flush() && wire.empty() && staleFrames == beforeStale + 1);
    assert(io.Submit({udp, sizeof udp, directUdp, true}, {}) && io.Flush());
    assert(wire.size() == sizeof udp + 14 && !memcmp(wire.data() + 14, udp, sizeof udp));
    assert(io.RestoreCapture() && io.ReleaseUdp(0xcb007101));
    assert(io.Submit(datagram, {}) && io.Flush() && wire == expected);
#endif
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
    captureFragments = true;
    TunnelDatagram builder;
    std::vector<uint8_t> payload(1473, 0xab);
    auto submit = [&](const uint8_t* data, size_t size, size_t count, bool) {
        return io.Submit({data, size, outer, false, nullptr, count, &path}, {});
    };
    auto send = [&](bool df) {
        return builder.Build(payload.data(), payload.size(), path.source, htonl(0xcb007101), 6000, 6001, 8, 1500, submit, df);
    };
    assert(!send(true) && io.Flush() && fragments.empty());
    if (!send(false) || !io.Flush() || fragments.size() != 2) {
        std::cerr << "MTU+1: expected two IPv4 fragments" << std::endl;
        return 1;
    }
    assert(fragments.front().size() == 1500 && fragments.back().size() == 21);
    assert(fragments[0][6] == 32 && fragments[1][6] == 0 && fragments[1][7] == 185);
    InternetChecksum checksum;
    const uint8_t pseudo[]{0,17,5,201};
    checksum.Add(fragments[0].data() + 12, 8);
    checksum.Add(pseudo, 4);
    for (const auto& part : fragments) {
        InternetChecksum header;
        header.Add(part.data(), 20);
        assert(header.Value() == 0);
        checksum.Add(part.data() + 20, part.size() - 20);
    }
    assert(checksum.Value() == 0);
    std::vector<uint8_t> large(4100, 0x7b);
    std::copy_n(udp, sizeof udp, large.data());
    large[2] = 16;
    large[3] = 4;
    large[24] = 15;
    large[25] = 240;
    PacketContext inbound{};
    inbound.Network.IfIdx = 7;
    inbound.ethernet.header[12] = 8;
    fragments.clear();
    if (!io.Submit({large.data(), large.size(), inbound}, {}) || !io.Flush() || fragments.size() != 3) {
        std::cerr << "Missing large inbound UDP" << std::endl;
        return 1;
    }
    std::vector<uint8_t> assembled;
    for (const auto& fragment : fragments) {
        assert(fragment.size() <= 1500);
        assembled.insert(assembled.end(), fragment.begin() + 20, fragment.end());
    }
    assert(std::equal(assembled.begin(), assembled.end(), large.begin() + 20, large.end()));
    captureFragments = false;
    const auto now = Clock::now();
    TunnelRouteCache::Route current{path, 1500, 8, now};
    assert(current.Ready(8, now));
    auto updated = current;
    ++updated.revision;
    assert(!updated.RequiresResume(current));
    updated.path.nextHop = htonl(0xc0000203);
    assert(updated.RequiresResume(current));
    updated = current;
    ++updated.resumeEpoch;
    assert(updated.RequiresResume(current));
    updated = current;
    updated.mtu = 0;
    assert(!updated.RequiresResume(current));
    assert(current.RequiresResume(updated));
    updated = current;
    updated.path.nextMac = {};
    assert(!updated.RequiresResume(current));
    assert(current.RequiresResume(updated));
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
    io.Close();
    assert(io.Bind(adapter, adapter, 7, 1500));
    HANDLE retained = eventHandle;
    mode = 0;
    eventHandle = nullptr;
    assert(io.Refresh({{adapter, 7, 1500}}));
    assert(mode && eventHandle == retained);
    assert(io.Refresh({{adapter, 7, 1280}, {second, 8, 1500}}));
    assert(secondMode && eventHandle == retained && rules.size() == 8);
    assert(io.Refresh({{adapter, 7, 1280}}));
    assert(!secondMode && eventHandle == retained && rules.size() == 4);
    offloadFrame.resize(1500);
    offloadFrame[0] = 0x45;
    offloadFrame[9] = 6;
    offloadFrame[12] = 1;
    offloadFrame[16] = 2;
    offloadFrame[32] = 0x50;
    offloadFrame[33] = 0x19;
    for (size_t i = 40; i < offloadFrame.size(); ++i) offloadFrame[i] = uint8_t(i);
    for (const bool receive : {false, true}) {
        receiveCoalesced = receive;
        offloadFrame[2] = receive ? 5 : 0;
        offloadFrame[3] = receive ? 220 : 0;
        size_t total = 0;
        assert(io.Read([&](uint8_t* bytes, size_t size, PacketContext context) {
            assert(context.Outbound != receive && context.TCPChecksum && context.IPChecksum);
            assert(size <= 1280 && size > 40 && miga::v2::Get32(bytes + 24) == total);
            assert(!memcmp(bytes + 40, offloadFrame.data() + 40 + total, size - 40));
            total += size - 40;
            assert(bytes[33] == (total == 1460 ? 0x19 : 0x10));
            InternetChecksum tcp;
            tcp.Add(bytes + 12, 8);
            const uint8_t tail[]{0,6,uint8_t((size - 20) >> 8),uint8_t(size - 20)};
            tcp.Add(tail, sizeof tail);
            tcp.Add(bytes + 20, size - 20);
            assert(tcp.Value() == 0);
        }));
        if (total != 1460) {
            std::cerr << "Lost TCP offload payload" << std::endl;
            return 1;
        }
    }
    offloadFrame.resize(100);
    offloadFrame[2] = 0;
    offloadFrame[3] = 100;
    receiveCoalesced = false;
    for (unsigned mask = 0; mask < 4; ++mask) {
        PacketContext prepared{};
        assert(UpdateChecksums(offloadFrame.data(), UINT(offloadFrame.size()), prepared));
        const auto expectedPacket = offloadFrame;
        if (mask & 1) offloadFrame[10] = offloadFrame[11] = 0;
        if (mask & 2) offloadFrame[36] = offloadFrame[37] = 0x3f;
        bool complete = false;
        assert(io.Read([&](uint8_t* bytes, size_t size, PacketContext context) {
            complete = context.TCPChecksum && context.IPChecksum && size == expectedPacket.size() &&
                !memcmp(bytes, expectedPacket.data(), size);
        }));
        if (!complete) {
            std::cerr << "Incomplete checksums mask=" << mask << std::endl;
            return 1;
        }
    }
    offloadFrame.clear();
    drained = true;
    assert(io.Read([](uint8_t*, size_t, PacketContext) { assert(false); }));
    pendingFrames = 1;
    assert(io.Read([](uint8_t*, size_t, PacketContext) { assert(false); }));
    assert(io.Wait(0) == WAIT_OBJECT_0);
    pendingFrames = 0;
    drained = false;
    unsigned arrived = 0;
    assert(io.Read([&](uint8_t*, size_t, PacketContext) { ++arrived; }));
    assert(arrived == 5 && io.Wait(0) == WAIT_TIMEOUT);
    drained = true;
    pendingFrames = 2;
    assert(io.Read([](uint8_t*, size_t, PacketContext) { assert(false); }));
    assert(!io.Read([](uint8_t*, size_t, PacketContext) { assert(false); }));
    assert(GetLastError() == ERROR_INVALID_PARAMETER);
    const auto stats = io.TakeReadStats();
    assert(stats.empty == 1 && stats.retries == 2 && stats.recovered == 1 && stats.failed == 1);
    assert(stats.peak == 2 && stats.lastError == ERROR_INVALID_PARAMETER);
    assert(io.TakeReadStats().retries == 0);
    pendingFrames = 0;
    io.Close();
    assert(!mode && !eventHandle && rules.empty());
    stress = true;
    assert(io.Bind(adapter, {{adapter, 7}, {second, 8}}));
    assert(rules.size() == 8 && rules[4].m_Adapter.QuadPart == 2);
    SetEvent(eventHandle);
    for (unsigned round = 1; round <= 1024; ++round) {
        SetEvent(secondEvent);
        for (unsigned index : {7u, 8u}) {
            assert(io.Read([&](uint8_t* data, size_t length, PacketContext address) {
                assert(address.Network.IfIdx == index);
                assert(io.Submit({data, length, address}, {}));
            }));
            assert(io.Flush());
        }
        assert(fastFrames == round * 64 && slowFrames == round);
    }
    io.Close();
    assert(!mode && !secondMode && !eventHandle && !secondEvent && rules.empty());
    stress = false;
    assert(io.Bind(adapter, adapter, 7));
    rules[0].m_FilterAction = FILTER_PACKET_DROP;
    mode = MSTCP_FLAG_RECV_LISTEN;
    io.Close();
    assert(mode == MSTCP_FLAG_RECV_LISTEN && rules[0].m_FilterAction == FILTER_PACKET_DROP);
    std::cout << "WinpkFilter tests passed\n";
}
