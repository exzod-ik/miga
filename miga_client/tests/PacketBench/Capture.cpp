#include "precomp.h"
#include "windivert.h"
#include <array>
#include <algorithm>
#include <cstring>
#include <cstdio>

using I = long long;
enum Mode { Pass = 1, NdisIn, NdisBoth, DivertIn, DivertBoth };
struct Stats {
    I inbound, outbound, bytesIn, bytesOut, reads, writesIn, writesOut;
    I readTicks, inTicks, outTicks, kernel, user, cycles;
    I hitsIn, hitsOut, bad, failed, error, cleanup, unexpected, activeTicks, matchedBytesIn;
};

static I tick() {
    LARGE_INTEGER x;
    QueryPerformanceCounter(&x);
    return x.QuadPart;
}

struct Meter {
    I wall{}, kernel{}, user{}, cycles{};
    void read() {
        FILETIME a{}, b{}, k{}, u{};
        ULONG64 c = 0;
        GetThreadTimes(GetCurrentThread(), &a, &b, &k, &u);
        QueryThreadCycleTime(GetCurrentThread(), &c);
        kernel = (I(k.dwHighDateTime) << 32) | k.dwLowDateTime;
        user = (I(u.dwHighDateTime) << 32) | u.dwLowDateTime;
        cycles = c;
        wall = tick();
    }
    void finish(Stats& s) const {
        Meter end;
        end.read();
        s.kernel = end.kernel - kernel;
        s.user = end.user - user;
        s.cycles = end.cycles - cycles;
        s.activeTicks = end.wall - wall;
    }
};

struct Event {
    HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ~Event() { if (value) CloseHandle(value); }
};

constexpr unsigned batch = 64;
struct Request {
    ETH_M_REQUEST req{};
    NDISRD_ETH_Packet tail[batch - 1]{};
};

struct Table {
    STATIC_FILTER_TABLE filters{};
    STATIC_FILTER tail[2]{};
    void init(HANDLE adapter, unsigned mode, unsigned ip, unsigned short port) {
        filters.m_TableSize = 3;
        for (int i = 0; i < 2; ++i) {
            auto& f = filters.m_StaticFilters[i];
            f.m_Adapter.QuadPart = reinterpret_cast<ULONG_PTR>(adapter);
            f.m_dwDirectionFlags = i ? PACKET_FLAG_ON_SEND : PACKET_FLAG_ON_RECEIVE;
            f.m_FilterAction = mode == Pass || (i && mode == NdisIn) ? FILTER_PACKET_PASS : FILTER_PACKET_REDIRECT;
            f.m_ValidFields = NETWORK_LAYER_VALID | TRANSPORT_LAYER_VALID;
            f.m_NetworkFilter.m_dwUnionSelector = IPV4;
            auto& n = f.m_NetworkFilter.m_IPv4;
            n.m_ValidFields = IP_V4_FILTER_PROTOCOL | (i ? IP_V4_FILTER_SRC_ADDRESS : IP_V4_FILTER_DEST_ADDRESS);
            n.m_Protocol = IPPROTO_TCP;
            auto& address = i ? n.m_SrcAddress : n.m_DestAddress;
            address.m_AddressType = IP_SUBNET_V4_TYPE;
            address.m_IpSubnet.m_Ip = ip;
            address.m_IpSubnet.m_IpMask = 0xffffffff;
            f.m_TransportFilter.m_dwUnionSelector = TCPUDP;
            auto& t = f.m_TransportFilter.m_TcpUdp;
            t.m_ValidFields = TCPUDP_SRC_PORT | TCPUDP_DEST_PORT;
            t.m_SourcePort.m_StartRange = t.m_SourcePort.m_EndRange = i ? port : 443;
            t.m_DestPort.m_StartRange = t.m_DestPort.m_EndRange = i ? 443 : port;
        }
        auto& pass = filters.m_StaticFilters[2];
        pass.m_dwDirectionFlags = PACKET_FLAG_ON_RECEIVE | PACKET_FLAG_ON_SEND;
        pass.m_FilterAction = FILTER_PACKET_PASS;
    }
    bool owned(CNdisApi& api, Stats& s) const {
        Table current{};
        current.filters.m_TableSize = 3;
        if (!api.GetPacketFilterTable(&current.filters) || current.filters.m_TableSize != 3) return false;
        for (int i = 0; i < 3; ++i) {
            const auto& a = filters.m_StaticFilters[i];
            const auto& b = current.filters.m_StaticFilters[i];
            if (memcmp(&a, &b, offsetof(STATIC_FILTER, m_LastReset)) ||
                memcmp(&a.m_NetworkFilter, &b.m_NetworkFilter, sizeof(NETWORK_LAYER_FILTER)) ||
                memcmp(&a.m_TransportFilter, &b.m_TransportFilter, sizeof(TRANSPORT_LAYER_FILTER))) return false;
        }
        s.hitsIn = current.filters.m_StaticFilters[0].m_PacketsIn.QuadPart;
        s.matchedBytesIn = current.filters.m_StaticFilters[0].m_BytesIn.QuadPart;
        s.hitsOut = current.filters.m_StaticFilters[1].m_PacketsOut.QuadPart;
        return true;
    }
};
static_assert(sizeof(Request) == offsetof(ETH_M_REQUEST, EthPacket) + batch * sizeof(NDISRD_ETH_Packet));
static_assert(sizeof(Table) == offsetof(STATIC_FILTER_TABLE, m_StaticFilters) + 3 * sizeof(STATIC_FILTER));

static int available(CNdisApi& api, const char* guid, HANDLE& selected) {
    if (!api.IsDriverLoaded()) return 11;
    TCP_AdapterList list{};
    if (!api.GetTcpipBoundAdaptersInfo(&list) || list.m_nAdapterCount > ADAPTER_LIST_SIZE) return 12;
    for (DWORD i = 0; i < list.m_nAdapterCount; ++i) {
        auto h = list.m_nAdapterHandle[i];
        ADAPTER_MODE mode{h, 0};
        if (!api.GetAdapterMode(&mode)) return 13;
        if (mode.dwFlags != 0) return 14;
        const auto* name = reinterpret_cast<const char*>(list.m_szAdapterNameList[i]);
        const size_t len = strnlen_s(name, ADAPTER_NAME_SIZE);
        if (len >= 36 && len < ADAPTER_NAME_SIZE) {
            for (size_t j = 0; j + 36 <= len; ++j)
                if (!_strnicmp(name + j, guid, 36)) {
                    if (selected || list.m_usMTU[i] > 1500) return 15;
                    selected = h;
                    break;
                }
        }
    }
    if (!selected) return 16;
    DWORD pending = 0, count = 0;
    if (!api.GetAdapterPacketQueueSize(selected, &pending) || pending) return 17;
    if (!api.GetPacketFilterTableSize(&count)) return 18;
    return count ? 19 : 0;
}

static int ndis(unsigned mode, unsigned ip, unsigned short port, const char* guid, HANDLE ready, HANDLE stop, Stats& s) {
    CNdisApi api;
    auto packets = std::make_unique<INTERMEDIATE_BUFFER[]>(batch);
    Request src{}, incoming{}, outgoing{};
    HANDLE adapter = nullptr;
    Event signaled;
    if (!signaled.value) return 10;
    int preflight = available(api, guid, adapter);
    if (preflight) return preflight;
    src.req.hAdapterHandle = incoming.req.hAdapterHandle = outgoing.req.hAdapterHandle = adapter;
    for (unsigned i = 0; i < batch; ++i) src.req.EthPacket[i].Buffer = &packets[i];
    Table t;
    t.init(adapter, mode, ip, port);
    if (!api.SetPacketFilterTable(&t.filters)) return 20;
    ADAPTER_MODE flags{adapter, MSTCP_FLAG_RECV_TUNNEL | MSTCP_FLAG_SENT_TUNNEL};
    bool attached = false, enabled = false;
    int code = 0;
    if (!t.owned(api, s)) code = 21;
    else if (!(attached = !!api.SetPacketEvent(adapter, signaled.value))) code = 22;
    else if (!(enabled = !!api.SetAdapterMode(&flags))) code = 23;
    if (code) s.error = GetLastError();
    if (enabled) {
        HANDLE events[] = {stop, signaled.value};
        Meter meter;
        meter.read();
        SetEvent(ready);
        bool end = false;
        while (!end) {
            auto state = WaitForMultipleObjects(2, events, FALSE, 500);
            if (state == WAIT_FAILED) {code = 24; break;}
            end = state == WAIT_OBJECT_0;
            ResetEvent(signaled.value);
            for (int round = 0; round < 128; ++round) {
                src.req.dwPacketsNumber = batch;
                auto start = tick();
                BOOL ok = api.ReadPackets(&src.req);
                s.readTicks += tick() - start;
                if (!ok || !src.req.dwPacketsSuccess) break;
                ++s.reads;
                auto& in = incoming.req;
                auto& out = outgoing.req;
                in.dwPacketsNumber = out.dwPacketsNumber = 0;
                for (unsigned i = 0; i < src.req.dwPacketsSuccess; i++) {
                    auto* packet = src.req.EthPacket[i].Buffer;
                    bool tx = (packet->m_dwDeviceFlags & PACKET_FLAG_ON_SEND) != 0;
                    if (packet->m_Length > MAX_ETHER_FRAME || !packet->m_Length) {++s.bad;continue;}
                    auto& dst = tx ? out : in;
                    dst.EthPacket[dst.dwPacketsNumber++].Buffer = packet;
                    if (tx) {s.bytesOut += packet->m_Length; ++s.outbound;}
                    else {s.bytesIn += packet->m_Length; ++s.inbound;}
                    if (mode == Pass || (mode == NdisIn && tx)) ++s.unexpected;
                }
                if (in.dwPacketsNumber) {
                    ++s.writesIn;
                    start = tick();
                    ok = api.SendPacketsToMstcp(&in);
                    s.inTicks += tick() - start;
                    if (!ok) {s.error = GetLastError(); s.failed += in.dwPacketsNumber;}
                }
                if (out.dwPacketsNumber) {
                    ++s.writesOut;
                    start = tick();
                    ok = api.SendPacketsToAdapter(&out);
                    s.outTicks += tick() - start;
                    if (!ok) {s.error = GetLastError(); s.failed += out.dwPacketsNumber;}
                }
                if (s.bad || s.failed || s.unexpected) {end = true;code = 25;break;}
                if (round == 127) SetEvent(signaled.value);
            }
        }
        meter.finish(s);
    }
    if (enabled) {
        flags.dwFlags = 0;
        if (!api.SetAdapterMode(&flags) || !api.GetAdapterMode(&flags) || flags.dwFlags) s.cleanup |= 1;
    }
    if (attached && !api.SetPacketEvent(adapter, nullptr)) s.cleanup |= 2;
    DWORD count = 0;
    if (!(s.cleanup & 1) && t.owned(api, s)) {
        if (!api.ResetPacketFilterTable() || !api.GetPacketFilterTableSize(&count) || count) s.cleanup |= 4;
    } else s.cleanup |= 8;
    return code ? code : s.cleanup ? 26 : 0;
}

template<class T> static T proc(HMODULE lib, const char* name) {
    return reinterpret_cast<T>(GetProcAddress(lib, name));
}

static void expression(char (&filter)[320], unsigned mode, unsigned ip, unsigned short port) {
    char address[16];
    sprintf_s(address, "%u.%u.%u.%u", ip & 255, ip >> 8 & 255, ip >> 16 & 255, ip >> 24);
    char tx[144]{};
    if (mode == DivertBoth)
        sprintf_s(tx, " or (outbound and ip.SrcAddr == %s and tcp.SrcPort == %u and tcp.DstPort == 443)", address, unsigned(port));
    sprintf_s(filter, "ip and tcp and !loopback and ((inbound and ip.DstAddr == %s and tcp.DstPort == %u and tcp.SrcPort == 443)%s)",
        address, unsigned(port), tx);
}

static int divert(unsigned mode, unsigned ip, unsigned short port, HMODULE lib, HANDLE ready, HANDLE stop, Stats& s) {
    if (!lib) return 30;
    auto open = proc<decltype(&WinDivertOpen)>(lib, "WinDivertOpen");
    auto recv = proc<decltype(&WinDivertRecvEx)>(lib, "WinDivertRecvEx");
    auto send = proc<decltype(&WinDivertSendEx)>(lib, "WinDivertSendEx");
    auto shutdown = proc<decltype(&WinDivertShutdown)>(lib, "WinDivertShutdown");
    auto close = proc<decltype(&WinDivertClose)>(lib, "WinDivertClose");
    if (!open || !recv || !send || !shutdown || !close) return 31;
    char filter[320];
    expression(filter, mode, ip, port);
    Event event;
    if (!event.value) return 10;
    auto buf = std::make_unique<unsigned char[]>(262144);
    WINDIVERT_ADDRESS addr[batch]{};
    auto h = open(filter, WINDIVERT_LAYER_NETWORK, 20, WINDIVERT_FLAG_NO_INSTALL);
    if (h == INVALID_HANDLE_VALUE) {s.error = GetLastError();return 32;}
    Meter meter;
    meter.read();
    SetEvent(ready);
    int code = 0;
    HANDLE events[]{stop, event.value};
    bool ending = false;
    while (true) {
        OVERLAPPED op{};
        op.hEvent = event.value;
        ResetEvent(op.hEvent);
        UINT n = 0, len = sizeof(addr);
        auto start = tick();
        BOOL ok = recv(h, buf.get(), 262144, &n, 0, addr, &len, &op);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        s.readTicks += tick() - start;
        if (err == ERROR_IO_PENDING) {
            if (!ending && WaitForMultipleObjects(2, events, FALSE, INFINITE) == WAIT_OBJECT_0) {
                ending = true;
                if (!shutdown(h, WINDIVERT_SHUTDOWN_RECV)) CancelIoEx(h, &op);
            }
            ok = GetOverlappedResult(h, &op, reinterpret_cast<DWORD*>(&n), TRUE);
            err = ok ? ERROR_SUCCESS : GetLastError();
        }
        if (!ok) {
            if (!ending || (err != ERROR_NO_DATA && err != ERROR_OPERATION_ABORTED)) {s.error = err;code = 33;}
            break;
        }
        if (!n || !len || len > sizeof(addr) || len % sizeof(addr[0])) {code = 34;break;}
        ++s.reads;
        UINT count = len / sizeof(addr[0]), sent = 0;
        start = tick();
        ok = send(h, buf.get(), n, &sent, 0, addr, len, nullptr);
        s.inTicks += tick() - start;
        ++s.writesIn;
        if (!ok || sent != n) {s.error = GetLastError(); s.failed += count; code = 35;break;}
        unsigned offset = 0;
        for (UINT i = 0; i < count; ++i) {
            if (offset + 20 > n) {code = 34;break;}
            unsigned length = buf[offset + 2] * 256u + buf[offset + 3];
            if (length < 20 || length > n - offset) {code = 34;break;}
            if (addr[i].Outbound) {++s.outbound;s.bytesOut += length;}
            else {++s.inbound;s.bytesIn += length;}
            offset += length;
        }
        if (code) break;
        if (!ending && WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) {
            ending = true;
            shutdown(h, WINDIVERT_SHUTDOWN_RECV);
        }
    }
    meter.finish(s);
    if (!close(h)) s.cleanup = 1;
    return code;
}

extern "C" __declspec(dllexport) int Capture(unsigned mode, unsigned ip, unsigned short port, const char* guid,
    HMODULE lib, HANDLE ready, HANDLE stop, Stats* stats) {
    int result = 99;
    try {
        if (mode == 0) {
            stats->matchedBytesIn = port;
            SetEvent(ready);
            if (WaitForSingleObject(stop, 0) != WAIT_OBJECT_0) return 90;
            if (!lib) return 0;
            auto compile = proc<decltype(&WinDivertHelperCompileFilter)>(lib, "WinDivertHelperCompileFilter");
            for (auto test : {DivertIn, DivertBoth}) {
                char filter[320];
                expression(filter, test, ip, port);
                if (!compile || !compile(filter, WINDIVERT_LAYER_NETWORK, nullptr, 0, nullptr, nullptr)) return 91;
            }
            return 0;
        }
        if (mode >= Pass && mode <= NdisBoth) result = ndis(mode, ip, port, guid, ready, stop, *stats);
        if (mode == DivertIn || mode == DivertBoth) result = divert(mode, ip, port, lib, ready, stop, *stats);
        if (result && !stats->error) stats->error = GetLastError();
    } catch (...) { result = 98; }
    return result;
}

extern "C" __declspec(dllexport) int StructureTest(unsigned size) {
    Table test{};
    test.init(nullptr, NdisIn, 1, 52301);
    auto& a = test.filters.m_StaticFilters[0];
    auto& b = test.filters.m_StaticFilters[1];
    return sizeof(Stats) == size && a.m_FilterAction == FILTER_PACKET_REDIRECT &&
        a.m_TransportFilter.m_TcpUdp.m_DestPort.m_StartRange == 52301 &&
        b.m_FilterAction == FILTER_PACKET_PASS && test.filters.m_StaticFilters[2].m_FilterAction == FILTER_PACKET_PASS;
}
