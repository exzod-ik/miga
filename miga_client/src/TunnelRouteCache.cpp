#include "TunnelRouteCache.h"
#include <algorithm>
#ifdef MIGA_WINPKFILTER
#include <powrprof.h>
#pragma comment(lib, "powrprof.lib")
#endif

void TunnelRouteCache::Invalidate() {
    ++revision_;
    if (changed_) SetEvent(changed_);
}

uint64_t TunnelRouteCache::Revision() const { return revision_.load(); }

TunnelRouteCache::~TunnelRouteCache() { Stop(); }

DWORD TunnelRouteCache::Start() {
    Stop();
    changed_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!changed_) return GetLastError();
#ifdef MIGA_WINPKFILTER
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS subscription{};
    subscription.Context = this;
    subscription.Callback = [](PVOID context, ULONG type, PVOID) -> ULONG {
        if (type == PBT_APMRESUMEAUTOMATIC) {
            auto& cache = *static_cast<TunnelRouteCache*>(context);
            ++cache.resumeEpoch_;
            cache.Invalidate();
        }
        return ERROR_SUCCESS;
    };
    const auto registration = PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, &subscription, &power_);
    if (registration != ERROR_SUCCESS) {
        Stop();
        return registration;
    }
#endif
    auto code = NotifyRouteChange2(AF_INET, RouteChanged, this, FALSE, &routeNotification_);
    if (code == NO_ERROR) code = NotifyUnicastIpAddressChange(AF_UNSPEC, AddressChanged, this, FALSE, &addressNotification_);
    if (code == NO_ERROR) code = NotifyIpInterfaceChange(AF_INET, InterfaceChanged, this, FALSE, &interfaceNotification_);
    if (code != NO_ERROR) Stop();
    ++revision_;
    return code;
}

void TunnelRouteCache::Stop() {
    for (auto* handle : { &routeNotification_, &addressNotification_, &interfaceNotification_ }) {
        if (*handle) CancelMibChangeNotify2(*handle);
        *handle = nullptr;
    }
#ifdef MIGA_WINPKFILTER
    if (power_) PowerUnregisterSuspendResumeNotification(power_);
    power_ = nullptr;
#endif
    if (changed_) CloseHandle(changed_);
    changed_ = nullptr;
}

DWORD TunnelRouteCache::Resolve(uint32_t destination, Route& route) const {
    const auto revision = revision_.load();
    const auto now = std::chrono::steady_clock::now();
#ifdef MIGA_WINPKFILTER
    if (route.Ready(revision, now) && now - route.checked < std::chrono::seconds(1)) return NO_ERROR;
#else
    if (route.mtu && route.revision == revision && now - route.checked < std::chrono::seconds(5)) return NO_ERROR;
#endif
    route = {{}, 0, revision, now};
#ifdef MIGA_WINPKFILTER
    route.resumeEpoch = resumeEpoch_.load();
#endif
    SOCKADDR_INET target{};
    target.Ipv4.sin_family = AF_INET;
    target.Ipv4.sin_addr.s_addr = destination;
    SOCKADDR_INET source{};
    MIB_IPFORWARD_ROW2 best{};
    auto code = GetBestRoute2(nullptr, 0, nullptr, &target, 0, &best, &source);
    if (code != NO_ERROR) return code;
    MIB_IPINTERFACE_ROW network{};
    InitializeIpInterfaceEntry(&network);
    network.Family = AF_INET;
    network.InterfaceLuid = best.InterfaceLuid;
    code = GetIpInterfaceEntry(&network);
    if (code != NO_ERROR) return code;
    if (source.Ipv4.sin_addr.s_addr == 0 || network.NlMtu < 68) return ERROR_BAD_NETPATH;
    route.path = {source.Ipv4.sin_addr.s_addr, best.InterfaceLuid.Value, best.NextHop.Ipv4.sin_addr.s_addr};
    route.mtu = network.NlMtu;
#ifdef MIGA_WINPKFILTER
    MIB_IF_ROW2 adapter{};
    adapter.InterfaceLuid = best.InterfaceLuid;
    code = GetIfEntry2(&adapter);
    if (code != NO_ERROR) return code;
    if (adapter.PhysicalAddressLength != 6 || adapter.OperStatus != IfOperStatusUp) return ERROR_BAD_NETPATH;
    MIB_IPNET_ROW2 neighbor{};
    neighbor.InterfaceLuid = best.InterfaceLuid;
    neighbor.Address = route.path.nextHop ? best.NextHop : target;
    code = GetIpNetEntry2(&neighbor);
    if (code != NO_ERROR || neighbor.State == NlnsIncomplete || neighbor.State == NlnsUnreachable ||
        neighbor.State == NlnsStale || neighbor.IsUnreachable) {
        code = ResolveIpNetEntry2(&neighbor, &source);
        if (code != NO_ERROR) return code;
    }
    if (neighbor.PhysicalAddressLength != 6 || neighbor.IsUnreachable || neighbor.State <= NlnsIncomplete)
        return ERROR_BAD_NETPATH;
    route.path.index = adapter.InterfaceIndex;
    std::copy_n(adapter.PhysicalAddress, 6, route.path.sourceMac.begin());
    std::copy_n(neighbor.PhysicalAddress, 6, route.path.nextMac.begin());
#endif
    return NO_ERROR;
}

uint32_t TunnelRouteCache::LocalInterface(uint32_t address, uint32_t preferred) {
    const auto revision = Revision();
    if (localInterfacesRevision_ != revision) {
        PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
        if (GetUnicastIpAddressTable(AF_INET, &table) != NO_ERROR) return preferred;
        localInterfaces_.clear();
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& row = table->Table[i];
            localInterfaces_.emplace(row.Address.Ipv4.sin_addr.s_addr, row.InterfaceIndex);
        }
        FreeMibTable(table);
        localInterfacesRevision_ = revision;
    }
    const auto [first, end] = localInterfaces_.equal_range(address);
    for (auto match = first; match != end; ++match) {
        if (match->second == preferred) return preferred;
    }
    return first == end ? preferred : first->second;
}

uint32_t TunnelRouteCache::LocalInterface6(const std::array<uint8_t, 16>& address, uint32_t preferred) {
    const auto revision = Revision();
    if (localInterfaces6Revision_ != revision) {
        PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
        if (GetUnicastIpAddressTable(AF_INET6, &table) != NO_ERROR) return preferred;
        localInterfaces6_.clear();
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& row = table->Table[i];
            std::array<uint8_t, 16> ip{};
            std::copy_n(row.Address.Ipv6.sin6_addr.s6_addr, 16, ip.begin());
            localInterfaces6_.emplace(ip, row.InterfaceIndex);
        }
        FreeMibTable(table);
        localInterfaces6Revision_ = revision;
    }
    const auto [first, end] = localInterfaces6_.equal_range(address);
    for (auto it = first; it != end; ++it) if (it->second == preferred) return preferred;
    return first == end ? preferred : first->second;
}

VOID CALLBACK TunnelRouteCache::RouteChanged(PVOID context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
    static_cast<TunnelRouteCache*>(context)->Invalidate();
}

VOID CALLBACK TunnelRouteCache::AddressChanged(PVOID context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
    static_cast<TunnelRouteCache*>(context)->Invalidate();
}

VOID CALLBACK TunnelRouteCache::InterfaceChanged(PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
    static_cast<TunnelRouteCache*>(context)->Invalidate();
}
