#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <cstdint>
#include <initializer_list>
#include <iphlpapi.h>
#include <atomic>
#include <array>
#include <map>
#include <chrono>
#include <unordered_map>

class TunnelRouteCache {
public:
    struct Path {
        uint32_t source = 0;
        uint64_t interfaceLuid = 0;
        uint32_t nextHop = 0;
        bool operator==(const Path&) const = default;
    };
    struct Route {
        Path path;
        uint32_t mtu = 0;
        uint64_t revision = 0;
        std::chrono::steady_clock::time_point checked{};
    };
    uint64_t Revision() const;
    ~TunnelRouteCache();
    DWORD Start();
    void Stop();
    DWORD Resolve(uint32_t destination, Route& route) const;
    uint32_t LocalInterface(uint32_t address, uint32_t preferred);
    uint32_t LocalInterface6(const std::array<uint8_t, 16>& address, uint32_t preferred);
private:
    std::multimap<std::array<uint8_t, 16>, uint32_t> localInterfaces6_;
    uint64_t localInterfaces6Revision_ = 0;
    std::unordered_multimap<uint32_t, uint32_t> localInterfaces_;
    uint64_t localInterfacesRevision_ = 0;
    std::atomic<uint64_t> revision_{1};
    HANDLE routeNotification_ = nullptr;
    HANDLE addressNotification_ = nullptr;
    HANDLE interfaceNotification_ = nullptr;
    static VOID CALLBACK RouteChanged(PVOID context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE);
    static VOID CALLBACK AddressChanged(PVOID context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE);
    static VOID CALLBACK InterfaceChanged(PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE);
};
