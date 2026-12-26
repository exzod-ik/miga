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
#ifdef MIGA_WINPKFILTER
        uint32_t index = 0;
        std::array<uint8_t, 6> sourceMac{}, nextMac{};
        bool HasEthernet() const {
            return index && interfaceLuid && source && !(nextMac.front() & 1) && !(sourceMac.front() & 1) &&
                nextMac != std::array<uint8_t, 6>{} && sourceMac != std::array<uint8_t, 6>{};
        }
#endif
        bool operator==(const Path&) const = default;
    };
    struct Route {
        Path path;
        uint32_t mtu = 0;
        uint64_t revision = 0;
        std::chrono::steady_clock::time_point checked{};
#ifdef MIGA_WINPKFILTER
        uint64_t resumeEpoch = 0;
        bool RequiresResume(const Route& previous) const {
            return mtu && path.HasEthernet() &&
                (!previous.mtu || path != previous.path || resumeEpoch != previous.resumeEpoch);
        }
#endif
        bool Ready(uint64_t current, std::chrono::steady_clock::time_point now) const {
#ifdef MIGA_WINPKFILTER
            if (!path.HasEthernet() || now - checked >= std::chrono::seconds(5)) return false;
#else
            (void)now;
#endif
            return mtu && revision == current;
        }
    };
    uint64_t Revision() const;
    HANDLE Changed() const { return changed_; }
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
    HANDLE changed_ = nullptr;
    HANDLE power_ = nullptr;
    std::atomic<uint64_t> resumeEpoch_{0};
    void Invalidate();
    HANDLE routeNotification_ = nullptr;
    HANDLE addressNotification_ = nullptr;
    HANDLE interfaceNotification_ = nullptr;
    static VOID CALLBACK RouteChanged(PVOID context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE);
    static VOID CALLBACK AddressChanged(PVOID context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE);
    static VOID CALLBACK InterfaceChanged(PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE);
};
