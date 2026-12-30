#pragma once
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
#include "../../tests/performance/UdpEvents.h"
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "runtime/SyntheticDnsStore.h"
#include <algorithm>
#include <cstdint>
#include <optional>
#include <vector>

#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
#include "DeadlineIndex.h"
#include <unordered_set>
#endif

class UdpDnsCoverage {
public:
    static bool BootstrapAddress(uint32_t address) {
        return address >= 0x01000000 && address < 0xe0000000 && !miga::runtime::SyntheticDnsStore::Contains(address);
    }

    static std::optional<std::vector<uint32_t>> System(decltype(&GetNetworkParams) read = &GetNetworkParams) {
        ULONG length = 0;
        if (read(nullptr, &length) != ERROR_BUFFER_OVERFLOW || length < sizeof(FIXED_INFO) || length > 1024 * 1024)
            return {};
        std::vector<uint8_t> buffer(length);
        auto* info = reinterpret_cast<FIXED_INFO*>(buffer.data());
        if (read(info, &length) != NO_ERROR) return {};
        std::vector<uint32_t> servers;
        for (const auto* item = &info->DnsServerList; item; item = item->Next) {
            in_addr address{};
            if (inet_pton(AF_INET, item->IpAddress.String, &address) != 1) continue;
            const auto ip = ntohl(address.s_addr);
            if (BootstrapAddress(ip) && std::find(servers.begin(), servers.end(), ip) == servers.end())
                servers.push_back(ip);
        }
        return servers;
    }

#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    using Clock = std::chrono::steady_clock;

    template<class Owner>
    [[nodiscard]] bool Refresh(const std::vector<uint32_t>& addresses, Owner& owner) {
        std::unordered_set<uint32_t> next;
        for (auto ip : addresses) {
            if (!next.insert(ip).second || system_.contains(ip)) continue;
            if (!owner.RequireUdp(ip)) {
                for (auto acquired : next)
                    if (acquired != ip && !system_.contains(acquired)) owner.ReleaseUdp(acquired);
                return false;
            }
        }
        for (auto ip : system_)
            if (!next.contains(ip)) owner.ReleaseUdp(ip);
        system_.swap(next);
        return true;
    }

    template<class Owner>
    [[nodiscard]] bool Require(uint32_t ip, Clock::time_point now, Owner& owner) {
        if (!dynamic_.contains(ip)) {
            if (!owner.RequireUdp(ip)) return false;
            dynamic_.insert(ip);
        }
        deadlines_.Set(ip, now + std::chrono::minutes(5));
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        miga::runtime::lab253::Event("dns", ip, 0);
#endif
        return true;
    }

    template<class Owner>
    [[nodiscard]] bool RequirePacket(const uint8_t* bytes, size_t size, Clock::time_point now, Owner& owner) {
        if (size < 28 || (bytes[0] >> 4) != 4 || bytes[9] != IPPROTO_UDP ||
            (bytes[6] & 0x1f) || bytes[7]) return true;
        const auto header = size_t(bytes[0] & 15) * 4;
        if (header < 20 || size < header + 8 || bytes[header + 2] || bytes[header + 3] != 53) return true;
        const auto ip = (uint32_t(bytes[16]) << 24) | (uint32_t(bytes[17]) << 16) |
            (uint32_t(bytes[18]) << 8) | bytes[19];
        return Require(ip, now, owner);
    }

    Clock::time_point NextDeadline() const { return deadlines_.Next((Clock::time_point::max)()); }

    template<class Owner>
    void Cleanup(Clock::time_point now, Owner& owner) {
        uint32_t ip;
        for (unsigned i = 0; i < 128 && deadlines_.PopDue(now, ip); ++i) {
            dynamic_.erase(ip);
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
            miga::runtime::lab253::Event("expired", ip, 0);
#endif
            owner.ReleaseUdp(ip);
        }
    }

    template<class Owner>
    void Clear(Owner& owner) {
        for (auto ip : system_) owner.ReleaseUdp(ip);
        for (auto ip : dynamic_) owner.ReleaseUdp(ip);
        system_.clear();
        dynamic_.clear();
        deadlines_.Clear();
    }

private:
    std::unordered_set<uint32_t> system_, dynamic_;
    DeadlineIndex<uint32_t> deadlines_;
#endif
};
