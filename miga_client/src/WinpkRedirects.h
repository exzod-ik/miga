#pragma once

#ifndef MIGA_LAB_NO_PASS

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tchar.h>
#include <Common.h>
#include <ndisapi.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <compare>
#include <cstdint>
#include <cstring>
#include <map>
#include <span>
#include <thread>
#include <utility>
#include <vector>
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
#include "../../tests/performance/UdpFunctionalLab.h"
#include "../../tests/performance/UdpEvents.h"
#endif

namespace miga::runtime {

class WinpkRedirects {
public:
    enum class Protocol : uint8_t { Tcp = IPPROTO_TCP, Udp = IPPROTO_UDP };

private:
    struct Key {
        uintptr_t adapter;
        uint32_t sourceNetworkOrder;
        Protocol protocol;
        auto operator<=>(const Key&) const = default;
    };

    struct Entry {
        uint64_t version;
        size_t references;
        uint64_t pendingVersion;
    };

public:
    enum class Result { Ready, RetryCleanup, RestoreCapture, WrongThread };

    class Lease {
        friend class WinpkRedirects;
        const WinpkRedirects* owner = nullptr;
        Key key{};
        uint64_t version = 0;

    public:
        Lease() = default;
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        Lease(Lease&& other) noexcept
            : owner(std::exchange(other.owner, nullptr)), key(other.key), version(other.version) {}
    };

    using Clock = std::chrono::steady_clock;

    WinpkRedirects(HANDLE session, std::span<const STATIC_FILTER> installed)
        : driver(session), table(installed.begin(), installed.end()) {
        healthy = driver && !table.empty() && Matches(table, nullptr, Check::Initial);
    }

    WinpkRedirects(const WinpkRedirects&) = delete;
    WinpkRedirects& operator=(const WinpkRedirects&) = delete;

    bool Healthy() const {
        return OnOwner() && healthy;
    }

    bool Verify() {
        return Healthy() && (healthy = Matches(table));
    }

    bool MatchesInstalled(HANDLE session) {
        return Matches(table, session);
    }

    struct Initial {
        HANDLE adapter;
        uint32_t sourceNetworkOrder;
        Lease* lease;
        Protocol protocol = Protocol::Tcp;
    };

    [[nodiscard]] bool Install(std::span<const STATIC_FILTER> base, std::span<const Initial> required) {
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (lab253::Fault("limit")) return false;
#endif
        if (!Healthy() || !entries.empty() || base.empty() || base.size() > MaxRules ||
            required.size() > MaxRules - base.size()) return false;
        healthy = false;
        table.clear();
        table.reserve(required.size() + base.size());
        for (const auto& item : required) {
            if (!item.adapter || !item.sourceNetworkOrder || !item.lease || item.lease->owner) return false;
            const Key key{reinterpret_cast<uintptr_t>(item.adapter), item.sourceNetworkOrder, item.protocol};
            const auto version = nextVersion.fetch_add(1, std::memory_order_relaxed);
            if (!entries.emplace(key, Entry{version, 1, 0}).second) return false;
            table.push_back(Redirect(key));
            item.lease->owner = this;
            item.lease->key = key;
            item.lease->version = version;
        }
        table.insert(table.end(), base.begin(), base.end());
        auto* data = Prepare(table.size());
        memcpy(data->m_StaticFilters, table.data(), table.size() * sizeof(STATIC_FILTER));
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (lab253::Fault("set-failure")) return false;
#endif
        healthy = SetPacketFilterTable(driver, data) && Matches(table, nullptr, Check::Installed);
        return healthy;
    }

    [[nodiscard]] bool Acquire(HANDLE adapter, uint32_t sourceNetworkOrder, Lease& lease,
        Protocol protocol = Protocol::Tcp) {
        if (!Healthy() || lease.owner || !adapter || !sourceNetworkOrder) return false;
        const Key key{reinterpret_cast<uintptr_t>(adapter), sourceNetworkOrder, protocol};
        auto it = entries.find(key);
        if (it == entries.end()) {
            if (std::none_of(table.begin() + entries.size(), table.end(), [key](const STATIC_FILTER& rule) {
                return rule.m_Adapter.QuadPart == key.adapter;
            })) return false;
            if (table.size() >= MaxRules || !Verify()) return false;
            auto rule = Redirect(key);
            table.insert(table.begin(), rule);
            healthy = false;
            it = entries.emplace(key, Entry{}).first;
            if (!AddStaticFilterFront(driver, &rule)) {
                table.erase(table.begin());
                return false;
            }
            if (!Matches(table)) return false;
            healthy = true;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
            if (protocol == Protocol::Udp) lab253::Event("installed", ntohl(sourceNetworkOrder), unsigned(pending));
#endif
        }
        auto& entry = it->second;
        if (!entry.references) {
            if (entry.pendingVersion) {
                if (!Verify()) return false;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
                if (protocol == Protocol::Udp) lab253::Event("reacquired", ntohl(sourceNetworkOrder), unsigned(pending));
#endif
                --pending;
            }
            entry.pendingVersion = 0;
            entry.version = nextVersion.fetch_add(1, std::memory_order_relaxed);
        }
        ++entry.references;
        lease.owner = this;
        lease.key = key;
        lease.version = entry.version;
        return true;
    }

    [[nodiscard]] bool Release(Lease& lease) {
        if (!OnOwner() || lease.owner != this) return false;
        auto it = entries.find(lease.key);
        if (it == entries.end() || it->second.version != lease.version || !it->second.references) return false;
        auto& entry = it->second;
        lease.owner = nullptr;
        if (!--entry.references) {
            entry.pendingVersion = entry.version;
            ++pending;
        }
        return true;
    }

    [[nodiscard]] Result Maintenance(Clock::time_point now, bool urgentPending = false) {
        if (!OnOwner()) return Result::WrongThread;
        if (!healthy) return Result::RestoreCapture;
        if (!pending || now < nextCleanup) return Result::Ready;
        if (urgentPending) return Result::RetryCleanup;

        std::vector<size_t> positions;
        positions.reserve(pending);
        for (size_t i = entries.size(); i-- > 0;) {
            const auto it = entries.find(RuleKey(table[i]));
            if (it == entries.end()) return Lost();
            const auto& entry = it->second;
            if (!entry.references && entry.pendingVersion == entry.version) positions.push_back(i);
        }
        if (positions.size() != pending || !Verify()) return Lost();
        nextCleanup = now + std::chrono::seconds(1);
        if (positions.size() >= 4) return Replace(positions);
        for (const auto index : positions) {
            if (!RemoveStaticFilter(driver, static_cast<DWORD>(index))) return FailedCleanup();
            Forget(index);
            table.erase(table.begin() + index);
            if (!Verify()) return Result::RestoreCapture;
        }
        return Result::Ready;
    }

private:
    static constexpr size_t MaxRules = (INT_MAX - offsetof(STATIC_FILTER_TABLE, m_StaticFilters)) / sizeof(STATIC_FILTER);
    const std::thread::id owner = std::this_thread::get_id();
    HANDLE driver;
    std::vector<STATIC_FILTER> table;
    std::vector<std::byte> buffer;
    std::map<Key, Entry> entries;
    inline static std::atomic<uint64_t> nextVersion{1};
    size_t pending = 0;
    Clock::time_point nextCleanup{};
    bool healthy = false;

    bool OnOwner() const {
        return owner == std::this_thread::get_id();
    }

    static STATIC_FILTER Redirect(Key key) {
        STATIC_FILTER rule{};
        rule.m_Adapter.QuadPart = key.adapter;
        rule.m_dwDirectionFlags = PACKET_FLAG_ON_RECEIVE;
        rule.m_FilterAction = FILTER_PACKET_REDIRECT;
        rule.m_ValidFields = NETWORK_LAYER_VALID;
        rule.m_NetworkFilter.m_dwUnionSelector = IPV4;
        auto& ip = rule.m_NetworkFilter.m_IPv4;
        ip.m_ValidFields = IP_V4_FILTER_SRC_ADDRESS | IP_V4_FILTER_PROTOCOL;
        ip.m_Protocol = static_cast<uint8_t>(key.protocol);
        ip.m_SrcAddress.m_AddressType = IP_SUBNET_V4_TYPE;
        ip.m_SrcAddress.m_IpSubnet = {key.sourceNetworkOrder, MAXDWORD};
        return rule;
    }

    static Key RuleKey(const STATIC_FILTER& rule) {
        return {static_cast<uintptr_t>(rule.m_Adapter.QuadPart),
            rule.m_NetworkFilter.m_IPv4.m_SrcAddress.m_IpSubnet.m_Ip,
            static_cast<Protocol>(rule.m_NetworkFilter.m_IPv4.m_Protocol)};
    }

    STATIC_FILTER_TABLE* Prepare(size_t count) {
        buffer.resize(offsetof(STATIC_FILTER_TABLE, m_StaticFilters) + count * sizeof(STATIC_FILTER));
        auto* data = reinterpret_cast<STATIC_FILTER_TABLE*>(buffer.data());
        data->m_TableSize = static_cast<DWORD>(count);
        data->Padding = 0;
        return data;
    }

    enum class Check { Normal, Initial, Installed };

    bool Matches(const std::vector<STATIC_FILTER>& expected, HANDLE session = nullptr,
        [[maybe_unused]] Check check = Check::Normal) {
        if (!session) session = driver;
        DWORD count = 0;
        if (expected.size() > MaxRules || !GetPacketFilterTableSize(session, &count) || count != expected.size()) return false;
        auto* actual = Prepare(count);
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (check == Check::Initial && lab253::Fault("initial-read-failure")) return false;
        if (check == Check::Installed && lab253::Fault("read-failure")) return false;
#endif
        if (!GetPacketFilterTable(session, actual) || actual->m_TableSize != count) return false;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (count && ((check == Check::Initial && lab253::Fault("initial-mismatch")) ||
            (check == Check::Installed && lab253::Fault("partial-install"))))
            actual->m_StaticFilters[count - 1].m_FilterAction = 0;
#endif
        for (size_t i = 0; i < count; ++i) {
            const auto& row = actual->m_StaticFilters[i];
            const auto& wanted = expected[i];
            if (memcmp(&row, &wanted, offsetof(STATIC_FILTER, m_LastReset)) ||
                memcmp(&row.m_DataLinkFilter, &wanted.m_DataLinkFilter,
                    sizeof(STATIC_FILTER) - offsetof(STATIC_FILTER, m_DataLinkFilter))) return false;
        }
        return true;
    }

    Result Lost() {
        healthy = false;
        return Result::RestoreCapture;
    }

    Result FailedCleanup() {
        return Verify() ? Result::RetryCleanup : Result::RestoreCapture;
    }

    void Forget(size_t index) {
        entries.erase(RuleKey(table[index]));
        --pending;
    }

    Result Replace(const std::vector<size_t>& positions) {
        std::vector<STATIC_FILTER> kept;
        kept.reserve(table.size() - positions.size());
        auto remove = positions.rbegin();
        for (size_t i = 0; i < table.size(); ++i) {
            if (remove != positions.rend() && i == *remove) ++remove;
            else kept.push_back(table[i]);
        }
        auto* data = Prepare(kept.size());
        memcpy(data->m_StaticFilters, kept.data(), kept.size() * sizeof(STATIC_FILTER));
        if (!SetPacketFilterTable(driver, data)) return FailedCleanup();
        for (const auto index : positions) Forget(index);
        table.swap(kept);
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (!Verify()) return Result::RestoreCapture;
        lab253::Event("replaced", 0, unsigned(positions.size()));
        return Result::Ready;
#else
        return Verify() ? Result::Ready : Result::RestoreCapture;
#endif
    }
};

}

#endif
