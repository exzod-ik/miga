#pragma once
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
#include "../../tests/performance/UdpEvents.h"
#include "../../tests/performance/UdpReference.h"
#endif

#include "WinDivertPacketIo.h"
#include "CaptureState.h"
#include <atomic>
#include <bitset>
#include <tchar.h>
#include "ProtocolV2Packets.h"
#include <iphlpapi.h>
#include <Common.h>
#include <ndisapi.h>
#ifndef MIGA_LAB_NO_PASS
#include "WinpkRedirects.h"
#include <optional>
#endif

namespace miga::runtime {
struct WinpkReadStats {
    uint64_t empty = 0, retries = 0, recovered = 0, failed = 0;
    DWORD peak = 0, lastError = 0;
};

class WinpkChannel {
    WinpkReadStats readStats;
    friend class WinpkFilter;
    static constexpr DWORD Capture = MSTCP_FLAG_SENT_TUNNEL | MSTCP_FLAG_RECV_TUNNEL;
    HANDLE driver = nullptr, adapter = nullptr, ready = nullptr;
    uint32_t index = 0;
    size_t mtu = MAX_ETHER_FRAME - 14;

    template<typename Consumer>
    void SegmentTcp(const uint8_t* ip, size_t length, PacketContext context, Consumer& consume) {
        const size_t header = context.IPv6 ? 40 : (ip[0] & 15) * 4;
        if (header < 20 || length < header + 20 || ip[context.IPv6 ? 6 : 9] != 6 ||
            (!context.IPv6 && (v2::Get16(ip + 6) & 0x3fff))) return;
        const auto* tcp = ip + header;
        const auto prefix = header + (tcp[12] >> 4) * 4;
        if (prefix < header + 20 || prefix >= mtu || prefix >= length || (tcp[13] & 0x26)) return;
        std::array<uint8_t, MAX_ETHER_FRAME - 14> segment;
        auto id = v2::Get16(ip + 4);
        for (size_t offset = 0; offset < length - prefix;) {
            const auto chunk = (std::min)(mtu - prefix, length - prefix - offset);
            auto* part = segment.data();
            memcpy(part, ip, prefix);
            memcpy(part + prefix, ip + prefix + offset, chunk);
            const auto field = htons(uint16_t(prefix + chunk - (context.IPv6 ? 40 : 0)));
            memcpy(part + (context.IPv6 ? 4 : 2), &field, 2);
            if (!context.IPv6) {
                const auto next = htons(id++);
                memcpy(part + 4, &next, 2);
            }
            const auto sequence = htonl(v2::Get32(tcp + 4) + uint32_t(offset));
            memcpy(part + header + 4, &sequence, 4);
            if (offset) part[header + 13] &= 0x7f;
            offset += chunk;
            if (offset < length - prefix) part[header + 13] &= 0xf6;
            if (!UpdateChecksums(part, UINT(prefix + chunk), context)) return;
            consume(part, prefix + chunk, context);
        }
    }
    bool registered = false, capturing = false;
    std::atomic<uint64_t> batches{0};
    uint64_t observed = 0, pendingSince = 0;

    static constexpr unsigned Capacity = 64;
    struct Batch {
        ETH_M_REQUEST request{};
        NDISRD_ETH_Packet extra[Capacity - 1]{};
        std::array<AsyncTunnelSender::Completion, Capacity> callbacks;
    } input, outbound, inbound;
    std::unique_ptr<INTERMEDIATE_BUFFER[]> frames = std::make_unique<INTERMEDIATE_BUFFER[]>(Capacity * 3);
    INTERMEDIATE_BUFFER* active = nullptr;

    bool borrowed = false, readRetry = false;
    uint64_t unconfirmed = 0;
    std::function<uint64_t()> currentRevision;
    std::function<void()> revisionDrop;
    std::array<uint64_t, Capacity> routeRevisions{};

    bool Send(Batch& batch) {
        auto& request = batch.request;
        auto count = request.dwPacketsNumber;
        if (!count) return true;
        if (&batch == &outbound && currentRevision) {
            const auto current = currentRevision();
            DWORD kept = 0;
            for (DWORD i = 0; i < count; ++i) {
                if (routeRevisions[i] && (routeRevisions[i] != current || current == UINT64_MAX)) {
                    if (revisionDrop) revisionDrop();
                    if (auto callback = std::move(batch.callbacks[i])) callback(false);
                    continue;
                }
                if (kept != i) {
                    request.EthPacket[kept] = request.EthPacket[i];
                    batch.callbacks[kept] = std::move(batch.callbacks[i]);
                }
                ++kept;
            }
            count = request.dwPacketsNumber = kept;
            if (!count) return true;
        }
        request.hAdapterHandle = adapter;
        const bool success = (&batch == &outbound ?
            SendPacketsToAdapter(driver, &request) : SendPacketsToMstcp(driver, &request)) != FALSE;
        if (!success) unconfirmed += count;
        request.dwPacketsNumber = 0;
        for (unsigned i = 0; i < count; ++i)
            if (auto callback = std::move(batch.callbacks[i])) callback(success);
        return success;
    }

public:
    uint64_t TakeUnconfirmed() { return std::exchange(unconfirmed, 0); }


    template<typename Consumer>
    bool Read(Consumer&& consume) {
        if (borrowed && !Flush()) return false;
        auto& request = input.request;
        request.hAdapterHandle = adapter;
        request.dwPacketsNumber = Capacity;
        request.dwPacketsSuccess = 0;
        for (unsigned i = 0; i < Capacity; ++i)
            request.EthPacket[i].Buffer = &frames[i];
        ResetEvent(ready);
        if (!ReadPackets(driver, &request)) {
            const auto error = GetLastError();
            readStats.lastError = error;
            DWORD queued = 0;
            ADAPTER_MODE current{adapter, 0};
            if (GetAdapterPacketQueueSize(driver, adapter, &queued) &&
                GetAdapterMode(driver, &current) && current.dwFlags == Capture) {
                readStats.peak = (std::max)(readStats.peak, queued);
                if (!queued) {
                    ++readStats.empty;
                    readRetry = false;
                    return true;
                }
                if (!readRetry && SetEvent(ready)) {
                    ++readStats.retries;
                    readRetry = true;
                    return true;
                }
            }
            ++readStats.failed;
            SetLastError(error);
            return false;
        }
        if (request.dwPacketsSuccess > Capacity) {
            ++readStats.failed;
            SetLastError(ERROR_INVALID_DATA);
            return false;
        }
        if (readRetry && request.dwPacketsSuccess) ++readStats.recovered;
        readRetry = false;
        if (request.dwPacketsSuccess) batches.fetch_add(1, std::memory_order_relaxed);
        if (request.dwPacketsSuccess == Capacity) SetEvent(ready);
        LARGE_INTEGER timestamp{};
        QueryPerformanceCounter(&timestamp);
        for (unsigned i = 0; i < request.dwPacketsSuccess; ++i) {
            auto& frame = frames[i];
            if (frame.m_Length < 34 || frame.m_Length > MAX_ETHER_FRAME ||
                (frame.m_dwDeviceFlags != PACKET_FLAG_ON_SEND && frame.m_dwDeviceFlags != PACKET_FLAG_ON_RECEIVE)) continue;
            auto* ip = frame.m_IBuffer + 14;
            const auto type = unsigned(ip[-2]) * 256 + ip[-1];
            const bool ipv6 = type == 0x86dd;
            if ((!ipv6 && type != 0x0800) || ip[0] >> 4 != (ipv6 ? 6 : 4)) continue;
            const auto length = ipv6 ? 40 + unsigned(ip[4]) * 256 + ip[5] : unsigned(ip[2]) * 256 + ip[3];
            const bool lso = frame.m_dwDeviceFlags == PACKET_FLAG_ON_SEND && (ipv6 ? length == 40 : length == 0);
            if (!lso && (length < (ipv6 ? 40u : 20u) || length > frame.m_Length - 14)) continue;
            PacketContext context{};
            context.Network.IfIdx = index;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
            if (!ipv6) lab253::Capture(ip, frame.m_Length - 14, index, frame.m_dwDeviceFlags == PACKET_FLAG_ON_SEND);
#endif
            context.Timestamp = timestamp.QuadPart;
            context.IPv6 = ipv6;
            context.Outbound = context.ethernet.outbound = frame.m_dwDeviceFlags == PACKET_FLAG_ON_SEND;
            memcpy(context.ethernet.header, frame.m_IBuffer, 14);
            context.ethernet.vlan = frame.m_8021q;
            if (lso || (length > mtu && ip[ipv6 ? 6 : 9] == 6 && (ipv6 || !(v2::Get16(ip + 6) & 0x3fff)))) {
                SegmentTcp(ip, lso ? frame.m_Length - 14 : length, context, consume);
                continue;
            }
            const bool fragmented = !ipv6 && (v2::Get16(ip + 6) & 0x3fff);
            if (context.Outbound && !fragmented && !UpdateChecksums(ip, length, context)) continue;
            active = &frame;
            consume(ip, length, context);
            active = nullptr;
        }
        return true;
    }

    bool Submit(const IpBatch& packet, AsyncTunnelSender::Completion completion, uint64_t requiredRevision) {
        if (!packet.path && packet.count == 1 && !packet.address.IPv6 && packet.size > mtu) {
            std::vector<v2::Bytes> parts;
            v2::Bytes icmp;
            if (!v2::FragmentInner(packet.data, packet.size, parts, icmp, mtu) || parts.empty()) {
                if (completion) completion(false);
                return false;
            }
            for (const auto& bytes : parts) {
                IpBatch part = packet;
                part.data = bytes.data();
                part.size = bytes.size();
                if (&bytes == &parts.back()) return Submit(part, std::move(completion), requiredRevision);
                if (!Submit(part, {}, requiredRevision)) {
                    if (completion) completion(false);
                    return false;
                }
            }
        }
        if (packet.count > 1) {
            std::array<size_t, Capacity> lengths{};
            bool valid = packet.path && packet.count <= Capacity;
            size_t offset = 0;
            for (size_t i = 0; valid && i < packet.count; ++i) {
                const auto* ip = packet.data + offset;
                valid = packet.size - offset >= 20 && ip[0] == 0x45 && ip[9] == 17;
                if (!valid) break;
                const size_t size = size_t(ip[2]) * 256 + ip[3];
                valid = size > 20 && size <= packet.size - offset && size <= MAX_ETHER_FRAME - 14 &&
                    !memcmp(ip + 4, packet.data + 4, 2) && !memcmp(ip + 12, packet.data + 12, 8) &&
                    (i + 1 == packet.count || ((ip[6] & 32) && (size - 20) % 8 == 0));
                lengths[i] = size;
                offset += size;
            }
            if (!valid || offset != packet.size || (outbound.request.dwPacketsNumber + packet.count > Capacity && !Send(outbound))) {
                if (completion) completion(false);
                return false;
            }
            IpBatch part = packet;
            part.count = 1;
            for (size_t i = 0; i < packet.count; ++i) {
                part.size = lengths[i];
                if (!Submit(part, {}, requiredRevision)) {
                    outbound.request.dwPacketsNumber -= static_cast<DWORD>(i);
                    if (completion) completion(false);
                    return false;
                }
                part.data += part.size;
            }
            outbound.callbacks[outbound.request.dwPacketsNumber - 1] = std::move(completion);
            return true;
        }
        auto context = packet.address;
        if (packet.path) {
            const auto& path = *packet.path;
            uint32_t source = 0;
            if (packet.size >= 20) memcpy(&source, packet.data + 12, 4);
            const bool first = packet.size >= 20 && !(packet.data[6] & 31) && !packet.data[7];
            const bool more = packet.size >= 20 && (packet.data[6] & 32);
            if (!context.Outbound || !source || source != path.source || path.index != index ||
                !path.HasEthernet() || packet.size <= 20 || packet.data[0] != 0x45 || packet.data[9] != 17 ||
                size_t(packet.data[2]) * 256 + packet.data[3] != packet.size ||
                (more && (packet.size - 20) % 8) ||
                (first && (packet.size < 28 || (more ? size_t(packet.data[24]) * 256 + packet.data[25] <= packet.size - 20 :
                    size_t(packet.data[24]) * 256 + packet.data[25] != packet.size - 20)))) {
                if (completion) completion(false);
                return false;
            }
            context.Network.IfIdx = path.index;
            context.ethernet.outbound = true;
            memcpy(context.ethernet.header, path.nextMac.data(), 6);
            memcpy(context.ethernet.header + 6, path.sourceMac.data(), 6);
            context.ethernet.header[12] = 8;
            context.ethernet.header[13] = 0;
        }
        const auto& link = context.ethernet;
        auto& batch = context.Outbound ? outbound : inbound;
        auto& count = batch.request.dwPacketsNumber;
        if (!capturing || packet.count != 1 || context.Network.IfIdx != index ||
            packet.size > MAX_ETHER_FRAME - 14 || !packet.size || !link.header[12] ||
            (count == Capacity && !Send(batch))) {
            if (completion) completion(false);
            return false;
        }
        auto* frame = active;
        if (packet.path || !frame || frame->m_IBuffer + 14 != packet.data || link.outbound != context.Outbound) {
            frame = &frames[(context.Outbound ? Capacity : Capacity * 2) + count];
            memcpy(frame->m_IBuffer, link.header, 14);
            frame->m_IBuffer[12] = context.IPv6 ? 0x86 : 8;
            frame->m_IBuffer[13] = context.IPv6 ? 0xdd : 0;
            if (link.outbound != context.Outbound)
                std::swap_ranges(frame->m_IBuffer, frame->m_IBuffer + 6, frame->m_IBuffer + 6);
            frame->m_8021q = link.vlan;
            frame->m_dwDeviceFlags = context.Outbound ? PACKET_FLAG_ON_SEND : PACKET_FLAG_ON_RECEIVE;
            memcpy(frame->m_IBuffer + 14, packet.data, packet.size);
        }
        if (frame == active) borrowed = true;
        frame->m_Length = static_cast<DWORD>(packet.size + 14);
        if (context.Outbound) routeRevisions[count] = requiredRevision;
        batch.request.EthPacket[count].Buffer = frame;
        batch.callbacks[count++] = std::move(completion);
        return true;
    }

    bool Flush() {
        borrowed = false;
        const bool sent = Send(outbound);
        return Send(inbound) && sent;
    }

};

class WinpkFilter {
public:
    struct Binding {
        HANDLE adapter;
        uint32_t index;
        uint32_t mtu = MAX_ETHER_FRAME - 14;
    };

private:
    static constexpr DWORD Capture = WinpkChannel::Capture;
    HANDLE driver = nullptr;
    bool installed = false;
    HANDLE monitor = nullptr;
    CaptureState failure = CaptureState::SetupFailed;
    std::vector<Binding> bindings;
    std::vector<std::unique_ptr<WinpkChannel>> channels;
    size_t next = 0;
    std::function<uint64_t()> currentRevision;
    std::function<void()> revisionDrop;

#ifndef MIGA_LAB_NO_PASS
public:
    struct UdpPorts {
        bool domainRules;
        uint16_t resolver;
        bool operator==(const UdpPorts&) const = default;
    };

private:
    using Protocol = WinpkRedirects::Protocol;
    using Target = std::pair<Protocol, uint32_t>;
    std::optional<UdpPorts> udpPass;
    struct Dependency {
        size_t references = 0;
        std::vector<WinpkRedirects::Lease> leases;
    };
    std::map<Target, Dependency> dependencies;
    std::unique_ptr<WinpkRedirects> redirects;

    bool ModesConfirmed() const {
        if (!installed || channels.empty() || channels.size() != bindings.size()) return false;
        for (const auto& channel : channels) {
            ADAPTER_MODE mode{channel->adapter, 0};
            if (!channel->capturing || !GetAdapterMode(driver, &mode) || mode.dwFlags != Capture) return false;
        }
        return true;
    }

    void ForgetLeases() {
        redirects.reset();
        udpPass.reset();
        for (auto& [ip, dependency] : dependencies) dependency.leases.clear();
    }
#endif

    struct Filters {
        STATIC_FILTER_TABLE table{};
        STATIC_FILTER extra[4 * ADAPTER_LIST_SIZE - 1]{};

        explicit Filters(const std::vector<Binding>& bindings) {
            for (const auto& binding : bindings) Append(binding.adapter);
        }

        void Append(HANDLE adapter) {
            for (unsigned i = 0; i < 4; ++i) {
                auto& rule = table.m_StaticFilters[table.m_TableSize++];
                rule.m_Adapter.QuadPart = reinterpret_cast<uintptr_t>(adapter);
                rule.m_dwDirectionFlags = PACKET_FLAG_ON_SEND | PACKET_FLAG_ON_RECEIVE;
                rule.m_FilterAction = FILTER_PACKET_PASS;
                if (i == 3) break;
                if (i == 1) {
                    rule.m_ValidFields = NETWORK_LAYER_VALID;
                    rule.m_NetworkFilter.m_dwUnionSelector = IPV6;
                    rule.m_NetworkFilter.m_IPv6.m_ValidFields = IP_V6_FILTER_PROTOCOL;
                    rule.m_NetworkFilter.m_IPv6.m_Protocol = 58;
                    continue;
                }
                rule.m_FilterAction = FILTER_PACKET_REDIRECT;
                rule.m_ValidFields = DATA_LINK_LAYER_VALID;
                rule.m_DataLinkFilter.m_dwUnionSelector = ETH_802_3;
                auto& ethernet = rule.m_DataLinkFilter.m_Eth8023Filter;
                ethernet.m_ValidFields = ETH_802_3_PROTOCOL;
                ethernet.m_Protocol = i == 0 ? 0x0800 : 0x86dd;
            }
        }
    };

    bool OwnFilters(HANDLE session) const {
#ifndef MIGA_LAB_NO_PASS
        if (redirects) return redirects->MatchesInstalled(session);
#endif
        return StandardFilters(session);
    }

    bool StandardFilters(HANDLE session) const {
        DWORD count = 0;
        Filters actual(bindings), expected(bindings);
        if (!GetPacketFilterTableSize(session, &count) || count != expected.table.m_TableSize ||
            !GetPacketFilterTable(session, &actual.table) || actual.table.m_TableSize != count) return false;
        for (unsigned i = 0; i < count; ++i) {
            auto& entry = actual.table.m_StaticFilters[i];
            const auto& wanted = expected.table.m_StaticFilters[i];
            if (memcmp(&entry, &wanted, offsetof(STATIC_FILTER, m_LastReset)) ||
                memcmp(&entry.m_DataLinkFilter, &wanted.m_DataLinkFilter,
                    sizeof(STATIC_FILTER) - offsetof(STATIC_FILTER, m_DataLinkFilter))) return false;
        }
        return true;
    }

    bool Conflict() {
        failure = CaptureState::Conflict;
        return false;
    }

    void Release(const std::unique_ptr<WinpkChannel>& channel) {
        ADAPTER_MODE current{channel->adapter, 0};
        if (channel->capturing && GetAdapterMode(driver, &current) && current.dwFlags == Capture) {
            current.dwFlags = 0;
            SetAdapterMode(driver, &current);
        }
        if (channel->registered) SetPacketEvent(driver, channel->adapter, nullptr);
        if (channel->ready) CloseHandle(channel->ready);
    }

    bool CapturePackets(const std::unique_ptr<WinpkChannel>& channel) {
        ADAPTER_MODE current{channel->adapter, 0}, requested{channel->adapter, Capture};
        if (!(channel->registered = SetPacketEvent(driver, channel->adapter, channel->ready) != FALSE) ||
            !(channel->capturing = SetAdapterMode(driver, &requested) != FALSE) ||
            !GetAdapterMode(driver, &current) || current.dwFlags != Capture) return false;
        return true;
    }

    bool Add(const Binding& device) {
        auto& channel = *channels.emplace_back(std::make_unique<WinpkChannel>());
        channel.currentRevision = currentRevision;
        channel.revisionDrop = revisionDrop;
        channel.driver = driver;
        channel.adapter = device.adapter;
        channel.index = device.index;
        channel.mtu = (std::min)(size_t(MAX_ETHER_FRAME - 14), size_t(device.mtu));
        channel.ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!channel.ready) return false;
        return true;
    }

    static bool IsPppWithoutMac(const IP_ADAPTER_ADDRESSES& row) {
        return row.IfType == IF_TYPE_PPP && !row.PhysicalAddressLength;
    }

    static bool SplitVpn(const IP_ADAPTER_ADDRESSES* first) {
        PMIB_IPFORWARD_TABLE2 table = nullptr;
        if (GetIpForwardTable2(AF_UNSPEC, &table) != NO_ERROR || !table) return false;
        struct Coverage {
            uint64_t defaultCost = UINT64_MAX;
            bool pppDefault = false;
            std::bitset<256> prefixes;

            void Include(const MIB_IPFORWARD_ROW2& route, ULONG interfaceMetric, bool ppp, BYTE octet) {
                const auto bits = route.DestinationPrefix.PrefixLength;
                if (!bits) {
                    const auto cost = uint64_t(route.Metric) + interfaceMetric;
                    if (cost < defaultCost || (cost == defaultCost && ppp)) {
                        defaultCost = cost;
                        pppDefault = ppp;
                    }
                } else if (ppp) {
                    const unsigned size = 256u >> bits;
                    const unsigned begin = octet & ~(size - 1);
                    for (unsigned i = begin; i < begin + size; ++i) prefixes[i] = true;
                }
            }

            bool Covers(unsigned begin, unsigned end) const {
                if (pppDefault) return true;
                for (unsigned i = begin; i < end; ++i) if (!prefixes[i]) return false;
                return true;
            }
        };
        Coverage ipv4, ipv6;
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const auto& route = table->Table[i];
            const auto& prefix = route.DestinationPrefix;
            if (!route.ValidLifetime || prefix.PrefixLength > 8) continue;
            auto* row = first;
            while (row && row->Luid.Value != route.InterfaceLuid.Value) row = row->Next;
            if (!row || row->OperStatus != IfOperStatusUp || !row->FirstUnicastAddress ||
                row->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            if (prefix.Prefix.si_family == AF_INET)
                ipv4.Include(route, row->Ipv4Metric, IsPppWithoutMac(*row), prefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b1);
            else if (prefix.Prefix.si_family == AF_INET6)
                ipv6.Include(route, row->Ipv6Metric, IsPppWithoutMac(*row), prefix.Prefix.Ipv6.sin6_addr.u.Byte[0]);
        }
        FreeMibTable(table);
        return !ipv4.Covers(1, 224) && !ipv6.Covers(0x20, 0x40);
    }

    static bool Discover(HANDLE session, std::vector<Binding>& devices, CaptureState& failure) {
        ULONG size = 16384;
        std::vector<uint8_t> storage(size);
        auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        auto result = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, addresses, &size);
        if (result == ERROR_BUFFER_OVERFLOW) {
            storage.resize(size);
            addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
            result = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, addresses, &size);
        }
        if (result == ERROR_NO_DATA) failure = CaptureState::WaitingNetwork;
        if (result != NO_ERROR) return false;
        auto* first = addresses;
        while (first && (first->OperStatus != IfOperStatusUp || first->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            !first->FirstUnicastAddress)) first = first->Next;
        if (!first) {
            failure = CaptureState::WaitingNetwork;
            return true;
        }
        failure = CaptureState::Missing;

        TCP_AdapterList adapters{};

        if (IsDriverLoaded(session)) {
            failure = CaptureState::Incompatible;
            const auto version = GetDriverVersion(session);
            if (version == MAKELONG(NDISRD_MAJOR_VERSION << 12, NDISRD_MINOR_VERSION))
                failure = CaptureState::SetupFailed;
        }
        if (failure == CaptureState::SetupFailed && GetTcpipBoundAdaptersInfo(session, &adapters) &&
            adapters.m_nAdapterCount <= ADAPTER_LIST_SIZE) {
            bool checkedVpn = false;
            for (auto* row = first; row; row = row->Next) {
                if (row->OperStatus != IfOperStatusUp || row->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                    !row->FirstUnicastAddress) continue;
                if (IsPppWithoutMac(*row)) {
                    if (!checkedVpn && !SplitVpn(first)) return false;
                    checkedVpn = true;
                    continue;
                }
                if (row->PhysicalAddressLength != 6 || !row->IfIndex) {
                    return false;
                }
                HANDLE selected = nullptr;
                for (DWORD i = 0; i < adapters.m_nAdapterCount; ++i) {
                    if (memcmp(adapters.m_czCurrentAddress[i], row->PhysicalAddress, 6)) continue;
                    if (selected) {
                        return false;
                    }
                    selected = adapters.m_nAdapterHandle[i];
                }
                if (!selected) {
                    return false;
                }
                devices.push_back({selected, row->IfIndex, row->Mtu});
            }
        }
        return !devices.empty() || failure == CaptureState::WaitingNetwork;
    }

    bool Activate(bool probe) {
        failure = CaptureState::SetupFailed;
        DWORD count = 0;
        if (!driver || bindings.empty() || bindings.size() > ADAPTER_LIST_SIZE ||
            !GetPacketFilterTableSize(driver, &count)) return false;
        if (count) return Conflict();
        for (const auto& device : bindings) {
            if (!device.adapter || !device.index) return false;
            for (const auto& existing : channels)
                if (existing->adapter == device.adapter || existing->index == device.index) return false;
            ADAPTER_MODE current{device.adapter, 0};
            if (!GetAdapterMode(driver, &current)) return false;
            if (current.dwFlags) return Conflict();
            if (probe) continue;
            if (!Add(device)) return false;
        }
        if (probe) return true;
        Filters filters(bindings);
        installed = SetPacketFilterTable(driver, &filters.table) != FALSE;
        if (!installed || !OwnFilters(driver)) return false;
        for (auto& channel : channels) {
            if (!CapturePackets(channel)) return false;
        }
        return true;
    }

public:
    explicit WinpkFilter(std::function<uint64_t()> revision = {}, std::function<void()> onRevisionDrop = {})
        : currentRevision(std::move(revision)), revisionDrop(std::move(onRevisionDrop)) {}
    WinpkFilter(const WinpkFilter&) = delete;
    WinpkFilter& operator=(const WinpkFilter&) = delete;
    ~WinpkFilter() { Close(); }

    CaptureState Failure() const { return failure; }

    bool Open(bool probe = false) {
        Close();
        failure = CaptureState::Missing;
        auto session = OpenFilterDriver();
        if (!session) return false;
        std::vector<Binding> devices;
        if (Discover(session, devices, failure) && !devices.empty()) {
            if (probe) {
                driver = session;
                bindings = std::move(devices);
                const bool available = Activate(true);
                Close();
                return available;
            }
            if (!Bind(session, std::move(devices))) return false;
            monitor = OpenFilterDriver();
            if (monitor && Check(GetTickCount64()) == CaptureState::Healthy) return true;
            Close();
            return false;
        }
        CloseFilterDriver(session);
        return false;
    }

    static CaptureState Enumerate(std::vector<Binding>& devices) {
        auto session = OpenFilterDriver();
        if (!session) return CaptureState::Missing;
        CaptureState state{};
        if (Discover(session, devices, state) && !devices.empty()) state = CaptureState::Healthy;
        CloseFilterDriver(session);
        return state;
    }

#ifndef MIGA_LAB_NO_PASS
    bool PassingTcp() const { return redirects != nullptr; }
    bool PassingUdp() const { return udpPass.has_value(); }
    bool RequiresTcp(uint32_t ip) const { return dependencies.contains({Protocol::Tcp, ip}); }
    bool RequiresUdp(uint32_t ip) const { return dependencies.contains({Protocol::Udp, ip}); }

    [[nodiscard]] bool RestoreCapture(bool forceWrite = false, [[maybe_unused]] bool testFailure = false) {
        if (!ModesConfirmed()) return false;
        if (forceWrite || !StandardFilters(driver)) {
            Filters standard(bindings);
            SetPacketFilterTable(driver, &standard.table);
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
            if (testFailure && lab253::Fault("capture-lost")) return false;
#endif
            if (!StandardFilters(driver) || !ModesConfirmed()) return false;
        }
        ForgetLeases();
        return true;
    }

    [[nodiscard]] bool EnableTcpPass() { return EnablePass(std::nullopt); }

    [[nodiscard]] bool EnableSplitPass(UdpPorts ports) {
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
        return EnablePass(ports);
#else
        (void)ports;
        return false;
#endif
    }

private:
    static STATIC_FILTER ReceiveRule(HANDLE adapter, Protocol protocol) {
        STATIC_FILTER rule{};
        rule.m_Adapter.QuadPart = reinterpret_cast<uintptr_t>(adapter);
        rule.m_dwDirectionFlags = PACKET_FLAG_ON_RECEIVE;
        rule.m_FilterAction = FILTER_PACKET_PASS;
        rule.m_ValidFields = NETWORK_LAYER_VALID;
        rule.m_NetworkFilter.m_dwUnionSelector = IPV4;
        auto& ip = rule.m_NetworkFilter.m_IPv4;
        ip.m_ValidFields = IP_V4_FILTER_PROTOCOL;
        ip.m_Protocol = static_cast<uint8_t>(protocol);
        return rule;
    }

    static STATIC_FILTER PortRedirect(HANDLE adapter, DWORD field, uint16_t port) {
        auto rule = ReceiveRule(adapter, Protocol::Udp);
        rule.m_FilterAction = FILTER_PACKET_REDIRECT;
        rule.m_ValidFields |= TRANSPORT_LAYER_VALID;
        rule.m_TransportFilter.m_dwUnionSelector = TCPUDP;
        auto& udp = rule.m_TransportFilter.m_TcpUdp;
        udp.m_ValidFields = field;
        auto& range = field == TCPUDP_SRC_PORT ? udp.m_SourcePort : udp.m_DestPort;
        range = {port, port};
        return rule;
    }

    [[nodiscard]] bool EnablePass(std::optional<UdpPorts> udp) {
        if (!ModesConfirmed()) return false;
        if (redirects && udpPass == udp) return redirects->Verify() || RestoreCapture();
        if (redirects && !RestoreCapture()) return false;
        Filters standard(bindings);
        const std::span<const STATIC_FILTER> original{standard.table.m_StaticFilters, standard.table.m_TableSize};
        redirects = std::make_unique<WinpkRedirects>(driver, original);
        if (!redirects->Healthy()) return RestoreCapture(true);
        std::vector<STATIC_FILTER> base;
        base.reserve(original.size() + bindings.size() * (udp ? 4 : 1));
        if (udp) {
            for (const auto& device : bindings) {
                if (udp->domainRules) base.push_back(PortRedirect(device.adapter, TCPUDP_SRC_PORT, 53));
                if (udp->resolver) base.push_back(PortRedirect(device.adapter, TCPUDP_DEST_PORT, udp->resolver));
            }
        }
        for (const auto& device : bindings) {
            base.push_back(ReceiveRule(device.adapter, Protocol::Tcp));
            if (udp) base.push_back(ReceiveRule(device.adapter, Protocol::Udp));
        }
        base.insert(base.end(), original.begin(), original.end());
        std::vector<WinpkRedirects::Initial> required;
        for (auto& [target, dependency] : dependencies) {
            if (target.first == Protocol::Udp && !udp) continue;
            dependency.leases.resize(bindings.size());
            for (size_t i = 0; i < bindings.size(); ++i)
                required.push_back({bindings[i].adapter, htonl(target.second), &dependency.leases[i], target.first});
        }
        if (!redirects->Install(base, required) || !ModesConfirmed()) return RestoreCapture();
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (lab253::Fault("mode-failure")) return RestoreCapture();
#endif
        udpPass = udp;
        return true;
    }

    [[nodiscard]] bool Require(Target target) {
        if (!target.second || !installed) return false;
        auto& dependency = dependencies[target];
        if (!dependency.references) {
            bool covered = ModesConfirmed();
            bool failRecovery = false;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
            failRecovery = covered && udpPass && target.first == Protocol::Udp &&
                target.second == 0xc63364e6u && lab253::Requested("capture-lost");
            if (failRecovery) covered = false;
#endif
            if (covered && redirects && target.first == Protocol::Udp && !udpPass) {
                covered = redirects->Verify();
            } else if (covered && redirects) {
                for (const auto& binding : bindings) {
                    if (!redirects->Acquire(binding.adapter, htonl(target.second), dependency.leases.emplace_back(), target.first)) {
                        covered = false;
                        break;
                    }
                }
            } else if (covered) covered = StandardFilters(driver);
            if (!covered && !RestoreCapture(false, failRecovery)) {
                dependencies.erase(target);
                return false;
            }
        }
        ++dependency.references;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (target.first == Protocol::Udp) lab253::Event("require", target.second, unsigned(dependency.references));
#endif
        return true;
    }

    [[nodiscard]] bool Release(Target target) {
        const auto found = dependencies.find(target);
        if (found == dependencies.end()) return false;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (target.first == Protocol::Udp) lab253::Event("release", target.second, unsigned(found->second.references - 1));
#endif
        if (--found->second.references) return true;
        bool released = true;
        if (redirects) for (auto& lease : found->second.leases)
            released &= redirects->Release(lease);
        dependencies.erase(found);
        return released || RestoreCapture();
    }

public:
    [[nodiscard]] bool RequireTcp(uint32_t ip) { return Require({Protocol::Tcp, ip}); }
    [[nodiscard]] bool RequireUdp(uint32_t ip) { return Require({Protocol::Udp, ip}); }
    [[nodiscard]] bool ReleaseTcp(uint32_t ip) { return Release({Protocol::Tcp, ip}); }
    [[nodiscard]] bool ReleaseUdp(uint32_t ip) { return Release({Protocol::Udp, ip}); }

#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    lab253::Reference labReference;

    bool LabReferences(unsigned op, bool on) {
        constexpr unsigned direct = 0xc058630a;
        constexpr unsigned first = 0xc6336446;
        constexpr unsigned urgent = first + 32;
        constexpr unsigned sharedDns = 0xc633642d;
        const auto address = [=](unsigned n) {
            if (n == 7) return sharedDns;
            return n == 3 ? first : n == 4 ? urgent : direct;
        };
        if (!on) {
            if (op != 5 && !(op == 1 ? ReleaseTcp(direct) : ReleaseUdp(address(op)))) return false;
            lab253::Event("fixture-off", address(op), op);
            return true;
        }
        if (op == 3 || op == 4) {
            for (unsigned ip = first; ip < urgent; ++ip)
                if (!RequireUdp(ip)) return false;
            for (unsigned ip = first; ip < urgent; ++ip)
                if (!ReleaseUdp(ip)) return false;
            lab253::Event("pending", address(op), 32);
        }
        if (!(op == 1 ? RequireTcp(direct) : RequireUdp(address(op)))) return false;
        if (op == 5 && !ReleaseUdp(direct)) return false;
        if (op == 6 && (!RequireUdp(direct) || !ReleaseUdp(direct))) return false;
        lab253::Event("fixture-on", address(op), op);
        return true;
    }

#endif
    [[nodiscard]] bool MaintainTcp(WinpkRedirects::Clock::time_point now) {
        if (!redirects) return true;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        labReference.Poll([this](unsigned op, bool on) { return LabReferences(op, on); });
        if (!redirects) return false;
#endif
        const auto result = redirects->Maintenance(now);
        return result == WinpkRedirects::Result::Ready || result == WinpkRedirects::Result::RetryCleanup ||
            RestoreCapture();
    }
#endif

    bool Refresh(const std::vector<Binding>& devices) {
#ifndef MIGA_LAB_NO_PASS
        if (redirects && !RestoreCapture()) return false;
#endif
        if (!installed || devices.empty() || devices.size() > ADAPTER_LIST_SIZE || !OwnFilters(driver)) return false;
        bool changed = devices.size() != channels.size();
        for (const auto& device : devices) {
            const auto found = std::find_if(channels.begin(), channels.end(),
                [&](const auto& channel) { return channel->adapter == device.adapter; });
            if (found == channels.end()) {
                ADAPTER_MODE current{device.adapter, 0};
                if (!GetAdapterMode(driver, &current) || current.dwFlags || !Add(device)) return false;
                changed = true;
            } else {
                ADAPTER_MODE current{device.adapter, 0};
                if (!GetAdapterMode(driver, &current)) return false;
                if (!current.dwFlags) {
                    if (!CapturePackets(*found)) return false;
                } else if (current.dwFlags != Capture || !SetPacketEvent(driver, device.adapter, (*found)->ready)) return false;
                (*found)->index = device.index;
                (*found)->mtu = (std::min)(size_t(MAX_ETHER_FRAME - 14), size_t(device.mtu));
            }
        }
        if (!changed) return true;
        Filters filters(devices);
        if (!SetPacketFilterTable(driver, &filters.table)) return false;
        bindings = devices;
        if (!OwnFilters(driver)) return false;
        std::erase_if(channels, [&](const auto& channel) {
            for (const auto& device : devices) if (device.adapter == channel->adapter) return false;
            Release(channel);
            return true;
        });
        next = 0;
        for (auto& channel : channels)
            if (!channel->capturing && !CapturePackets(channel)) return false;
        return true;
    }

    bool Bind(HANDLE session, HANDLE device, uint32_t interfaceIndex, uint32_t interfaceMtu = MAX_ETHER_FRAME - 14) {
        return Bind(session, {{device, interfaceIndex, interfaceMtu}});
    }

    bool Bind(HANDLE session, std::vector<Binding> devices) {
        Close();
        driver = session;
        bindings = std::move(devices);
        if (Activate(false)) return true;
        Close();
        return false;
    }

    CaptureState Check(uint64_t now) {
        const auto session = monitor ? monitor : driver;
        if (!installed || !OwnFilters(session)) return CaptureState::Lost;
        for (auto& channel : channels) {
            ADAPTER_MODE current{channel->adapter, 0};
            DWORD queued = 0;
            if (!GetAdapterMode(session, &current) || current.dwFlags != Capture ||
                !GetAdapterPacketQueueSize(session, channel->adapter, &queued)) return CaptureState::Lost;
            const auto progress = channel->batches.load(std::memory_order_relaxed);
            if (!queued) channel->pendingSince = 0;
            else if (!channel->pendingSince || progress != channel->observed) channel->pendingSince = now;
            else if (now - channel->pendingSince >= 2000) return CaptureState::ReaderStopped;
            channel->observed = progress;
        }
        return CaptureState::Healthy;
    }

    DWORD Wait(DWORD timeout, HANDLE stop = nullptr, HANDLE command = nullptr) const {
        HANDLE events[ADAPTER_LIST_SIZE + 2];
        DWORD count = 0;
        if (stop) events[count++] = stop;
        if (command) events[count++] = command;
        for (const auto& channel : channels) events[count++] = channel->ready;
        return WaitForMultipleObjects(count, events, FALSE, timeout);
    }

    template<typename Consumer>
    bool Read(Consumer&& consume) {
        for (size_t i = 0; i < channels.size(); ++i) {
            auto& channel = *channels[next];
            next = (next + 1) % channels.size();
            if (channels.size() == 1 || WaitForSingleObject(channel.ready, 0) == WAIT_OBJECT_0)
                return channel.Read(consume);
        }
        return false;
    }

    bool Submit(const IpBatch& packet, AsyncTunnelSender::Completion completion) {
        const auto index = packet.path ? packet.path->index : packet.address.Network.IfIdx;
        bool checkRevision = packet.path != nullptr;
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
        if (PassingUdp() && packet.address.Outbound && packet.size >= 20 &&
            (packet.data[0] >> 4) == 4 && packet.data[9] == IPPROTO_UDP) checkRevision = true;
#endif
        const auto revision = checkRevision && currentRevision ? currentRevision() : 0;
        for (const auto& channel : channels)
            if (channel->index == index) return channel->Submit(packet, std::move(completion), revision);
        if (completion) completion(false);
        return false;
    }

    bool Flush() {
        bool ok = true;
        for (const auto& channel : channels) if (!channel->Flush()) ok = false;
        return ok;
    }

    WinpkReadStats TakeReadStats() {
        WinpkReadStats total;
        for (const auto& channel : channels) {
            const auto stats = std::exchange(channel->readStats, WinpkReadStats{});
            total.empty += stats.empty;
            total.retries += stats.retries;
            total.recovered += stats.recovered;
            total.failed += stats.failed;
            total.peak = (std::max)(total.peak, stats.peak);
            if (stats.lastError) total.lastError = stats.lastError;
        }
        return total;
    }

    uint64_t TakeUnconfirmed() {
        uint64_t count = 0;
        for (const auto& channel : channels) count += channel->TakeUnconfirmed();
        return count;
    }

    void Close() {
        for (const auto& channel : channels) {
            Release(channel);
        }
        if (installed) {
            bool owned = OwnFilters(driver);
#ifndef MIGA_LAB_NO_PASS
            if (!owned && redirects) owned = StandardFilters(driver);
#endif
            if (owned) ResetPacketFilterTable(driver);
        }
#ifndef MIGA_LAB_NO_PASS
        ForgetLeases();
#endif
        if (monitor) CloseFilterDriver(std::exchange(monitor, nullptr));
        if (driver) CloseFilterDriver(driver);
        driver = nullptr;
        installed = false;
        bindings.clear();
        channels.clear();
        next = 0;
    }
};
}
