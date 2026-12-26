#pragma once

#include "WinDivertPacketIo.h"
#include <tchar.h>
#include "ProtocolV2Packets.h"
#include <iphlpapi.h>
#include <Common.h>
#include <ndisapi.h>

namespace miga::runtime {
class WinpkFilter {
    static constexpr DWORD Capture = MSTCP_FLAG_SENT_TUNNEL | MSTCP_FLAG_RECV_TUNNEL;
    struct Filters {
        STATIC_FILTER_TABLE table{};
        STATIC_FILTER extra[3]{};

        explicit Filters(HANDLE adapter) {
            table.m_TableSize = 4;
            for (unsigned i = 0; i < table.m_TableSize; ++i) {
                auto& rule = table.m_StaticFilters[i];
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
    bool installed = false, registered = false, capturing = false;

    bool OwnFilters() const {
        DWORD count = 0;
        Filters actual(adapter), expected(adapter);
        if (!GetPacketFilterTableSize(driver, &count) || count != expected.table.m_TableSize ||
            !GetPacketFilterTable(driver, &actual.table) || actual.table.m_TableSize != count) return false;
        for (unsigned i = 0; i < count; ++i) {
            auto& entry = actual.table.m_StaticFilters[i];
            const auto& wanted = expected.table.m_StaticFilters[i];
            if (memcmp(&entry, &wanted, offsetof(STATIC_FILTER, m_LastReset)) ||
                memcmp(&entry.m_DataLinkFilter, &wanted.m_DataLinkFilter,
                    sizeof(STATIC_FILTER) - offsetof(STATIC_FILTER, m_DataLinkFilter))) return false;
        }
        return true;
    }

    static constexpr unsigned Capacity = 64;
    struct Batch {
        ETH_M_REQUEST request{};
        NDISRD_ETH_Packet extra[Capacity - 1]{};
        std::array<AsyncTunnelSender::Completion, Capacity> callbacks;
    } input, outbound, inbound;
    std::unique_ptr<INTERMEDIATE_BUFFER[]> frames = std::make_unique<INTERMEDIATE_BUFFER[]>(Capacity * 3);
    INTERMEDIATE_BUFFER* active = nullptr;

    bool Send(Batch& batch) {
        auto& request = batch.request;
        const auto count = request.dwPacketsNumber;
        if (!count) return true;
        request.hAdapterHandle = adapter;
        const bool success = (&batch == &outbound ?
            SendPacketsToAdapter(driver, &request) : SendPacketsToMstcp(driver, &request)) != FALSE;
        request.dwPacketsNumber = 0;
        for (unsigned i = 0; i < count; ++i)
            if (auto callback = std::move(batch.callbacks[i])) callback(success);
        return success;
    }

public:
    HANDLE Event() const { return ready; }

    template<typename Consumer>
    bool Read(Consumer&& consume) {
        auto& request = input.request;
        request.hAdapterHandle = adapter;
        request.dwPacketsNumber = Capacity;
        request.dwPacketsSuccess = 0;
        for (unsigned i = 0; i < Capacity; ++i)
            request.EthPacket[i].Buffer = &frames[i];
        ResetEvent(ready);
        if (!ReadPackets(driver, &request)) {
            DWORD queued = 0;
            ADAPTER_MODE current{adapter, 0};
            return GetAdapterPacketQueueSize(driver, adapter, &queued) && !queued &&
                GetAdapterMode(driver, &current) && current.dwFlags == Capture;
        }
        if (request.dwPacketsSuccess > Capacity) return false;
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

    bool Submit(const IpBatch& packet, AsyncTunnelSender::Completion completion) {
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
                if (&bytes == &parts.back()) return Submit(part, std::move(completion));
                if (!Submit(part, {})) {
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
                if (!Submit(part, {})) {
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
        frame->m_Length = static_cast<DWORD>(packet.size + 14);
        batch.request.EthPacket[count].Buffer = frame;
        batch.callbacks[count++] = std::move(completion);
        return true;
    }

    bool Flush() {
        const bool sent = Send(outbound);
        return Send(inbound) && sent;
    }

    WinpkFilter() = default;
    WinpkFilter(const WinpkFilter&) = delete;
    WinpkFilter& operator=(const WinpkFilter&) = delete;
    ~WinpkFilter() { Close(); }

    bool Open() {
        Close();
        ULONG size = 16384;
        std::vector<uint8_t> storage(size);
        auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        auto result = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, addresses, &size);
        if (result == ERROR_BUFFER_OVERFLOW) {
            storage.resize(size);
            addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
            result = GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, addresses, &size);
        }
        if (result != NO_ERROR) return false;
        auto session = OpenFilterDriver();
        if (!session) return false;
        TCP_AdapterList adapters{};
        HANDLE selected = nullptr;
        uint32_t interfaceIndex = 0, interfaceMtu = 0;
        if (IsDriverLoaded(session) && GetDriverVersion(session) && GetTcpipBoundAdaptersInfo(session, &adapters) &&
            adapters.m_nAdapterCount <= ADAPTER_LIST_SIZE) {
            for (auto* row = addresses; row; row = row->Next) {
                if (row->OperStatus != IfOperStatusUp || row->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
                    !row->FirstUnicastAddress) continue;
                if (interfaceIndex || row->PhysicalAddressLength != 6 || !row->IfIndex) {
                    CloseFilterDriver(session);
                    return false;
                }
                interfaceIndex = row->IfIndex;
                interfaceMtu = row->Mtu;
                for (DWORD i = 0; i < adapters.m_nAdapterCount; ++i) {
                    if (memcmp(adapters.m_czCurrentAddress[i], row->PhysicalAddress, 6)) continue;
                    if (selected) {
                        CloseFilterDriver(session);
                        return false;
                    }
                    selected = adapters.m_nAdapterHandle[i];
                }
            }
        }
        if (selected) return Bind(session, selected, interfaceIndex, interfaceMtu);
        CloseFilterDriver(session);
        return false;
    }

    bool Bind(HANDLE session, HANDLE device, uint32_t interfaceIndex, uint32_t interfaceMtu = MAX_ETHER_FRAME - 14) {
        Close();
        mtu = (std::min)(size_t(MAX_ETHER_FRAME - 14), size_t(interfaceMtu));
        driver = session;
        adapter = device;
        index = interfaceIndex;
        ADAPTER_MODE current{adapter, 0}, requested{adapter, Capture};
        Filters filters(adapter);
        DWORD count = 0;
        if (GetAdapterMode(driver, &current) && !current.dwFlags &&
            GetPacketFilterTableSize(driver, &count) && !count &&
            (ready = CreateEventW(nullptr, TRUE, FALSE, nullptr)) &&
            (installed = SetPacketFilterTable(driver, &filters.table) != FALSE) && OwnFilters() &&
            (registered = SetPacketEvent(driver, adapter, ready) != FALSE) &&
            (capturing = SetAdapterMode(driver, &requested) != FALSE) &&
            GetAdapterMode(driver, &current) && current.dwFlags == Capture) return true;
        Close();
        return false;
    }

    void Close() {
        active = nullptr;
        for (auto* batch : {&outbound, &inbound}) {
            for (unsigned i = 0; i < batch->request.dwPacketsNumber; ++i) batch->callbacks[i] = {};
            batch->request.dwPacketsNumber = 0;
        }
        ADAPTER_MODE current{adapter, 0};
        if (capturing && GetAdapterMode(driver, &current) && current.dwFlags == Capture) {
            current.dwFlags = 0;
            SetAdapterMode(driver, &current);
        }
        if (registered) SetPacketEvent(driver, adapter, nullptr);
        if (installed && OwnFilters()) ResetPacketFilterTable(driver);
        if (driver) CloseFilterDriver(driver);
        if (ready) CloseHandle(ready);
        driver = adapter = ready = nullptr;
        registered = capturing = installed = false;
    }
};
}
