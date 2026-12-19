#pragma once

#include "RuntimeConfig.h"
#include "InternetChecksum.h"
#include <algorithm>
#include <string>
#include <vector>

namespace miga::runtime {
class DirectIp {
public:
    static constexpr auto Filter =
        "(ip and (tcp or (udp and udp.SrcPort != 67 and udp.DstPort != 67 and udp.SrcPort != 68 and udp.DstPort != 68))"
        " and ((inbound and ip.DstAddr != 255.255.255.255 and (ip.DstAddr < 224.0.0.0 or ip.DstAddr >= 240.0.0.0))"
        " or udp.DstPort == 53 or udp.SrcPort == 53"
        " or ((remoteAddr < 10.0.0.0 or remoteAddr >= 11.0.0.0)"
        " and (remoteAddr < 127.0.0.0 or remoteAddr >= 128.0.0.0)"
        " and (remoteAddr < 169.254.0.0 or remoteAddr >= 169.255.0.0)"
        " and (remoteAddr < 172.16.0.0 or remoteAddr >= 172.32.0.0)"
        " and (remoteAddr < 192.168.0.0 or remoteAddr >= 192.169.0.0)"
        " and (remoteAddr < 224.0.0.0 or remoteAddr >= 240.0.0.0) and remoteAddr != 255.255.255.255)))"
        " or (ipv6 and (tcp or udp) and ((remoteAddr >= 2000:: and remoteAddr < 4000::)"
        " or udp.SrcPort == 53 or udp.DstPort == 53))"
        " or (ip and ip.Protocol != 6 and ip.Protocol != 17 and (inbound or"
        " (ip.DstAddr >= 198.18.0.0 and ip.DstAddr <= 198.19.255.255)))";

    static std::string NetworkFilter(const Configuration& config) {
        if (config.dnsResolverEnabled || config.fullRoutingServerId) return Filter;
        std::string filter = "(outbound or tcp.Fin or tcp.Rst or udp.SrcPort == 53";
        if (config.inboundPorts.size() > 128) {
            filter += " or (ip and udp)";
        } else if (!config.inboundPorts.empty()) {
            std::vector<uint16_t> ports;
            for (const auto& entry : config.inboundPorts) ports.push_back(entry.first);
            std::sort(ports.begin(), ports.end());
            filter += " or (ip and (";
            for (auto port : ports) {
                if (port != ports.front()) filter += " or ";
                filter += "udp.DstPort == " + std::to_string(port);
            }
            filter += "))";
        }
        return filter + ") and (" + Filter + ")";
    }

    static bool Other(uint8_t protocol) { return protocol != 6 && protocol != 17; }

    static bool Read(const uint8_t* data, size_t size, PacketView& view) {
        if (size < 20 || (data[0] >> 4) != 4 || !Other(data[9])) return false;
        const auto header = size_t(data[0] & 15) * 4;
        if (header < 20 || header > size || Read16(data + 2) != size) return false;
        if (data[9] == 1) {
            if (size < header + 8 || (Read16(data + 6) & 0x3fff)) return false;
            if ((data[header] == 0 || data[header] == 8) && data[header + 1]) return false;
        }
        view.header = header;
        view.length = size;
        view.tuple = {data[9], Read32(data + 12), 0, Read32(data + 16), 0};
        if (data[9] == 1 && data[header] == 8) {
            view.tuple.localPort = Read16(data + header + 4);
            view.tuple.remotePort = Read16(data + header + 6);
        }
        return true;
    }

    bool Translate(Packet& packet, uint32_t real, Clock::time_point now) {
        Expire(now);
        auto key = FlowKey::From(packet.view.tuple);
        const auto synthetic = key.dstIp;
        key.dstIp = real;
        auto* data = packet.bytes->data();
        const bool echo = key.proto == 1 && data[packet.view.header] == 8;
        const auto found = replies_.find(key);
        if (found != replies_.end()) {
            if (found->second.ip != synthetic || found->second.echo != echo) return false;
        } else {
            if (replies_.size() >= 4096) return false;
            replies_.emplace(key, Entry{synthetic, echo});
        }
        deadlines_.Set(key, now + std::chrono::seconds(30));
        Replace(data, packet.view.header, 16, real);
        packet.address.IPChecksum = 1;
        return true;
    }

    void Restore(uint8_t* data, size_t size, WINDIVERT_ADDRESS& address, Clock::time_point now) {
        if (replies_.empty()) return;
        Expire(now);
        PacketView view;
        if (!Read(data, size, view)) return;
        auto key = FlowKey::From(view.IncomingTuple());
        auto* payload = data + view.header;
        const bool error = key.proto == 1 && (payload[0] == 3 || payload[0] == 11 || payload[0] == 12);
        uint8_t* quoted = nullptr;
        size_t header = 0;
        if (error) {
            if (size < view.header + 8 + 20) return;
            quoted = payload + 8;
            header = size_t(quoted[0] & 15) * 4;
            if ((quoted[0] >> 4) != 4 || header < 20 || size < view.header + 8 + header + 8 ||
                Read16(quoted + 2) < header + 8 || Read32(quoted + 12) != key.srcIp ||
                !Other(quoted[9]) || (Read16(quoted + 6) & 0x1fff)) return;
            key.proto = quoted[9];
            key.dstIp = Read32(quoted + 16);
        }
        const auto* message = error ? quoted + header : payload;
        const bool echo = key.proto == 1 && message[0] == (error ? 8 : 0);
        if (echo) {
            key.srcPort = Read16(message + 4);
            key.dstPort = Read16(message + 6);
        }
        const auto found = replies_.find(key);
        if (found == replies_.end() || found->second.echo != echo) return;
        if (view.tuple.protocol == 1) {
            InternetChecksum sum;
            sum.Add(payload, size - view.header);
            if (sum.Value() != 0) return;
        }
        const auto ip = found->second.ip;
        if (error) {
            Replace(quoted, header, 16, ip);
            Checksum(payload, size - view.header, 2);
        }
        if (Read32(data + 12) == key.dstIp) {
            Replace(data, view.header, 12, ip);
            address.IPChecksum = 1;
        }
        if (echo) {
            deadlines_.Erase(key);
            replies_.erase(found);
        }
    }

    void Clear() { replies_.clear(); deadlines_.Clear(); }

private:
    struct Entry { uint32_t ip; bool echo; };
    std::unordered_map<FlowKey, Entry, FlowKeyHash> replies_;
    DeadlineIndex<FlowKey, FlowKeyHash> deadlines_;

    void Expire(Clock::time_point now) {
        FlowKey key{};
        while (deadlines_.PopDue(now, key)) replies_.erase(key);
    }

    static void Checksum(uint8_t* data, size_t length, size_t offset) {
        Write16(data + offset, 0);
        InternetChecksum sum;
        sum.Add(data, length);
        const auto result = sum.Value();
        std::memcpy(data + offset, &result, sizeof(result));
    }

    static void Replace(uint8_t* data, size_t header, size_t offset, uint32_t ip) {
        Write32(data + offset, ip);
        Checksum(data, header, 10);
    }
};
}
