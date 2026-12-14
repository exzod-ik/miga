#pragma once

#include "ProtocolV3.h"
#include <algorithm>
#include <array>
#include <chrono>

namespace miga::v2
{
class TcpHandover
{
    using Time = std::chrono::steady_clock::time_point;
    struct Segment
    {
        Time sent{};
        Bytes wire;
    };
    struct Ack
    {
        Time received{};
        std::array<uint8_t, 32> addresses{};
        uint32_t ports = 0, number = 0;
        bool ipv6 = false, reset = false;
    };
    std::array<Segment, 16> recent{};
    size_t nextSegment = 0;
    std::array<Ack, 32> replies{};
    size_t nextReply = 0;

    static size_t Header(const uint8_t *p, size_t n)
    {
        if (n < 40) return 0;
        const bool v6 = (p[0] >> 4) == 6;
        if (v6 ? p[6] != 6 : (p[0] >> 4) != 4 || p[9] != 6 || (Get16(p + 6) & 0x3fff)) return 0;
        const size_t h = v6 ? 40 : (p[0] & 15) * 4;
        if (h < 20 || h + 20 > n) return 0;
        const size_t tcp = (p[h + 12] >> 4) * 4;
        return tcp >= 20 && h + tcp <= n ? h : 0;
    }

    bool Acknowledged(const Bytes &p, Time sent) const
    {
        const auto h = Header(p.data(), p.size());
        if (!h || sent < replies[nextReply].received) return true;
        const bool v6 = (p[0] >> 4) == 6;
        const auto *addresses = p.data() + (v6 ? 8 : 12);
        const size_t width = v6 ? 16 : 4;
        const auto *tcp = p.data() + h;
        const uint32_t ports = Get32(tcp);
        const uint32_t end = Get32(tcp + 4) + uint32_t(p.size() - h - (tcp[12] >> 4) * 4);
        for (const auto &ack : replies)
            if (ack.received >= sent && ack.ipv6 == v6 && ack.ports == ((ports << 16) | (ports >> 16)) &&
                (ack.reset || uint32_t(ack.number - end) < 0x80000000u) &&
                std::equal(addresses, addresses + width, ack.addresses.data() + width) &&
                std::equal(addresses + width, addresses + 2 * width, ack.addresses.data())) return true;
        return false;
    }

  public:
    static bool Tracks(const uint8_t *p, size_t size)
    {
        const auto h = Header(p, size);
        return h && (p[h + 13] & 0x17) == 0x10 && h + (p[h + 12] >> 4) * 4 < size;
    }

    void Remember(Bytes &wire, Time now)
    {
        auto &slot = recent[nextSegment];
        slot.wire.swap(wire);
        slot.sent = now;
        nextSegment = (nextSegment + 1) % recent.size();
    }

    void Received(const Bytes &p, Time now)
    {
        const auto h = Header(p.data(), p.size());
        if (!h || !(p[h + 13] & 0x16)) return;
        auto &ack = replies[nextReply];
        ack.received = now;
        ack.ipv6 = (p[0] >> 4) == 6;
        ack.reset = p[h + 13] & 6;
        ack.number = Get32(p.data() + h + 8);
        ack.ports = Get32(p.data() + h);
        std::copy_n(p.data() + (ack.ipv6 ? 8 : 12), ack.ipv6 ? 32 : 8, ack.addresses.data());
        nextReply = (nextReply + 1) % replies.size();
    }

    template<class Send> void Recover(const v3::TrafficKeys &keys, const v3::Path &path, Time now, Send send)
    {
        v3::ReplayWindow replay;
        Bytes plain;
        for (size_t i = 0; i < recent.size(); ++i)
        {
            auto &slot = recent[(nextSegment + i) % recent.size()];
            Bytes wire = std::move(slot.wire);
            if (wire.empty() || now - slot.sent >= std::chrono::seconds(12)) continue;
            if (v3::OpenPacket(keys, path, v3::Direction::ToClient, wire.data(), wire.size(), replay, plain) &&
                !Acknowledged(plain, slot.sent)) send(plain);
        }
    }
};
}
