#pragma once

#include "runtime/RuntimeTypes.h"

namespace miga::runtime {
class RouteQueue {
public:
    struct Entry {
        Packet packet;
        FlowRoute route;
        bool dirty;
        Clock::time_point expires;
    };
    enum class Result { Queued, Packets, Bytes, Ready, Expired, Unavailable };

    bool Pending(size_t server) const { return servers.contains(server); }
    size_t size() const { return entries.size(); }
    bool empty() const { return entries.empty(); }
    Entry& front() { return entries.front(); }
    Clock::time_point Deadline() const {
        return empty() ? (Clock::time_point::max)() : entries.front().expires;
    }

    Result Push(const Packet& packet, const FlowRoute& route, bool dirty, Clock::time_point now, bool measure) {
        if (size() >= 1024) return Result::Packets;
        if (packet.bytes->capacity() > 4 * 1024 * 1024 - bytes) return Result::Bytes;
        entries.push_back({packet, route, dirty, now + std::chrono::seconds(5)});
        if (measure) entries.back().packet.stages.Switch(PacketStages::Interface, now);
        bytes += packet.bytes->capacity();
        ++servers[route.serverId];
        return Result::Queued;
    }

    template<typename Resolve, typename Finish>
    void Drain(Clock::time_point now, Resolve resolve, Finish finish) {
        for (auto left = size(); left; --left) {
            auto item = std::move(entries.front());
            entries.pop_front();
            const auto id = item.route.serverId;
            const auto result = now >= item.expires ? Result::Expired : resolve(id);
            if (result == Result::Queued) {
                entries.push_back(std::move(item));
                continue;
            }
            bytes -= item.packet.bytes->capacity();
            if (!--servers[id]) servers.erase(id);
            finish(item, result);
        }
    }

    void clear() {
        entries.clear();
        servers.clear();
        bytes = 0;
    }

private:
    std::deque<Entry> entries;
    std::unordered_map<size_t, size_t> servers;
    size_t bytes = 0;
};
}
