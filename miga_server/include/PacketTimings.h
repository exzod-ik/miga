#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <nlohmann/json.hpp>

namespace miga::server {
struct Submission {
    using Clock = std::chrono::steady_clock;
    enum Result { Sent, Dropped, Error };
    Result result = Dropped;
    Clock::time_point submitted{};

    template<class Send, class Now = decltype(&Clock::now)>
    static Submission Attempt(Send send, Now now = Clock::now) {
        const auto at = now();
        return {send() ? Sent : Error, at};
    }

    void Append(Submission fragment) {
        if (fragment.result > result) result = fragment.result;
        submitted = fragment.submitted;
    }
};

class PacketTimings {
public:
    struct alignas(64) Counters {
        std::atomic<uint64_t> sent{0}, dropped{0}, errors{0}, pending{0}, maximumNs{0}, over50ms{0};

        void Finish(Submission::Clock::time_point started, Submission output) {
            constexpr auto relaxed = std::memory_order_relaxed;
            if (output.result == Submission::Sent) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(output.submitted - started);
                const auto ns = elapsed.count() > 0 ? uint64_t(elapsed.count()) : 0;
                auto maximum = maximumNs.load(relaxed);
                while (maximum < ns && !maximumNs.compare_exchange_weak(maximum, ns, relaxed)) {}
                if (elapsed > std::chrono::milliseconds(50)) over50ms.fetch_add(1, relaxed);
                sent.fetch_add(1, relaxed);
            } else if (output.result == Submission::Error) errors.fetch_add(1, relaxed);
            else dropped.fetch_add(1, relaxed);
            pending.fetch_sub(1, relaxed);
        }
    };

    Counters* Begin(bool toClient, const uint8_t* packet, size_t size) {
        if (!packet || size < 20) return nullptr;
        const auto version = packet[0] >> 4;
        if (version != 4 && (version != 6 || size < 40)) return nullptr;
        const auto protocol = packet[version == 4 ? 9 : 6];
        if (protocol != 6 && protocol != 17) return nullptr;
        auto& counter = paths_[(toClient ? 4 : 0) + (version == 6 ? 2 : 0) + (protocol == 17 ? 1 : 0)];
        counter.pending.fetch_add(1, std::memory_order_relaxed);
        return &counter;
    }

    nlohmann::json Snapshot() const {
        constexpr auto relaxed = std::memory_order_relaxed;
        nlohmann::json paths = nlohmann::json::object();
        for (size_t i = 0; i < paths_.size(); ++i) {
            const auto& counter = paths_[i];
            const std::string direction = i < 4 ? "to_tun/" : "to_client/";
            const auto key = direction + (i & 2 ? "ipv6/" : "ipv4/") + (i & 1 ? "udp" : "tcp");
            paths[key] = {{"sent", counter.sent.load(relaxed)}, {"dropped", counter.dropped.load(relaxed)},
                          {"errors", counter.errors.load(relaxed)}, {"pending", counter.pending.load(relaxed)},
                          {"max_ns", counter.maximumNs.load(relaxed)}, {"over_50ms", counter.over50ms.load(relaxed)}};
        }
        return paths;
    }

private:
    std::array<Counters, 8> paths_{};
};
}
