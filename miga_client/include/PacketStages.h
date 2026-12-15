#pragma once

#include <array>
#include <chrono>
#include <cstdint>

struct PacketStages {
    using Clock = std::chrono::steady_clock;
    enum Stage { FlowQueue, Owner, ClassifierQueue, Classification, Dns, Interface, Session, Sender, Count };
    std::array<uint32_t, Count> us{};
    Clock::time_point since{};
    Stage stage = Count;

    void Switch(Stage next, Clock::time_point now) {
        if (stage != Count && now > since)
            us[stage] += static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(now - since).count());
        stage = next;
        since = now;
    }
};
