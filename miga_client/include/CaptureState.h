#pragma once

#include <chrono>
#include <cstdint>

namespace miga::runtime {
enum class CaptureState {
    Healthy, Missing, Conflict, Incompatible, SetupFailed, ReaderStopped, Lost, WaitingNetwork
};

class RetryDelays {
    unsigned step = 0;
public:
    std::chrono::seconds Next() {
        constexpr int delays[]{1, 2, 5, 10, 20};
        return std::chrono::seconds(step < 5 ? delays[step++] : 30);
    }
};

class TunnelRecovery {
    RetryDelays delays;
    uint64_t next = 0;
public:
    void Failed(CaptureState reason, uint64_t now) {
        next = reason == CaptureState::Conflict || reason == CaptureState::Incompatible ?
            0 : now + 1000 * delays.Next().count();
    }
    bool Due(uint64_t now, bool available = false) const { return next && (available || now >= next); }
    void Reset() { *this = {}; }
};
}
