#pragma once

#include <winsock2.h>
#include <windivert.h>
#include <array>
#include <algorithm>
#include <vector>
#include <functional>
#include <atomic>
#include <chrono>
#include <span>
#include "PacketStages.h"

class AsyncTunnelSender {
public:
    struct Api {
        decltype(&WinDivertSendEx) send = &WinDivertSendEx;
        decltype(&GetOverlappedResult) result = &GetOverlappedResult;
        decltype(&CancelIoEx) cancel = &CancelIoEx;
    };
    using ErrorHandler = std::function<void(DWORD)>;
    using Clock = std::chrono::steady_clock;
    struct Timing {
        Clock::time_point received;
        bool waitedForRoute;
        PacketStages stages{};
    };
    using Submission = std::function<void(std::span<const Timing>, Clock::time_point)>;
    AsyncTunnelSender();
    ~AsyncTunnelSender();
    AsyncTunnelSender(const AsyncTunnelSender&) = delete;
    AsyncTunnelSender& operator=(const AsyncTunnelSender&) = delete;
    void SetApi(Api api);
    void SetErrorHandler(ErrorHandler handler);
    void SetSubmissionHandler(Submission handler);
    bool Reset();
    void RequestStop();
    bool Send(HANDLE handle, const uint8_t* data, size_t size, const WINDIVERT_ADDRESS* addresses, size_t count,
        const Timing* timing = nullptr, bool direct = false);
    bool SendDirect(HANDLE handle, const uint8_t* data, size_t size, const WINDIVERT_ADDRESS& address,
        const Timing* timing = nullptr);
    using Completion = std::function<void(bool)>;
    bool SendObserved(HANDLE handle, const uint8_t* data, size_t size, const WINDIVERT_ADDRESS* addresses, size_t count,
        Completion completion, const Timing* timing = nullptr, bool direct = false);
    void BeginBatch();
    bool EndBatch();
    bool Batching() const;
    uint64_t BatchEnds() const;
    struct Counters {
        uint64_t directSelected = 0;
        uint64_t directSubmitted = 0;
        uint64_t directCompleted = 0;
        uint64_t failedSubmissions = 0;
        uint64_t failedPackets = 0;
        uint64_t overflowSubmissions = 0;
        uint64_t overflowPackets = 0;
    };
    Counters TakeCounters();
    void Reap();
    bool Busy() const;
    void Drain();
private:
    bool Submit(HANDLE handle, const uint8_t* data, size_t size, const WINDIVERT_ADDRESS* addresses,
        size_t count, size_t directCount, bool fromBatch, std::span<const Timing> timing,
        Completion* completion = nullptr);
    bool Flush();
    std::atomic<bool> batching_{false};
    std::atomic<uint64_t> batchEnds_{0};
    std::vector<uint8_t> batchData_;
    std::vector<WINDIVERT_ADDRESS> batchAddresses_ = std::vector<WINDIVERT_ADDRESS>(64);
    size_t batchCount_ = 0;
    size_t batchDirectCount_ = 0;
    std::array<Timing, 64> batchTiming_{};
    size_t batchTimingCount_ = 0;
    HANDLE batchHandle_ = INVALID_HANDLE_VALUE;
    struct Slot {
        OVERLAPPED operation{};
        std::vector<uint8_t> data;
        std::vector<WINDIVERT_ADDRESS> addresses = std::vector<WINDIVERT_ADDRESS>(64);
        HANDLE handle = INVALID_HANDLE_VALUE;
        DWORD sent = 0;
        UINT submitted = 0;
        size_t count = 0;
        size_t directCount = 0;
        bool pending = false;
        Completion completion;
    };
    std::array<Slot, 32> slots_;
    size_t next_ = 0;
    Counters counters_;
    HANDLE stop_;
    std::atomic<bool> stopRequested_{false};
    Api api_;
    ErrorHandler error_;
    Submission submitted_;
    bool Fail(size_t count, DWORD code = ERROR_SUCCESS);
    void Complete(Slot& slot, bool wait);
};
