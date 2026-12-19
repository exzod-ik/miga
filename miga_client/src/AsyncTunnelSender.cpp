#include "AsyncTunnelSender.h"
#include <utility>

AsyncTunnelSender::AsyncTunnelSender() : stop_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}

AsyncTunnelSender::~AsyncTunnelSender() {
    RequestStop();
    Drain();
    for (auto& slot : slots_) if (slot.operation.hEvent) CloseHandle(slot.operation.hEvent);
    if (stop_) CloseHandle(stop_);
}

void AsyncTunnelSender::SetApi(Api api) { api_ = api; }

void AsyncTunnelSender::SetErrorHandler(ErrorHandler handler) { error_ = std::move(handler); }

void AsyncTunnelSender::SetSubmissionHandler(Submission handler) { submitted_ = std::move(handler); }

bool AsyncTunnelSender::Reset() {
    batching_.store(false, std::memory_order_relaxed);
    batchData_.clear();
    batchCount_ = batchDirectCount_ = batchTimingCount_ = 0;
    counters_ = {};
    batchData_.reserve(256 * 1024);
    for (auto& slot : slots_) slot.data.reserve(256 * 1024);
    if (!stop_ || !ResetEvent(stop_)) return false;
    stopRequested_.store(false);
    return true;
}

void AsyncTunnelSender::RequestStop() {
    stopRequested_.store(true);
    if (stop_) SetEvent(stop_);
}

bool AsyncTunnelSender::Send(HANDLE handle, const uint8_t* data, size_t size, const WINDIVERT_ADDRESS* addresses, size_t count,
    const Timing* timing, bool direct) {
    const auto directCount = direct ? count : 0;
    counters_.directSelected += directCount;
    if (!stop_ || stopRequested_.load()) return Fail(count);
    if (size == 0 || size > 256 * 1024 || count == 0 || count > 64) return Fail(count, ERROR_INVALID_PARAMETER);
    if (batching_.load(std::memory_order_relaxed)) {
        if (batchCount_ && (batchHandle_ != handle || batchCount_ + count > 64 ||
            batchData_.size() + size > 256 * 1024)) Flush();
        batchHandle_ = handle;
        if (batchCount_ == 0) batchData_.clear();
        batchData_.insert(batchData_.end(), data, data + size);
        std::copy_n(addresses, count, batchAddresses_.begin() + batchCount_);
        batchCount_ += count;
        batchDirectCount_ += directCount;
        if (timing) batchTiming_[batchTimingCount_++] = *timing;
        if (batchCount_ == 64) return Flush();
        return true;
    }
    return Submit(handle, data, size, addresses, count, directCount, false, {timing, timing ? size_t{1} : size_t{0}});
}

bool AsyncTunnelSender::SendDirect(HANDLE handle, const uint8_t* data, size_t size,
    const WINDIVERT_ADDRESS& address, const Timing* timing) {
    return Send(handle, data, size, &address, 1, timing, true);
}

bool AsyncTunnelSender::SendObserved(HANDLE handle, const uint8_t* data, size_t size,
    const WINDIVERT_ADDRESS* addresses, size_t count, Completion completion, const Timing* timing, bool direct) {
    const auto directCount = direct ? count : 0;
    counters_.directSelected += directCount;
    const bool success = Flush()
        ? Submit(handle, data, size, addresses, count, directCount, false, {timing, timing ? size_t{1} : size_t{0}}, &completion)
        : Fail(count);
    if (completion) completion(success);
    return success;
}

void AsyncTunnelSender::BeginBatch() { batching_.store(true, std::memory_order_relaxed); }

bool AsyncTunnelSender::EndBatch() {
    const bool wasBatching = batching_.exchange(false, std::memory_order_relaxed);
    if (wasBatching) batchEnds_.fetch_add(1, std::memory_order_relaxed);
    return Flush();
}

bool AsyncTunnelSender::Batching() const { return batching_.load(std::memory_order_relaxed); }

uint64_t AsyncTunnelSender::BatchEnds() const { return batchEnds_.load(std::memory_order_relaxed); }

AsyncTunnelSender::Counters AsyncTunnelSender::TakeCounters() { return std::exchange(counters_, {}); }

void AsyncTunnelSender::Reap() { for (auto& slot : slots_) Complete(slot, false); }

bool AsyncTunnelSender::Busy() const {
    for (const auto& slot : slots_) if (slot.pending) return true;
    return false;
}

void AsyncTunnelSender::Drain() {
    EndBatch();
    for (auto& slot : slots_) Complete(slot, true);
}

bool AsyncTunnelSender::Submit(HANDLE handle, const uint8_t* data, size_t size, const WINDIVERT_ADDRESS* addresses,
    size_t count, size_t directCount, bool fromBatch, std::span<const Timing> timing, Completion* completion) {
    if (!stop_ || stopRequested_.load()) return Fail(count);
    if (size == 0 || size > 256 * 1024 || count == 0 || count > 64) return Fail(count, ERROR_INVALID_PARAMETER);
    size_t available = slots_.size();
    for (size_t i = 0; i < slots_.size(); ++i) {
        const auto index = (next_ + i) % slots_.size();
        Complete(slots_[index], false);
        if (!slots_[index].pending) { available = index; break; }
    }
    if (available == slots_.size()) {
        ++counters_.overflowSubmissions;
        counters_.overflowPackets += count;
        return Fail(count);
    }
    auto& slot = slots_[available];
    if (stopRequested_.load()) return Fail(count);
    if (!slot.operation.hEvent) slot.operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!slot.operation.hEvent) return Fail(count, GetLastError());
    const auto event = slot.operation.hEvent;
    slot.operation = {};
    slot.operation.hEvent = event;
    ResetEvent(event);
    if (fromBatch) {
        slot.data.swap(batchData_);
        slot.addresses.swap(batchAddresses_);
    } else {
        slot.data.assign(data, data + size);
        std::copy_n(addresses, count, slot.addresses.begin());
    }
    slot.handle = handle;
    slot.sent = 0;
    slot.submitted = 0;
    slot.count = count;
    slot.directCount = directCount;
    next_ = (available + 1) % slots_.size();
    const bool measured = submitted_ && !timing.empty();
    const auto began = measured ? Clock::now() : Clock::time_point{};
    const bool completed = api_.send(handle, slot.data.data(), static_cast<UINT>(size), &slot.submitted, 0,
        slot.addresses.data(), static_cast<UINT>(count * sizeof(WINDIVERT_ADDRESS)), &slot.operation);
    if (!completed) {
        const DWORD code = GetLastError();
        if (code != ERROR_IO_PENDING) return Fail(count, code);
        if (completion) slot.completion = std::move(*completion);
        slot.pending = true;
    } else if (slot.submitted != size) return Fail(count, ERROR_WRITE_FAULT);
    else counters_.directCompleted += directCount;
    counters_.directSubmitted += directCount;
    if (measured) submitted_(timing, began);
    return true;
}

bool AsyncTunnelSender::Flush() {
    if (batchCount_ == 0) return true;
    const auto count = std::exchange(batchCount_, 0);
    const auto directCount = std::exchange(batchDirectCount_, 0);
    return Submit(batchHandle_, nullptr, batchData_.size(), nullptr, count, directCount, true,
        {batchTiming_.data(), std::exchange(batchTimingCount_, 0)});
}

bool AsyncTunnelSender::Fail(size_t count, DWORD code) {
    ++counters_.failedSubmissions;
    counters_.failedPackets += count;
    if (error_ && code != ERROR_SUCCESS && code != ERROR_OPERATION_ABORTED) error_(code);
    return false;
}

void AsyncTunnelSender::Complete(Slot& slot, bool wait) {
    if (!slot.pending) return;
    if (!wait && WaitForSingleObject(slot.operation.hEvent, 0) == WAIT_TIMEOUT) return;
    if (wait) {
        HANDLE events[] = { slot.operation.hEvent, stop_ };
        const auto result = WaitForMultipleObjects(2, events, FALSE, INFINITE);
        if (result != WAIT_OBJECT_0) api_.cancel(slot.handle, &slot.operation);
    }
    DWORD error = ERROR_SUCCESS;
    if (!api_.result(slot.handle, &slot.operation, &slot.sent, wait ? TRUE : FALSE)) {
        error = GetLastError();
        if (error == ERROR_IO_INCOMPLETE) return;
    } else if (slot.sent != slot.data.size()) error = ERROR_WRITE_FAULT;
    slot.pending = false;
    const auto success = error == ERROR_SUCCESS;
    if (success) counters_.directCompleted += slot.directCount;
    else Fail(slot.count, error);
    if (slot.completion) {
        auto notify = std::move(slot.completion);
        notify(success);
    }
}
