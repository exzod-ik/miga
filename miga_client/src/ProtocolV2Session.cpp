#include "../include/ProtocolV2Session.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>
#include <utility>
#include <nlohmann/json.hpp>
#include <sodium.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <poll.h>
#endif
#ifdef __ANDROID__
#include <time.h>
#include <android/log.h>
#define MIGA_TRACE(...) __android_log_print(ANDROID_LOG_INFO, "MigaSession", __VA_ARGS__)
#else
#define MIGA_TRACE(...) do {} while (0)
#endif

namespace miga::v2 {
namespace {
constexpr uint16_t SntpPort = 123;
constexpr size_t NtpHeader = 48;
constexpr uint64_t NtpUnixEpoch = 2208988800;
#ifdef _WIN32
using SocketLength = int;
void shutdownSocket(SOCKET socket) { shutdown(socket, SD_BOTH); }
#else
using SocketLength = socklen_t;
void closesocket(SOCKET socket) { close(socket); }
void shutdownSocket(SOCKET socket) { shutdown(socket, SHUT_RDWR); }
#endif
uint16_t LocalPort(SOCKET socket) {
    sockaddr_storage address{};
    SocketLength length = sizeof(address);
    if (getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length) == SOCKET_ERROR) return 0;
    if (address.ss_family == AF_INET) return ntohs(reinterpret_cast<const sockaddr_in&>(address).sin_port);
#ifndef _WIN32
    if (address.ss_family == AF_INET6) return ntohs(reinterpret_cast<const sockaddr_in6&>(address).sin6_port);
#endif
    return 0;
}
int64_t NowMillis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
#ifdef __ANDROID__
int64_t BootMillis() {
    timespec elapsed{};
    if (clock_gettime(CLOCK_BOOTTIME, &elapsed) != 0) return 0;
    return int64_t(elapsed.tv_sec) * 1000 + elapsed.tv_nsec / 1000000;
}
#endif
bool Send(SOCKET socket, uint32_t ip, uint16_t port, const Bytes& bytes, int flags = 0) {
    if (socket == INVALID_SOCKET || bytes.empty()) return false;
#ifndef _WIN32
    sockaddr_storage local{};
    socklen_t length = sizeof(local);
    if (getsockname(socket, reinterpret_cast<sockaddr*>(&local), &length) != 0) return false;
    if (local.ss_family == AF_INET6) {
        sockaddr_in6 target{};
        target.sin6_family = AF_INET6;
        target.sin6_port = htons(port);
        target.sin6_addr.s6_addr[10] = 0xff;
        target.sin6_addr.s6_addr[11] = 0xff;
        std::memcpy(target.sin6_addr.s6_addr + 12, &ip, sizeof(ip));
        const auto sent = sendto(socket, bytes.data(), bytes.size(), flags, reinterpret_cast<sockaddr*>(&target), sizeof(target));
        if (sent != static_cast<ssize_t>(bytes.size())) {
            MIGA_TRACE("sendto failed port=%u size=%u errno=%d", unsigned(port), unsigned(bytes.size()), errno);
            return false;
        }
        return true;
    }
#endif
    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = ip;
    target.sin_port = htons(port);
    const auto sent = sendto(socket, reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), flags, reinterpret_cast<sockaddr*>(&target), sizeof(target));
    if (sent != static_cast<int>(bytes.size())) {
        MIGA_TRACE("sendto failed port=%u size=%u errno=%d", unsigned(port), unsigned(bytes.size()), errno);
        return false;
    }
    return true;
}
void TraceRejectedControl(const char* message) {
#ifdef _WIN32
    OutputDebugStringA(message);
#else
    MIGA_TRACE("%s", message);
    (void)message;
#endif
}
Id NewRequest() { Id id{}; Random(id.data(), id.size()); return id; }
uint32_t Uniform(uint32_t bound) {
    uint32_t random = 0;
    do { Random(reinterpret_cast<uint8_t*>(&random), sizeof(random)); } while (random >= UINT32_MAX - (UINT32_MAX % bound));
    return random % bound;
}
}
ProtocolV2Session::ProtocolV2Session(Invitation invitation, uint32_t networkServerIp, SOCKET reservation, LoginMode loginMode,
                                     bool mobilePath, int warmupCount, int warmupSize, int warmupFill,
                                     int warmupPause, int warmupContent)
    : invitation_(std::move(invitation)), controlPortRange_(uint32_t(invitation_.portStart) << 16 | invitation_.portEnd),
      loginMode_(loginMode), envelope_(EnvelopeKey(invitation_.serverSecret)), serverIp_(networkServerIp), reservation_(reservation)
#ifdef __ANDROID__
    , mobilePath_(mobilePath), warmupCount_(warmupCount), warmupSize_(warmupSize), warmupFill_(warmupFill),
      warmupPause_(warmupPause), warmupContent_(warmupContent)
#endif
{
#ifndef __ANDROID__
    (void)mobilePath;
    (void)warmupCount;
    (void)warmupSize;
    (void)warmupFill;
    (void)warmupPause;
    (void)warmupContent;
#endif
}
ProtocolV2Session::~ProtocolV2Session() { Stop(); }
bool ProtocolV2Session::Start(uint32_t localAddress, SOCKET control) {
    if (thread_.joinable() || reservation_ == INVALID_SOCKET || !Initialize()) {
        if (control != INVALID_SOCKET) closesocket(control);
        return false;
    }
    const auto dataPort = LocalPort(reservation_);
    if (!dataPort) {
        if (control != INVALID_SOCKET) closesocket(control);
        return false;
    }
    dataLocal_.store(dataPort);
    control_ = control == INVALID_SOCKET ? socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) : control;
    if (control_ == INVALID_SOCKET) return false;
    sockaddr_in local{};
    local.sin_family = AF_INET;
    if ((control == INVALID_SOCKET && ::bind(control_.load(), reinterpret_cast<sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR) || !LocalPort(control_)) {
        closesocket(control_);
        control_ = INVALID_SOCKET;
        return false;
    }
    controlLocal_.store(LocalPort(control_));
    stopping_.store(false);
    sessionAdminEnabled_.store(true);
    resumeRequested_.store(false);
#if defined(__ANDROID__) || defined(_WIN32)
    warmedPaths_.clear();
#endif
    bootstrapAvailability_.store(BootstrapAvailability::Unchecked);
#ifdef _WIN32
    compatibilityRequest_.store(false);
#endif
    state_.store(State::Connecting);
    ClearRefusal();
    UpdatePorts();
    thread_ = std::thread(&ProtocolV2Session::Run, this, localAddress);
    return true;
}
struct SessionAdminExchange {
    std::mutex mutex;
    std::condition_variable wake;
    ReplayWindow replay;
    uint64_t sequence = 0, firstSequence = 0;
    Id pending{};
    Bytes reply;
    bool retired = false;
    size_t replyBudget = 0;

    void Retire() {
        std::lock_guard lock(mutex);
        retired = true;
        wake.notify_all();
    }
};

void ProtocolV2Session::DisableSessionAdmin() {
    {
        std::lock_guard lock(mutex_);
        sessionAdminEnabled_.store(false);
    }
    if (const auto current = Snapshot(); current && current->admin) current->admin->Retire();
}

namespace {
bool RestoreAdminReply(Bytes& payload) {
    using Json = nlohmann::json;
    auto result = Json::parse(payload, nullptr, false);
    if (!result.is_object()) return false;
    const auto clients = result.find("clients");
    if (clients == result.end()) return true;
    if (!clients->is_array()) return false;
    bool restored = false;
    for (auto& row : *clients) {
        if (!row.is_object()) return false;
        const auto packed = row.find("name_b64");
        if (packed == row.end()) continue;
        Bytes name;
        if (row.contains("name") || !packed->is_string() || !Unbase64(packed->get_ref<const std::string&>(), name) ||
            name.empty() || name.size() > 256 || std::find(name.begin(), name.end(), uint8_t{0}) != name.end())
            return false;
        row.erase(packed);
        row["name"] = std::string(name.begin(), name.end());
        restored = true;
    }
    if (restored) {
        const auto text = result.dump(-1, ' ', false, Json::error_handler_t::replace);
        payload.assign(text.begin(), text.end());
    }
    return true;
}
}

std::string ProtocolV2Session::RequestSessionAdmin(const Id& operation, const Bytes& payload, size_t pathLimit,
                                                   const std::function<bool()>& canSend, SessionAdminDelivery* delivery) {
    if (delivery) *delivery = SessionAdminDelivery::NotSent;
    if (!sessionAdminEnabled_.load()) return R"({"error":"session_changed"})";
    const auto current = Snapshot();
    if (!current || state_.load() != State::Ready || stopping_.load())
        return R"({"error":"session_not_ready"})";
    const auto& exchange = current->admin;
    if (!exchange)
        return R"({"error":"session_admin_unsupported"})";
    if (operation == Id{} || payload.empty() || payload.size() > MaxAdminPayload)
        return R"({"error":"invalid_request"})";
    AdminRecord request{operation, payload};
    std::unique_lock wait(exchange->mutex);
    if (exchange->retired) return R"({"error":"session_changed"})";
    if (exchange->pending != Id{}) return R"({"error":"admin_busy"})";
    if (exchange->sequence == (std::numeric_limits<uint64_t>::max)())
        return R"({"error":"session_changed"})";
    exchange->pending = operation;
    exchange->firstSequence = exchange->sequence + 1;
    struct ClearPending {
        SessionAdminExchange& exchange;
        std::unique_lock<std::mutex>& lock;
        ~ClearPending() {
            if (!lock.owns_lock()) lock.lock();
            exchange.pending = {};
            std::fill(exchange.reply.begin(), exchange.reply.end(), uint8_t{0});
            exchange.reply.clear();
        }
    } pending{*exchange, wait};
    const auto epoch = socketEpoch_.load();
    bool sent = false;
    for (const auto delay : {400, 800, 1600, 2400}) {
        if (exchange->sequence == (std::numeric_limits<uint64_t>::max)())
            return R"({"error":"session_changed"})";
        const auto sequence = ++exchange->sequence;
        const auto budget = (std::min)({pathLimit, MaxAdminDatagram, maximumPayload_.load(std::memory_order_relaxed)});
        if (budget < MinAdminDatagram) return R"({"error":"admin_path_mtu_too_small"})";
        request.replyBudget = static_cast<uint16_t>(budget);
        exchange->replyBudget = budget;
        wait.unlock();
        Bytes packet;
        const bool encoded = EncryptAdminRecord(current->keys, false, current->wireGeneration, sequence, request,
                                               packet, budget);
        bool samePath = false;
        {
            std::lock_guard guard(mutex_);
            const auto latest = Snapshot();
            samePath = latest && latest->admin == exchange && state_.load() == State::Ready &&
                sessionAdminEnabled_.load() && !stopping_.load() && socketEpoch_.load() == epoch;
#ifdef _WIN32
            constexpr int sendFlags = 0;
#else
            constexpr int sendFlags = MSG_DONTWAIT;
#endif
            if (samePath && encoded) {
                if (canSend && !canSend())
                    return sent ? R"({"error":"operation_outcome_unknown"})" : R"({"error":"admin_route_changed"})";
                if (Send(reservation_, serverIp_, current->port, packet, sendFlags)) {
                    sent = true;
                    if (delivery) *delivery = SessionAdminDelivery::Sent;
                }
            }
        }
        wait.lock();
        if (!samePath || exchange->retired) return R"({"error":"session_changed"})";
        if (!encoded) return R"({"error":"admin_payload_too_large"})";
        exchange->wake.wait_for(wait, std::chrono::milliseconds(delay), [&] {
            return exchange->retired || !exchange->reply.empty();
        });
        if (exchange->retired || stopping_.load() || !sessionAdminEnabled_.load())
            return R"({"error":"session_changed"})";
        if (!exchange->reply.empty()) {
            const auto latest = Snapshot();
            if (!latest || latest->admin != exchange || socketEpoch_.load() != epoch || state_.load() != State::Ready)
                return R"({"error":"session_changed"})";
            std::string response(exchange->reply.begin(), exchange->reply.end());
            if (delivery) *delivery = SessionAdminDelivery::Reply;
            return response;
        }
    }
    return sent ? R"({"error":"admin_timeout"})" : R"({"error":"admin_send_failed"})";
}

bool ProtocolV2Session::ReceiveSessionAdmin(const SessionSnapshot& state, const Bytes& plaintext) {
    if (plaintext.empty()) return false;
    const auto kind = ClassifyDataRecord(plaintext.front());
    if (kind != DataRecordKind::AdminRequest && kind != DataRecordKind::AdminReply) return false;
    if (kind != DataRecordKind::AdminReply || !state.admin) return true;
    auto& exchange = *state.admin;
    std::lock_guard lock(exchange.mutex);
    if (exchange.retired || exchange.pending == Id{} || !exchange.reply.empty() ||
        plaintext.size() + 8 > exchange.replyBudget) return true;
    AdminRecord reply;
    if (ReadAdminRecord(state.keys, plaintext, true, state.wireGeneration, exchange.replay, reply) &&
        reply.operation == exchange.pending && reply.requestSequence >= exchange.firstSequence &&
        reply.requestSequence <= exchange.sequence && RestoreAdminReply(reply.payload)) {
        exchange.reply = std::move(reply.payload);
        exchange.wake.notify_one();
    }
    return true;
}

Bytes ProtocolV2Session::OpenDiagnostics() {
    auto request = std::make_shared<std::promise<Bytes>>();
    auto result = request->get_future();
    {
        std::lock_guard lock(mutex_);
        if (stopping_.load() || state_.load() != State::Ready || diagnostic_) return {};
        diagnostic_ = request;
    }
    wake_.notify_all();
    if (result.wait_for(std::chrono::seconds(12)) != std::future_status::ready) {
        std::lock_guard lock(mutex_);
        if (diagnostic_ == request) diagnostic_.reset();
        return {};
    }
    return result.get();
}
void ProtocolV2Session::Stop() {
    stopping_.store(true);
    DisableSessionAdmin();
    wake_.notify_all();
    if (thread_.joinable()) thread_.join();
    SOCKET staleControl = INVALID_SOCKET;
    {
        std::lock_guard guard(mutex_);
        for (const auto socket : retired_) {
            shutdownSocket(socket);
            closesocket(socket);
        }
        retired_.clear();
        staleControl = control_;
        control_ = INVALID_SOCKET;
    }
    if (staleControl != INVALID_SOCKET) closesocket(staleControl);
    controlLocal_.store(0);
    dataLocal_.store(0);
    pendingPort_.store(0);
    entryPort_.store(0);
    binding_.store(false);
    Publish({});
    ClearRefusal();
    state_.store(State::Unavailable);
    std::lock_guard lock(mutex_);
    addresses_.clear();
    if (diagnostic_) {diagnostic_->set_value({}); diagnostic_.reset();}
    pending_.reset();
}
std::shared_ptr<const SessionSnapshot> ProtocolV2Session::Snapshot() const {
#if defined(__cpp_lib_atomic_shared_ptr)
    return snapshot_.load();
#else
    return std::atomic_load(&snapshot_);
#endif
}
void ProtocolV2Session::Publish(std::shared_ptr<const SessionSnapshot> state) {
    const auto previous = Snapshot();
    const auto replacement = state ? state->admin : nullptr;
    if (state && state->upgraded) protocolUpgraded_.store(true);
#if defined(__cpp_lib_atomic_shared_ptr)
    snapshot_.store(std::move(state));
#else
    std::atomic_store(&snapshot_, std::move(state));
#endif
    if (previous && previous->admin && previous->admin != replacement) previous->admin->Retire();
}
void ProtocolV2Session::ConfigureReady(SessionSnapshot& pending, const Message& response) {
    if (response.body.size() != 16) return;
    boundAccepted_ = Get64(response.body.data());
    boundGeneration_ = Get64(response.body.data() + 8);
    boundSession_ = pending.session;
    pending.dataProbeSupported = (boundGeneration_ & DataProbeCapability) != 0;
    pending.wireGeneration = boundGeneration_ & GenerationMask;
    if (pending.version == ControlVersion::V21 && pending.wireGeneration &&
        (boundGeneration_ & SessionAdminCapability))
        pending.admin = std::make_shared<SessionAdminExchange>();
    boundObservedAt_ = NowMillis();
}
std::string ProtocolV2Session::Status() const {
    switch (state_.load()) {
    case State::Connecting: return "connecting";
    case State::Busy: return "unavailable";
    case State::Ready: return Snapshot() ? "ready" : "unavailable";
    case State::Recovering: return "recovering";
    default: return "unavailable";
    }
}
bool ProtocolV2Session::MatchesAdminIdentity(const Key& fingerprint, const Id& initiator) const {
    Key actual{};
    return invitation_.clientId == initiator &&
        crypto_hash_sha256(actual.data(), invitation_.serverKey.data(), invitation_.serverKey.size()) == 0 &&
        actual == fingerprint;
}
bool ProtocolV2Session::HasReadySessionAdmin(const SessionSnapshot& snapshot) const {
    return snapshot.version == ControlVersion::V21 && snapshot.admin && state_.load() == State::Ready &&
        sessionAdminEnabled_.load() && !stopping_.load();
}
Refusal ProtocolV2Session::LastRefusal() const {
    Refusal refusal;
    if (state_.load() != State::Busy) return refusal;
    const auto reason = refusalReason_.load(std::memory_order_relaxed);
    if (!reason)
        return refusal;
    refusal.present = true;
    refusal.reason = BusyReason(reason);
    refusal.retryAfterMs = refusalRetryMs_.load(std::memory_order_relaxed);
    refusal.nextRetryMs = refusalNextRetryMs_.load(std::memory_order_relaxed);
    refusal.observedAtMs = refusalObservedAt_.load(std::memory_order_relaxed);
    return refusal;
}
void ProtocolV2Session::RecordRefusal(const Busy &busy) {
    const auto now = NowMillis();
    const auto streak = busyStreak_.fetch_add(1, std::memory_order_relaxed) + 1;
    static constexpr uint32_t steps[] = {2000, 4000, 8000, 16000, 30000, 60000};
    const auto step = steps[(std::min)(size_t(streak - 1), sizeof(steps) / sizeof(steps[0]) - 1)];
    auto wait = (std::max)(uint64_t(step), uint64_t(busy.retryAfterMs));
    wait = std::clamp<uint64_t>(wait, 2000, 120000);
    wait = std::clamp<uint64_t>(wait * (800 + Uniform(401)) / 1000, 2000, 120000);
    refusalReason_.store(uint16_t(busy.reason), std::memory_order_relaxed);
    refusalRetryMs_.store(busy.retryAfterMs, std::memory_order_relaxed);
    refusalNextRetryMs_.store(uint32_t(wait), std::memory_order_relaxed);
    refusalObservedAt_.store(now, std::memory_order_relaxed);
    busyUntil_.store(now + int64_t(wait), std::memory_order_relaxed);
    state_.store(State::Busy);
}
void ProtocolV2Session::ClearRefusal() {
    busyStreak_.store(0, std::memory_order_relaxed);
    busyUntil_.store(0, std::memory_order_relaxed);
    refusalReason_.store(0, std::memory_order_relaxed);
    refusalRetryMs_.store(0, std::memory_order_relaxed);
    refusalNextRetryMs_.store(0, std::memory_order_relaxed);
    refusalObservedAt_.store(0, std::memory_order_relaxed);
}
bool ProtocolV2Session::RequestAddress(uint32_t address) {
    if (!address || stopping_.load()) return false;
    auto current = Snapshot();
    if (current && std::any_of(current->addresses.begin(), current->addresses.end(), [address](const auto& entry) { return entry.first == address; })) return true;
    std::lock_guard lock(mutex_);
    if (std::find(addresses_.begin(), addresses_.end(), address) != addresses_.end()) return true;
    if (addresses_.size() + (current ? current->addresses.size() : 0) >= 16) return false;
    addresses_.push_back(address);
    wake_.notify_one();
    return true;
}
void ProtocolV2Session::MarkActivity() {
    lastActivity_.store(NowMillis(), std::memory_order_relaxed);
    sent_.fetch_add(1, std::memory_order_relaxed);
}
bool AndroidSendActivity::Stale(int64_t now) const {
    const auto last = (std::max)({connected, lastData.load(std::memory_order_relaxed),
                                  lastKeepalive.load(std::memory_order_relaxed)});
    return last > 0 && now - last >= 90000;
}
#ifdef __ANDROID__
bool ProtocolV2Session::AndroidSendStale(const SessionSnapshot& session) const {
    return session.sendActivity && session.sendActivity->Stale(BootMillis());
}
void ProtocolV2Session::MarkAndroidDataSent(uint16_t port) {
    const auto current = Snapshot();
    if (!current || current->port != port) return;
    if (const auto now = BootMillis(); now && current->sendActivity)
        current->sendActivity->lastData.store(now, std::memory_order_relaxed);
    MarkActivity();
}
#endif
void ProtocolV2Session::RequestResume() {
    if (stopping_.load()) return;
    resumeRequested_.store(true);
    if (const auto current = Snapshot()) {
        state_.store(State::Recovering);
        if (current->admin) current->admin->Retire();
    }
    wake_.notify_one();
}
bool ProtocolV2Session::RebindSockets(SOCKET reservation, SOCKET control, bool mobilePath, int warmupCount, int warmupSize, int warmupFill, int warmupPause, int warmupContent) {
    if (reservation == INVALID_SOCKET || control == INVALID_SOCKET) return false;
    if (!Snapshot()) return false;
    SOCKET previousReservation = INVALID_SOCKET;
    SOCKET previousControl = INVALID_SOCKET;
    {
        std::lock_guard lock(mutex_);
        if (stopping_.load()) return false;
        retired_.reserve(retired_.size() + 2);
        previousReservation = reservation_;
        previousControl = control_;
        reservation_ = reservation;
        control_ = control;
        if (previousReservation != reservation && previousReservation != INVALID_SOCKET)
            retired_.push_back(previousReservation);
        if (previousControl != control && previousControl != INVALID_SOCKET)
            retired_.push_back(previousControl);
        const auto controlPort = LocalPort(control_);
        const auto dataPort = LocalPort(reservation_);
        if (controlPort) controlLocal_.store(controlPort);
        if (dataPort) dataLocal_.store(dataPort);
#ifdef __ANDROID__
        mobilePath_.store(mobilePath, std::memory_order_relaxed);
        warmupCount_.store(warmupCount, std::memory_order_relaxed);
        warmupSize_.store(warmupSize, std::memory_order_relaxed);
        warmupFill_.store(warmupFill, std::memory_order_relaxed);
        warmupPause_.store(warmupPause, std::memory_order_relaxed);
        warmupContent_.store(warmupContent, std::memory_order_relaxed);
#else
        (void)mobilePath;
        (void)warmupCount;
        (void)warmupSize;
        (void)warmupFill;
        (void)warmupPause;
        (void)warmupContent;
#endif
#ifdef _WIN32
        warmedPaths_.clear();
#endif
        socketEpoch_.fetch_add(1, std::memory_order_relaxed);
    }
    RequestResume();
    return true;
}
void ProtocolV2Session::SetMaximumPayload(size_t payload) { maximumPayload_.store((std::min)(size_t(65507), payload), std::memory_order_relaxed); }
void ProtocolV2Session::SetControlPortRange(uint16_t first, uint16_t last) {
    controlPortRange_.store(uint32_t(first) << 16 | last);
    wake_.notify_one();
}

std::pair<uint16_t, uint16_t> ProtocolV2Session::ControlPorts() const {
    const auto range = controlPortRange_.load();
    return {static_cast<uint16_t>(range >> 16), static_cast<uint16_t>(range)};
}

bool ProtocolV2Session::IsControlTuple(uint32_t remoteIp, uint16_t remotePort, uint16_t localPort, bool outbound) const {
    if (remoteIp != ntohl(serverIp_)) return false;
    if (localPort == controlLocal_.load() && localPort != 0)
        return (loginMode_ == LoginMode::Challenge && (
            remotePort == entryPort_.load() ||
            (readingTime_.load() && (remotePort == SntpPort || remotePort == ControlPorts().first)))) ||
            remotePort == dailyPrevious_.load() || remotePort == dailyCurrent_.load() || remotePort == dailyNext_.load();
    const auto current = Snapshot();
    return (outbound || binding_.load()) && localPort == dataLocal_.load() &&
        (remotePort == pendingPort_.load() || (outbound && current && remotePort == current->port));
}
uint64_t ProtocolV2Session::ScheduleSeconds() const {
    if (loginMode_ == LoginMode::LegacyUtc)
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    if (scheduleReceived_ == Clock::time_point{}) return 0;
    return scheduleBase_ + std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - scheduleReceived_).count();
}
void ProtocolV2Session::UpdatePorts() {
    const uint64_t day = ScheduleSeconds() / 86400;
    const auto key = ScheduleKey(invitation_.serverSecret);
    const auto schedule = loginMode_ == LoginMode::Challenge ? DailyChallengePort : DailyPort;
    const auto [first, last] = ControlPorts();
    dailyPrevious_.store(schedule(key, day ? day - 1 : 0, first, last));
    dailyCurrent_.store(schedule(key, day, first, last));
    dailyNext_.store(schedule(key, day + 1, first, last));
}
int ProtocolV2Session::ReceiveDatagram(uint8_t* buffer, size_t capacity, uint16_t& port, Clock::time_point until, bool preciseWait) {
    while (!stopping_.load() && Clock::now() < until) {
        const SOCKET control = control_;
        if (control == INVALID_SOCKET) return 0;
        int waitMillis = 100;
        if (preciseWait) {
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(until - Clock::now()).count();
            if (remaining <= 0) return 0;
            if (remaining < waitMillis) waitMillis = static_cast<int>(remaining);
        }
        #ifdef _WIN32
        fd_set read;
        FD_ZERO(&read);
        FD_SET(control, &read);
        timeval timeout{0, waitMillis * 1000};
        if (select(0, &read, nullptr, nullptr, &timeout) <= 0) continue;
        constexpr int flags = 0;
        #else
        pollfd ready{control, POLLIN, 0};
        if (poll(&ready, 1, waitMillis) <= 0 || !(ready.revents & POLLIN)) continue;
        constexpr int flags = MSG_DONTWAIT;
        #endif
        sockaddr_storage peer{};
        SocketLength peerLength = sizeof(peer);
        const int count = recvfrom(control, reinterpret_cast<char*>(buffer), static_cast<int>(capacity), flags, reinterpret_cast<sockaddr*>(&peer), &peerLength);
        if (count <= 0) continue;
        uint32_t peerIp = 0;
        if (peer.ss_family == AF_INET) {
            const auto& ipv4 = reinterpret_cast<const sockaddr_in&>(peer);
            peerIp = ipv4.sin_addr.s_addr;
            port = ntohs(ipv4.sin_port);
        }
#ifndef _WIN32
        else if (peer.ss_family == AF_INET6) {
            const auto& ipv6 = reinterpret_cast<const sockaddr_in6&>(peer);
            if (!IN6_IS_ADDR_V4MAPPED(&ipv6.sin6_addr)) continue;
            std::memcpy(&peerIp, ipv6.sin6_addr.s6_addr + 12, sizeof(peerIp));
            port = ntohs(ipv6.sin6_port);
        }
#endif
        if (peerIp == serverIp_) return count;
    }
    return 0;
}
ProtocolV2Session::ReceiveResult ProtocolV2Session::Receive(Message& message, const Message& request,
    const SessionSnapshot* session, Clock::time_point until, uint16_t sourcePort, bool preciseWait) {
    std::array<uint8_t, MaxControl + 1> buffer{};
    uint16_t port = 0;
    while (const int count = ReceiveDatagram(buffer.data(), buffer.size(), port, until, preciseWait)) {
        if (count > static_cast<int>(MaxControl)) continue;
        if (sourcePort) {
            if (port != sourcePort) continue;
        } else if (port != dailyPrevious_.load() && port != dailyCurrent_.load() && port != dailyNext_.load()) continue;
        if (session) {
            Id id{};
            uint64_t counter = 0;
            if (!UnsealControl(envelope_, session->keys.controlS2C, buffer.data(), count, id, counter, message) ||
                id != session->session) continue;
            if (message.version == request.version && !receiveWindow_.Accept(counter)) continue;
        } else {
            Bytes plaintext;
            if (!Unseal(envelope_, buffer.data(), count, plaintext)) continue;
            if (!DecodeMessage(plaintext, message)) {
                if (!HasControlRequest(plaintext, request.request)) continue;
                TraceRejectedControl("MIGA: malformed or unsupported protected control reply\n");
                return ReceiveResult::Rejected;
            }
        }
        if (message.version != request.version) {
            if (message.request != request.request) continue;
            TraceRejectedControl("MIGA: unexpected protocol version in protected control reply\n");
            return ReceiveResult::Rejected;
        }
        return ReceiveResult::Received;
    }
    return ReceiveResult::Timeout;
}
#ifdef __ANDROID__
bool ProtocolV2Session::PrepareMobilePath(SOCKET socket, uint16_t destination, uint64_t epoch,
                                          Clock::time_point deadline, PathStage stage, const Bytes& packet) {
    if (!mobilePath_.load(std::memory_order_relaxed)) return true;
    if (warmedEpoch_ != epoch) {
        warmedPaths_.clear();
        warmedEpoch_ = epoch;
    }
    const bool dataPath = stage == PathStage::Bind || stage == PathStage::MobileBind;
    const auto key = (static_cast<uint32_t>(dataPath) << 16) | destination;
    const int count = std::clamp(warmupCount_.load(std::memory_order_relaxed), 0, 6);
    if (!count || warmedPaths_.count(key)) return true;
    const int size = std::clamp(warmupSize_.load(std::memory_order_relaxed), 1, 1400);
    const int pause = std::clamp(warmupPause_.load(std::memory_order_relaxed), 0, 1000);
    const bool handshake = warmupContent_.load(std::memory_order_relaxed) != 0;
    const auto fill = static_cast<uint8_t>(warmupFill_.load(std::memory_order_relaxed) & 0xff);
    const Bytes padding(handshake ? 0 : static_cast<size_t>(size), fill);
    const auto& datagram = handshake ? packet : padding;
    const auto cancelled = [this, epoch] {
        return stopping_.load() || socketEpoch_.load(std::memory_order_relaxed) != epoch;
    };
    const auto started = Clock::now();
    int sent = 0;
    for (; sent < count; ++sent) {
        {
            std::lock_guard lock(mutex_);
            if (cancelled() || Clock::now() >= deadline) return false;
            if (!Send(socket, serverIp_, destination, datagram)) {
                MIGA_TRACE("udp path warm failed sent=%d count=%d local=%u destination=%u", sent, count,
                           unsigned(LocalPort(socket)), unsigned(destination));
                break;
            }
        }
        if (!sent) warmedPaths_.insert(key);
        if (pause && sent + 1 < count) {
            std::unique_lock lock(mutex_);
            wake_.wait_until(lock, (std::min)(deadline, Clock::now() + std::chrono::milliseconds(pause)), cancelled);
        }
    }
    const auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count();
    MIGA_TRACE("udp path warm count=%d sent=%d size=%u fill=0x%02x pause_ms=%d content=%s local=%u destination=%u duration_ms=%lld",
               count, sent, static_cast<unsigned>(datagram.size()), unsigned(fill), pause, handshake ? "handshake" : "padding",
               unsigned(LocalPort(socket)), unsigned(destination), static_cast<long long>(duration));
    return !cancelled() && Clock::now() < deadline;
}
#endif
ProtocolV2Session::ExchangeResult ProtocolV2Session::Exchange(const Bytes& packet, uint16_t port, const Message& request, Operation expected, const SessionSnapshot* session, Message& response, Clock::time_point deadline, uint16_t sourcePort, PathStage stage, const Bytes* helloFingerprint) {
    static constexpr int retries[] = {1000, 2000, 4000, 8000, 15000};
    auto outcome = ExchangeResult::Unavailable;
    if (packet.empty()) return outcome;
    SOCKET control, socket;
    uint64_t entryEpoch;
    bool dataPath;
    {
        std::lock_guard lock(mutex_);
        control = control_.load();
#ifdef __ANDROID__
        if (stage == PathStage::Bind && mobilePath_.load(std::memory_order_relaxed)) stage = PathStage::MobileBind;
#endif
        dataPath = stage == PathStage::Bind || stage == PathStage::MobileBind;
        socket = dataPath ? reservation_.load() : control;
        entryEpoch = socketEpoch_.load(std::memory_order_relaxed);
    }
    const bool privateLogin = nextTransport_ && !session && (stage == PathStage::Hello || stage == PathStage::Bootstrap);
    Bytes protectedPacket;
    if (privateLogin) {
        auto inner = PrivateLogin(invitation_.serverKey, request);
        if (inner.empty()) return ExchangeResult::Rejected;
        protectedPacket = Seal(envelope_, inner);
        if (protectedPacket.empty()) return ExchangeResult::Rejected;
    }
    const bool mobileBind = stage == PathStage::MobileBind && session;
    Id statusRequest{};
    bool statusSent = false;
    size_t attempt = 0;
    for (int delay : retries) {
        if (socketEpoch_.load(std::memory_order_relaxed) != entryEpoch) return outcome;
        if (stopping_.load() || Clock::now() >= deadline) return outcome;
        uint16_t destination = port;
        const auto daySecond = ScheduleSeconds() % 86400;
        if (!sourcePort && (session || loginMode_ == LoginMode::LegacyUtc) && !dataPath && port == dailyCurrent_.load() && attempt % 2 == 1) {
            if (daySecond < 300) destination = dailyPrevious_.load();
            else if (daySecond >= 86100) destination = dailyNext_.load();
        }
        const bool confidential = privateLogin && (privateLoginConfirmed_ || attempt < 2);
        if (confidential && !privateLoginConfirmed_) delay /= 2;
        const auto& outgoing = confidential ? protectedPacket : packet;
#ifdef __ANDROID__
        if (stage != PathStage::None && !PrepareMobilePath(socket, destination, entryEpoch, deadline, stage, outgoing))
            return outcome;
#endif
        if (mobileBind && attempt == 0) delay = 150;
        {
            std::lock_guard lock(mutex_);
            if (stopping_.load() || socketEpoch_.load(std::memory_order_relaxed) != entryEpoch || Clock::now() >= deadline)
                return outcome;
#ifdef _WIN32
            if (request.version == ControlVersion::V21 && stage != PathStage::None) {
                const auto key = (static_cast<uint32_t>(dataPath) << 16) | destination;
                static const Bytes padding(1000, 0);
                if (!warmedPaths_.count(key) && Send(socket, serverIp_, destination, padding))
                    warmedPaths_.insert(key);
            }
#endif
            if (!Send(socket, serverIp_, destination, outgoing)) return outcome;
            if (mobileBind && attempt == 1) {
                statusRequest = NewRequest();
                UpdatePorts();
                const auto statusPacket = SealControl(envelope_, session->keys.controlC2S, session->session,
                                                      ++counter_, {Operation::Status, statusRequest, {}, session->version});
                statusSent = Send(control, serverIp_, sourcePort ? sourcePort : dailyCurrent_.load(), statusPacket);
            }
        }
        ++attempt;
        uint32_t random = 0;
        Random(reinterpret_cast<uint8_t*>(&random), sizeof(random));
        const auto until = (std::min)(deadline, Clock::now() + std::chrono::milliseconds(delay * (800 + random % 401) / 1000));
        Message incoming;
        while (true) {
            const auto received = Receive(incoming, request, session, until, sourcePort, mobileBind && attempt == 1);
            if (socketEpoch_.load(std::memory_order_relaxed) != entryEpoch) return outcome;
            if (received == ReceiveResult::Timeout) break;
            if (received == ReceiveResult::Rejected) return ExchangeResult::Rejected;
            if (statusSent && incoming.request == statusRequest && incoming.operation == Operation::Ready &&
                incoming.body.size() == 16) {
                const auto observed = Get64(incoming.body.data() + 8) & GenerationMask;
                const auto previous = boundGeneration_ & GenerationMask;
                if (observed && (boundSession_ != session->session || observed > previous)) {
                    MIGA_TRACE("connect: bind confirmed by status generation=%llu",
                               static_cast<unsigned long long>(observed));
                    response = std::move(incoming);
                    return ExchangeResult::Received;
                }
            }
            if (incoming.request != request.request) continue;
            if (incoming.operation == Operation::Error) {
                if (!helloFingerprint || request.version != ControlVersion::V21) return ExchangeResult::Rejected;
                Busy busy;
                if (DecodeBusy(incoming.body, busy) &&
                    VerifyBusy(busy, invitation_.clientSecret, invitation_.serverKey,
                               invitation_.clientId, request.request, *helloFingerprint)) {
                    RecordRefusal(busy);
                    response = std::move(incoming);
                    return ExchangeResult::Received;
                }
            } else if (incoming.operation == expected) {
                if (confidential) privateLoginConfirmed_ = true;
                response = std::move(incoming);
                return ExchangeResult::Received;
            }
            TraceRejectedControl("MIGA: unexpected or unauthenticated control reply\n");
            return ExchangeResult::Rejected;
        }
    }
    return outcome;
}
bool ProtocolV2Session::Control(const SessionSnapshot& session, Operation operation, const Bytes& body, Operation expected, Message& response, uint16_t port, Clock::time_point deadline, uint16_t sourcePort, PathStage stage) {
    UpdatePorts();
    Message request{operation, NewRequest(), body, session.version};
    const auto packet = SealControl(envelope_, session.keys.controlC2S, session.session, ++counter_, request);
    const auto result = Exchange(packet, port ? port : dailyCurrent_.load(), request, expected, &session, response, (std::min)(deadline, Clock::now() + std::chrono::seconds(30)), sourcePort, stage);
    return result == ExchangeResult::Received;
}
bool ProtocolV2Session::MayTryLegacy() const {
    return loginMode_.load() == LoginMode::Challenge && !stopping_.load() &&
        bootstrapAvailability_.load() == BootstrapAvailability::Unavailable && !Snapshot();
}
#ifdef _WIN32
void ProtocolV2Session::ConfigureLoginConfirmation(LoginConfirmation confirmation, RememberLogin remember) {
    rememberLogin_ = std::move(remember);
    loginConfirmation_.store(confirmation);
}
std::string ProtocolV2Session::CompatibilityAction() const {
    if (!rememberLogin_ || stopping_.load() || compatibilityRequest_.load()) return {};
    const auto confirmed = loginConfirmation_.load();
    if (confirmed == LoginConfirmation::None && MayTryLegacy()) return "try_legacy";
    return {};
}
bool ProtocolV2Session::RequestCompatibility() {
    std::lock_guard guard(loginPolicyMutex_);
    if (CompatibilityAction().empty()) return false;
    compatibilityRequest_.store(true);
    state_.store(State::Connecting);
    ClearRefusal();
    wake_.notify_one();
    return true;
}
void ProtocolV2Session::ApplyCompatibilityRequest() {
    std::lock_guard guard(loginPolicyMutex_);
    if (!compatibilityRequest_.exchange(false) || loginConfirmation_.load() != LoginConfirmation::None ||
        pending_ || !MayTryLegacy()) return;
    loginMode_.store(LoginMode::LegacyUtc);
    oneTimeLegacy_ = true;
    bootstrapAvailability_.store(BootstrapAvailability::Unchecked);
    pendingPort_.store(0);
    resumeRequested_.store(false);
    state_.store(State::Connecting);
}
bool ProtocolV2Session::ConfirmLogin() {
    if (!rememberLogin_) return true;
    std::lock_guard guard(loginPolicyMutex_);
    const auto mode = loginMode_.load() == LoginMode::LegacyUtc ? LoginConfirmation::LegacyUtc : LoginConfirmation::Challenge;
    if (loginConfirmation_.load() != mode && !rememberLogin_(mode)) {
        loginConfirmation_.store(LoginConfirmation::Blocked);
        return false;
    }
    loginConfirmation_.store(mode);
    oneTimeLegacy_ = false;
    return true;
}
void ProtocolV2Session::CompleteFailedCompatibilityAttempt() {
    if (!oneTimeLegacy_) return;
    oneTimeLegacy_ = false;
    loginMode_.store(LoginMode::Challenge);
    bootstrapAvailability_.store(BootstrapAvailability::Unchecked);
}
#endif
uint16_t ProtocolV2Session::DailyEntryPort(Clock::time_point deadline) {
    Bytes request(NtpHeader);
    request[0] = (4 << 3) | 3;
    do { Random(request.data() + 40, 8); } while (Get64(request.data() + 40) == 0);
    std::array<uint8_t, 512> reply{};
    uint16_t sourcePort = 0;
    uint16_t dailyPort = 0;
    readingTime_.store(true);
    if (Send(control_, serverIp_, SntpPort, request)) {
        while (const int size = ReceiveDatagram(reply.data(), reply.size(), sourcePort, deadline)) {
            if (sourcePort != SntpPort || size < static_cast<int>(NtpHeader) ||
                (reply[0] & 7) != 4 || (reply[0] >> 3 & 7) != 4 || (reply[0] >> 6) == 3 ||
                reply[1] == 0 || reply[1] > 15 || Get64(reply.data() + 24) != Get64(request.data() + 40) ||
                Get64(reply.data() + 32) == 0 || Get64(reply.data() + 40) == 0)
                continue;
            uint64_t seconds = Get32(reply.data() + 40);
            if (seconds < NtpUnixEpoch) seconds += uint64_t{1} << 32;
            const auto [first, last] = ControlPorts();
            dailyPort = DailyChallengePort(ScheduleKey(invitation_.serverSecret), (seconds - NtpUnixEpoch) / 86400, first, last);
            break;
        }
    }
    readingTime_.store(false);
    return dailyPort;
}
ProtocolV2Session::BootstrapResult ProtocolV2Session::Bootstrap(Bytes& challenge, Id& request, uint16_t& port, Clock::time_point deadline) {
    const auto [first, last] = ControlPorts();
    if (uint32_t(first) + 2 > last) return BootstrapResult::Unavailable;
    MIGA_TRACE("bootstrap: mode=%s port_start=%u control=%d", loginMode_.load() == LoginMode::Challenge ? "challenge" : "legacy",
               unsigned(first), int(control_.load()));
    request = NewRequest();
    readingTime_.store(true);
    const auto service = BootstrapAt(request, challenge, first,
                                    (std::min)(deadline, Clock::now() + std::chrono::milliseconds(3000)), true);
    readingTime_.store(false);
    MIGA_TRACE("bootstrap: service path=%s port=%u", service == BootstrapResult::Ready ? "ok" : "fail", unsigned(invitation_.portStart));
    if (service == BootstrapResult::Ready) {
        port = dailyCurrent_.load();
        entryPort_.store(port);
        return port ? BootstrapResult::Ready : BootstrapResult::Rejected;
    }
    if (service == BootstrapResult::Rejected) return service;
    port = DailyEntryPort((std::min)(deadline, Clock::now() + std::chrono::milliseconds(2000)));
    if (!port) return service;
    entryPort_.store(port);
    request = NewRequest();
    const auto daily = BootstrapAt(request, challenge, port, (std::min)(deadline, Clock::now() + std::chrono::seconds(5)));
    return daily == BootstrapResult::Unavailable ? service : daily;
}
ProtocolV2Session::BootstrapResult ProtocolV2Session::BootstrapAt(const Id& id, Bytes& challenge, uint16_t port, Clock::time_point deadline, bool service) {
    Message request{service ? Operation::ServiceBootstrap : Operation::Bootstrap, id, {}, ControlVersion::V21}, response{};
    request.body.assign(invitation_.clientId.begin(), invitation_.clientId.end());
    Put16(request.body, ChallengeCapability);
    const auto proof = BootstrapProof(invitation_.clientSecret, request.operation, invitation_.serverKey, invitation_.clientId, request.request, {});
    request.body.insert(request.body.end(), proof.begin(), proof.end());
    const auto packet = Seal(envelope_, EncodeMessage(request));
    const auto received = Exchange(packet, port, request,
                  service ? Operation::ServiceBootstrapReply : Operation::BootstrapReply,
                  nullptr, response, deadline, port, PathStage::Bootstrap);
    if (received != ExchangeResult::Received)
        return received == ExchangeResult::Rejected ? BootstrapResult::Rejected : BootstrapResult::Unavailable;
    if (response.body.size() != BootstrapHintSize + sizeof(ChallengeCapability) + Key{}.size() ||
        Get16(response.body.data() + BootstrapHintSize) != ChallengeCapability) {
        TraceRejectedControl("MIGA: invalid v2.1 bootstrap capability or reply length\n");
        return BootstrapResult::Rejected;
    }
    Bytes hint(response.body.begin(), response.body.begin() + BootstrapHintSize);
    const auto replyProof = BootstrapProof(invitation_.clientSecret, response.operation, invitation_.serverKey, invitation_.clientId, request.request, hint);
    if (!VerifyBootstrapProof(replyProof, response.body.data() + BootstrapHintSize + sizeof(ChallengeCapability))) {
        TraceRejectedControl("MIGA: invalid v2.1 bootstrap proof\n");
        return BootstrapResult::Rejected;
    }
    scheduleBase_ = Get64(hint.data() + 32);
    scheduleReceived_ = Clock::now();
    UpdatePorts();
    challenge.assign(hint.begin(), hint.begin() + 32);
    return BootstrapResult::Ready;
}
bool ProtocolV2Session::Connect(uint32_t localAddress) {
    entryPort_.store(0);
    NoiseHandshake noise;
    if (!noise.Start(true, invitation_.serverKey)) return false;
    Bytes payload{1};
    Put32(payload, localAddress);
    Hello hello;
    hello.client = invitation_.clientId;
    if (!noise.Write(payload, hello.noise)) return false;
    const auto deadline = Clock::now() + std::chrono::seconds(30);
    Message request{Operation::Hello, NewRequest(), {}}, response;
    const auto [first, last] = ControlPorts();
    uint16_t port = first;
    if (loginMode_ == LoginMode::LegacyUtc) {
        UpdatePorts();
        port = dailyCurrent_.load();
        hello.time = ScheduleSeconds();
        hello.proof = HelloProof(invitation_.clientSecret, hello.client, hello.time, request.request, invitation_.serverKey, hello.noise);
    } else {
        const auto admission = Bootstrap(request.body, request.request, port, deadline);
        if (admission != BootstrapResult::Unavailable) {
            bootstrapAvailability_.store(BootstrapAvailability::VersionedReply);
        } else {
            auto previous = BootstrapAvailability::Unchecked;
            bootstrapAvailability_.compare_exchange_strong(previous, BootstrapAvailability::Unavailable);
        }
        if (admission != BootstrapResult::Ready) { MIGA_TRACE("connect: bootstrap failed"); return false; }
        MIGA_TRACE("connect: bootstrap ok port=%u", unsigned(port));
        request.operation = Operation::FreshHello;
        request.version = ControlVersion::V21;
        Bytes transcript = request.body;
        transcript.insert(transcript.end(), hello.noise.begin(), hello.noise.end());
        hello.proof = BootstrapProof(invitation_.clientSecret, request.operation, invitation_.serverKey, hello.client, request.request, transcript);
    }
    const auto encoded = EncodeHello(hello);
    request.body.insert(request.body.end(), encoded.begin(), encoded.end());
    const auto packet = Seal(envelope_, EncodeMessage(request));
    const auto sourcePort = request.operation == Operation::FreshHello ? port : uint16_t{0};
    const auto fingerprint = HelloFingerprint(envelope_, request.body);
    if (Exchange(packet, port, request, Operation::HelloReply, nullptr, response, deadline, sourcePort, PathStage::Hello, &fingerprint) !=
        ExchangeResult::Received) {
        MIGA_TRACE("connect: hello reply missing local=%u remote=%u", unsigned(LocalPort(control_)), unsigned(port));
        return false;
    }
    if (response.operation == Operation::Error) return false;
    MIGA_TRACE("connect: hello reply received");
    Bytes replyPayload;
    Key hash{};
    OpenReply reply;
    if (!noise.Read(response.body, replyPayload) || !noise.Complete() || !noise.Hash(hash) || !DecodeOpenReply(replyPayload, reply)) return false;
    if (!limitToV20_ && nextTransport_ && activateTransport_) {
        SessionSnapshot initial;
        initial.session = reply.session;
        initial.keys = DeriveSession(reply.secret, hash, invitation_.clientId, reply.session);
        initial.version = request.version;
        if (OffersProtocol(response, initial.keys.controlS2C, nextTransport_)) {
            counter_ = 0;
            receiveWindow_ = {};
            Message closed;
            Control(initial, Operation::Close, {}, Operation::Close, closed, port,
                (std::min)(deadline, Clock::now() + std::chrono::seconds(2)), port);
            transferred_ = true;
            if (!stopping_.load()) activateTransport_(localAddress);
            return false;
        }
    }
    if (!limitToV20_ && request.version == ControlVersion::V20 && uint32_t(first) + 2 <= last) {
        SessionSnapshot initial;
        initial.session = reply.session;
        initial.keys = DeriveSession(reply.secret, hash, invitation_.clientId, reply.session);
        if (OffersProtocol(response, initial.keys.controlS2C, Revision21)) {
            counter_ = 0;
            receiveWindow_ = {};
            Message closed;
            Control(initial, Operation::Close, {}, Operation::Close, closed, port,
                (std::min)(deadline, Clock::now() + std::chrono::seconds(2)), port);
            upgradingProtocol_ = true;
            loginMode_.store(LoginMode::Challenge);
            return Connect(localAddress);
        }
    }
    const auto keys = DeriveSession(reply.secret, hash, invitation_.clientId, reply.session);
    return Activate(reply, hash, deadline, request.version, sourcePort, OffersProtocol(response, keys.controlS2C, Revision22));
}
bool ProtocolV2Session::Activate(const OpenReply& reply, const Key& hash, Clock::time_point deadline, ControlVersion version, uint16_t readyPort, bool ipv6) {
    const auto [first, last] = ControlPorts();
    if (reply.port < 1024 || (reply.port >= first && reply.port <= last) || reply.addresses.empty() || reply.addresses.size() > 16) return false;
    auto pending = std::make_shared<SessionSnapshot>();
    pending->session = reply.session;
    pending->keys = DeriveSession(reply.secret, hash, invitation_.clientId, reply.session);
    pending->port = reply.port;
    pending->version = version;
    pending->ipv6Supported = ipv6;
    pending->upgraded = upgradingProtocol_ && version == ControlVersion::V21;
    for (const auto& address : reply.addresses) {
        if (!address.first || !address.second || std::any_of(pending->addresses.begin(), pending->addresses.end(), [&address](const auto& item) { return item.second == address.second; }) || !pending->addresses.emplace(address).second) return false;
    }
    pending->generation = generation_ + 1;
    const auto oldCounter = counter_;
    const auto oldWindow = receiveWindow_;
    counter_ = 0;
    receiveWindow_ = {};
    pendingPort_.store(reply.port);
    binding_.store(true);
    Message response;
    const Bytes challenge(reply.challenge.begin(), reply.challenge.end());
    const auto previousGeneration = boundGeneration_;
    bool splitDetected = false;
    bool ready = Control(*pending, Operation::Bind, challenge, Operation::Ready, response, reply.port,
                         (std::min)(deadline, Clock::now() + std::chrono::seconds(8)), readyPort, PathStage::Bind);
    MIGA_TRACE("connect: bind %s work_port=%u", ready ? "ok" : "failed", unsigned(reply.port));
    if (!ready && !stopping_.load()) {
        ready = Control(*pending, Operation::Status, {}, Operation::Ready, response, readyPort, deadline, readyPort);
        if (ready && response.body.size() == 16) {
            const auto generation = Get64(response.body.data() + 8) & GenerationMask;
            if (previousGeneration != 0 && boundSession_ == pending->session &&
                generation == (previousGeneration & GenerationMask)) {
                MIGA_TRACE("connect: ready ignored stale generation=%llu", static_cast<unsigned long long>(generation));
                ready = false;
                splitDetected = true;
            }
        }
    }
    MIGA_TRACE("connect: ready %s", ready ? "ok" : "failed");
    binding_.store(false);
    if (!ready) {
        if (splitDetected && !stopping_.load()) {
            MIGA_TRACE("connect: resetting after split");
            CloseSession(*pending);
            pending_.reset();
            pendingPort_.store(0);
            Publish({});
            entryPort_.store(0);
            state_.store(State::Unavailable);
            counter_ = oldCounter;
            receiveWindow_ = oldWindow;
            return false;
        }
        if (!stopping_.load()) {
            pending_ = pending;
            pendingHash_ = hash;
            pendingReadyPort_ = readyPort;
            pendingUntil_ = Clock::now() + std::chrono::seconds(30);
        } else {
            counter_ = oldCounter;
            receiveWindow_ = oldWindow;
        }
        return false;
    }
    ConfigureReady(*pending, response);
    hash_ = hash;
    generation_ = pending->generation;
#ifdef __ANDROID__
    pending->sendActivity = std::make_shared<AndroidSendActivity>(BootMillis());
#endif
#ifdef _WIN32
    if (!ConfirmLogin()) {
        CloseSession(*pending);
        CompleteFailedCompatibilityAttempt();
        return false;
    }
#endif
    Publish(pending);
    entryPort_.store(0);
    state_.store(State::Ready);
    ClearRefusal();
    lastActivity_.store(NowMillis(), std::memory_order_relaxed);
    return true;
}
bool ProtocolV2Session::Resume(const SessionSnapshot& session) {
    MIGA_TRACE("resume: start generation=%llu", static_cast<unsigned long long>(session.generation));
    state_.store(State::Recovering);
    if (session.admin) session.admin->Retire();
    const auto deadline = Clock::now() + std::chrono::seconds(30);
    if (session.version == ControlVersion::V21) {
        Bytes challenge;
        Id request{};
        uint16_t port = 0;
        const auto admission = Bootstrap(challenge, request, port, deadline);
        entryPort_.store(0);
        if (admission != BootstrapResult::Ready) return false;
    }
    Bytes body(session.keys.resume.begin(), session.keys.resume.end());
    body.push_back(static_cast<uint8_t>(session.addresses.size()));
    for (const auto& address : session.addresses) Put32(body, address.first);
    Message response;
    OpenReply reply;
    if (!Control(session, Operation::Resume, body, Operation::OpenReply, response, 0, deadline, 0, PathStage::Resume) || !DecodeOpenReply(response.body, reply)) return false;
    if (reply.session != session.session || reply.port == session.port || reply.addresses.size() != session.addresses.size()) return false;
    for (const auto& address : reply.addresses) {
        const auto existing = session.addresses.find(address.first);
        if (existing == session.addresses.end() || existing->second != address.second) return false;
    }
    return Activate(reply, hash_, deadline, session.version, 0, session.ipv6Supported);
}
void ProtocolV2Session::CloseSession(const SessionSnapshot& session) {
    Message close{Operation::Close, NewRequest(), {}, session.version};
    Send(control_, serverIp_, dailyCurrent_.load(), SealControl(envelope_, session.keys.controlC2S, session.session, ++counter_, close));
}
#ifdef _WIN32
int64_t ProtocolV2Session::SuspendedMillis() {
    ULONGLONG awake = 0;
    QueryUnbiasedInterruptTime(&awake);
    return static_cast<int64_t>(GetTickCount64()) - static_cast<int64_t>(awake / 10000);
}
#endif
void ProtocolV2Session::Run(uint32_t localAddress) {
    int64_t observedActivity = 0;
    int64_t keepaliveDeadline = 0;
    Clock::time_point resumeFailure{};
    int64_t healthDeadline = NowMillis() + 90000 + Uniform(60001);
    int64_t healthObservedAt = 0;
    uint64_t healthSent = 0, healthAccepted = 0, healthGeneration = 0, healthSessionGeneration = 0;
#ifdef _WIN32
    auto lastSuspended = suspendedMillis_();
    bool expiredDuringSleep = false;
    const auto observeSleep = [&] {
        const auto suspended = suspendedMillis_();
        constexpr auto timeout = std::chrono::milliseconds(std::chrono::minutes(5)).count();
        expiredDuringSleep |= suspended - lastSuspended >= timeout;
        lastSuspended = suspended;
    };
#endif
    const auto recover = [&](const SessionSnapshot& current) {
#ifdef _WIN32
        observeSleep();
        const bool expiredBeforeResume = expiredDuringSleep;
#endif
        const bool resumed = Resume(current);
#ifdef _WIN32
        observeSleep();
        if (resumed) expiredDuringSleep = false;
        else if (!stopping_.load() && expiredBeforeResume) {
            CloseSession(pending_ ? *pending_ : current);
            pending_.reset();
            pendingPort_.store(0);
            Publish({});
            state_.store(State::Unavailable);
            resumeFailure = {};
            return;
        } else if (!stopping_.load() && expiredDuringSleep) {
            resumeRequested_.store(true);
            return;
        }
#endif
        if (!resumed && !stopping_.load()) {
            if (pending_) return;
            if (resumeFailure == Clock::time_point{}) resumeFailure = Clock::now();
            if (Clock::now() - resumeFailure >= std::chrono::minutes(5)) {
                CloseSession(current);
                Publish({});
                state_.store(State::Unavailable);
                resumeFailure = {};
            } else {
                resumeRequested_.store(true);
                std::unique_lock lock(mutex_);
                wake_.wait_for(lock, std::chrono::seconds(5), [this] { return stopping_.load(); });
            }
        } else {
            resumeFailure = {};
            healthObservedAt = 0;
            healthSent = sent_.load(std::memory_order_relaxed);
        }
    };
    while (!stopping_.load()) {
        {
            std::vector<SOCKET> retired;
            {
                std::lock_guard guard(mutex_);
                retired.swap(retired_);
            }
            for (const auto socket : retired) {
                shutdownSocket(socket);
                closesocket(socket);
            }
        }
#ifdef _WIN32
        observeSleep();
        ApplyCompatibilityRequest();
#endif
        if (pending_) {
            const auto pendingEpoch = socketEpoch_.load(std::memory_order_relaxed);
            Message response;
            if (Control(*pending_, Operation::Status, {}, Operation::Ready, response, pendingReadyPort_,
                        (std::min)(pendingUntil_, Clock::now() + std::chrono::seconds(10)), pendingReadyPort_)) {
                if (response.body.size() == 16) {
                    const auto pendingGeneration = Get64(response.body.data() + 8) & GenerationMask;
                    if (boundGeneration_ != 0 && boundSession_ == pending_->session &&
                        pendingGeneration == (boundGeneration_ & GenerationMask)) {
                        MIGA_TRACE("resume: pending ready ignored stale generation=%llu", static_cast<unsigned long long>(pendingGeneration));
                        CloseSession(*pending_);
                        pending_.reset();
                        pendingPort_.store(0);
                        Publish({});
                        entryPort_.store(0);
                        state_.store(State::Unavailable);
                        resumeFailure = {};
                        continue;
                    }
                }
                ConfigureReady(*pending_, response);
                hash_ = pendingHash_;
                generation_ = pending_->generation;
                lastActivity_.store(NowMillis(), std::memory_order_relaxed);
#ifdef __ANDROID__
                pending_->sendActivity = std::make_shared<AndroidSendActivity>(BootMillis());
#endif
#ifdef _WIN32
                if (!ConfirmLogin()) {
                    CloseSession(*pending_);
                    pending_.reset();
                    Publish({});
                    CompleteFailedCompatibilityAttempt();
                    state_.store(State::Unavailable);
                    continue;
                }
#endif
                Publish(pending_);
                entryPort_.store(0);
                state_.store(State::Ready);
                ClearRefusal();
                pending_.reset();
                healthObservedAt = 0;
                if (socketEpoch_.load(std::memory_order_relaxed) == pendingEpoch) resumeRequested_.store(false);
#ifdef _WIN32
                observeSleep();
                expiredDuringSleep = false;
#endif
            } else {
#ifdef _WIN32
                observeSleep();
                if (expiredDuringSleep) {
                    pendingPort_.store(0);
                    resumeFailure = {};
                }
                const bool discard = expiredDuringSleep || Clock::now() >= pendingUntil_;
#else
                const bool discard = Clock::now() >= pendingUntil_;
#endif
                if (!discard) {
                    std::unique_lock lock(mutex_);
                    wake_.wait_for(lock, std::chrono::seconds(1), [this] { return stopping_.load(); });
                    continue;
                }
                CloseSession(*pending_);
                pending_.reset();
                Publish({});
                entryPort_.store(0);
#ifdef _WIN32
                CompleteFailedCompatibilityAttempt();
#endif
                state_.store(State::Unavailable);
            }
        }
        auto current = Snapshot();
        if (!current) {
#ifdef _WIN32
            if (expiredDuringSleep) resumeRequested_.store(false);
            expiredDuringSleep = false;
#endif
            if (!localAddress) {
                std::unique_lock lock(mutex_);
                if (addresses_.empty()) {
                    wake_.wait_for(lock, std::chrono::milliseconds(250), [this] { return stopping_.load() || !addresses_.empty() || diagnostic_; });
                    continue;
                }
                localAddress = addresses_.front();
                addresses_.pop_front();
            }
            state_.store(State::Connecting);
            if (!Connect(localAddress)) {
                if (transferred_) return;
                const auto busyUntil = busyUntil_.exchange(0);
                const auto now = NowMillis();
                if (busyUntil > now) {
                    MIGA_TRACE("connect: busy, waiting %lldms", static_cast<long long>(busyUntil - now));
                    state_.store(State::Busy);
                    std::unique_lock lock(mutex_);
                    wake_.wait_for(lock, std::chrono::milliseconds(busyUntil - now), [this] {
#ifdef _WIN32
                        if (compatibilityRequest_.load()) return true;
#endif
                        return stopping_.load();
                    });
                    if (stopping_.load()) break;
                    state_.store(State::Connecting);
                    continue;
                }
                MIGA_TRACE("connect: attempt failed, retrying in 5s");
                if (!pending_) entryPort_.store(0);
                state_.store(State::Unavailable);
#ifdef _WIN32
                if (!pending_) CompleteFailedCompatibilityAttempt();
#endif
                std::unique_lock lock(mutex_);
                wake_.wait_for(lock, std::chrono::seconds(5), [this] {
#ifdef _WIN32
                    if (compatibilityRequest_.load()) return true;
#endif
                    return stopping_.load();
                });
                continue;
            }
            current = Snapshot();
        }
#ifdef _WIN32
        if (expiredDuringSleep) {
            resumeRequested_.store(false);
            recover(*current);
            continue;
        }
#endif
        if (healthSessionGeneration != current->generation) {
            healthSessionGeneration = current->generation;
            healthObservedAt = boundObservedAt_;
            healthAccepted = boundAccepted_;
            healthGeneration = boundGeneration_ & GenerationMask;
            healthSent = sent_.load(std::memory_order_relaxed);
            healthDeadline = NowMillis() + 90000 + Uniform(60001);
        }
        std::shared_ptr<std::promise<Bytes>> diagnostic;
        {
            std::lock_guard lock(mutex_);
            diagnostic = std::move(diagnostic_);
        }
        if (diagnostic) {
            Message response;
            const bool received = Control(*current, Operation::DiagnosticOpen, {}, Operation::DiagnosticReply,
                response, 0, Clock::now() + std::chrono::seconds(8));
            diagnostic->set_value(received ? std::move(response.body) : Bytes{});
        }
        uint32_t address = 0;
        {
            std::lock_guard lock(mutex_);
            if (!addresses_.empty()) {
                address = addresses_.front();
                addresses_.pop_front();
            }
        }
        if (address && !current->addresses.count(address)) {
            Bytes body;
            Put32(body, address);
            Message response;
            if (Control(*current, Operation::AddAddress, body, Operation::AddressReply, response) && response.body.size() == 8 && Get32(response.body.data()) == address && Get32(response.body.data() + 4) != 0 && std::none_of(current->addresses.begin(), current->addresses.end(), [&response](const auto& entry) { return entry.second == Get32(response.body.data() + 4); })) {
                auto updated = std::make_shared<SessionSnapshot>(*current);
                if (updated->addresses.size() < 16 && std::none_of(updated->addresses.begin(), updated->addresses.end(), [address](const auto& entry) { return entry.first == address; })) {
                    updated->addresses.emplace(address, Get32(response.body.data() + 4));
                    Publish(updated);
                }
            }
        }
        current = Snapshot();
        const auto activity = lastActivity_.load(std::memory_order_relaxed);
        if (activity != observedActivity || !keepaliveDeadline) {
            observedActivity = activity;
#ifdef __ANDROID__
            keepaliveDeadline = activity + 5000 + Uniform(2001);
#else
            keepaliveDeadline = activity + 30000 + Uniform(30001);
#endif
        }
        if (NowMillis() >= keepaliveDeadline
#ifdef __ANDROID__
            && !AndroidSendStale(*current)
#endif
        ) {
            Bytes keepalive;
            if (EncryptKeepalive(current->keys.dataC2S, current->keys.prefixC2S, keepalive, maximumPayload_.load(std::memory_order_relaxed)) && Send(reservation_, serverIp_, current->port, keepalive)) {
#ifdef __ANDROID__
                if (const auto now = BootMillis(); now && current->sendActivity)
                    current->sendActivity->lastKeepalive.store(now, std::memory_order_relaxed);
#endif
                MarkActivity();
            } else {
                keepaliveDeadline = NowMillis() + 1000;
            }
        }
        if (NowMillis() >= healthDeadline) {
            const auto outgoing = sent_.load(std::memory_order_relaxed);
            if (outgoing > healthSent) {
                Message response;
                if (Control(*current, Operation::Status, {}, Operation::Ready, response) && response.body.size() == 16) {
                    const auto accepted = Get64(response.body.data());
                    const auto generation = Get64(response.body.data() + 8) & GenerationMask;
                    if (healthObservedAt && generation == healthGeneration && accepted == healthAccepted && outgoing > healthSent && NowMillis() - healthObservedAt >= 30000) {
                        MIGA_TRACE("health: accepted stalled=%llu generation=%llu outgoing=%llu", static_cast<unsigned long long>(accepted), static_cast<unsigned long long>(generation), static_cast<unsigned long long>(outgoing));
                        RequestResume();
                    }
                    healthObservedAt = NowMillis();
                    healthAccepted = accepted;
                    healthGeneration = generation;
                    healthSent = outgoing;
                } else if (!stopping_.load()) {
                    MIGA_TRACE("health: status failed");
                    RequestResume();
                }
            }
            healthDeadline = NowMillis() + 90000 + Uniform(60001);
        }
        if (resumeRequested_.exchange(false)) {
            recover(*current);
            if (pending_) continue;
        }
        std::unique_lock lock(mutex_);
        wake_.wait_for(lock, std::chrono::milliseconds(250), [this] { return stopping_.load() || resumeRequested_.load() || !addresses_.empty() || diagnostic_; });
    }
    if (auto current = pending_ ? std::shared_ptr<const SessionSnapshot>(pending_) : Snapshot())
        CloseSession(*current);
}
}
