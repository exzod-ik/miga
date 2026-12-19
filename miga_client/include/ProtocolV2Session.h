#pragma once
#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>
using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
constexpr int SOCKET_ERROR = -1;
#endif
#include "../../Shared/ProtocolV2.h"
#include <future>
#include <functional>
#include <atomic>
#include <memory>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace miga::v2 {
#ifdef _WIN32
enum class LoginConfirmation { None, Challenge, LegacyUtc, Blocked };
#endif
struct AndroidSendActivity {
    explicit AndroidSendActivity(int64_t connected) : connected(connected) {}
    bool Stale(int64_t now) const;
    const int64_t connected;
    std::atomic<int64_t> lastData{0};
    std::atomic<int64_t> lastKeepalive{0};
};
struct SessionAdminExchange;
enum class SessionAdminDelivery : uint8_t { NotSent = 1, Sent, Reply };
struct SessionSnapshot {
    Id session{};
    SessionKeys keys{};
    uint16_t port = 0;
    uint64_t generation = 0;
    bool dataProbeSupported = false;
    bool ipv6Supported = false;
    uint64_t wireGeneration = 0;
    std::shared_ptr<SessionAdminExchange> admin;
    ControlVersion version = ControlVersion::V20;
    bool upgraded = false;
#ifdef __ANDROID__
    std::shared_ptr<AndroidSendActivity> sendActivity;
#endif
    std::unordered_map<uint32_t, uint32_t> addresses;
};
struct Refusal {
    bool present = false;
    BusyReason reason = BusyReason::ServerLimit;
    uint32_t retryAfterMs = 0;
    uint32_t nextRetryMs = 0;
    int64_t observedAtMs = 0;
};
class ProtocolV2Session {
    friend struct ProtocolV2SessionTestAccess;
public:
    enum class LoginMode { Challenge, LegacyUtc };
    ProtocolV2Session(Invitation invitation, uint32_t networkServerIp, SOCKET reservation,
                      LoginMode loginMode = LoginMode::Challenge,
                      bool mobilePath = false, int warmupCount = 0,
                      int warmupSize = 1000, int warmupFill = 0,
                      int warmupPause = 150, int warmupContent = 0);
    ~ProtocolV2Session();
    void LimitToV20() {
        loginMode_.store(LoginMode::LegacyUtc);
        limitToV20_ = true;
    }
    void SetTransportOffer(uint16_t revision, std::function<void(uint32_t)> activate) {
        nextTransport_ = revision;
        activateTransport_ = std::move(activate);
    }
    bool Start(uint32_t localAddress, SOCKET control = INVALID_SOCKET);
    void Stop();
    std::shared_ptr<const SessionSnapshot> Snapshot() const;
    std::string Status() const;
    bool HasNegotiatedUpgrade() const { return protocolUpgraded_.load(); }
    Refusal LastRefusal() const;
    bool MatchesAdminIdentity(const Key& fingerprint, const Id& initiator) const;
    bool HasReadySessionAdmin(const SessionSnapshot& snapshot) const;
    bool MayTryLegacy() const;
    bool RequestAddress(uint32_t localAddress);
    Bytes OpenDiagnostics();
    std::string RequestSessionAdmin(const Id& operation, const Bytes& payload, size_t pathLimit = MaxAdminDatagram,
                                    const std::function<bool()>& canSend = {}, SessionAdminDelivery* delivery = nullptr);
    void DisableSessionAdmin();
    bool ReceiveSessionAdmin(const SessionSnapshot& state, const Bytes& plaintext);
    void MarkActivity();
#ifdef __ANDROID__
    bool AndroidSendStale(const SessionSnapshot& session) const;
    void MarkAndroidDataSent(uint16_t port);
#endif
    void RequestResume();
    bool RebindSockets(SOCKET reservation, SOCKET control, bool mobilePath = false,
                       int warmupCount = 0, int warmupSize = 1000, int warmupFill = 0,
                       int warmupPause = 150, int warmupContent = 0);
#ifdef _WIN32
    using LoginConfirmation = miga::v2::LoginConfirmation;
    using RememberLogin = std::function<bool(LoginConfirmation)>;
    void ConfigureLoginConfirmation(LoginConfirmation confirmation, RememberLogin remember);
    std::string CompatibilityAction() const;
    bool RequestCompatibility();
#endif
    void SetMaximumPayload(size_t payload);
    void SetControlPortRange(uint16_t first, uint16_t last);
    bool IsControlTuple(uint32_t remoteIp, uint16_t remotePort, uint16_t localPort, bool outbound = false) const;
private:
    using Clock = std::chrono::steady_clock;
    enum class PathStage { None, Bootstrap, Hello, Bind, MobileBind, Resume };
    void Publish(std::shared_ptr<const SessionSnapshot> state);
    void ConfigureReady(SessionSnapshot& pending, const Message& response);
    bool limitToV20_ = false;
    uint16_t nextTransport_ = 0;
    bool privateLoginConfirmed_ = false;
    bool transferred_ = false;
    std::function<void(uint32_t)> activateTransport_;
    void Run(uint32_t localAddress);
    bool Connect(uint32_t localAddress);
    bool Activate(const OpenReply& reply, const Key& hash, Clock::time_point deadline, ControlVersion version, uint16_t readyPort = 0, bool ipv6 = false);
    enum class ExchangeResult { Unavailable, Rejected, Received };
    ExchangeResult Exchange(const Bytes& packet, uint16_t port, const Message& request, Operation expected, const SessionSnapshot* session, Message& response, Clock::time_point deadline, uint16_t sourcePort = 0, PathStage stage = PathStage::None, const Bytes* helloFingerprint = nullptr);
    bool Control(const SessionSnapshot& session, Operation operation, const Bytes& body, Operation expected, Message& response, uint16_t port = 0, Clock::time_point deadline = (Clock::time_point::max)(), uint16_t sourcePort = 0, PathStage stage = PathStage::None);
#ifdef __ANDROID__
    bool PrepareMobilePath(SOCKET socket, uint16_t destination, uint64_t epoch,
                           Clock::time_point deadline, PathStage stage, const Bytes& packet);
#endif
    enum class ReceiveResult { Timeout, Rejected, Received };
    ReceiveResult Receive(Message& message, const Message& request, const SessionSnapshot* session,
                          Clock::time_point until, uint16_t sourcePort, bool preciseWait);
    int ReceiveDatagram(uint8_t* buffer, size_t capacity, uint16_t& port, Clock::time_point until, bool preciseWait = false);
    void RecordRefusal(const Busy& busy);
    void ClearRefusal();
    bool Resume(const SessionSnapshot& session);
    void CloseSession(const SessionSnapshot& session);
    enum class BootstrapResult { Ready, Unavailable, Rejected };
    BootstrapResult Bootstrap(Bytes& challenge, Id& request, uint16_t& port, Clock::time_point deadline);
    BootstrapResult BootstrapAt(const Id& id, Bytes& challenge, uint16_t port, Clock::time_point deadline, bool service = false);
    uint16_t DailyEntryPort(Clock::time_point deadline);
    uint64_t ScheduleSeconds() const;
    void UpdatePorts();
    uint64_t scheduleBase_ = 0;
    Clock::time_point scheduleReceived_{};

#ifdef _WIN32
    static int64_t SuspendedMillis();
    int64_t (*suspendedMillis_)() = SuspendedMillis;
#endif
    enum class State { Connecting, Busy, Unavailable, Ready, Recovering };
    std::atomic<State> state_{State::Connecting};
    Invitation invitation_;
    std::atomic<uint32_t> controlPortRange_;
    std::pair<uint16_t, uint16_t> ControlPorts() const;
    std::atomic<LoginMode> loginMode_;
    bool upgradingProtocol_ = false;
    std::atomic<bool> protocolUpgraded_{false};
    enum class BootstrapAvailability { Unchecked, Unavailable, VersionedReply };
    std::atomic<BootstrapAvailability> bootstrapAvailability_{BootstrapAvailability::Unchecked};
#ifdef _WIN32
    bool ConfirmLogin();
    void ApplyCompatibilityRequest();
    void CompleteFailedCompatibilityAttempt();
    std::atomic<LoginConfirmation> loginConfirmation_{LoginConfirmation::None};
    RememberLogin rememberLogin_;
    std::mutex loginPolicyMutex_;
    std::atomic<bool> compatibilityRequest_{false};
    bool oneTimeLegacy_ = false;
#endif
    Key envelope_{};
    Key hash_{};
    Key pendingHash_{};
    std::shared_ptr<SessionSnapshot> pending_;
    Clock::time_point pendingUntil_{};
    uint16_t pendingReadyPort_ = 0;
    uint64_t boundAccepted_ = 0, boundGeneration_ = 0;
    Id boundSession_{};
    int64_t boundObservedAt_ = 0;
    uint32_t serverIp_;
    std::atomic<SOCKET> reservation_;
    std::atomic<SOCKET> control_{INVALID_SOCKET};
    std::vector<SOCKET> retired_;
    std::atomic<uint16_t> controlLocal_{0}, dataLocal_{0};
    std::atomic<uint16_t> dailyPrevious_{0}, dailyCurrent_{0}, dailyNext_{0}, pendingPort_{0};
    std::atomic<uint16_t> entryPort_{0};
    std::atomic<bool> readingTime_{false};
    std::atomic<bool> stopping_{false}, binding_{false}, resumeRequested_{false};
    std::atomic<uint64_t> socketEpoch_{0};
#ifdef __ANDROID__
    std::atomic<bool> mobilePath_{false};
    std::atomic<int> warmupCount_{0};
    std::atomic<int> warmupSize_{1000};
    std::atomic<int> warmupFill_{0};
    std::atomic<int> warmupPause_{150};
    std::atomic<int> warmupContent_{0};
    uint64_t warmedEpoch_ = 0;
#endif
#if defined(__ANDROID__) || defined(_WIN32)
    std::unordered_set<uint32_t> warmedPaths_;
#endif
    std::atomic<int64_t> lastActivity_{0};
    std::atomic<uint64_t> sent_{0};
    std::atomic<uint16_t> refusalReason_{0};
    std::atomic<uint32_t> refusalRetryMs_{0};
    std::atomic<uint32_t> refusalNextRetryMs_{0};
    std::atomic<int64_t> refusalObservedAt_{0};
    std::atomic<int64_t> busyUntil_{0};
    std::atomic<uint32_t> busyStreak_{0};
    std::atomic<size_t> maximumPayload_{65507};
    std::atomic<bool> sessionAdminEnabled_{true};
#if defined(__cpp_lib_atomic_shared_ptr)
    std::atomic<std::shared_ptr<const SessionSnapshot>> snapshot_;
#else
    std::shared_ptr<const SessionSnapshot> snapshot_;
#endif
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable wake_;
    std::deque<uint32_t> addresses_;
    std::shared_ptr<std::promise<Bytes>> diagnostic_;
    uint64_t counter_ = 0, generation_ = 0;
    ReplayWindow receiveWindow_;
};
}
