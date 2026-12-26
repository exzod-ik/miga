#pragma once

#include "NetworkRuntime.h"
#include "DiagnosticSession.h"
#include "ProtocolProfiles.h"
#include "ProtocolV2Packets.h"
#include "runtime/DirectIp.h"
#include "runtime/FlowTable.h"
#include "runtime/DnsClassifier.h"
#include "runtime/SyntheticDnsResolver.h"
#include "runtime/RuntimeMailbox.h"
#include "WinDivertPacketIo.h"
#ifdef MIGA_WINPKFILTER
#include "WinpkFilter.h"
#endif
#include "TunnelDatagram.h"
#include "RouteQueue.h"
#include "WindowsProcessIdentity.h"
#include "Ipv4Batch.h"
#include "runtime/WindowsSnapshot.h"
#include <future>
#include <thread>
#include <string_view>

using namespace miga::runtime;

struct NetworkRuntime::Impl {
    static constexpr size_t MaximumConsecutiveBatchErrors = 32;
    struct DriverApi {
        decltype(&WinDivertRecvEx) receive = &WinDivertRecvEx;
        decltype(&GetOverlappedResult) result = &GetOverlappedResult;
        decltype(&CancelIoEx) cancel = &CancelIoEx;
        decltype(&WinDivertOpen) open = &WinDivertOpen;
        decltype(&WinDivertClose) close = &WinDivertClose;
        decltype(&WinDivertShutdown) shutdown = &WinDivertShutdown;
    } api, socketApi;
    struct Receive {
        std::vector<uint8_t> data = std::vector<uint8_t>(256 * 1024);
        std::array<WINDIVERT_ADDRESS, 64> addresses{};
        OVERLAPPED operation{};
        UINT length = 0, addressLength = 0;
        bool pending = false, ready = false;
        Clock::time_point observed{};
        HANDLE handle = INVALID_HANDLE_VALUE;
        DriverApi* api = nullptr;
        Receive();
        ~Receive();
    };
    struct Waiting {
        std::deque<Packet> packets;
        uint64_t request = 0;
        size_t candidate = 0, synCount = 0;
        bool outstanding = false;
        bool historyChecked = false;
        uint64_t readyGeneration = 0;
        bool readyQueued = false;
        bool retryQueued = false;
    };
    using ReloadResult = std::optional<std::string>;
    using ReloadCompletion = std::shared_ptr<std::promise<ReloadResult>>;
    struct ReloadInput {
        std::vector<ServerConfig> servers;
        uint16_t mss;
        int level;
        std::string fullProfileId;
        bool resolverEnabled;
        uint32_t reservedThrough;
        std::string revision;
        std::shared_ptr<const Configuration> previous;
    };
    void ReadReload(const std::string& path, const ReloadCompletion& completion);
    void PrepareReload(const ReloadInput& input, const ReloadCompletion& completion);
    struct Prepared {
        std::shared_ptr<Configuration> config;
        std::unordered_map<size_t, TunnelRouteCache::Route> routes;
        ReloadCompletion completion;
        std::string revision;
    };
    DiagnosticSession diagnostics;
    ProtocolProfiles profiles;
    struct SessionWaiting { Packet packet; FlowRoute route; bool dirty; };
    std::deque<SessionWaiting> sessionWaiting;
    size_t sessionWaitingBytes = 0;
    Buffer decodedPayload, outerReassembled;
    miga::v2::Ipv4Reassembler reassembler, innerReassembler;
    Buffer innerReassembled;
    void DrainSessions();
    ConfigManager* initial;
    Logger* logger;
    std::atomic<bool> running{false};
    HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE network = INVALID_HANDLE_VALUE, socket = INVALID_HANDLE_VALUE;
    HANDLE retiringNetwork = INVALID_HANDLE_VALUE;
    INT16 networkPriority = 0;
    std::string networkFilter;
    std::thread networkThread, socketThread, classifierThread, windowsThread, maintenanceThread;
    const std::function<bool()> measureDelay = [this] {return logger->isEnabled(LOGGER_LEVEL_WARNING);};
    Mailbox<std::function<void()>, 2048> networkCommands{measureDelay};
    Mailbox<std::function<void()>, 1024> classifierCommands{measureDelay};
    Mailbox<std::function<void()>, 128> windowsCommands{measureDelay}, socketCommands{measureDelay};
    SocketDirectory directory;
    FlowTable flows{directory};
    ProcessIdentityCache processes;
    PacketBufferPool buffers;
    struct PacketDelays {
        uint64_t samples = 0, over50 = 0, maxMicros = 0;
        uint64_t waited = 0, waitedOver100 = 0, waitedMaxMicros = 0;
        PacketStages knownPeak, waitedPeak;
        void Record(std::span<const AsyncTunnelSender::Timing> packets, Clock::time_point submitted);
    } outboundDelay, inboundDelay;
    AsyncTunnelSender reinject, tunnel;
#ifdef MIGA_WINPKFILTER
    WinpkFilter filter{[this] {
        const auto current = windowsRoutes.Revision();
        return current == bindingsRevision.load() ? current : UINT64_MAX;
    }};
    std::mutex bindingsMutex;
    std::atomic<uint64_t> bindingsRevision{0};
    CaptureState startupFailure = CaptureState::Healthy;
    PacketOutput packetOutput = [this](const IpBatch& batch, AsyncTunnelSender::Completion completion) {
        if (batch.path && bindingsRevision.load() != windowsRoutes.Revision()) {
            if (completion) completion(false);
            Drop("winpkfilter_route_changed");
            return false;
        }
        const bool ok = filter.Submit(batch, std::move(completion));
        if (!ok) Drop("winpkfilter_submit_failed");
        return ok;
    };
#else
    PacketOutput packetOutput = [this](const IpBatch& batch, AsyncTunnelSender::Completion completion) {
        return SubmitWinDivert(network, batch.path ? tunnel : reinject, batch, std::move(completion));
    };
#endif
    TunnelDatagram datagram;
    TunnelRouteCache windowsRoutes;
    std::atomic<std::shared_ptr<const Configuration>> published;
    std::mutex publicationMutex;
    std::shared_ptr<Configuration> config;
    std::optional<Prepared> prepared;
    std::optional<std::vector<ServerConfig>> restartRules;
    uint16_t restartMss = 1400;
    std::string restartFullRoutingProfileId;
    bool restartDnsResolverEnabled = false;
    using PreparingSessions = std::unordered_multimap<uint32_t, std::weak_ptr<ClientSession>>;
    std::atomic<std::shared_ptr<const PreparingSessions>> preparingSessions;
    std::atomic<uint64_t> bootstrapDnsTuple{0};
    std::mutex bootstrapDnsMutex;
    int restartLogLevel = LOGGER_LEVEL_WARNING;
    DnsClassifier dns;
    SyntheticDnsResolver syntheticDns;
    DirectIp directIp;
    std::unordered_map<size_t, TunnelRouteCache::Route> routes, routeCache;
    std::unordered_map<FlowKey, Waiting, FlowKeyHash> waiting;
    std::unordered_multimap<uint32_t, FlowKey> waitingPorts;
    DeadlineIndex<FlowKey, FlowKeyHash> waitingDeadlines;
    size_t pendingPackets = 0, pendingBytes = 0;
    RouteQueue routeWaiting;
    std::deque<FlowKey> readyWaiting;
    std::deque<FlowKey> classificationRetries;
    std::atomic<bool> routeRefreshPending{false};
    uint64_t nextRequest = 0, nextConfiguration = 0;
    size_t nextServer = 0;
    uint16_t packetId = 0;
    bool winsock = false;
    DWORD ownPid = GetCurrentProcessId();
    std::atomic<uint64_t> captured{0}, sentTunnel{0}, deferred{0}, dropped{0};
    struct DropSample {uint64_t count = 0; std::chrono::system_clock::time_point first;};
    std::unordered_map<std::string, DropSample> dropSamples;
    uint64_t dnsObservationsLost = 0;
    Clock::time_point lastSummary = Clock::now();
    Impl(ConfigManager* source, Logger* output);
    ~Impl();

    void Error(const char* event, DWORD code);
    void ReceiveError(const char* event);
    static std::string Ip(uint32_t ip);
    static std::string Describe(const SocketTuple& tuple);
    static std::string Describe(const PacketView& packet, const PacketContext& address);
    void Halt();
    void SeedSockets();
    void ConfigureProbes();
    void Drop(const char* reason, const char* detail = nullptr);
    static uint64_t BootstrapDnsKey(const SocketTuple& tuple);
    static std::optional<uint32_t> BootstrapHosts(std::string_view contents, std::string_view name);
    std::vector<uint32_t> ResolveBootstrapIpv4(std::string_view name);
    std::vector<uint32_t> ControlEntryAddresses(std::string_view host, const std::string& profile);
    std::shared_ptr<Configuration> Prepare(const std::vector<ServerConfig>& servers, uint16_t mss, int level,
        const std::string& fullRoutingProfileId, bool dnsResolverEnabled, uint32_t dnsResolverReservedThrough,
        const std::shared_ptr<const Configuration>& previous, std::unordered_map<size_t, TunnelRouteCache::Route>& ready);
    Clock::time_point nextDnsCheck{};
    DWORD DnsWait();
    void DnsUnavailable(const std::shared_ptr<const Configuration>& current, size_t server,
        std::optional<uint16_t> id = {}, const SocketTuple* tuple = nullptr);
    void DnsSendFailed(const SocketTuple& tuple, size_t server, uint16_t id);
    void Worker(auto& mailbox, DWORD (Impl::*nextWait)() = nullptr) {
        HANDLE events[]{stop, mailbox.Event()};
        while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
            std::function<void()> action;
            size_t budget = 32;
            while (budget-- && mailbox.Pop(action)) {
                try { action(); } catch (...) { Error("runtime_task_failed", ERROR_NOT_ENOUGH_MEMORY); }
                action = {};
                if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT) return;
            }
            DWORD timeout = INFINITE;
            if (nextWait) {
                try { timeout = (this->*nextWait)(); }
                catch (...) { Error("runtime_task_failed", ERROR_NOT_ENOUGH_MEMORY); timeout = 100; }
            }
            WaitForMultipleObjects(2, events, FALSE, timeout);
        }
    }
    void RefreshRoutes();
    void ApplyRoutes(const Configuration& current, std::unordered_map<size_t, TunnelRouteCache::Route> updates);
    void QueueRouteRefresh();
    void Maintenance();
    void Summary();
    void SocketLoop();
    void RetryPort(uint32_t port);
    void Request(const FlowKey& key, size_t failedServer = 0);
    void RemoveWaiting(const FlowKey& key);
    Packet Take(Waiting& group);
    void Classified(const FlowKey& key, const RouteDecision& decision, bool dnsQuery,
        std::vector<DnsClassifier::Output> output, const std::string& processName,
        Clock::time_point started = {}, Clock::time_point finished = {});
    void ScheduleReady(const FlowKey& key, Waiting& group);
    void DrainReady();
    void Defer(const uint8_t* bytes, size_t size, const PacketContext& address, const PacketView& view,
        AsyncTunnelSender::Timing timing);
    void ExpireWaiting();
    void ResumeRoutes();
    void Send(const Packet& packet, const FlowRoute& route, bool dirty, bool resumed = false);
    void Transmit(uint8_t* work, const PacketView& view, const PacketContext& address, const FlowRoute& route,
        bool dirty, const Server& server, const TunnelRouteCache::Route& ready, AsyncTunnelSender::Timing timing);
    void SendCaptured(uint8_t* bytes, const PacketView& view, const PacketContext& address, const FlowRoute& route,
        AsyncTunnelSender::Timing timing);
    void Inbound(uint8_t* bytes, size_t size, PacketContext address, PacketView view, Clock::time_point capturedAt);
    void PacketReceived(uint8_t* bytes, size_t size, PacketContext address, Clock::time_point capturedAt = Clock::now());
    void Outbound(uint8_t* bytes, PacketContext address, const PacketView& view, bool allowSyntheticDns,
        Clock::time_point capturedAt, bool waitedForRoute = false, bool historyChecked = false);
    void SyntheticResponse(uint8_t* bytes, const PacketContext& address, const PacketView& view,
        size_t server, Clock::time_point capturedAt);
    void RetrySynthetic(uint32_t ip, size_t failedServer = 0);
    bool SyntheticAddress(uint32_t ip) const {
        return SyntheticDnsResolver::Contains(*config, ip);
    }
    bool Issue(Receive& receive);
    bool SwitchNetworkFilter(const Configuration& next);
    bool FinishRetiredReceive(const Receive& receive, DWORD error);
    void ApplyPrepared();
    void PublishConfiguration(std::shared_ptr<const Configuration> next);
    std::shared_ptr<Transport> FindAdminTransport(const std::string& profile) const;
    bool MatchesOnlinePortsTarget(const std::string& profile, const std::string& credential, const std::string& host) const;
    std::string RequestProfileAdmin(const std::string& profile, const OperationId& operation,
                                    const Buffer& command, const Fingerprint* fingerprint = nullptr,
                                    const OperationId* initiator = nullptr);
    void NetworkLoop();
    bool Start();
    void Stop();
    bool Reload(const std::string& path, std::string* revision = nullptr);
};
