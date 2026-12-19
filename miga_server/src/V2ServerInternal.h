#pragma once

#include "V2Server.h"
#include "TunDevice.h"
#include "V2DataRecords.h"
#include "ClientStore.h"
#include "ControlPortSignature.h"
#include "DiagnosticControl.h"
#include "InterfaceIpCache.h"
#include "Logger.h"
#include "ProtocolV2.h"
#include "ProtocolV3.h"
#include "TcpHandover.h"
#include <tuple>
#include "ProtocolV2Packets.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <cstdlib>
#include <deque>
#include <string_view>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <limits>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <map>
#include <mutex>
#include <net/if.h>
#include <netdb.h>
#include <nlohmann/json.hpp>
#include <poll.h>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <sodium.h>
#include <sstream>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timex.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace miga::v2
{
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
namespace server_detail
{
using ControlRange = std::array<uint16_t, 2>;
inline constexpr size_t ControlChangeHistory = 32;
inline constexpr auto ControlChangeLifetime = std::chrono::seconds(30);
inline constexpr uint8_t ControlEntryHello = 2, ControlEntryReady = 3;
inline constexpr uint8_t ControlEntryCheck = 4, ControlEntryPath = 5, ControlEntryAck = 6;
inline constexpr int ClientPageSize = 64;
inline constexpr size_t SessionAdminQueueLimit = 64;
inline constexpr size_t SessionAdminCacheLimit = 512;
inline constexpr auto SessionAdminRetention = std::chrono::minutes(2);
inline constexpr auto ServerVersion =
#include "../ServerVersion.inc"
    ;

inline constexpr size_t AdminResponseLimit = 128 * 1024;
inline constexpr int64_t ServicePeriodSeconds = 86400;
inline constexpr uint32_t BusyRetryHintMs = 5000;
inline constexpr size_t ProbeMinSize = 384, ProbeMaxSize = 768;
inline constexpr size_t ProbeTagSize = crypto_auth_hmacsha256_BYTES;

std::string AdminOperationKey(const Id &id);
bool ReadAdminId(const std::string &value, Id &id);
bool ValidUnsigned(const Json &value, uint64_t maximum);
bool ReadEncodedId(const std::string &value, Id &id);
bool IncludesPort(const ControlRange &range, uint16_t port);
bool SaveControlState(const std::string &path, const Json &value);
int64_t BootSeconds();
std::string TextIp(uint32_t host);
int Command(std::vector<std::string> arguments, std::string *output, int input = -1);
bool RunCommand(const std::vector<std::string> &arguments);
bool Capture(const std::vector<std::string> &arguments, std::string &output);
bool RemoveHooks(const std::string &table, const std::string &parent, const std::string &target, const std::string &tool = "iptables");
bool RemovePortRule(uint16_t port, const std::string &target);
bool SecureDirectory(const std::string &path);
int LockStateDirectory(const std::string &directory, int operation);
bool AdminEndpointInUse(const std::string &directory, const std::string &socketPath);
bool SecureRead(const std::string &path, Bytes &bytes, size_t expected);
bool LoadIdentity(const std::string &directory, Key &privateKey, Key &publicKey, Key &shared);
bool SamePeer(const sockaddr_in &a, const sockaddr_in &b);
int BindPort(uint16_t port, int receiveBytes = 256 * 1024, uint32_t address = INADDR_ANY);
size_t AdminRouteDatagramLimit(int data, uint16_t localPort, const sockaddr_in &peer);
Key ProbeTag(const Key &key, uint8_t direction, const uint8_t *data, size_t size, const Key *requestTag = nullptr);
bool Send(int descriptor, const sockaddr_in &peer, const Bytes &bytes);
}
using namespace server_detail;

struct Bucket
{
    double tokens = 0;
    Clock::time_point updated{};
    bool Take(double rate, double capacity, Clock::time_point now)
    {
        if (updated == Clock::time_point{})
            tokens = capacity;
        else
            tokens = std::min(capacity, tokens + std::chrono::duration<double>(now - updated).count() * rate);
        updated = now;
        if (tokens < 1)
            return false;
        tokens -= 1;
        return true;
    }
};

class V2Server::Impl
{
  public:
    struct Channel3
    {
        v3::Keys keys;
        v3::Path path;
        v3::ReplayWindow replay;
        TcpHandover tcp;
        std::atomic<uint32_t> output{0};
        std::atomic<int64_t> until{0};
        uint16_t capabilities = 0;
        Id token{}, receipt{};
        bool prepared = false, probed = false;
        Bytes hello, helloReply, binding, preparedReply, probe, probeReply, commit, committed;
    };
    struct Socket
    {
        std::unique_ptr<Channel3> channel3;
        int fd = -1;
        uint16_t port = 0;
        uint32_t diagnosticIdentity = 0;
        Key challenge{};
        SessionKeys keys{};
        ReplayWindow replay, adminReplay;
        uint64_t outputCounter = 0, adminOutputCounter = 0;
        Id adminSession{};
        uint64_t adminGeneration = 0;
        Bucket adminRate;
        Clock::time_point created = Clock::now();
        sockaddr_in peer{};
        bool bound = false;
        std::atomic<int64_t> received{0};
        std::atomic<uint64_t> accepted{0};
        std::atomic<bool> enabled{false};
        std::atomic<uint32_t> inFlight{0};
        ~Socket()
        {
            if (fd >= 0)
                close(fd);
        }
    };
    struct Session
    {
        Id id{}, client{};
        bool transport3 = false, countedLegacy = false;
        std::optional<Id> recovery3;
        Clock::time_point recoveryUntil3{};
        ControlVersion version = ControlVersion::V20;
        Key handshake{};
        std::shared_ptr<Socket> active, pending;
        std::map<uint32_t, uint32_t> addresses;
        Clock::time_point activity = Clock::now();
        struct Cached
        {
            Bytes input, output;
            sockaddr_in peer{};
            Clock::time_point until{};
        };
        std::map<Id, Cached> replies;
        sockaddr_in controlPeer{};
        int controlFd = -1;
        uint16_t bindReplyPort = 0;
        uint64_t generation = 0;
        uint32_t diagnosticIdentity = 0;
    };
    struct Quarantine
    {
        std::shared_ptr<Socket> socket;
        Clock::time_point until;
        bool dropped = false;
        Clock::time_point retryAt{};
    };
    struct AddressQuarantine
    {
        uint32_t address;
        Clock::time_point until;
        bool cleaned;
        Clock::time_point retryAt{};
    };
    struct FirstReply
    {
        Bytes fingerprint, response;
        sockaddr_in peer{};
        Clock::time_point until;
        uint16_t bootstrapPort;
        uint16_t busyReason = 0;
    };
    Json settings;
    ClientStore store;
    Key privateKey{}, publicKey{}, shared{}, envelope{}, schedule{};
    uint16_t portStart = 10000, portEnd = 15000;
    uint64_t controlRevision = 0;
    uint32_t maxSessions = 64, subnet = 0;
    uint32_t listenAddress = INADDR_ANY;
    bool snatToHost = false;
    int (*bindSessionPort)(uint16_t, int, uint32_t) = BindPort;
    std::string directory, host, interface, cidr, adminPath;
    server::TunDevice tun;
    int admin = -1, stateLock = -1;
    bool adminBound = false;
    struct LocalAdminRequest
    {
        Clock::time_point deadline;
        uid_t uid;
    };
    std::map<int, LocalAdminRequest> adminPending;
    struct RemoteAdminRequest
    {
        std::shared_ptr<Socket> socket;
        AdminRecord record;
        Clock::time_point received;
    };
    struct RemoteAdminResult
    {
        Json command, result;
        Clock::time_point until;
        Id probe;
        size_t maximumPayload;
    };
    std::mutex adminQueueMutex;
    std::deque<RemoteAdminRequest> adminQueue;
    std::map<std::pair<std::optional<Id>, Id>, RemoteAdminResult> adminResults;
    std::unique_ptr<ClientStore> adminStore;
    std::mutex adminWorkMutex;
    std::condition_variable adminWorkReady;
    std::deque<std::function<void()>> adminWork;
    std::function<void()> controlWork;
    std::thread adminWorker;
    int adminWake = -1;
    std::atomic<bool> adminStopping{false};
    std::atomic<bool> adminStopped{false};
    std::future<bool> timeSync;
    std::string timeSyncResult = "idle";
    std::atomic<bool> dnsReconcilePending{false};
    Clock::time_point nextDnsReconcile{};
    std::map<int, uint32_t> controlDropCounters;
    uint64_t controlDrops = 0, controlReceiveErrors = 0;
    uint64_t controlReadyDelayMs = 0;
    uint64_t maintenanceDurationMs = 0;
    DiagnosticControl diagnostics;
    uint16_t diagnosticFirewallPort = 0;
    InterfaceIpCache interfaceIp;
    struct Endpoint3
    {
        uint32_t ip;
        uint16_t port, listener;
        bool operator==(const Endpoint3 &other) const
        {
            return ip == other.ip && port == other.port && listener == other.listener;
        }
        bool operator<(const Endpoint3 &other) const
        {
            return std::tie(ip, port, listener) < std::tie(other.ip, other.port, other.listener);
        }
    };
    struct Allocation3
    {
        Id client{};
        std::string username;
        v3::Path path;
        v3::Address peer;
        uint16_t relay = 0;
        Clock::time_point reservedUntil{}, expires{}, boundUntil{};
        bool active = false, recovering = false;
        Clock::time_point Deadline() const { return active ? expires : std::min(reservedUntil, expires); }
    };
    using Transaction3 = std::pair<Endpoint3, v3::Transaction>;
    struct Cached3
    {
        Bytes input, output;
        Key context{};
        bool requiresAllocation = false;
    };
    bool enable3 = false;
    Key boot3{};
    Clock::time_point started3 = Clock::now();
    std::string realm3;
    struct EndpointHash
    {
        size_t operator()(const Endpoint3 &key) const noexcept
        {
            uint64_t value = (uint64_t(key.ip) << 32) | (uint64_t(key.port) << 16) | key.listener;
            value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
            return value ^ (value >> 27);
        }
    };
    std::unordered_map<Endpoint3, Allocation3, EndpointHash> allocations3;
    std::set<std::pair<Clock::time_point, Id>> recoveryExpiry3;
    Bytes incoming3;
    size_t occupiedSlots = 0;
    std::map<Id, size_t> slotsByClient;
    bool pendingChanged = true;

    void AddSlot(const Id &id)
    {
        ++slotsByClient[id];
        ++occupiedSlots;
    }
    void ReleaseSlot(const Id &id)
    {
        const auto it = slotsByClient.find(id);
        if (it == slotsByClient.end()) throw std::logic_error("missing_session_slot");
        if (!--it->second) slotsByClient.erase(it);
        --occupiedSlots;
    }
    void RegisterLegacy(std::unique_ptr<Session> session)
    {
        auto [entry, inserted] = sessions.try_emplace(session->id, std::move(session));
        if (!inserted) throw std::logic_error("duplicate_session");
        AddSlot(entry->second->client);
        entry->second->countedLegacy = true;
        pendingChanged = true;
    }
    std::set<uint16_t> relays3;
    std::map<Transaction3, Cached3> replies3;
    std::multimap<Clock::time_point, Transaction3> replyExpiry3;
    std::set<std::pair<Clock::time_point, Endpoint3>> expiry3;
    Bucket challenges3;
    bool ChannelInput3(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size, Clock::time_point readAt = Clock::now());
    bool Hello3(Allocation3 &slot, int fd, const sockaddr_in &peer, const Bytes &input);
    void Control3(const Endpoint3 &ep, Allocation3 &slot, Session &session, const std::shared_ptr<Socket> &socket,
                  const Bytes &input, const Bytes &plain);
    bool Seal3(Socket &socket, const uint8_t *data, size_t size, Bytes &wire);
    bool Output3(Socket &socket, const uint8_t *data, size_t size, Bytes &wire);
    void FromClient3(Socket &socket, Bytes &plain, Clock::time_point readAt = Clock::now());
    bool Resume3(Allocation3 &slot, Session &session, int fd, const sockaddr_in &peer, const Bytes &input);
    void Erase3(const Endpoint3 &endpoint);
    void ForgetCandidate3(Session &session);
    void Disconnect3(const Id &session);
    void Sync3(Allocation3 &slot);
    void Activate3(const Endpoint3 &ep, Allocation3 &slot, Session &session);
    void Start3();
    bool Daily3(uint16_t port, uint64_t day) const;
    bool InUse3(uint16_t port) const;
    void Remove3(const Endpoint3 &endpoint);
    void Revoke3(const Id &client);
    void Expire3(Clock::time_point now);
    bool Full(const ClientRecord &client, BusyReason &reason) const;
    Bytes Admit3(const Endpoint3 &endpoint, const Bytes &wire, Clock::time_point now, uint64_t day);
    bool Dispatch3(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size, Clock::time_point readAt = Clock::now());
    std::map<uint16_t, int> controls;
    std::set<uint16_t> ordinaryControls;
    std::set<ControlRange> controlFirewallRanges;
    struct ControlChange
    {
        struct PortProof
        {
            Key request{}, responseTag{};
            sockaddr_in peer{};
            Bytes response;
            bool acknowledged = false;
        };
        ControlRange range;
        Clock::time_point expires;
        Id ticket{};
        Key key{};
        Key hello{}, ready{};
        sockaddr_in peer{};
        Bytes response;
        std::weak_ptr<Socket> socket;
        std::map<uint16_t, PortProof> proofs;
        int updateLock = -1;
        bool acknowledged = false;
        Json EntryTicket() const
        {
            auto ports = Json::array();
            for (const auto &proof : proofs)
                ports.push_back(proof.first);
            return Json{{"bootstrap_port", range[0]}, {"scheduled_ports", std::move(ports)},
                        {"id", Base64(ticket.data(), ticket.size())}, {"key", Base64(key.data(), key.size())}};
        }
        ~ControlChange()
        {
            sodium_memzero(key.data(), key.size());
            if (updateLock >= 0)
                close(updateLock);
        }
    };
    struct ControlPortPlan
    {
        std::unique_ptr<ControlChange> candidate;
        std::map<uint16_t, int> opened, retiring;
        std::set<ControlRange> obsolete;
        std::set<uint16_t> missing;
        std::optional<uint16_t> failed;
        bool rangeInstalled = false;
        bool firewall = false;
        uint32_t address = 0;
        int receiveBytes = 0;
        uint64_t revision = 0;
        void Execute();
        ~ControlPortPlan();
    };
    std::optional<ControlRange> preparingRange;
    bool reconcilingControls = false;
    std::map<uint16_t, int> retiringControls;
    std::unique_ptr<ControlChange> controlChange;
    Json controlHistory = Json::array();
    bool pingPortCarriesControl = false;
    std::string serviceBoot;
    int64_t serviceBase = 0, serviceTick = 0;
    int64_t (*serviceTicks)() = BootSeconds;
    Bucket bootstrapBucket;
    struct ProbeTicket {
        Key key{};
        Clock::time_point expires;
        std::optional<ClientId> initiator;
        std::weak_ptr<Socket> socket;
        ~ProbeTicket() { sodium_memzero(key.data(), key.size()); }
    };
    std::map<Id, ProbeTicket> probeTickets;
    struct Challenge {
        Key token;
        sockaddr_in peer;
        Clock::time_point until;
        uint16_t port;
        uint64_t serviceTime = 0;
    };
    std::map<std::pair<Id, Id>, Challenge> challenges;
    std::map<Id, std::unique_ptr<Session>> sessions;
    std::unordered_map<uint32_t, Session *> destinations;
    std::set<uint32_t> allocated;
    std::deque<Quarantine> quarantine;
    std::map<uint16_t, Clock::time_point> occupiedRetiredPorts;
    std::deque<AddressQuarantine> retiredAddresses;
    std::map<std::pair<Id, Id>, FirstReply> firstReplies;
    std::map<std::pair<Id, Id>, FirstReply> busyReplies;
    std::map<Id, Bucket> clientBuckets;
    std::unordered_map<uint32_t, Bucket> ipBuckets;
    Bucket globalBucket;
    Clock::time_point nextMaintenance{};
    bool firewall = false;
    bool ipv6 = false;
    Logger logger;
    std::atomic<uint64_t> udpSendErrors{0}, udpReceiveErrors{0};
    std::atomic<int> lastUdpSendError{0}, lastUdpReceiveError{0};
    struct DataRoute
    {
        std::shared_ptr<Socket> socket;
        uint32_t client;
    };
    struct DataSnapshot
    {
        std::vector<std::shared_ptr<Socket>> sockets;
        std::unordered_map<uint32_t, DataRoute> routes;
    };
    bool dataSnapshotDirty = false;
    std::shared_ptr<const DataSnapshot> dataSnapshot = std::make_shared<DataSnapshot>();
    std::atomic<bool> dataRunning{false};
    std::thread dataWorker;
    std::string configPath;
    const char *settingsUpdateLockPath = "/run/miga-update.lock";

    ~Impl()
    {
        sodium_memzero(boot3.data(), boot3.size());
        dataRunning = false;
        if (dataWorker.joinable())
            dataWorker.join();
        std::atomic_store(&dataSnapshot, std::shared_ptr<const DataSnapshot>(std::make_shared<DataSnapshot>()));
        diagnostics.Stop();
        if (diagnosticFirewallPort) {
            const auto port = std::to_string(diagnosticFirewallPort);
            const bool unhooked = RunCommand({"iptables", "-w", "-D", "INPUT", "-p", "tcp", "--dport", port, "-j", "MIGA_V2_UDP"});
            const bool removed = RunCommand({"iptables", "-w", "-D", "MIGA_V2_UDP", "-p", "tcp", "--dport", port, "-j", "ACCEPT"});
            if (!unhooked || !removed)
                logger.log(LOGGER_LEVEL_WARNING, "diagnostics_firewall_remove_failed");
        }
        interfaceIp.Stop();
        for (auto &entry : sessions)
            Close(*entry.second);
        controls.merge(retiringControls);
        for (auto &entry : controls)
        {
            close(entry.second);
            Allow(entry.first, false);
        }
        for (auto &entry : quarantine)
        {
            Drop(entry.socket->port, true);
            Allow(entry.socket->port, false);
        }
        if (admin >= 0)
        {
            for (const auto &entry : adminPending)
                close(entry.first);
            close(admin);
            if (adminBound)
                unlink(adminPath.c_str());
        }
        tun.Close();
        if (stateLock >= 0)
            close(stateLock);
    }
    bool Allow(uint16_t port, bool add)
    {
        if (!firewall)
            return false;
        return ChangeAllowRule(port, add);
    }
    static bool ChangeAllowRule(uint16_t port, bool add)
    {
        const std::string value = std::to_string(port);
        if (add)
        {
            if (RunCommand({"iptables", "-w", "-C", "MIGA_V2_UDP", "-p", "udp", "--dport", value, "-j", "ACCEPT"}))
                return true;
            return RunCommand(
                {"iptables", "-w", "-I", "MIGA_V2_UDP", "1", "-p", "udp", "--dport", value, "-j", "ACCEPT"});
        }
        return RemovePortRule(port, "ACCEPT");
    }
    bool Drop(uint16_t port, bool add)
    {
        if (!firewall)
            return false;
        const std::string value = std::to_string(port);
        if (add && RunCommand({"iptables", "-w", "-C", "MIGA_V2_UDP", "-p", "udp", "--dport", value, "-j", "DROP"}))
            return true;
        if (!add)
            return RemovePortRule(port, "DROP");
        return RunCommand({"iptables", "-w", "-I", "MIGA_V2_UDP", "-p", "udp", "--dport", value, "-j", "DROP"});
    }
    bool SetupIpv6()
    {
        std::string forwarding, route;
        const std::string prefix = "fd53:4d49:4741::/96";
        if (!Capture({"sysctl", "-n", "net.ipv6.conf.all.forwarding"}, forwarding) || forwarding != "1\n" ||
            !Capture({"ip", "-6", "route", "show", "default", "dev", interface}, route) || route.empty() ||
            !RunCommand({"ip", "-6", "route", "add", prefix, "dev", "tun_miga"}))
            return false;
        RunCommand({"ip6tables", "-w", "-N", "MIGA_V2_FORWARD"});
        RunCommand({"ip6tables", "-w", "-t", "nat", "-N", "MIGA_V2_NAT"});
        return RunCommand({"ip6tables", "-w", "-F", "MIGA_V2_FORWARD"}) &&
               RunCommand({"ip6tables", "-w", "-t", "nat", "-F", "MIGA_V2_NAT"}) &&
               RemoveHooks("filter", "FORWARD", "MIGA_V2_FORWARD", "ip6tables") &&
               RemoveHooks("nat", "POSTROUTING", "MIGA_V2_NAT", "ip6tables") &&
               RunCommand({"ip6tables", "-w", "-A", "MIGA_V2_FORWARD", "-i", "tun_miga", "-s", prefix,
                           "-o", interface, "-j", "ACCEPT"}) &&
               RunCommand({"ip6tables", "-w", "-A", "MIGA_V2_FORWARD", "-i", interface, "-d", prefix,
                           "-o", "tun_miga", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}) &&
               RunCommand({"ip6tables", "-w", "-t", "nat", "-A", "MIGA_V2_NAT", "-s", prefix, "-o", interface,
                           "-j", "MASQUERADE"}) &&
               RunCommand({"ip6tables", "-w", "-t", "nat", "-A", "POSTROUTING", "-j", "MIGA_V2_NAT"}) &&
               RunCommand({"ip6tables", "-w", "-I", "FORWARD", "1", "-j", "MIGA_V2_FORWARD"});
    }
    bool SetupFirewall()
    {
        for (const auto *chain : {"MIGA_V2_UDP", "MIGA_V2_FORWARD"})
        {
            RunCommand({"iptables", "-w", "-N", chain});
            if (!RunCommand({"iptables", "-w", "-F", chain}))
                return false;
        }
        for (const auto *chain : {"MIGA_V2_NAT", "MIGA_V2_DNS"})
        {
            RunCommand({"iptables", "-w", "-t", "nat", "-N", chain});
            if (!RunCommand({"iptables", "-w", "-t", "nat", "-F", chain}))
                return false;
        }
        if (!RemoveHooks("filter", "INPUT", "MIGA_V2_UDP") || !RemoveHooks("filter", "FORWARD", "MIGA_V2_FORWARD") ||
            !RemoveHooks("nat", "POSTROUTING", "MIGA_V2_NAT") || !RemoveHooks("nat", "PREROUTING", "MIGA_V2_DNS"))
            return false;
        std::vector<std::string> nat{"iptables", "-w", "-t", "nat", "-A", "MIGA_V2_NAT", "-s", cidr, "-o", interface, "-j"};
        if (snatToHost)
            nat.insert(nat.end(), {"SNAT", "--to-source", host});
        else
            nat.push_back("MASQUERADE");
        if (!RunCommand({"iptables", "-w", "-I", "INPUT", "1", "-p", "udp", "-j", "MIGA_V2_UDP"}) ||
            !SetControlRangeDrop({portStart, portEnd}, true) ||
            !RunCommand(nat) ||
            !RunCommand({"iptables", "-w", "-t", "nat", snatToHost ? "-I" : "-A", "POSTROUTING", "-j", "MIGA_V2_NAT"}) ||
            !RunCommand({"iptables", "-w", "-t", "nat", "-A", "PREROUTING", "-j", "MIGA_V2_DNS"}) ||
            !RunCommand({"iptables", "-w", "-A", "MIGA_V2_FORWARD", "-i", "tun_miga", "-s", cidr, "-o", interface, "-j",
                         "ACCEPT"}) ||
            (snatToHost && !RunCommand({"iptables", "-w", "-A", "MIGA_V2_FORWARD", "-i", "tun_miga", "-s", cidr, "-j", "DROP"})) ||
            !RunCommand({"iptables", "-w", "-A", "MIGA_V2_FORWARD", "-i", interface, "-d", cidr, "-o", "tun_miga", "-m",
                         "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}) ||
            !RunCommand({"iptables", "-w", "-I", "FORWARD", "1", "-j", "MIGA_V2_FORWARD"}))
            return false;
        const std::string dns = settings.value("dns_server", std::string());
        if (!dns.empty())
        {
            in_addr server{};
            if (inet_pton(AF_INET, dns.c_str(), &server) != 1 ||
                !RunCommand({"iptables", "-w", "-t", "nat", "-A", "MIGA_V2_DNS", "-i", "tun_miga", "-s", cidr, "-p",
                             "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dns}))
                return false;
        }
        else
        {
            for (const auto *subnet : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"})
                if (!RunCommand({"iptables", "-w", "-t", "nat", "-A", "MIGA_V2_DNS", "-i", "tun_miga", "-s", cidr,
                                 "-d", subnet, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "8.8.8.8"}))
                    return false;
        }
        const auto diagnosticSettings = settings.value("diagnostics", Json::object());
        const auto diagnosticPort = diagnosticSettings.is_object() ? diagnosticSettings.value("port", 47900) : 47900;
        if (diagnosticPort < 0 || diagnosticPort > 65535) return false;
        if (diagnosticPort > 0) {
            if (!RunCommand({"iptables", "-w", "-A", "MIGA_V2_UDP", "-p", "tcp", "--dport", std::to_string(diagnosticPort), "-j", "ACCEPT"})) return false;
            diagnosticFirewallPort = static_cast<uint16_t>(diagnosticPort);
            if (!RunCommand({"iptables", "-w", "-I", "INPUT", "1", "-p", "tcp", "--dport", std::to_string(diagnosticPort), "-j", "MIGA_V2_UDP"})) return false;
        }
        firewall = true;
        return true;
    }
    bool Conntrack(uint32_t address)
    {
        if (ipv6)
        {
            const auto local = "fd53:4d49:4741::" + TextIp(address);
            RunCommand({"conntrack", "-D", "-f", "ipv6", "-s", local});
            std::string records;
            if (!Capture({"conntrack", "-L", "-f", "ipv6", "-s", local}, records) || !records.empty())
                return false;
        }
        RunCommand({"conntrack", "-D", "-s", TextIp(address)});
        RunCommand({"conntrack", "-D", "-d", TextIp(address)});
        std::string source, destination;
        return Capture({"conntrack", "-L", "-s", TextIp(address)}, source) && source.empty() &&
               Capture({"conntrack", "-L", "-d", TextIp(address)}, destination) && destination.empty();
    }
    uint32_t Address(Session &session, uint32_t local)
    {
        const auto known = session.addresses.find(local);
        if (known != session.addresses.end())
            return known->second;
        if (local == 0 || session.addresses.size() >= 16 || allocated.size() >= static_cast<size_t>(maxSessions) * 16)
            return 0;
        for (uint32_t offset = 2; offset < 65535; ++offset)
        {
            const auto address = subnet + offset;
            if (allocated.count(address) == 0)
            {
                if (!store.ReserveAddress(address))
                    return 0;
                allocated.insert(address);
                session.addresses[local] = address;
                destinations[address] = &session;
                if (session.active && session.active->bound)
                    dataSnapshotDirty = true;
                return address;
            }
        }
        return 0;
    }
    void Retire(std::shared_ptr<Socket> &socket)
    {
        if (!socket)
            return;
        socket->enabled.store(false);
        while (socket->inFlight.load())
            std::this_thread::yield();
        if (!socket->channel3) quarantine.push_back({socket, Clock::now() + std::chrono::minutes(2)});
        socket.reset();
    }
    bool RestoreRetiredPort(uint16_t port)
    {
        const auto until = Clock::now() + std::chrono::minutes(2);
        const int fd = BindPort(port, 256 * 1024, listenAddress);
        if (fd < 0)
        {
            if (errno != EADDRINUSE)
                return false;
            occupiedRetiredPorts.emplace(port, until);
            return true;
        }
        if (!Drop(port, true))
        {
            close(fd);
            return false;
        }
        auto socket = std::make_shared<Socket>();
        socket->fd = fd;
        socket->port = port;
        const bool cleaned = Allow(port, false);
        if (!cleaned)
            logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                return "retired_port_cleanup_deferred port=" + std::to_string(port);
            });
        quarantine.push_back({socket, until, cleaned});
        return true;
    }
    void Close(Session &session)
    {
        if (session.countedLegacy)
        {
            ReleaseSlot(session.client);
            session.countedLegacy = false;
            pendingChanged = true;
        }
        if (session.diagnosticIdentity) diagnostics.Revoke(session.diagnosticIdentity);
        if (session.active && session.active->bound)
            dataSnapshotDirty = true;
        Retire(session.active);
        Retire(session.pending);
        for (const auto &address : session.addresses)
        {
            destinations.erase(address.second);
            retiredAddresses.push_back(
                {address.second, Clock::now() + std::chrono::minutes(2), false});
        }
        session.addresses.clear();
    }
    std::shared_ptr<Socket> Reserve()
    {
        size_t pending = 0, sockets = quarantine.size() + occupiedRetiredPorts.size();
        for (const auto &session : sessions)
        {
            if (session.second->pending)
            {
                ++pending;
                ++sockets;
            }
            if (session.second->active)
                ++sockets;
        }
        if (sockets >= 1024)
            return {};
        if (pending >= static_cast<size_t>(maxSessions) * 2)
            return {};
        uint32_t random = 0;
        Random(reinterpret_cast<uint8_t *>(&random), sizeof(random));
        for (uint32_t attempt = 0; attempt < 64512; ++attempt)
        {
            const uint16_t port = static_cast<uint16_t>(1024 + (random + attempt) % 64512);
            if ((port >= portStart && port <= portEnd) ||
                (controlChange && IncludesPort(controlChange->range, port)) ||
                (preparingRange && IncludesPort(*preparingRange, port)))
                continue;
            const int fd = bindSessionPort(port, 8 * 1024 * 1024, listenAddress);
            if (fd < 0) {
                const int error = errno;
                if (error == EADDRINUSE) continue;
                logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                    return "session_socket_failed target_receive_bytes=8388608 errno=" + std::to_string(error);
                });
                return {};
            }
            const auto reserved = store.ReservePort(port);
            if (reserved != PortReservation::Reserved)
            {
                close(fd);
                if (reserved == PortReservation::Occupied)
                    continue;
                if (reserved == PortReservation::Unavailable)
                    logger.log(LOGGER_LEVEL_WARNING, "session_port_storage_unavailable");
                return {};
            }
            const bool accepted = !firewall || Allow(port, true);
            if (!accepted || (firewall && !Drop(port, false)))
            {
                if (!Allow(port, false) || !store.ReleasePort(port))
                {
                    auto socket = std::make_shared<Socket>();
                    socket->fd = fd;
                    socket->port = port;
                    quarantine.push_back({socket, Clock::now() + std::chrono::minutes(2)});
                    logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                        return "reserve_firewall_failed port=" + std::to_string(port) +
                               (accepted ? " stage=drop" : " stage=accept") + " deferred=quarantine";
                    });
                    return {};
                }
                close(fd);
                logger.logLazy(LOGGER_LEVEL_WARNING, [&] {
                    return "reserve_firewall_failed port=" + std::to_string(port) +
                           (accepted ? " stage=drop" : " stage=accept");
                });
                return {};
            }
            auto socket = std::make_shared<Socket>();
            socket->fd = fd;
            socket->port = port;
            Random(socket->challenge.data(), socket->challenge.size());
            return socket;
        }
        return {};
    }
    bool Initialize(const std::string &path);
    std::string ControlHistoryPath() const { return directory + "/control-ports-online.json"; }
    bool RecoverControlChange();
    bool CompleteControlChange(Json &config);
    void MaintainControlChange(Clock::time_point now);
    std::set<uint16_t> ScheduledControls(const ControlRange &range, uint64_t utc, uint64_t serviceTime) const;
    std::set<uint16_t> ControlEntryPorts(const ControlRange &range, uint64_t utc, uint64_t serviceTime) const;
    static bool ChangeControlRangeRule(const ControlRange &range, bool add);
    bool SetControlRangeDrop(const ControlRange &range, bool add);
    void PlanControlPorts(ControlPortPlan &plan, const std::set<uint16_t> &required);
    void ReconcileControlPorts(const std::set<uint16_t> &required);
    void PublishControlPorts(ControlPortPlan &plan);
    Json RunPortCommand(const Json &command, const ClientId *initiator, const Id *operationId,
                        const std::shared_ptr<Socket> &socket);
    Json FinishPortCommand(ControlPortPlan &plan, const Json &command, const std::string &owner,
                           const std::string &id, const std::shared_ptr<Socket> &socket);
    Json CheckControlRange(const ControlRange &range);
    Json PreparePortCommand(const Json &command, const ClientId *initiator, const Id *operationId,
                            const std::shared_ptr<Socket> &socket, ControlPortPlan &plan);
    bool HandleControlEntry(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size);
    void Maintain();
    void Control(int fd, const sockaddr_in &peer, const uint8_t *data, size_t length);
    bool StartServiceClock(const std::string &boot);
    uint64_t ServiceTime();
    uint16_t AdmissionPort(int fd) const;
    size_t BusyReplyLimit() const;
    void Bootstrap(int fd, const sockaddr_in &peer, const Message &message);
    void HelloRequest(int fd, const sockaddr_in &peer, const Message &message);
    void SendBusy(int fd, const sockaddr_in &peer, const ClientRecord &client, const Message &request,
                  const Bytes &fingerprint, uint16_t bootstrapPort, BusyReason reason, Clock::time_point until);
    bool TrySessionControl(int fd, const sockaddr_in &peer, const Bytes &outer, Socket *binding = nullptr);
    void Data(Session &session, Socket &socket, const sockaddr_in &peer, const uint8_t *data, size_t length);
    void ExpireProbes(Clock::time_point now);
    Json PrepareProbe(const ClientId *initiator = nullptr, const std::shared_ptr<Socket> &socket = {});
    bool HandleProbe(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size);
    using AdminCacheLookup = std::function<std::optional<Json>()>;
    Json AdminCommand(const Json &command, uid_t peerUid);
    Json SessionAdminCommand(const Session &session, const Socket &socket, const Json &command,
                             const AdminCacheLookup &lookup = {}, size_t maximumPayload = MaxAdminPayload,
                             const Id *operationId = nullptr);
    Json ExecuteAdminCommand(const Json &command, const ClientId *initiator, const Id &operationId,
                             size_t maximumPayload, const std::shared_ptr<Socket> &socket = {});
    Json DispatchAdminCommand(const Json &command, const ClientId *initiator, const AdminCacheLookup &lookup,
                              size_t maximumPayload = MaxAdminPayload, const std::shared_ptr<Socket> &socket = {});
    Json SettingsCommand(const Json &command, const std::string &operation);
    Json ServerCommand(const std::string &operation);
    Json ListClients(const Json &command, const ClientId *initiator, size_t maximumPayload, ClientStore &database);
    Json ChangeClient(const Json &command, const std::string &operation, const ClientId *initiator,
                      size_t maximumPayload, ClientStore &database);
    Json SessionsCommand(const Json &command, const std::string &operation, const ClientId *initiator,
                         size_t maximumPayload);
    bool ApplyDns(const std::string &dns);
    void ReconcileDns();
    void ExpireAdminResults(Clock::time_point now);
    bool ActiveAdminSocket(const Socket &socket) const;
    bool SubmitAdmin(std::function<void()> work);
    bool StartAdminWorker();
    void StopAdminWorker();
    void AdminWorkerLoop();
    void WakeControlOwner();
    void RunControlWork();
    void ReplyLocalAdmin(int connection, const Json &result);
    void ReplySessionAdmin(Socket &socket, AdminRecord record, const Json &result, size_t replyBudget);
    ClientStore &AdminDatabase() { return adminStore ? *adminStore : store; }

    template<typename Action> auto OnControlOwner(Action action)
    {
        if (!adminStore)
            return action();
        auto task = std::make_shared<std::packaged_task<decltype(action())()>>(std::move(action));
        auto result = task->get_future();
        {
            std::lock_guard lock(adminWorkMutex);
            controlWork = [task] { (*task)(); };
        }
        WakeControlOwner();
        return result.get();
    }
    void PollAdmin(bool acceptReady);
    void QueueSessionAdmin(const std::shared_ptr<Socket> &socket, const Bytes &plaintext);
    void PollSessionAdmin(Clock::time_point now = Clock::now());
    bool Run(const std::atomic<bool> &running);
    void Publish();
    void DataLoop();
    bool SendDataToClient(Socket &socket, const Bytes &bytes)
    {
        if (Send(socket.fd, socket.peer, bytes))
            return true;
        lastUdpSendError.store(errno, std::memory_order_relaxed);
        udpSendErrors.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
};
}
