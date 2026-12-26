#include "../src/NetworkRuntimeImpl.h"
#include "V2Transport.h"
#include "runtime/ProcessHistory.h"

static miga::v2::ProtocolV2Session& Native(const std::shared_ptr<miga::runtime::ClientSession>& session) {
    return dynamic_cast<miga::v2::V2Transport&>(*session).native;
}

#include <cassert>
#include <cstring>
#include <iostream>
#include <filesystem>
#include <stdexcept>

namespace miga::v2 {
struct ProtocolV2SessionTestAccess {
    static void Ready(ProtocolV2Session& session, uint16_t port, bool ipv6 = false, uint32_t local = 0xc0000201) {
        auto state = std::make_shared<SessionSnapshot>();
        state->port = port;
        state->addresses.emplace(local, 0x0a420001);
        state->ipv6Supported = ipv6;
        if (ipv6) state->addresses.emplace(0xf0000000, 0x0a420002);
        Random(state->keys.dataC2S.data(), state->keys.dataC2S.size());
        Random(state->keys.dataS2C.data(), state->keys.dataS2C.size());
        session.Publish(state);
        session.state_.store(ProtocolV2Session::State::Ready);
    }
    static void Disconnect(ProtocolV2Session& session) {
        session.Publish({});
        session.state_.store(ProtocolV2Session::State::Recovering);
    }
    static void ReadyAdmin(ProtocolV2Session& session, uint16_t port) {
        auto state = std::make_shared<SessionSnapshot>();
        state->port = port;
        state->version = ControlVersion::V21;
        state->keys = DeriveSession(Key{1}, Key{2}, Id{3}, Id{4});
        Message ready;
        Put64(ready.body, 0);
        Put64(ready.body, SessionAdminCapability | uint64_t{1});
        session.ConfigureReady(*state, ready);
        session.Publish(state);
        session.state_.store(ProtocolV2Session::State::Ready);
    }
    static void SetControl(ProtocolV2Session& session, uint16_t localPort, uint16_t remotePort) {
        session.controlLocal_.store(localPort);
        session.dailyCurrent_.store(remotePort);
    }
    static bool TakeResume(ProtocolV2Session& session) { return session.resumeRequested_.exchange(false); }
    static size_t MaximumPayload(ProtocolV2Session& session) { return session.maximumPayload_.load(); }
};
}

namespace {
std::vector<std::vector<uint8_t>> submissions;
std::mutex submissionMutex;
bool lastSubmissionOutbound = false;
WINDIVERT_DATA_NETWORK lastInterface{};
struct SendState {DWORD length; bool cancelled = false;};
std::unordered_map<OVERLAPPED*, SendState> pendingSends;
BOOL PendingSend(HANDLE, const VOID*, UINT length, UINT*, UINT64,
    const WINDIVERT_ADDRESS*, UINT, OVERLAPPED* operation) {
    pendingSends.emplace(operation, SendState{length}); SetLastError(ERROR_IO_PENDING); return FALSE;
}
BOOL WINAPI SendResult(HANDLE, OVERLAPPED* operation, DWORD* bytes, BOOL) {
    auto found = pendingSends.find(operation); assert(found != pendingSends.end());
    *bytes = found->second.length; const auto cancelled = found->second.cancelled; pendingSends.erase(found);
    if (cancelled) {SetLastError(ERROR_OPERATION_ABORTED); return FALSE;}
    return TRUE;
}
BOOL WINAPI CancelSend(HANDLE, OVERLAPPED* operation) {
    pendingSends.at(operation).cancelled = true; SetEvent(operation->hEvent); return TRUE;
}
struct ReceiveState {
    HANDLE handle;
    void* bytes; UINT capacity; WINDIVERT_ADDRESS* addresses; UINT* addressLength;
    DWORD length = 0; bool complete = false, cancelled = false;
    bool failResult = false; DWORD resultError = ERROR_INVALID_HANDLE;
};
std::mutex receiveMutex;
std::condition_variable receiveChanged;
std::unordered_map<OVERLAPPED*, ReceiveState> receiveStates;
BOOL ReceiveMock(HANDLE handle, void* bytes, UINT capacity, UINT*, UINT64, WINDIVERT_ADDRESS* addresses,
    UINT* addressLength, OVERLAPPED* operation) {
    std::lock_guard lock(receiveMutex);
    assert(operation && ((bytes && capacity >= 65535) || (!bytes && !capacity)));
    receiveStates.emplace(operation, ReceiveState{handle, bytes, capacity, addresses, addressLength});
    receiveChanged.notify_all(); SetLastError(ERROR_IO_PENDING); return FALSE;
}
BOOL WINAPI ResultMock(HANDLE handle, OVERLAPPED* operation, DWORD* bytes, BOOL wait) {
    if (wait) WaitForSingleObject(operation->hEvent, INFINITE);
    std::lock_guard lock(receiveMutex);
    auto found = receiveStates.find(operation); assert(found != receiveStates.end());
    assert(found->second.handle == handle);
    if (!found->second.complete && !found->second.cancelled) {SetLastError(ERROR_IO_INCOMPLETE); return FALSE;}
    *bytes = found->second.length; const bool cancelled = found->second.cancelled;
    const bool failed = found->second.failResult; const auto failure = found->second.resultError;
    receiveStates.erase(found);
    if (cancelled) {SetLastError(ERROR_OPERATION_ABORTED); return FALSE;}
    if (failed) {SetLastError(failure); return FALSE;}
    return TRUE;
}
BOOL WINAPI CancelMock(HANDLE handle, OVERLAPPED* operation) {
    std::lock_guard lock(receiveMutex);
    auto found = receiveStates.find(operation);
    if (found == receiveStates.end()) {SetLastError(ERROR_NOT_FOUND); return FALSE;}
    assert(found->second.handle == handle);
    found->second.cancelled = true; SetEvent(operation->hEvent); return TRUE;
}
BOOL CloseMock(HANDLE) {return TRUE;}
BOOL ShutdownMock(HANDLE, WINDIVERT_SHUTDOWN) {return TRUE;}
BOOL SendMock(HANDLE, const VOID* data, UINT length, UINT* sent, UINT64,
    const WINDIVERT_ADDRESS* metadata, UINT addresses, OVERLAPPED*) {
    std::lock_guard lock(submissionMutex);
    lastInterface = metadata[addresses / sizeof(WINDIVERT_ADDRESS) - 1].Network;
    lastSubmissionOutbound = metadata[addresses / sizeof(WINDIVERT_ADDRESS) - 1].Outbound != 0;
    size_t offset = 0;
    for (UINT i = 0; i < addresses / sizeof(WINDIVERT_ADDRESS); ++i) {
        const auto size = Ipv4BatchPacketLength(static_cast<const uint8_t*>(data), length, offset);
        assert(size);
        const auto* packet = static_cast<const uint8_t*>(data) + offset;
        submissions.emplace_back(packet, packet + size); offset += size;
    }
    assert(offset == length);
    if (sent) *sent = length;
    return TRUE;
}
Packet MakePacket(bool tcp, uint16_t port = 5000, uint16_t remote = 443, uint32_t sequence = 123) {
    Packet packet;
    packet.bytes = std::make_shared<std::vector<uint8_t>>(tcp ? 40 : 29, 0);
    auto* data = packet.bytes->data();
    data[0] = 0x45; Write16(data + 2, static_cast<uint16_t>(packet.bytes->size()));
    data[8] = 64; data[9] = tcp ? 6 : 17;
    Write32(data + 12, 0xc0000201); Write32(data + 16, 0xcb007101);
    Write16(data + 20, port); Write16(data + 22, remote);
    if (tcp) {data[32] = 0x50; data[33] = 2; Write32(data + 24, sequence);}
    else {Write16(data + 24, 9); data[28] = 42;}
    packet.address.Outbound = 1; packet.address.Timestamp = 200;
    packet.received = Clock::now(); assert(packet.view.Read(data, packet.bytes->size()));
    return packet;
}
ProcessOwner Identity(uint32_t pid, const char* name) {
    return std::make_shared<const ProcessIdentity>(pid, [] {return true;}, [name] {return std::string(name);});
}
Packet DnsPacket(uint16_t id, bool response, std::vector<uint32_t> answers = {}) {
    auto packet = MakePacket(false, 53000, 53);
    auto& data = *packet.bytes; data.resize(28 + 12, 0);
    const uint8_t question[]{7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    data.insert(data.end(), std::begin(question), std::end(question));
    Write16(data.data() + 28, id); Write16(data.data() + 30, response ? 0x8180 : 0x100);
    Write16(data.data() + 32, 1); Write16(data.data() + 34, static_cast<uint16_t>(answers.size()));
    for (auto ip : answers) {
        const size_t offset = data.size(); data.resize(offset + 16, 0);
        Write16(data.data() + offset, 0xc00c); Write16(data.data() + offset + 2, 1);
        Write16(data.data() + offset + 4, 1); Write32(data.data() + offset + 6, 60);
        Write16(data.data() + offset + 10, 4); Write32(data.data() + offset + 12, ip);
    }
    Write16(data.data() + 2, static_cast<uint16_t>(data.size()));
    Write16(data.data() + 24, static_cast<uint16_t>(data.size() - 20));
    if (response) {
        Write32(data.data() + 12, 0xcb007101); Write32(data.data() + 16, 0xc0000201);
        Write16(data.data() + 20, 53); Write16(data.data() + 22, 53000); packet.address.Outbound = 0;
    }
    assert(packet.view.Read(data.data(), data.size()));
    return packet;
}
Configuration ConfigurationFixture() {
    Configuration config; config.version = 1;
    for (size_t i = 1; i <= 2; ++i) {
        Server server; server.transport = std::make_shared<Transport>(); server.transport->id = i;
        server.transport->destination = htonl(0xc6336400 + static_cast<uint32_t>(i));
        server.transport->localPort = static_cast<uint16_t>(60000 + i);
        server.rules.portStart = server.rules.portEnd = static_cast<uint16_t>(20000 + i);
        server.rules.processRules = {i == 1 ? "chrome.exe" : "other.exe"};
        server.transport->session = std::make_shared<miga::v2::V2Transport>(miga::v2::Invitation{}, server.transport->destination, INVALID_SOCKET);
        miga::v2::ProtocolV2SessionTestAccess::Ready(Native(server.transport->session), static_cast<uint16_t>(20000 + i));
        config.servers.push_back(std::move(server));
    }
    config.Index(); return config;
}
void UnicodeProcessRules() {
    auto config = ConfigurationFixture();
    config.servers[0].rules.processRules.push_back("probe-\xD0\xB6\xE8\xB7\xAF.exe");
    config.servers[1].rules.processRules.push_back("probe-\xD0\xB6-other.exe");
    config.Index();
    assert(config.Process("PROBE-\xD0\x96\xE8\xB7\xAF.EXE") == config.ById(1));
    assert(config.Process("probe-\xD0\x96-OTHER.exe") == config.ById(2));
    assert(config.Process("probe-\xD0\x96.exe") == nullptr);
}
void DnsTests() {
    DnsClassifier dns; PacketBufferPool pool; auto config = ConfigurationFixture();
    const auto now = Clock::now();
    auto requests = dns.Query(DnsPacket(1234, false), config, "chrome.exe", pool, now);
    assert(requests.size() == 2);
    auto other = dns.Query(DnsPacket(1234, false), config, "unrelated.exe", pool, now);
    assert(other.size() == 1 && other[0].route.kind == FlowRoute::Kind::Direct);
    const auto primaryId = Read16(requests[0].packet.bytes->data() + 28);
    const auto secondaryId = Read16(requests[1].packet.bytes->data() + 28);
    assert(primaryId != secondaryId);
    assert(!dns.Response(DnsPacket(secondaryId, true, {0xcb007120, 0xcb007121}), 2, config, now));
    auto response = dns.Response(DnsPacket(primaryId, true, {0xcb007110, 0xcb007111}), 1, config, now);
    assert(response && Read16(response->bytes->data() + 28) == 1234);
    assert(!dns.Select(config, "unrelated.exe", 0xcb007110, now));
    assert(dns.Select(config, "CHROME.EXE", 0xcb007110, now)->transport->id == 1);
    assert(dns.Translate(0xcb007110, 2, now) == 0xcb007120);
    assert(dns.Translate(0xcb007111, 2, now) == 0xcb007121);
    assert(!dns.Translate(0xcb007110, 2, now + std::chrono::seconds(61)));
    config.servers[0].rules.wildcardDomainSuffixes = {"example.com"};
    config.servers[1].rules.domainRules = {"chat.example.com"};
    assert(config.Domain("chat.example.com") == &config.servers[1]);
    config.servers[1].rules.wildcardDomainSuffixes = {"chat.example.com"};
    assert(config.Domain("api.chat.example.com") == &config.servers[1]);
    config.servers[1].rules.wildcardDomainSuffixes.clear();
    assert(config.Domain("mail.example.com") == &config.servers[0]);
    assert(config.Domain("EXAMPLE.COM") == &config.servers[0]);
    assert(!config.Domain("notexample.com"));
    config.servers[1].rules.wildcardDomainSuffixes = {"example.com"};
    assert(!config.Domain("mail.example.com"));
    config.servers[1].rules.wildcardDomainSuffixes.clear();
    config.servers[0].rules.wildcardDomainSuffixes.clear();
    config.servers[1].rules.domainRules = {"example.com"};
    auto aaaa = DnsPacket(5566, true, {0});
    auto& bytes = *aaaa.bytes;
    const auto rr = bytes.size() - 16;
    bytes.resize(bytes.size() + 12);
    Write16(bytes.data() + rr - 4, 28);
    Write16(bytes.data() + rr + 2, 28);
    Write16(bytes.data() + rr + 10, 16);
    Ip6 destination{0x20, 1, 0xd, 0xb8};
    destination.back() = 22;
    std::copy(destination.begin(), destination.end(), bytes.begin() + rr + 12);
    Write16(bytes.data() + 2, uint16_t(bytes.size()));
    Write16(bytes.data() + 24, uint16_t(bytes.size() - 20));
    assert(aaaa.view.Read(bytes.data(), bytes.size()) && dns.Response(aaaa, 0, config, now));
    assert(dns.Select6(config, "unrelated.exe", destination, now, nullptr) == config.ById(2));
    Write16(bytes.data() + rr, 0xc014);
    DnsMessage unrelated;
    assert(unrelated.Read(aaaa) && unrelated.addresses6.empty());
    Write16(bytes.data() + rr, 0xc00c);
    Write16(bytes.data() + rr + 10, 15);
    DnsMessage shortAnswer;
    assert(!shortAnswer.Read(aaaa));
    assert(dns.Select6(config, "chrome.exe", destination, now, nullptr) == config.ById(1));
    assert(!dns.Select6(config, "unrelated.exe", destination, now + std::chrono::seconds(61), nullptr));
    assert(dns.Response(DnsPacket(5555, true, {0xcb007130}), 0, config, now));
    assert(dns.Select(config, "unrelated.exe", 0xcb007130, now)->transport->id == 2);
    config.servers[1].rules.domainRules.clear();
    assert(!dns.Select(config, "unrelated.exe", 0xcb007130, now));
    auto malformed = DnsPacket(1, false);
    (*malformed.bytes)[40] = 0xc0; (*malformed.bytes)[41] = 12;
    DnsMessage parsed; assert(!parsed.Read(malformed));
    auto second = dns.Query(DnsPacket(1234, false), config, "chrome.exe", pool, now);
    assert(Read16(second[0].packet.bytes->data() + 28) != primaryId);
    auto primaryFirst = dns.Response(DnsPacket(Read16(second[0].packet.bytes->data() + 28), true,
        {0xcb007180, 0xcb007181}), 1, config, now);
    assert(primaryFirst && Read16(primaryFirst->bytes->data() + 28) == 1234);
    assert(!dns.Response(DnsPacket(Read16(second[1].packet.bytes->data() + 28), true,
        {0xcb007190}), 2, config, now + std::chrono::seconds(20)));
    assert(dns.Translate(0xcb007181, 2, now + std::chrono::seconds(30)) == 0xcb007190);
    assert(!dns.Translate(0xcb007181, 2, now + std::chrono::seconds(61)));
    config.servers[1].rules.processRules.push_back("chrome.exe");
    config.servers[0].rules.staticIPRule.ipRanges = {{0xcb007200, 0xcb0072ff}};
    config.servers[0].rules.wildcardDomainSuffixes = {"example.com"};
    config.servers[1].rules.domainRules = {"chat.example.com"};
    assert(config.Domain("chat.example.com") == &config.servers[1]);
    config.servers[1].rules.wildcardDomainSuffixes = {"chat.example.com"};
    assert(config.Domain("api.chat.example.com") == &config.servers[1]);
    config.servers[1].rules.wildcardDomainSuffixes.clear();
    assert(config.Domain("mail.example.com") == &config.servers[0]);
    config.servers[0].rules.wildcardDomainSuffixes.clear();
    config.servers[1].rules.domainRules = {"example.com"}; config.Index(); ++config.version;
    assert(config.Process("CHROME.EXE")->transport->id == 1);
    assert(dns.Response(DnsPacket(7777, true, {0xcb007201}), 0, config, now));
    assert(dns.Select(config, "other.exe", 0xcb007201, now)->transport->id == 2);
    assert(dns.Select(config, "unrelated.exe", 0xcb007201, now)->transport->id == 1);
    config.servers[0].rules.staticIPRule.ipRanges.clear();
    assert(dns.Select(config, "unrelated.exe", 0xcb007201, now)->transport->id == 2);
    std::swap(config.servers[0], config.servers[1]); config.Index(); ++config.version;
    assert(config.Process("chrome.exe")->transport->id == 2);
    assert(dns.Select(config, "unrelated.exe", 0xcb007201, now)->transport->id == 2);
    assert(!dns.Select(config, "unrelated.exe", 0xcb007201, now + std::chrono::seconds(61)));
}
}

namespace miga::runtime {
struct SyntheticDnsResolverTestAccess {
    static void StartResolver(SyntheticDnsResolver& resolver) {
        assert(resolver.Preflight(true) == 0xc613ffffu);
    }
};
}

struct NetworkRuntimeTests {
#include "SyntheticDnsNetworkTests.inl"
    using Impl = NetworkRuntime::Impl;
    static std::unique_ptr<Impl> Fixture(Logger& logger, ConfigManager& source) {
        auto runtime = std::make_unique<Impl>(&source, &logger);
        runtime->config = std::make_shared<Configuration>(ConfigurationFixture());
        runtime->published.store(runtime->config);
        assert(runtime->reinject.Reset() && runtime->tunnel.Reset());
        AsyncTunnelSender::Api api; api.send = SendMock;
        runtime->reinject.SetApi(api); runtime->tunnel.SetApi(api);
        for (const auto& server : runtime->config->servers)
            runtime->routes[server.transport->id] = {{htonl(0xc0000201)}, 1500, runtime->windowsRoutes.Revision(), Clock::now()};
        return runtime;
    }
    static void AdminLifecycle(Logger& logger, ConfigManager& source) {
        using namespace miga::v2;
        const auto open = [] {
            const auto fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            sockaddr_in local{};
            local.sin_family = AF_INET;
            local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            assert(fd != INVALID_SOCKET && ::bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0);
            return fd;
        };
        const auto peer = open();
        sockaddr_in address{};
        int size = sizeof(address);
        assert(getsockname(peer, reinterpret_cast<sockaddr*>(&address), &size) == 0);
        const auto port = ntohs(address.sin_port);
        const auto runtime = Fixture(logger, source);
        runtime->running.store(true);
        const auto newTransport = [&] {
            auto path = std::make_shared<Transport>();
            path->reservation = open();
            path->session = std::make_shared<miga::v2::V2Transport>(Invitation{}, htonl(INADDR_LOOPBACK), path->reservation);
            ProtocolV2SessionTestAccess::ReadyAdmin(Native(path->session), port);
            return path;
        };
        const std::string profile(32, 'a');
        const auto publish = [&](const std::shared_ptr<Transport>& path) {
            auto next = std::make_shared<Configuration>();
            if (path) {
                ServerConfig rules;
                rules.profileId = profile;
                next->servers.push_back({std::move(rules), path});
            }
            runtime->PublishConfiguration(next);
        };
        const auto receive = [&](long milliseconds) {
            fd_set read;
            FD_ZERO(&read);
            FD_SET(peer, &read);
            timeval timeout{milliseconds / 1000, (milliseconds % 1000) * 1000};
            const auto ready = select(0, &read, nullptr, nullptr, &timeout);
            assert(ready != SOCKET_ERROR);
            return ready != 0;
        };
        const auto begin = [&](unsigned index) {
            return std::async(std::launch::async, [&, index] {
                const auto command = std::string(R"({"operation":"capabilities"})");
                return runtime->RequestProfileAdmin(profile, Id{static_cast<uint8_t>(index)},
                                                     Bytes(command.begin(), command.end()));
            });
        };
        auto path = newTransport();
        publish(path);
        const Key wrongFingerprint{0xff};
        const Id wrongInitiator{0xff};
        const Id initiator{};
        const std::string command = R"({"operation":"capabilities"})";
        const Bytes commandBytes(command.begin(), command.end());
        assert(runtime->RequestProfileAdmin(profile, Id{1}, commandBytes, &wrongFingerprint, &initiator) ==
               R"({"error":"admin_identity_changed"})");
        constexpr Key emptyKeyFingerprint{0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77,
            0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f, 0x8e, 0x20, 0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3,
            0x90, 0x2a, 0x59, 0x1d, 0x0d, 0x5f, 0x29, 0x25};
        assert(runtime->RequestProfileAdmin(profile, Id{1}, commandBytes, &emptyKeyFingerprint, &wrongInitiator) ==
               R"({"error":"admin_identity_changed"})");
        assert(!receive(40));
        auto pending = std::async(std::launch::async, [&] {
            return runtime->RequestProfileAdmin(profile, Id{1}, commandBytes, &emptyKeyFingerprint, &initiator);
        });
        assert(receive(1200));
        uint8_t datagram[MaxAdminDatagram]{};
        const auto count = recv(peer, reinterpret_cast<char*>(datagram), sizeof(datagram), 0);
        const auto state = Native(path->session).Snapshot();
        Bytes plaintext;
        AdminRecord request;
        ReplayWindow replay;
        assert(count > 0 && DecryptData(state->keys.dataC2S, state->keys.prefixC2S, datagram, count, plaintext));
        assert(ReadAdminRecord(state->keys, plaintext, false, state->wireGeneration, replay, request));
        publish(path);
        assert(pending.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready);
        const std::string reply = R"({"client_roles":true})";
        Bytes input;
        assert(EncryptAdminRecord(state->keys, true, state->wireGeneration, 1,
                                  AdminRecord{request.operation, Bytes(reply.begin(), reply.end()), 0, request.sequence}, input));
        assert(DecryptData(state->keys.dataS2C, state->keys.prefixS2C, input.data(), input.size(), plaintext));
        assert(Native(path->session).ReceiveSessionAdmin(*state, plaintext));
        assert(pending.wait_for(std::chrono::milliseconds(250)) == std::future_status::ready && pending.get() == reply);

        for (unsigned index = 2; index <= 4; ++index) {
            path = newTransport();
            publish(path);
            pending = begin(index);
            assert(receive(1200));
            assert(recv(peer, reinterpret_cast<char*>(datagram), sizeof(datagram), 0) > 0);
            if (index == 2) publish({});
            if (index == 3) publish(newTransport());
            if (index == 4) runtime->Stop();
            assert(pending.wait_for(std::chrono::milliseconds(250)) == std::future_status::ready);
            assert(pending.get() == R"({"error":"session_changed"})");
            assert(!receive(500));
        }
        closesocket(peer);
        std::cout << "Windows session administration: same-transport reload, removal, replacement and stop passed\n";
    }
    static void RouteRefresh(Logger& logger, ConfigManager& source) {
        using Access = miga::v2::ProtocolV2SessionTestAccess;
        const auto runtime = Fixture(logger, source);
        auto& session = Native(runtime->config->ById(1)->transport->session);
        auto& other = Native(runtime->config->ById(2)->transport->session);
        const auto refresh = [&](const TunnelRouteCache::Route& route, bool resume) {
            auto updates = runtime->routes;
            updates[1] = route;
            runtime->ApplyRoutes(*runtime->config, std::move(updates));
            assert(Access::TakeResume(session) == resume);
            assert(!Access::TakeResume(other));
        };
        auto route = runtime->routes.at(1);
        ++route.revision;
        route.mtu = 1400;
        refresh(route, false);
        assert(Access::MaximumPayload(session) == 1372);

        ++route.revision;
        route.path.interfaceLuid = 42;
        refresh(route, true);
        ++route.revision;
        route.path.nextHop = htonl(0xc00002fe);
        refresh(route, true);
        ++route.revision;
        route.path.source = htonl(0xc0000202);
        refresh(route, true);

        refresh({{}, 0, ++route.revision, Clock::now()}, false);
        assert(!runtime->routes.at(1).mtu && Access::MaximumPayload(session) == 0);
        assert(runtime->routes.at(1).path == route.path);
        ++route.revision;
        refresh(route, false);
        refresh({{}, 0, ++route.revision, Clock::now()}, false);
        ++route.revision;
        route.path.nextHop = htonl(0xc00002fd);
        refresh(route, true);
    }
    static void Pump(Impl& runtime) {
        for (size_t i = 0; i < 100; ++i) {
            bool progress = false; std::function<void()> action;
            while (runtime.classifierCommands.Pop(action)) {action(); action = {}; progress = true;}
            while (runtime.networkCommands.Pop(action)) {action(); action = {}; progress = true;}
            if (!runtime.readyWaiting.empty()) {runtime.DrainReady(); progress = true;}
            if (!progress) return;
        }
        assert(false);
    }
    static void Check(bool value, const char* message) {
        if (!value) throw std::runtime_error(message);
    }
    template <class Predicate>
    static void WaitFor(Predicate&& predicate, const char* message, int milliseconds = 3000) {
        const auto deadline = Clock::now() + std::chrono::milliseconds(milliseconds);
        while (!predicate()) {
            if (Clock::now() >= deadline) throw std::runtime_error(message);
            Sleep(1);
        }
    }
    static OVERLAPPED* WaitReceive(OVERLAPPED* exclude = nullptr) {
        std::unique_lock lock(receiveMutex);
        const auto ready = [&] {
            for (const auto& item : receiveStates) if (item.first != exclude) return true;
            return false;
        };
        if (!receiveChanged.wait_for(lock, std::chrono::seconds(3), ready))
            throw std::runtime_error("network receive was not issued");
        for (const auto& item : receiveStates) if (item.first != exclude) return item.first;
        throw std::runtime_error("network receive is missing");
    }
    static void CompleteReceive(OVERLAPPED* operation, const std::vector<uint8_t>& bytes,
        const std::vector<WINDIVERT_ADDRESS>& addresses, bool failResult = false,
        DWORD resultError = ERROR_INVALID_HANDLE, DWORD declaredLength = 0,
        UINT addressLengthOverride = 0) {
        std::lock_guard lock(receiveMutex);
        auto found = receiveStates.find(operation);
        if (found == receiveStates.end()) throw std::runtime_error("receive operation is not pending");
        Check(addresses.size() <= 64, "too many receive addresses");
        auto& state = found->second;
        Check(bytes.size() <= state.capacity, "receive batch exceeds the buffer");
        if (!bytes.empty()) std::memcpy(state.bytes, bytes.data(), bytes.size());
        if (!addresses.empty()) std::memcpy(state.addresses, addresses.data(),
            addresses.size() * sizeof(WINDIVERT_ADDRESS));
        *state.addressLength = addressLengthOverride ? addressLengthOverride :
            static_cast<UINT>(addresses.size() * sizeof(WINDIVERT_ADDRESS));
        state.length = declaredLength ? declaredLength : static_cast<DWORD>(bytes.size());
        state.failResult = failResult;
        state.resultError = resultError;
        state.complete = true;
        SetEvent(operation->hEvent);
    }
#include "NetworkRuntimeBenchmark.inl"
    static void Receive(Impl& runtime, Packet packet) {
        packet.bytes = std::make_shared<std::vector<uint8_t>>(*packet.bytes);
        runtime.PacketReceived(packet.bytes->data(), packet.bytes->size(), packet.address);
    }
    static void AlternativeProtocol(Logger& logger, ConfigManager& source) {
        struct TestSession final : ClientSession {
            bool Start(uint32_t) override { return true; }
            void Stop() override {}
            void RequestResume() override {}
            void SetMaximumPayload(size_t) override {}
            uint32_t Overhead() const override { return 28; }
            bool HasAddress(uint32_t) const override { return true; }
            bool AcceptsPort(uint16_t port) const override { return port == 30200; }
            std::string Status() const override { return "ready"; }
            SessionStatus Details() const override { return {"ready", {}, 0, "test", false}; }
            const char* Send(uint8_t* packet, size_t size, uint32_t, DatagramOutput& output, Buffer&, bool&) override {
                output.prepare(output.context);
                return output.builder.Build(packet, size, output.source, output.destination, output.localPort,
                    30200, ++output.packetId, output.mtu, [&](const uint8_t* bytes, size_t length, size_t count, bool last) {
                        return output.submit(output.context, bytes, length, count, last);
                    }) ? nullptr : "test_failed";
            }
            DecodedPacket Decode(const uint8_t* packet, size_t size, uint16_t port, bool adminOnly,
                                 Buffer& decoded, std::string&) override {
                if (!AcceptsPort(port) || adminOnly) return {};
                decoded.assign(packet, packet + size);
                return {decoded.data(), decoded.size()};
            }
        };
        auto runtime = Fixture(logger, source);
        auto& transport = *runtime->config->servers[0].transport;
        const ProtocolProvider alternate{
            "test:", [](const json& version) { return version == "test"; },
            [](const std::string& text, ProfileInfo& profile, std::string*) {
                profile.identity = text.substr(5);
                return !profile.identity.empty();
            },
            [](const ServerConfig&, uint32_t, uintptr_t) -> std::shared_ptr<ClientSession> {
                return std::make_shared<TestSession>();
            }
        };
        const ProtocolProvider* providers[]{&miga::v2::provider, &alternate};
        const ProtocolRegistry registry(providers);
        ProfileInfo profile;
        const auto* provider = registry.Parse("test:fixture", profile);
        assert(provider == &alternate && provider == registry.Find("test"));
        assert(!registry.Find("unknown") && registry.Find("2.1") == &miga::v2::provider);
        assert(!protocols.Find("test") && !registry.Parse("test:", profile));
        const ProtocolProvider* duplicates[]{&alternate, &alternate};
        const ProtocolRegistry ambiguous(duplicates);
        assert(!ambiguous.Find("test") && !ambiguous.Parse("test:fixture", profile));
        transport.session = provider->create(runtime->config->servers[0].rules, transport.destination, INVALID_SOCKET);
        assert(!transport.session->Details().adminReady);
        const auto before = submissions.size();
        auto packet = MakePacket(false);
        runtime->Send(packet, {FlowRoute::Kind::Tunnel, transport.id, 0}, false);
        assert(submissions.size() == before + 1 && submissions.back().size() == 28 + packet.view.length);
        assert(Read16(submissions.back().data() + 22) == 30200);
        auto reply = MakePacket(false, 443, 5000);
        Write32(reply.bytes->data() + 12, 0xcb007101);
        Write32(reply.bytes->data() + 16, 0xc0000201);
        TunnelDatagram wrapper;
        Buffer outer;
        assert(wrapper.Build(reply.bytes->data(), reply.bytes->size(), transport.destination, htonl(0xc0000201),
            30200, transport.localPort, 1, 1500, [&](const uint8_t* bytes, size_t length, size_t, bool) {
                outer.assign(bytes, bytes + length);
                return true;
            }));
        PacketContext inbound{};
        runtime->PacketReceived(outer.data(), outer.size(), inbound);
        assert(submissions.size() == before + 2 && submissions.back().size() == reply.bytes->size());
        assert(Read16(submissions.back().data() + 22) == 5000);
        submissions.clear();
        std::cout << "Alternative protocol round trip passed" << std::endl;
    }
    static void NetworkFilterTests() {
        const char* error = nullptr;
        UINT position = 0;
        if (!WinDivertHelperCompileFilter(DirectIp::Filter, WINDIVERT_LAYER_NETWORK, nullptr, 0, &error, &position))
            throw std::runtime_error("WinDivert filter at " + std::to_string(position) + ": " + (error ? error : "invalid"));
        auto config = ConfigurationFixture();
        const auto split = DirectIp::NetworkFilter(config);
        config.dnsResolverEnabled = true;
        Check(DirectIp::NetworkFilter(config) == DirectIp::Filter, "resolver needs reverse translation");
        config.dnsResolverEnabled = false;
        config.fullRoutingServerId = 1;
        Check(DirectIp::NetworkFilter(config) == DirectIp::Filter, "full routing needs inbound checks");
        config.fullRoutingServerId = 0;
        const auto captured = [](const Packet& packet, const char* filter = DirectIp::Filter) {
            const auto address = ToWinDivert(packet.address);
            return WinDivertHelperEvalFilter(filter, packet.bytes->data(),
                static_cast<UINT>(packet.bytes->size()), &address) != FALSE;
        };
        for (size_t count : {0, 2, 128, 129}) {
            config.inboundPorts.clear();
            for (size_t i = count; i; --i) config.inboundPorts.emplace(static_cast<uint16_t>(60000 + i), i);
            const auto filter = DirectIp::NetworkFilter(config);
            if (!WinDivertHelperCompileFilter(filter.c_str(), WINDIVERT_LAYER_NETWORK, nullptr, 0, &error, &position))
                throw std::runtime_error("split filter at " + std::to_string(position) + ": " + (error ? error : "invalid"));
            if (count == 2) Check(filter == split, "tunnel order must not affect the filter");
            auto packet = MakePacket(false, 20001, 60001);
            packet.address.Outbound = 0;
            Check(captured(packet, filter.c_str()) == (count != 0), "first tunnel port");
            Write16(packet.bytes->data() + 22, static_cast<uint16_t>(60000 + count));
            Check(captured(packet, filter.c_str()) == (count != 0), "last tunnel port");
        }
        for (bool tcp : {true, false}) {
            auto packet = MakePacket(tcp);
            auto* data = packet.bytes->data();
            Write32(data + 12, 0xc0a80102);
            for (uint32_t boundary : {0x0a000000u, 0x0b000000u, 0x7f000000u, 0x80000000u, 0xa9fe0000u,
                    0xa9ff0000u, 0xac100000u, 0xac200000u, 0xc0a80000u, 0xc0a90000u, 0xe0000000u,
                    0xf0000000u, 0xffffffffu, 0xc6120000u, 0xc6140000u}) {
                for (auto ip : {boundary - 1, boundary}) {
                    Write32(data + 16, ip);
                    Check(captured(packet) == !Local(ip), "IPv4 filter disagrees with local routing");
                    Check(captured(packet, split.c_str()) == captured(packet), "split outbound IPv4 changed");
                }
            }
            Write32(data + 16, 0x7f000001);
            packet.address.Loopback = 1;
            Check(!captured(packet), "localhost bypass");
            packet.address.Loopback = 0;
            Write32(data + 16, 0xc0a80101);
            Write16(data + 22, 53);
            Check(captured(packet) == !tcp, "local UDP DNS must reach the resolver");
            Write16(data + 22, 5000);
            packet.address.Outbound = 0;
            Check(captured(packet), "private unicast reply may need reverse translation");
            for (auto ip : {0xe00000fbu, 0xffffffffu}) {
                Write32(data + 16, ip);
                Check(!captured(packet), "local multicast and broadcast bypass");
                Write32(data + 12, 0xcb007101);
                Check(captured(packet), "public source must reach full routing checks");
                Write32(data + 12, 0xc0a80102);
            }
            Write32(data + 16, 0xc0a80103);
            Write32(data + 12, 0xcb007101);
            Check(captured(packet), "public TCP or UDP and tunnel replies");
            Check(!captured(packet, split.c_str()), "direct inbound must bypass split capture");
            if (tcp) {
                for (auto flags : {0x10, 0x18, 0x11, 0x04}) {
                    data[33] = static_cast<uint8_t>(flags);
                    Check(captured(packet, split.c_str()) == ((flags & 5) != 0), "inbound TCP close flags");
                }
                data[33] = 0x10;
            } else {
                Write16(data + 20, 53);
                Check(captured(packet, split.c_str()), "split DNS reply");
            }
            for (auto port : {67, 68}) {
                Write16(data + 20, static_cast<uint16_t>(port));
                Check(captured(packet) == tcp, "IPv4 DHCP exclusion only applies to UDP");
            }
            auto& v6 = *packet.bytes;
            v6.assign(tcp ? 60 : 48, 0);
            v6[0] = 0x60; v6[5] = tcp ? 20 : 8; v6[6] = tcp ? 6 : 17; v6[7] = 64;
            if (tcp) v6[52] = 0x50;
            else v6[45] = 8;
            packet.address.IPv6 = 1;
            for (bool outbound : {false, true}) {
                packet.address.Outbound = outbound;
                v6[outbound ? 8 : 24] = 0x20;
                Write16(v6.data() + 40, 5000); Write16(v6.data() + 42, 443);
                v6[outbound ? 24 : 8] = 0x20;
                Check(captured(packet, split.c_str()) == outbound, "split IPv6 direction");
                if (!outbound && tcp) {
                    v6[53] = 0x11;
                    Check(captured(packet, split.c_str()), "IPv6 FIN");
                    v6[53] = 0;
                }
                for (auto prefix : {0, 0x1f, 0x20, 0x3f, 0x40, 0xfd, 0xfe, 0xff}) {
                    v6[outbound ? 24 : 8] = static_cast<uint8_t>(prefix);
                    Check(captured(packet) == ((prefix & 0xe0) == 0x20), "IPv6 remote address filter");
                }
                v6[outbound ? 24 : 8] = 0xfd;
                Write16(v6.data() + (outbound ? 42 : 40), 53);
                Check(captured(packet) == !tcp, "IPv6 local DNS exception");
                Check(captured(packet, split.c_str()) == !tcp, "split IPv6 DNS exception");
            }
        }
    }
    static void Run() {
        NetworkFilterTests();
        Logger logger; logger.enable(LOGGER_LEVEL_NONE, false); ConfigManager source(&logger);
        AlternativeProtocol(logger, source);
        RouteRefresh(logger, source);
        V2PendingTests(logger, source);
        SummaryPreservesPendingTests(logger, source);
        SnapshotFamilyTests();
        DiagnosticObservationTests();
        FullRoutingDiagnosticTests(logger, source);
        {
            auto runtime = Fixture(logger, source);
            auto owner = Identity(1299, "chrome.exe");
            runtime->diagnostics.Configure(owner, 2, true);
            auto packet = MakePacket(false, 5299);
            runtime->directory.Observe(packet.view.tuple,
                std::make_shared<const SocketOwner>(SocketOwner{owner, 45, 100}), Clock::now());
            const auto before = submissions.size();
            Receive(*runtime, packet);
            Pump(*runtime);
            Check(submissions.size() == before + 1 && Read16(submissions.back().data() + 22) == 20001,
                "Split keeps unregistered traffic of the probe process on its normal server");
            submissions.resize(before);
        }
        {
            auto diagnostic = Fixture(logger, source);
            diagnostic->config->dnsResolverEnabled = true;
            diagnostic->config->dnsResolverReserveRange = true;
            auto owner = Identity(1203, "miga_diagnostics.exe");
            diagnostic->diagnostics.Configure(owner, 2, true);
            diagnostic->diagnostics.registrations_.insert((17u << 16) | 5203u);
            diagnostic->diagnostics.MarkPort(17, 5203);
            auto probe = MakePacket(false, 5203, 47901);
            probe.bytes->resize(48);
            Write16(probe.bytes->data() + 2, 48);
            Write16(probe.bytes->data() + 24, 28);
            Write32(probe.bytes->data() + 16, 0xc6120001);
            assert(probe.view.Read(probe.bytes->data(), probe.bytes->size()));
            diagnostic->directory.Observe(probe.view.tuple,
                std::make_shared<const SocketOwner>(SocketOwner{owner, 40, 100}), Clock::now());

            const auto before = submissions.size();
            Receive(*diagnostic, probe);
            Pump(*diagnostic);
            assert(submissions.size() == before + 1);
            const auto& outer = submissions.back();
            assert(Read16(outer.data() + 22) == 20002);
            const auto session = Native(diagnostic->config->ById(2)->transport->session).Snapshot();
            miga::v2::Bytes inner;
            assert(miga::v2::DecryptData(session->keys.dataC2S, session->keys.prefixC2S,
                outer.data() + 28, outer.size() - 28, inner));
            assert(inner.size() == 48 && Read32(inner.data() + 16) == 0xc6120001);
            assert(Read16(inner.data() + 22) == 47901);
            submissions.resize(before);
        }
        {
            auto diagnostic = Fixture(logger, source);
            auto owner = Identity(1202, "other.exe");
            diagnostic->diagnostics.Configure(owner, 2, false);
            auto packet = MakePacket(true, 5201);
            diagnostic->directory.Observe(packet.view.tuple,
                std::make_shared<const SocketOwner>(SocketOwner{owner, 38, 100}), Clock::now());
            AsyncTunnelSender::Api api; api.send = PendingSend; api.result = SendResult; api.cancel = CancelSend;
            diagnostic->tunnel.SetApi(api);
            Receive(*diagnostic, packet); Pump(*diagnostic);
            assert(diagnostic->diagnostics.submitted_ == 1 && diagnostic->diagnostics.completed_ == 0);
            assert(diagnostic->diagnostics.rejected_ == 0 && pendingSends.size() == 1);
            SetEvent(pendingSends.begin()->first->hEvent); diagnostic->tunnel.Reap();
            assert(diagnostic->diagnostics.completed_ == 1 && pendingSends.empty());
            Receive(*diagnostic, packet);
            assert(diagnostic->diagnostics.submitted_ == 2 && pendingSends.size() == 1);
            diagnostic->tunnel.RequestStop(); diagnostic->tunnel.Drain();
            assert(diagnostic->diagnostics.completed_ == 1 && diagnostic->diagnostics.rejected_ == 1);
            assert(diagnostic->tunnel.Reset());
            Receive(*diagnostic, packet);
            const auto oldSession = diagnostic->diagnostics.session_;
            diagnostic->diagnostics.Configure(owner, 2, false);
            diagnostic->tunnel.RequestStop(); diagnostic->tunnel.Drain();
            diagnostic->diagnostics.Submitted(oldSession);
            diagnostic->diagnostics.RejectBeforeSend(oldSession);
            assert(diagnostic->diagnostics.submitted_ == 0 && diagnostic->diagnostics.completed_ == 0);
            assert(diagnostic->diagnostics.rejected_ == 0 && diagnostic->diagnostics.preSendRejected_ == 0);
            diagnostic->diagnostics.RejectBeforeSend(diagnostic->diagnostics.session_);
            assert(diagnostic->diagnostics.preSendRejected_ == 1 && diagnostic->diagnostics.submitted_ == 0);
            Receive(*diagnostic, packet);
            assert(diagnostic->diagnostics.submitted_ == 1 && diagnostic->diagnostics.rejected_ == 1);
            diagnostic->diagnostics.Configure(owner, 2, false);
            auto oversize = MakePacket(false, 5202);
            oversize.bytes->resize(64, 0); Write16(oversize.bytes->data() + 2, 64); Write16(oversize.bytes->data() + 24, 44);
            assert(oversize.view.Read(oversize.bytes->data(), oversize.bytes->size()));
            diagnostic->diagnostics.mss_ = true; diagnostic->diagnostics.probePort_ = 5202;
            diagnostic->routes[2].mtu = 68;
            diagnostic->directory.Observe(oversize.view.tuple,
                std::make_shared<const SocketOwner>(SocketOwner{owner, 39, 100}), Clock::now());
            Receive(*diagnostic, oversize); Pump(*diagnostic);
            assert(diagnostic->diagnostics.preSendRejected_ == 1 && diagnostic->diagnostics.submitted_ == 0);
            assert(diagnostic->diagnostics.rejected_ == 0);
        }
        {
            auto diagnostic = Fixture(logger, source);
            auto owner = Identity(1201, "miga_diagnostics.exe");
            diagnostic->diagnostics.Configure(owner, 2, true);
            diagnostic->diagnostics.registrations_.insert((17u << 16) | 5200u);
            diagnostic->diagnostics.MarkPort(17, 5200);
            auto probe = MakePacket(false, 5200);
            diagnostic->directory.Observe(probe.view.tuple,
                std::make_shared<const SocketOwner>(SocketOwner{owner, 37, 100}), Clock::now());
            Receive(*diagnostic, probe);
            Pump(*diagnostic);
            assert(submissions.size() == 1 && Read16(submissions.back().data() + 22) == 20002);
            auto direct = MakePacket(false, probe.view.tuple.remotePort, probe.view.tuple.localPort);
            Write32(direct.bytes->data() + 12, probe.view.tuple.remoteIp);
            Write32(direct.bytes->data() + 16, probe.view.tuple.localIp);
            direct.address.Outbound = 0;
            Receive(*diagnostic, direct);
            assert(submissions.size() == 1);
            diagnostic->diagnostics.sequencePort_ = 5200;
            probe.bytes->resize(30); Write16(probe.bytes->data() + 2, 30); Write16(probe.bytes->data() + 24, 10);
            (*probe.bytes)[28] = 0; (*probe.bytes)[29] = 0;
            assert(probe.view.Read(probe.bytes->data(), probe.bytes->size()));
            diagnostic->diagnostics.ObserveProbe(probe.view.tuple, probe.bytes->data(), probe.bytes->size());
            diagnostic->diagnostics.ObserveProbe(probe.view.tuple, probe.bytes->data(), probe.bytes->size());
            auto options = diagnostic->diagnostics.Options(probe.view.tuple, 2, probe.bytes->data(), probe.bytes->size());
            assert(options.sequence == 1);
            diagnostic->diagnostics.Submitted(options.session);
            diagnostic->diagnostics.Sent(options.session, true, options.sequence);
            diagnostic->diagnostics.Submitted(options.session);
            diagnostic->diagnostics.Sent(options.session, true, options.sequence);
            diagnostic->diagnostics.Submitted(options.session + 1);
            diagnostic->diagnostics.Sent(options.session + 1, true, 2);
            diagnostic->diagnostics.Submitted(options.session);
            diagnostic->diagnostics.Sent(options.session, false, 3);
            assert(diagnostic->diagnostics.submitted_ == diagnostic->diagnostics.completed_ + diagnostic->diagnostics.rejected_);
            assert(diagnostic->diagnostics.capturedSequences_.size() == 1);
            assert(diagnostic->diagnostics.completedSequences_.size() == 1);
            (*probe.bytes)[28] = 255; (*probe.bytes)[29] = 255;
            assert(diagnostic->diagnostics.Options(probe.view.tuple, 2, probe.bytes->data(), 30).sequence == 65536);
            (*probe.bytes)[0] = 0x4f;
            assert(!diagnostic->diagnostics.Options(probe.view.tuple, 2, probe.bytes->data(), 30).sequence);
            assert(!diagnostic->diagnostics.Options(probe.view.tuple, 2, probe.bytes->data(), 19).sequence);
            auto different = probe.view.tuple;
            different.remotePort++;
            assert(diagnostic->diagnostics.Options(probe.view.tuple, 2).session);
            assert(!diagnostic->diagnostics.Options(different, 2).session);
            assert(!diagnostic->diagnostics.Options(probe.view.tuple, 1).session);
            FlowRoute isolated;
            assert(!diagnostic->diagnostics.Route(Identity(1201, "replacement.exe"), isolated, probe.view.tuple));
            diagnostic->diagnostics.load.Configure({{"run", "000000000000007b"}, {"step", 1}, {"direction", 0}, {"rate", 10}, {"seconds", 1}});
            probe.bytes->resize(60); (*probe.bytes)[0] = 0x45;
            Write16(probe.bytes->data() + 2, 60); Write16(probe.bytes->data() + 24, 40);
            miga::diagnostics::Probe loadProbe{123, 1, 0, 0};
            miga::diagnostics::WriteProbe(probe.bytes->data() + 28, 32, loadProbe);
            assert(probe.view.Read(probe.bytes->data(), probe.bytes->size()));
            diagnostic->diagnostics.ObserveProbe(probe.view.tuple, probe.bytes->data(), probe.bytes->size());
            const auto loadOptions = diagnostic->diagnostics.Options(probe.view.tuple, 2, probe.bytes->data(), probe.bytes->size());
            assert(loadOptions.probe.run == 123 && loadOptions.probe.step == 1);
            assert(diagnostic->diagnostics.load.Snapshot()["captured"]["unique"] == 1);
            diagnostic->diagnostics.load.Configure({{"run", "000000000000007b"}, {"step", 2}, {"direction", 0}, {"rate", 10}, {"seconds", 1}});
            diagnostic->diagnostics.load.Record(miga::diagnostics::LoadCounters::WireSent, loadOptions.probe);
            assert(diagnostic->diagnostics.load.Snapshot()["wire_sent"]["unique"] == 0);
            diagnostic->diagnostics.Stop();
            assert(!diagnostic->diagnostics.load.enabled);
            assert(!diagnostic->diagnostics.enabled && !diagnostic->diagnostics.TracksPort(probe.view.tuple));
            Receive(*diagnostic, probe);
            Pump(*diagnostic);
            assert(submissions.size() == 2 && submissions.back().size() == probe.view.length);
            submissions.clear();
        }
        auto runtime = Fixture(logger, source);
        auto packet = MakePacket(true);
        auto owner = runtime->directory.Observe(packet.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(100, "chrome.exe"), 10, 100}), Clock::now());
        Receive(*runtime, packet); assert(runtime->pendingPackets == 1); Pump(*runtime);
        assert(runtime->pendingPackets == 0 && submissions.size() == 1);
        auto encrypted = submissions.back();
        assert(lastSubmissionOutbound && Read32(encrypted.data() + 12) == 0xc0000201 &&
            Read32(encrypted.data() + 16) == 0xc6336401);
        const auto sentState = Native(runtime->config->servers[0].transport->session).Snapshot();
        miga::v2::Bytes plain;
        assert(miga::v2::DecryptData(sentState->keys.dataC2S, sentState->keys.prefixC2S, encrypted.data() + 28, encrypted.size() - 28, plain));
        assert(plain[9] == 6 && Read32(plain.data() + 24) == 123);
        runtime->directory.Close(packet.view.tuple, 10, 100, 220, Clock::now());
        packet.address.Timestamp = 230;
        Receive(*runtime, packet); assert(submissions.size() == 2 && runtime->pendingPackets == 0);
        auto newSyn = MakePacket(true, 5000, 443, 124); newSyn.address.Timestamp = 240;
        Receive(*runtime, newSyn); Pump(*runtime); assert(runtime->pendingPackets == 1);
        auto ack = MakePacket(true); (*ack.bytes)[33] = 16; ack.address.Timestamp = 250;
        assert(ack.view.Read(ack.bytes->data(), ack.bytes->size()));
        Receive(*runtime, ack); assert(submissions.size() == 3 && runtime->pendingPackets == 1);
        auto separate = MakePacket(true, 5001);
        runtime->directory.Observe(separate.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(200, "unrelated.exe"), 20, 100}), Clock::now());
        Receive(*runtime, separate); Pump(*runtime);
        assert(submissions.back().size() == 40 && Read32(submissions.back().data() + 16) == 0xcb007101);
        runtime->directory.Observe(newSyn.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(200, "unrelated.exe"), 30, 235}), Clock::now());
        runtime->RetryPort(PortKey(newSyn.view.tuple)); Pump(*runtime);
        assert(runtime->pendingPackets == 0 && submissions.back().size() == 40);
        assert(Read32(submissions.back().data() + 24) == 124);
        auto translated = MakePacket(true, 5002);
        auto translatedOwner = runtime->directory.Observe(translated.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(300, "other.exe"), 40, 100}), Clock::now());
        assert(runtime->flows.Commit(translated.view, 200, {{FlowRoute::Kind::Tunnel, 2, 0xcb007150}, translatedOwner}, Clock::now()));
        auto wire = translated.view.tuple; wire.remoteIp = 0xcb007150;
        assert(runtime->flows.Reverse(wire, 2, 210, Clock::now()) == 0xcb007101);
        assert(!runtime->flows.Reverse(wire, 1, 210, Clock::now()));
        runtime->routes[2] = {};
        Receive(*runtime, translated); assert(runtime->routeWaiting.size() == 1);
        runtime->routes[2] = {{htonl(0xc0000201)}, 1500, runtime->windowsRoutes.Revision(), Clock::now()};
        runtime->ResumeRoutes(); assert(runtime->routeWaiting.empty());
        auto reply = MakePacket(true, 443, 5002);
        Write32(reply.bytes->data() + 12, 0xcb007150); Write32(reply.bytes->data() + 16, 0xc0000201);
        (*reply.bytes)[33] = 16;
        const auto replyState = Native(runtime->config->servers[1].transport->session).Snapshot();
        Write32(reply.bytes->data() + 16, 0x0a420001);
        WinDivertHelperCalcChecksums(reply.bytes->data(), static_cast<UINT>(reply.bytes->size()), nullptr, 0);
        miga::v2::Bytes replyPayload;
        assert(miga::v2::EncryptData(replyState->keys.dataS2C, replyState->keys.prefixS2C, reply.bytes->data(), reply.bytes->size(), replyPayload));
        TunnelDatagram wrapper;
        std::vector<uint8_t> outer;
        assert(wrapper.Build(replyPayload.data(), replyPayload.size(), htonl(0xc6336402), htonl(0xc0000201),
            20002, 60002, 1, 1500, [&](const uint8_t* data, size_t length, size_t count, bool) {
                assert(count == 1); outer.assign(data, data + length); return true;
            }));
        PacketContext inbound{}; inbound.Timestamp = 250;
        inbound.Network = {21, 5};
        runtime->PacketReceived(outer.data(), outer.size(), inbound);
        assert(!lastSubmissionOutbound && lastInterface.IfIdx == 21 && lastInterface.SubIfIdx == 5);
        assert(Read32(submissions.back().data() + 16) == 0xc0000201);
        assert(submissions.back().size() == 40 && Read32(submissions.back().data() + 12) == 0xcb007101);
        InternetChecksum checksum; checksum.Add(submissions.back().data(), 20); assert(checksum.Value() == 0);
        auto unknown = MakePacket(false, 5003);
        Receive(*runtime, unknown); Pump(*runtime); assert(runtime->pendingPackets == 1);
        auto& group = runtime->waiting.at(FlowKey::From(unknown.view.tuple));
        group.packets.front().received -= std::chrono::seconds(6);
        runtime->waitingDeadlines.Set(FlowKey::From(unknown.view.tuple), Clock::now());
        runtime->ExpireWaiting(); assert(runtime->pendingPackets == 0 && submissions.back().size() == 29);
        auto ordered = MakePacket(false, 5500);
        runtime->directory.Observe(ordered.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(200, "unrelated.exe"), 50, 100}), Clock::now());
        const auto firstSubmission = submissions.size();
        for (uint8_t i = 0; i < 200; ++i) {(*ordered.bytes)[28] = i; Receive(*runtime, ordered);}
        assert(runtime->pendingPackets == 200); Pump(*runtime);
        assert(submissions.size() == firstSubmission + 200);
        for (size_t i = 0; i < 200; ++i) assert(submissions[firstSubmission + i][28] == i);
        runtime->config->servers[0].rules.domainRules = {"example.com"}; runtime->config->Index();
        auto observedDns = DnsPacket(5555, true, {0xcb007160});
        const auto beforeDns = submissions.size(); Receive(*runtime, observedDns);
        assert(submissions.size() == beforeDns + 1 && submissions.back() == *observedDns.bytes);
        Pump(*runtime);
        assert(runtime->dns.Select(*runtime->config, "unrelated.exe", 0xcb007160, Clock::now())->transport->id == 1);
        DelayedConnect(*runtime);
        V2SessionAddressTests(logger, source);
        DualStackSessionTests(logger, source);
        UnicodeProcessRules();
        DnsTests();
        ReloadTests(logger, source);
        NoActiveServersTests(logger, source);
        SocketOwnerTests(logger, source);
        PacketOutputTests(logger, source);
        LocalDnsTests(logger, source);
        SyntheticDnsNetworkTests(logger, source);
        ResolverReloadTests(logger, source);
        FilterReloadTests(logger, source);
        FullRoutingTests(logger, source);
        PacketDelayTests();
        BootstrapDnsTests(logger, source);
        BatchErrorTests(logger, source);
        BatchUnusableTests(logger, source);
        LoopTests(logger, source);
        std::cout << "Network runtime routing and DNS tests passed\n";
    }
    static void DelayedConnect(Impl& runtime) {
        auto process = Identity(3476, "unrelated.exe");
        auto syn = MakePacket(true, 57759);
        auto now = Clock::now();
        runtime.directory.Observe({6, 0, 57759, 0, 0}, std::make_shared<const SocketOwner>(
            SocketOwner{process, 145541, 100, false, SocketOrigin::Bind}), now);
        const auto before = submissions.size();
        Receive(runtime, syn);
        Pump(runtime);
        assert(submissions.size() == before + 1 && submissions.back() == *syn.bytes);

        runtime.directory.Observe(syn.view.tuple, std::make_shared<const SocketOwner>(
            SocketOwner{process, 145557, 190, false, SocketOrigin::Connect}), now);
        auto reply = MakePacket(true, 443, 57759, 500);
        reply.address.Outbound = 0;
        reply.address.Timestamp = 210;
        Write32(reply.bytes->data() + 12, syn.view.tuple.remoteIp);
        Write32(reply.bytes->data() + 16, syn.view.tuple.localIp);
        Write32(reply.bytes->data() + 28, 124);
        (*reply.bytes)[33] = 18;
        Receive(runtime, reply);
        assert(submissions.size() == before + 2 && submissions.back() == *reply.bytes);

        auto ack = MakePacket(true, 57759, 443, 124);
        ack.address.Timestamp = 211;
        Write32(ack.bytes->data() + 28, 501);
        (*ack.bytes)[33] = 16;
        Receive(runtime, ack);
        assert(runtime.pendingPackets == 0 && submissions.size() == before + 3 && submissions.back() == *ack.bytes);
    }
    static void V2PendingTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        auto& server = runtime->config->servers[0];
        miga::v2::Invitation invitation;
        server.transport->session = std::make_shared<miga::v2::V2Transport>(invitation, server.transport->destination, INVALID_SOCKET);
        auto packet = MakePacket(false); const auto before = submissions.size();
        for (size_t i = 0; i < 1025; ++i) runtime->Send(packet, {FlowRoute::Kind::Tunnel, server.transport->id, 0}, false);
        assert(runtime->sessionWaiting.size() == 1024 && runtime->sessionWaitingBytes == 1024 * packet.view.length);
        assert(submissions.size() == before);
        for (auto& pending : runtime->sessionWaiting) pending.packet.received -= std::chrono::seconds(31);
        for (size_t i = 0; i < 8; ++i) runtime->DrainSessions();
        assert(runtime->sessionWaiting.empty() && runtime->sessionWaitingBytes == 0 && submissions.size() == before);
    }
    static void DualStackSessionTests(Logger& logger, ConfigManager& source) {
        using namespace miga::v2;
        for (const bool supported : {false, true}) for (const auto protocol : {6, 17}) {
            auto runtime = Fixture(logger, source);
            auto& session = Native(runtime->config->ById(1)->transport->session);
            ProtocolV2SessionTestAccess::Ready(session, 20001, supported);
            const auto state = session.Snapshot();
            const auto roundTrip = [&](Packet packet, bool ipv6) {
                runtime->directory.Observe(packet.view.tuple,
                    std::make_shared<const SocketOwner>(SocketOwner{Identity(100, "chrome.exe"), 10, 100}), Clock::now());
                const auto before = submissions.size();
                Receive(*runtime, packet);
                Pump(*runtime);
                if (ipv6 && !supported) { assert(submissions.size() == before); return; }
                assert(submissions.size() == before + 1);
                const auto& wire = submissions.back();
                Bytes plain;
                assert(DecryptData(state->keys.dataC2S, state->keys.prefixC2S, wire.data() + 28, wire.size() - 28, plain));
                assert(plain.size() == packet.bytes->size());
                if (ipv6) {
                    assert(plain[0] == 0x8a && Get32(plain.data() + 20) == 0x0a420002);
                    std::swap_ranges(plain.begin() + 8, plain.begin() + 24, plain.begin() + 24);
                } else {
                    assert(plain[0] == 0x45 && Get32(plain.data() + 12) == 0x0a420001);
                    assert(Get32(plain.data() + 16) == 0xcb007101 && plain[9] == protocol);
                    std::swap_ranges(plain.begin() + 12, plain.begin() + 16, plain.begin() + 16);
                }
                const size_t header = ipv6 ? 40 : 20;
                Write16(plain.data() + header, 443); Write16(plain.data() + header + 2, 5000);
                if (protocol == 6) plain[header + 13] = 0x12;
                if (!ipv6) WinDivertHelperCalcChecksums(plain.data(), static_cast<UINT>(plain.size()), nullptr, 0);
                Bytes response;
                assert(EncryptData(state->keys.dataS2C, state->keys.prefixS2C, plain.data(), plain.size(), response));
                TunnelDatagram wrapper;
                Bytes outer;
                assert(wrapper.Build(response.data(), response.size(), htonl(0xc6336401), htonl(0xc0000201),
                    20001, 60001, 1, 1500, [&](const uint8_t* bytes, size_t length, size_t, bool) {
                        outer.assign(bytes, bytes + length); return true;
                    }));
                PacketContext address{}; address.Timestamp = 250;
                runtime->PacketReceived(outer.data(), outer.size(), address);
                assert(submissions.size() == before + 2);
                const auto& reply = submissions.back();
                assert(reply.size() == packet.bytes->size());
                assert(Read16(reply.data() + header) == 443 && Read16(reply.data() + header + 2) == 5000);
                if (ipv6) {
                    assert(reply[0] == 0x6a);
                    assert(std::equal(packet.bytes->begin() + 8, packet.bytes->begin() + 24, reply.begin() + 24));
                } else {
                    assert(reply[0] == 0x45 && Read32(reply.data() + 16) == 0xc0000201);
                    assert(Read32(reply.data() + 12) == 0xcb007101 && reply[9] == protocol);
                    if (protocol == 17) assert(reply[28] == 42);
                }
                submissions.resize(before);
            };
            auto packet = MakePacket(protocol == 6);
            packet.address.IPv6 = 1;
            auto& data = *packet.bytes;
            data.assign(protocol == 6 ? 60 : 48, 0);
            data[0] = 0x6a; data[5] = uint8_t(data.size() - 40); data[6] = uint8_t(protocol); data[7] = 64;
            data[8] = 0x20; data[9] = 1; data[23] = 8; data[24] = 0x26; data[39] = 1;
            Write16(data.data() + 40, 5000); Write16(data.data() + 42, 443);
            if (protocol == 6) { data[52] = 0x50; data[53] = 2; }
            else data[45] = 8;
            assert(packet.view.Read(data.data(), data.size()));
            roundTrip(std::move(packet), true);
            roundTrip(MakePacket(protocol == 6), false);
        }
    }

    static void V2SessionAddressTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        const auto* server = runtime->config->ById(2);
        assert(server && server->transport->session);
        auto& session = Native(server->transport->session);
        miga::v2::ProtocolV2SessionTestAccess::Ready(session, 20002);
        const auto state = session.Snapshot();
        const auto deliver = [&](uint32_t address) {
            auto reply = MakePacket(true, 443, 5002);
            Write32(reply.bytes->data() + 12, 0xcb007150);
            Write32(reply.bytes->data() + 16, address);
            (*reply.bytes)[33] = 16;
            WinDivertHelperCalcChecksums(reply.bytes->data(), static_cast<UINT>(reply.bytes->size()), nullptr, 0);
            miga::v2::Bytes payload;
            assert(miga::v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C,
                reply.bytes->data(), reply.bytes->size(), payload));
            TunnelDatagram wrapper;
            std::vector<uint8_t> outer;
            assert(wrapper.Build(payload.data(), payload.size(), htonl(0xc6336402), htonl(0xc0000201),
                20002, 60002, 1, 1500, [&](const uint8_t* data, size_t length, size_t count, bool) {
                    assert(count == 1);
                    outer.assign(data, data + length);
                    return true;
                }));
            PacketContext inbound{}; inbound.Timestamp = 250;
            runtime->PacketReceived(outer.data(), outer.size(), inbound);
        };
        const auto before = submissions.size();
        deliver(0x0a420002);
        assert(submissions.size() == before);
        deliver(0x0a420001);
        assert(submissions.size() == before + 1);
        assert(submissions.back().size() == 40 && Read32(submissions.back().data() + 16) == 0xc0000201);
        submissions.resize(before);
    }
    static void SnapshotFamilyTests() {
        WindowsSnapshot snapshot;
        const auto owner = Identity(100, "chrome.exe");
        const SocketTuple v4{6, 0xc0000201, 5000, 0xcb007101, 443};
        SocketTuple v6{6, 0, 5000, 0, 443, true};
        v6.local6[0] = 0x20;
        v6.remote6[0] = 0x26;
        snapshot.entries.push_back({v4, owner->pid});
        const auto index = snapshot.MakeIndex();
        assert(snapshot.Contains(index, v4, owner) == true);
        assert(snapshot.Contains(index, v6, owner) == false);
        snapshot.ipv6Error = ERROR_INSUFFICIENT_BUFFER;
        assert(snapshot.Contains(index, v4, owner) == true);
        assert(!snapshot.Contains(index, v6, owner).has_value());
    }

    static void DiagnosticObservationTests() {
        DiagnosticSession diagnostics;
        const auto owner = Identity(102, "miga_diagnostics.exe");
        const auto unrelated = Identity(202, "unrelated.exe");
        diagnostics.Configure(owner, 1, true);
        const SocketTuple target{17, 0xc0000202, 53531, 0xc0000201, 47901};
        auto other = target;
        ++other.remotePort;
        diagnostics.registrations_.insert((uint32_t(target.protocol) << 16) | target.localPort);
        const FlowRoute chosen{FlowRoute::Kind::Tunnel, 1, 0};
        const FlowRoute another{FlowRoute::Kind::Tunnel, 2, 0};
        diagnostics.Observe(target, owner, chosen, "previous_step");
        assert(diagnostics.BeginObservation(target)["ok"] == true);
        diagnostics.Observe(target, unrelated, chosen, "unrelated_owner");
        diagnostics.Observe(other, owner, chosen, "unrelated_endpoint");
        diagnostics.ObserveUnowned(other);
        const auto empty = diagnostics.EndObservation();
        assert(empty["ok"] == true && empty["captured"] == 0 && empty["unowned"] == 0 && empty["flows"].empty());

        assert(diagnostics.BeginObservation(target)["ok"] == true);
        diagnostics.ObserveUnowned(target);
        diagnostics.Observe(target, owner, another, "other_server");
        diagnostics.Observe(target, owner, chosen, "selected_server");
        const auto result = diagnostics.EndObservation();
        assert(result["ok"] == true && result["captured"] == 2 && result["unowned"] == 1);
        assert(result["flows"].size() == 1 && result["flows"][0]["server_id"] == 1 &&
            result["flows"][0]["reason"] == "selected_server");
    }
    static void SummaryPreservesPendingTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        auto& server = runtime->config->servers[0];
        server.transport->session = std::make_shared<miga::v2::V2Transport>(
            miga::v2::Invitation{}, server.transport->destination, INVALID_SOCKET);
        auto packet = MakePacket(false);
        const auto before = submissions.size();
        runtime->Send(packet, {FlowRoute::Kind::Tunnel, server.transport->id, 0}, false);
        assert(runtime->sessionWaiting.size() == 1 && runtime->sessionWaitingBytes == packet.view.length);

        miga::v2::Bytes first(28), second(28), complete;
        for (auto* fragment : {&first, &second}) {
            std::copy_n(packet.bytes->begin(), 20, fragment->begin());
            Write16(fragment->data() + 2, static_cast<uint16_t>(fragment->size()));
        }
        Write16(first.data() + 6, 0x2000);
        Write16(second.data() + 6, 1);
        first[20] = 0x56; second[20] = 0x78;
        using Result = miga::v2::Ipv4Reassembler::Result;
        for (auto* assembler : {&runtime->reassembler, &runtime->innerReassembler})
            assert(assembler->Add(first.data(), first.size(), complete) == Result::Waiting);

        runtime->lastSummary = Clock::now() - std::chrono::seconds(5);
        runtime->Summary();
        assert(runtime->sessionWaiting.size() == 1 && runtime->sessionWaitingBytes == packet.view.length);
        for (auto* assembler : {&runtime->reassembler, &runtime->innerReassembler}) {
            assert(assembler->Add(second.data(), second.size(), complete) == Result::Complete);
            assert(complete.size() == 36 && complete[20] == 0x56 && complete[28] == 0x78);
        }

        miga::v2::ProtocolV2SessionTestAccess::Ready(Native(server.transport->session), 20000);
        runtime->DrainSessions();
        assert(runtime->sessionWaiting.empty() && runtime->sessionWaitingBytes == 0);
        assert(submissions.size() == before + 1);
        submissions.resize(before);
    }
    static void ReloadTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        AsyncTunnelSender::Api api; api.send = PendingSend; api.result = SendResult; api.cancel = CancelSend;
        runtime->reinject.SetApi(api); runtime->tunnel.SetApi(api);
        auto packet = MakePacket(false);
        runtime->Send(packet, {}, false);
        runtime->Send(packet, {FlowRoute::Kind::Tunnel, 1, 0}, false);
        assert(pendingSends.size() == 2);
        Impl::Prepared reload;
        reload.config = std::make_shared<Configuration>(*runtime->config); reload.config->version = 2;
        std::swap(reload.config->servers[0], reload.config->servers[1]); reload.config->Index();
        reload.routes = runtime->routes; reload.completion = std::make_shared<std::promise<Impl::ReloadResult>>();
        reload.revision = "applied";
        auto future = reload.completion->get_future(); runtime->prepared.emplace(std::move(reload));
        runtime->ApplyPrepared(); assert(runtime->config->version == 1);
        auto pending = pendingSends.begin()->first; SetEvent(pending->hEvent);
        runtime->ApplyPrepared(); assert(runtime->config->version == 1);
        for (const auto& item : pendingSends) SetEvent(item.first->hEvent);
        runtime->ApplyPrepared(); assert(runtime->config->version == 2 && future.get() == "applied");
        assert(runtime->config->ById(1)->rules.processRules[0] == "chrome.exe");
        runtime->Send(packet, {}, false); assert(pendingSends.size() == 1);
        runtime->reinject.RequestStop(); runtime->reinject.Drain(); assert(pendingSends.empty());
    }
    static void FilterReloadTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        static std::vector<HANDLE> closed;
        static std::vector<INT16> priorities;
        static std::vector<std::string> filters;
        static bool failOpen, failShutdown;
        static HANDLE exhausted;
        exhausted = nullptr;
        closed.clear(); priorities.clear(); filters.clear();
        runtime->api.open = [](const char* filter, WINDIVERT_LAYER layer, INT16 priority, UINT64 flags) -> HANDLE {
            assert(layer == WINDIVERT_LAYER_NETWORK && flags == 0);
            if (failOpen) { SetLastError(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
            filters.emplace_back(filter);
            priorities.push_back(priority);
            return reinterpret_cast<HANDLE>(filters.size() + 1);
        };
        runtime->api.shutdown = [](HANDLE handle, WINDIVERT_SHUTDOWN how) -> BOOL {
            assert(how == WINDIVERT_SHUTDOWN_RECV);
            if (failShutdown) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
            if (handle == reinterpret_cast<HANDLE>(3)) exhausted = handle;
            return TRUE;
        };
        runtime->api.close = [](HANDLE handle) -> BOOL {closed.push_back(handle); return TRUE;};
        runtime->api.receive = [](HANDLE handle, void* bytes, UINT capacity, UINT* length, UINT64 flags,
            WINDIVERT_ADDRESS* addresses, UINT* addressLength, OVERLAPPED* operation) -> BOOL {
            if (handle == exhausted) { SetLastError(ERROR_NO_DATA); return FALSE; }
            return ReceiveMock(handle, bytes, capacity, length, flags, addresses, addressLength, operation);
        };
        runtime->api.result = ResultMock; runtime->api.cancel = CancelMock;
        runtime->network = reinterpret_cast<HANDLE>(1);
        runtime->networkFilter = DirectIp::NetworkFilter(*runtime->config);
        const auto split = runtime->networkFilter;
        runtime->networkCommands.Reset();
        runtime->running.store(true);
        runtime->networkThread = std::thread([&] {runtime->NetworkLoop();});
        const auto queueReload = [&](bool enabled, bool removeServer = false) {
            auto completion = std::make_shared<std::promise<Impl::ReloadResult>>();
            auto result = completion->get_future();
            Check(runtime->networkCommands.TryPush([&, enabled, removeServer, completion] {
                Impl::Prepared next;
                next.config = std::make_shared<Configuration>(*runtime->config);
                ++next.config->version;
                next.config->dnsResolverEnabled = enabled;
                if (removeServer) {
                    next.config->servers.pop_back();
                    next.config->Index();
                }
                next.routes = runtime->routes;
                next.completion = completion;
                next.revision = "applied";
                runtime->prepared.emplace(std::move(next));
            }), "queue filter switch");
            return result;
        };
        const auto applied = [](std::future<Impl::ReloadResult> result) {
            Check(result.wait_for(std::chrono::seconds(3)) == std::future_status::ready, "filter reload timed out");
            return result.get().has_value();
        };
        const auto reload = [&](bool enabled) {return applied(queueReload(enabled));};
        const auto pendingOn = [](size_t id) {
            std::lock_guard lock(receiveMutex);
            return receiveStates.size() == 1 && receiveStates.begin()->second.handle == reinterpret_cast<HANDLE>(id);
        };
        auto pending = WaitReceive();
        Check(reload(false) && filters.empty(), "unchanged filter was reopened");
        const auto original = runtime->published.load();
        failOpen = true;
        Check(!reload(true) && runtime->published.load() == original && pendingOn(1), "open failure changed config");
        failOpen = false; failShutdown = true;
        Check(!reload(true) && runtime->published.load() == original && pendingOn(1) &&
            closed.size() == 1 && closed.front() == reinterpret_cast<HANDLE>(2), "shutdown rollback");
        failShutdown = false;
        Check(reload(true) && filters.size() == 2 && filters.back() == DirectIp::Filter && pendingOn(1), "enable resolver");
        auto packet = MakePacket(false); packet.address.Outbound = 0;
        CompleteReceive(pending, *packet.bytes, {ToWinDivert(packet.address)});
        pending = WaitReceive(pending);
        Check(pendingOn(1), "old receive queue was abandoned");
        CompleteReceive(pending, {}, {}, true, ERROR_NO_DATA);
        WaitFor([&] {return pendingOn(3);}, "did not resume on broad filter");
        Check(runtime->captured.load() == 1 && closed.back() == reinterpret_cast<HANDLE>(1), "old queue drain");
        Check(reload(false) && filters.back() == split && priorities.back() != priorities[1], "disable resolver");
        auto remove = queueReload(false, true);
        CompleteReceive(WaitReceive(), *packet.bytes, {ToWinDivert(packet.address)});
        Check(applied(std::move(remove)) && pendingOn(4) && runtime->captured.load() == 2 &&
            filters.back() != split && filters.back() == DirectIp::NetworkFilter(*runtime->published.load()),
            "tunnel port change during synchronous drain");
        runtime->Stop();
        std::sort(closed.begin(), closed.end());
        Check(receiveStates.empty() && closed.size() == 5, "stop leaked a receive or filter");
        for (size_t i = 0; i < closed.size(); ++i)
            Check(closed[i] == reinterpret_cast<HANDLE>(i + 1), "filter closed twice");
    }
    static void ResolverReloadTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        auto packet = MakePacket(true);
        runtime->directory.Observe(packet.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(100, "chrome.exe"), 10, 100}), Clock::now());
        Receive(*runtime, packet);
        Pump(*runtime);
        const auto pinned = runtime->flows.Lookup(packet.view, packet.address.Timestamp, Clock::now());
        assert(pinned.route.kind == FlowRoute::Kind::Tunnel);
        (*packet.bytes)[33] = 0x10;
        assert(packet.view.Read(packet.bytes->data(), packet.bytes->size()));
        for (bool remove : {false, true}) {
            Impl::Prepared next;
            next.config = std::make_shared<Configuration>(*runtime->config);
            ++next.config->version;
            next.config->dnsResolverEnabled = !next.config->dnsResolverEnabled;
            if (remove) next.config->servers.clear();
            next.config->Index();
            next.routes = runtime->routes;
            runtime->prepared.emplace(std::move(next));
            runtime->ApplyPrepared();
            const auto current = runtime->flows.Lookup(packet.view, ++packet.address.Timestamp, Clock::now());
            assert(current.generation == pinned.generation);
            assert(current.route.kind == (remove ? FlowRoute::Kind::Unavailable : FlowRoute::Kind::Tunnel));
            const auto before = submissions.size();
            Receive(*runtime, packet);
            Pump(*runtime);
            if (remove) assert(submissions.size() == before);
            else assert(submissions.size() == before + 1 && submissions.back() != *packet.bytes);
        }
    }
    static void NoActiveServersTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        runtime->config->dnsResolverEnabled = true;
        runtime->nextConfiguration = runtime->config->version;
        Impl::Prepared reload;
        reload.config = runtime->Prepare({}, 1400, LOGGER_LEVEL_NONE, "", false, 0, runtime->config, reload.routes);
        assert(reload.config);
        runtime->prepared.emplace(std::move(reload));
        runtime->ApplyPrepared();
        assert(runtime->config->servers.empty() && !runtime->config->dnsResolverEnabled);
        auto owner = Identity(1202, "chrome.exe");
        for (auto packet : {MakePacket(true), MakePacket(false), DnsPacket(1234, false)}) {
            assert(WinDivertHelperCalcChecksums(packet.bytes->data(), static_cast<UINT>(packet.bytes->size()), nullptr, 0));
            runtime->directory.Observe(packet.view.tuple,
                std::make_shared<const SocketOwner>(SocketOwner{owner, 10, 100}), Clock::now());
            const auto before = submissions.size();
            Receive(*runtime, packet);
            Pump(*runtime);
            assert(submissions.size() == before + 1 && submissions.back() == *packet.bytes);
        }
    }
    static void SocketOwnerTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        runtime->socketApi.receive = ReceiveMock;
        runtime->socketApi.result = ResultMock;
        runtime->socketApi.cancel = CancelMock;
        runtime->socketApi.close = CloseMock;
        runtime->socketApi.shutdown = ShutdownMock;
        runtime->socket = reinterpret_cast<HANDLE>(2);
        runtime->socketThread = std::thread([&] {runtime->SocketLoop();});
        WINDIVERT_ADDRESS event{};
        event.Layer = WINDIVERT_LAYER_SOCKET;
        event.Event = WINDIVERT_EVENT_SOCKET_CONNECT;
        event.Timestamp = 100;
        event.Socket.Protocol = 6;
        event.Socket.ProcessId = GetCurrentProcessId();
        event.Socket.EndpointId = 77;
        event.Socket.LocalAddr[0] = 0xc0000201;
        event.Socket.RemoteAddr[0] = 0xcb007101;
        event.Socket.LocalPort = 5000;
        event.Socket.RemotePort = 443;
        CompleteReceive(WaitReceive(), {}, {event});
        const auto packet = MakePacket(true);
        WaitFor([&] {
            auto match = runtime->directory.Find(packet.view.tuple, packet.address.Timestamp, true, Clock::now());
            return match && match->owner->endpointId == 77 && match->owner->process->pid == GetCurrentProcessId();
        }, "socket event did not identify TCP owner");
        runtime->Stop();
        assert(receiveStates.empty());
    }
    static void PacketOutputTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        auto packet = MakePacket(true);
        packet.address.Network = {17, 3};
        runtime->directory.Observe(packet.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(200, "unrelated.exe"), 20, 100}), Clock::now());
        size_t delivered = 0;
        runtime->packetOutput = [&](const IpBatch& batch, AsyncTunnelSender::Completion) {
            ++delivered;
            assert(batch.count == 1 && batch.size == 40 && !batch.path);
            assert(batch.address.Outbound && batch.address.Network.IfIdx == 17 && batch.address.Network.SubIfIdx == 3);
            assert(Read32(batch.data + 12) == 0xc0000201 && Read32(batch.data + 16) == 0xcb007101);
            return true;
        };
        Receive(*runtime, packet);
        Pump(*runtime);
        assert(delivered == 1);
    }
    static void LocalDnsTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        auto query = DnsPacket(1234, false);
        query.address.Network = {32, 8};
        const uint32_t resolver = 0xc0a80001;
        Write32(query.bytes->data() + 16, resolver);
        assert(WinDivertHelperCalcChecksums(query.bytes->data(), static_cast<UINT>(query.bytes->size()), nullptr, 0));
        assert(query.view.Read(query.bytes->data(), query.bytes->size()));
        runtime->directory.Observe(query.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(100, "unrelated.exe"), 10, 100}), Clock::now());

        const auto before = submissions.size();
        Receive(*runtime, query);
        Pump(*runtime);
        assert(submissions.size() == before + 1 && submissions.back() == *query.bytes);
        assert(lastSubmissionOutbound && lastInterface.IfIdx == 32 && lastInterface.SubIfIdx == 8);

        auto rules = std::make_shared<Configuration>(*runtime->config);
        ++rules->version;
        rules->servers[1].rules.domainRules.push_back("example.com");
        rules->Index();
        runtime->config = rules;
        runtime->published.store(rules);
        Receive(*runtime, query);
        Pump(*runtime);
        assert(submissions.size() == before + 3);

        const auto reply = [&](size_t serverId, const std::vector<uint8_t>& outer, uint32_t answer) {
            const auto* server = rules->ById(serverId);
            const auto state = Native(server->transport->session).Snapshot();
            assert(Read32(outer.data() + 16) == ntohl(server->transport->destination));
            miga::v2::Bytes inner;
            assert(miga::v2::DecryptData(state->keys.dataC2S, state->keys.prefixC2S,
                outer.data() + 28, outer.size() - 28, inner));
            assert(Read32(inner.data() + 16) == resolver);
            auto response = DnsPacket(Read16(inner.data() + 28), true, {answer});
            Write32(response.bytes->data() + 12, resolver);
            Write32(response.bytes->data() + 16, Read32(inner.data() + 12));
            miga::v2::Bytes encrypted;
            assert(miga::v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C,
                response.bytes->data(), response.bytes->size(), encrypted));
            TunnelDatagram datagram;
            assert(datagram.Build(encrypted.data(), encrypted.size(), server->transport->destination, htonl(query.view.tuple.localIp),
                state->port, server->transport->localPort, 1, 1500, [&](const uint8_t* data, size_t length, size_t count, bool) {
                    assert(count == 1);
                    auto outerReply = response;
                    outerReply.address.Network = {24, 6};
                    outerReply.bytes = std::make_shared<std::vector<uint8_t>>(data, data + length);
                    Receive(*runtime, outerReply);
                    return true;
                }));
            Pump(*runtime);
        };
        reply(1, submissions[before + 2], 0xcb007120);
        assert(submissions.size() == before + 3);
        reply(2, submissions[before + 1], 0xcb007110);
        assert(submissions.size() == before + 4);
        assert(!lastSubmissionOutbound && lastInterface.IfIdx == 24 && lastInterface.SubIfIdx == 6);
        assert(Read32(submissions.back().data() + 12) == resolver &&
            Read32(submissions.back().data() + 16) == query.view.tuple.localIp &&
            Read16(submissions.back().data() + 28) == 1234);
        PacketView answerView;
        DnsMessage answer;
        assert(answerView.Read(submissions.back().data(), submissions.back().size()));
        assert(answer.Read(submissions.back().data(), answerView) && answer.addresses.size() == 1 &&
            answer.addresses.front().first == 0xcb007110);

        runtime->directory.Observe(query.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(101, "chrome.exe"), 11, 201}), Clock::now());
        query.address.Timestamp = 202;
        Receive(*runtime, query);
        Pump(*runtime);
        assert(submissions.size() == before + 6 && Read32(submissions[before + 4].data() + 16) == 0xc6336401);
        using Access = miga::v2::ProtocolV2SessionTestAccess;
        auto& first = Native(rules->ById(1)->transport->session);
        auto& second = Native(rules->ById(2)->transport->session);
        Access::Disconnect(second);
        Receive(*runtime, query);
        Pump(*runtime);
        assert(submissions.size() == before + 7 && Read32(submissions.back().data() + 16) == 0xc6336401);
        reply(1, submissions.back(), 0xcb007115);
        assert(submissions.size() == before + 8);
        Access::Disconnect(first);
        runtime->DnsWait();
        Pump(*runtime);
        const auto checkFailure = [&] {
            const auto& packet = submissions.back();
            assert(!lastSubmissionOutbound && Read32(packet.data() + 12) == resolver);
            assert(Read16(packet.data() + 28) == 1234 && (packet[31] & 15) == 2);
            assert(runtime->sessionWaiting.empty());
        };
        assert(submissions.size() == before + 9);
        checkFailure();
        Receive(*runtime, query);
        Pump(*runtime);
        assert(submissions.size() == before + 10);
        checkFailure();
        assert(!runtime->dns.HasQueries());
        auto denied = runtime->dns.Query(query, *rules, "unrelated.exe", runtime->buffers, Clock::now());
        assert(denied.size() == 1 && !denied.front().packet.address.Outbound &&
            (denied.front().packet.bytes->at(31) & 15) == 2);
        auto plain = DnsPacket(1235, false);
        auto offline = *rules;
        offline.servers[1].rules.domainRules.clear();
        offline.Index();
        auto direct = runtime->dns.Query(plain, offline, "unrelated.exe", runtime->buffers, Clock::now());
        assert(direct.size() == 1 && direct.front().route.kind == FlowRoute::Kind::Direct);
    }
    static void BootstrapDnsTests(Logger& logger, ConfigManager& source) {
        assert(Impl::BootstrapHosts("# comment\r\n198.18.0.1 vps.example\r\n::1 vps.example\r\n"
            "192.0.2.34 alias VPS.EXAMPLE # comment\r\n", "vps.example") == 0xc0000222u);
        assert(!Impl::BootstrapHosts("192.0.2.34 other.example # vps.example\n", "vps.example"));
        auto runtime = Fixture(logger, source);
        runtime->config->dnsResolverEnabled = true;
        runtime->config->fullRoutingServerId = 1;
        auto query = DnsPacket(1234, false);
        auto reply = DnsPacket(1234, true, {0xcb007110});
        runtime->bootstrapDnsTuple.store(Impl::BootstrapDnsKey(query.view.tuple));
        const auto before = submissions.size();
        Receive(*runtime, query);
        Receive(*runtime, reply);
        assert(submissions.size() == before + 2);
        assert(submissions[before] == *query.bytes && submissions[before + 1] == *reply.bytes);
        auto unrelated = query;
        unrelated.bytes = std::make_shared<std::vector<uint8_t>>(*query.bytes);
        Write32(unrelated.bytes->data() + 16, 0xcb007102);
        Receive(*runtime, unrelated);
        assert(submissions.size() == before + 2);
        runtime->bootstrapDnsTuple.store(0);
        Receive(*runtime, query);
        assert(submissions.size() == before + 2);

        auto& first = runtime->config->servers[0];
        auto& second = runtime->config->servers[1];
        first.rules.profileId = std::string(32, 'a');
        second.rules.profileId = std::string(32, 'b');
        first.rules.credentialId = std::string(32, 'c');
        second.rules.credentialId = std::string(32, 'd');
        first.rules.serverIP = "vps.example";
        second.rules.serverIP = "second.example";
        first.transport->destination = htonl(0xc0000222);
        second.transport->destination = htonl(0xcb007110);
        miga::v2::ProtocolV2SessionTestAccess::ReadyAdmin(Native(first.transport->session), 20001);
        miga::v2::ProtocolV2SessionTestAccess::ReadyAdmin(Native(second.transport->session), 20002);
        runtime->running.store(true);
        assert(runtime->MatchesOnlinePortsTarget(first.rules.profileId, first.rules.credentialId, first.rules.serverIP));
        assert(!runtime->MatchesOnlinePortsTarget(first.rules.profileId, first.rules.profileId, first.rules.serverIP));
        assert(!runtime->MatchesOnlinePortsTarget(first.rules.profileId, second.rules.credentialId, first.rules.serverIP));
        assert(!runtime->MatchesOnlinePortsTarget(first.rules.profileId, first.rules.credentialId, second.rules.serverIP));
        second.rules.profileId = first.rules.profileId;
        assert(!runtime->MatchesOnlinePortsTarget(first.rules.profileId, first.rules.credentialId, first.rules.serverIP));
        second.rules.profileId = std::string(32, 'b');
        assert(runtime->ControlEntryAddresses("192.0.2.34", {}) == std::vector<uint32_t>{0xc0000222u});
        assert(runtime->ControlEntryAddresses("198.18.1.2", {}).empty());
        assert(runtime->ControlEntryAddresses("VPS.EXAMPLE.", first.rules.profileId) == std::vector<uint32_t>{0xc0000222u});
        assert(runtime->ControlEntryAddresses("second.example", second.rules.profileId) == std::vector<uint32_t>{0xcb007110u});
        assert(runtime->ControlEntryAddresses("second.example", first.rules.profileId).empty());
        assert(runtime->ControlEntryAddresses("vps.example", std::string(32, 'c')).empty());
        first.rules.serverIP = "192.0.2.34";
        assert(runtime->ControlEntryAddresses("192.0.2.34", first.rules.profileId) == std::vector<uint32_t>{0xc0000222u});
        first.transport->destination = htonl(0xc6336401);
        assert(runtime->ControlEntryAddresses("192.0.2.34", first.rules.profileId).empty());
        first.rules.serverIP = "vps.example";
        first.transport->destination = htonl(0xc6120001);
        assert(runtime->ControlEntryAddresses("vps.example", first.rules.profileId).empty());
        runtime->running.store(false);
        assert(!runtime->MatchesOnlinePortsTarget(first.rules.profileId, first.rules.credentialId, first.rules.serverIP));
        assert(runtime->ControlEntryAddresses("192.0.2.34", {}).empty());
        assert(runtime->ControlEntryAddresses("vps.example", first.rules.profileId).empty());
    }
    static void FullRoutingDiagnosticTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        runtime->config->fullRoutingServerId = 1;
        auto owner = Identity(1204, "miga_diagnostics.exe");
        runtime->diagnostics.Configure(owner, 2, true);
        auto probe = MakePacket(false, 5204, 47901);
        runtime->diagnostics.registrations_.insert((17u << 16) | 5204u);
        runtime->diagnostics.MarkPort(17, 5204);
        runtime->directory.Observe(probe.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{owner, 41, 100}), Clock::now());
        auto unrelated = MakePacket(false, 5205, 47901);
        runtime->directory.Observe(unrelated.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(1205, "browser.exe"), 42, 100}), Clock::now());
        const auto before = submissions.size();
        Receive(*runtime, probe);
        Receive(*runtime, unrelated);
        assert(submissions.size() == before + 2);
        assert(Read16(submissions[before].data() + 22) == 20002);
        assert(Read16(submissions[before + 1].data() + 22) == 20001);

        auto replyFrom = [&](uint16_t destinationPort, uint16_t server = 2) {
            auto reply = MakePacket(false, 47901, destinationPort);
            Write32(reply.bytes->data() + 12, probe.view.tuple.remoteIp);
            Write32(reply.bytes->data() + 16, 0x0a420001);
            const auto state = Native(runtime->config->ById(server)->transport->session).Snapshot();
            miga::v2::Bytes encrypted;
            assert(miga::v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C, reply.bytes->data(), reply.bytes->size(), encrypted));
            TunnelDatagram wrapper;
            assert(wrapper.Build(encrypted.data(), encrypted.size(), htonl(0xc6336400 + server), htonl(0xc0000201),
                uint16_t(20000 + server), uint16_t(60000 + server), destinationPort, 1500, [&](const uint8_t* bytes, size_t size, size_t count, bool) {
                    assert(count == 1);
                    std::vector<uint8_t> wire(bytes, bytes + size);
                    PacketContext inbound{}; inbound.Timestamp = 250;
                    runtime->PacketReceived(wire.data(), wire.size(), inbound);
                    return true;
                }));
        };
        replyFrom(5204, 1);
        assert(submissions.size() == before + 2);
        replyFrom(5205);
        assert(submissions.size() == before + 2);
        replyFrom(5204);
        assert(submissions.size() == before + 3 && Read16(submissions.back().data() + 22) == 5204);
        runtime->diagnostics.Clear();
        replyFrom(5204);
        assert(submissions.size() == before + 3 && runtime->config->fullRoutingServerId == 1);
        submissions.resize(before);
    }

    static void TcpQueueTest(Logger& logger, ConfigManager& source, bool inFlight, bool timeout) {
        auto runtime = Fixture(logger, source);
        auto syn = MakePacket(true);
        if (timeout) {
            Receive(*runtime, syn);
            Pump(*runtime);
            auto& pending = runtime->waiting.at(FlowKey::From(syn.view.tuple)).packets.front();
            Check(pending.stages.stage == PacketStages::Owner, "owner wait starts after a missing socket");
            pending.captured -= std::chrono::milliseconds(120);
            pending.stages.since -= std::chrono::milliseconds(120);
        }
        runtime->directory.Observe(syn.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(100, "chrome.exe"), 10, 100}), Clock::now());
        if (timeout) runtime->RetryPort(PortKey(syn.view.tuple));
        else Receive(*runtime, syn);
        Pump(*runtime);
        if (timeout) Check(runtime->outboundDelay.waitedOver100 == 1 &&
            runtime->outboundDelay.waitedPeak.us[PacketStages::Owner] >= 120'000, "owner delay survives reclassification");
        const auto before = submissions.size();
        runtime->directory.Observe(syn.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(200, "unrelated.exe"), 30, 235}), Clock::now());
        auto ack = MakePacket(true);
        (*ack.bytes)[33] = 16;
        ack.address.Timestamp = 250;
        Receive(*runtime, ack);
        if (!inFlight) Pump(*runtime);
        Check(runtime->pendingPackets == 1 && submissions.size() == before, "ambiguous ACK must wait");
        if (timeout) {
            const auto key = FlowKey::From(syn.view.tuple);
            runtime->waiting.at(key).packets.front().received -= std::chrono::seconds(6);
            runtime->waitingDeadlines.Set(key, Clock::now());
            runtime->ExpireWaiting();
            Check(runtime->pendingPackets == 0 && submissions.size() == before &&
                runtime->dropSamples.contains("tcp_generation_unresolved detail=new_owner_without_syn"),
                "missing SYN must expire with the owner mismatch reason");
            runtime->lastSummary = Clock::now() - std::chrono::seconds(6);
            runtime->Summary();
            return;
        }
        auto next = MakePacket(true, 5000, 443, 124);
        next.address.Timestamp = 260;
        Receive(*runtime, next);
        Pump(*runtime);
        Check(runtime->dropSamples.contains("older_flow_generation detail=superseded_by_syn") &&
            runtime->pendingBytes == 0 && runtime->waiting.empty(), "only the stale ACK is discarded");
        Check(runtime->pendingPackets == 0 && submissions.size() == before + 1 &&
            submissions.back().size() == 40 && Read32(submissions.back().data() + 24) == 124,
            "new SYN blocked behind ambiguous ACK");
    }
    static void PacketDelayTests() {
        Logger logger;
        logger.enable(LOGGER_LEVEL_WARNING, false);
        ConfigManager source(&logger);
        const auto original = submissions.size();
        TcpQueueTest(logger, source, false, true);
        TcpQueueTest(logger, source, false, false);
        TcpQueueTest(logger, source, true, false);
        auto runtime = Fixture(logger, source);
        runtime->config->fullRoutingServerId = 1;
        const auto packet = MakePacket(false);
        const auto send = [&](Clock::time_point observed) {
            auto copy = *packet.bytes;
            runtime->PacketReceived(copy.data(), copy.size(), packet.address, observed);
        };

        for (auto level : {LOGGER_LEVEL_NONE, LOGGER_LEVEL_ERROR}) {
            logger.setLevel(level);
            send(Clock::now() - std::chrono::milliseconds(150));
            runtime->Drop("test");
            Check(!runtime->outboundDelay.samples && runtime->dropSamples.empty() && !runtime->dropped.load(),
                "silent levels skip delay and drop samples");
        }
        logger.setLevel(LOGGER_LEVEL_WARNING);
        const auto before = submissions.size();
        send(Clock::now());
        Check(runtime->outboundDelay.samples == 1 && submissions.size() == before + 1,
            "an isolated packet is submitted and measured without a second packet");
        const auto firstOver50 = runtime->outboundDelay.over50;

        runtime->tunnel.BeginBatch();
        const auto captured = Clock::now();
        constexpr size_t burst = 16;
        for (size_t i = 0; i < burst; ++i) send(captured);
        Check(runtime->outboundDelay.samples == 1, "packets queued in the sender do not count as submitted");
        std::this_thread::sleep_until(captured + std::chrono::milliseconds(65));
        Check(runtime->tunnel.EndBatch(), "release the delayed burst");
        Check(runtime->outboundDelay.samples == burst + 1 &&
            runtime->outboundDelay.over50 == firstOver50 + burst && runtime->outboundDelay.maxMicros >= 65'000 &&
            runtime->outboundDelay.knownPeak.us[PacketStages::Sender] >= 50'000,
            "the outbound delay includes the send queue for each packet of the burst");

        const auto routes = runtime->routes;
        runtime->routes.clear();
        send(Clock::now() - std::chrono::milliseconds(80));
        Check(runtime->routeWaiting.size() == 1 && runtime->outboundDelay.samples == burst + 1,
            "waiting for the selected interface does not submit the packet");
        runtime->routeWaiting.front().packet.stages.since -= std::chrono::milliseconds(30);
        runtime->routes = routes;
        runtime->ResumeRoutes();
        Check(runtime->outboundDelay.knownPeak.us[PacketStages::Interface] >= 30'000, "interface delay attributed to peak");
        Check(runtime->outboundDelay.samples == burst + 2 && runtime->outboundDelay.over50 == firstOver50 + burst + 1,
            "the timestamp survives the interface queue");

        auto reply = MakePacket(false, 443, 5000);
        Write32(reply.bytes->data() + 12, 0xcb007101);
        Write32(reply.bytes->data() + 16, 0x0a420001);
        WinDivertHelperCalcChecksums(reply.bytes->data(), static_cast<UINT>(reply.bytes->size()), nullptr, 0);
        const auto state = Native(runtime->config->servers[0].transport->session).Snapshot();
        miga::v2::Bytes payload, outer;
        Check(miga::v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C, reply.bytes->data(),
            reply.bytes->size(), payload), "encode tunnel response");
        TunnelDatagram wrapper;
        Check(wrapper.Build(payload.data(), payload.size(), htonl(0xc6336401), htonl(0xc0000201),
            20001, 60001, 1, 1500, [&](const uint8_t* data, size_t length, size_t count, bool) {
                Check(count == 1, "one response datagram");
                outer.assign(data, data + length);
                return true;
            }), "build response datagram");
        const auto singleResponse = outer;
        runtime->reinject.BeginBatch();
        runtime->PacketReceived(outer.data(), outer.size(), {}, Clock::now() - std::chrono::milliseconds(70));
        Check(runtime->inboundDelay.samples == 0, "inbound sample waits for reinjection");
        Check(runtime->reinject.EndBatch(), "submit the response to WinDivert");
        Check(runtime->inboundDelay.samples == 1 && runtime->inboundDelay.over50 == 1 &&
            runtime->inboundDelay.maxMicros >= 70'000, "inbound delay uses original capture time");

        reply.bytes->resize(300, 0);
        Write16(reply.bytes->data() + 2, static_cast<uint16_t>(reply.bytes->size()));
        Write16(reply.bytes->data() + 24, static_cast<uint16_t>(reply.bytes->size() - 20));
        WinDivertHelperCalcChecksums(reply.bytes->data(), static_cast<UINT>(reply.bytes->size()), nullptr, 0);
        Check(miga::v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C, reply.bytes->data(),
            reply.bytes->size(), payload), "encode a response before fragmentation");
        outer.clear();
        Check(wrapper.Build(payload.data(), payload.size(), htonl(0xc6336401), htonl(0xc0000201),
            20001, 60001, 2, 100, [&](const uint8_t* data, size_t length, size_t, bool) {
                outer.insert(outer.end(), data, data + length);
                return true;
            }), "fragment the response datagram");
        const auto firstFragmentAt = Clock::now() - std::chrono::milliseconds(90);
        for (size_t offset = 0; offset < outer.size();) {
            const auto size = Ipv4BatchPacketLength(outer.data(), outer.size(), offset);
            Check(size != 0, "a complete outer fragment is available");
            runtime->PacketReceived(outer.data() + offset, size, {}, offset ? Clock::now() : firstFragmentAt);
            offset += size;
        }
        Check(runtime->inboundDelay.samples == 2 && runtime->inboundDelay.over50 == 2 &&
            runtime->inboundDelay.maxMicros >= 90'000, "reassembly retains the arrival time of the first fragment");

        runtime->reinject.BeginBatch();
        const auto inboundCaptured = Clock::now();
        for (size_t i = 0; i < burst; ++i) {
            auto copy = singleResponse;
            runtime->PacketReceived(copy.data(), copy.size(), {}, inboundCaptured);
        }
        Check(runtime->inboundDelay.samples == 2, "the inbound burst waits in the reinjection queue");
        std::this_thread::sleep_until(inboundCaptured + std::chrono::milliseconds(65));
        Check(runtime->reinject.EndBatch() && runtime->inboundDelay.samples == burst + 2 &&
            runtime->inboundDelay.over50 == burst + 2, "each inbound burst packet exceeds the threshold after queuing");

        Impl::PacketDelays limits;
        const auto end = Clock::now();
        const AsyncTunnelSender::Timing timing[]{{end - std::chrono::milliseconds(50), false},
            {end - std::chrono::milliseconds(50) - std::chrono::microseconds(1), false},
            {end - std::chrono::milliseconds(150), true}};
        limits.Record(timing, end);
        Check(limits.samples == 2 && limits.over50 == 1 && limits.waited == 1 && limits.waitedOver100 == 1,
            "the 50 ms boundary is strict and classification waits are separate");
        runtime->lastSummary = Clock::now() - std::chrono::seconds(6);
        runtime->Summary();
        submissions.resize(original);
        std::cout << "Windows packet latency: single submission, delayed burst, route queue, reinjection and strict thresholds passed\n";
    }

#include "InheritanceProbe.inl"
    static void FullRoutingTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        auto packet = MakePacket(true);
        runtime->directory.Observe(packet.view.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{Identity(100, "chrome.exe"), 10, 100}), Clock::now());
        Receive(*runtime, packet); Pump(*runtime);

        auto apply = [&](size_t serverId) {
            Impl::Prepared next;
            next.config = std::make_shared<Configuration>(*runtime->config);
            ++next.config->version;
            next.config->fullRoutingServerId = serverId;
            next.routes = runtime->routes;
            runtime->prepared.emplace(std::move(next));
            runtime->ApplyPrepared();
        };
        auto checkTunnel = [&](Packet testPacket, uint16_t port) {
            const auto before = submissions.size();
            Receive(*runtime, testPacket);
            assert(submissions.size() == before + 1 && runtime->pendingPackets == 0);
            assert(Read32(submissions.back().data() + 16) == 0xc6336402);
            assert(Read16(submissions.back().data() + 22) == port);
            const auto state = Native(runtime->config->ById(2)->transport->session).Snapshot();
            miga::v2::Bytes data;
            const auto& outer = submissions.back();
            assert(miga::v2::DecryptData(state->keys.dataC2S, state->keys.prefixC2S, outer.data() + 28, outer.size() - 28, data));
            assert(data[9] == testPacket.view.tuple.protocol && Read32(data.data() + 16) == testPacket.view.tuple.remoteIp);
            if (testPacket.view.tuple.remotePort == 53)
                assert(Read16(data.data() + 28) == Read16(testPacket.bytes->data() + 28));
        };
        apply(2);
        checkTunnel(packet, 20002);
        checkTunnel(MakePacket(false, 5201), 20002);
        auto stun = MakePacket(false, 5201, 3478);
        checkTunnel(stun, 20002);
        runtime->diagnostics.directProbeOwner_ = Identity(1201, "miga_diagnostics.exe");
        runtime->diagnostics.directProbeTuple_ = stun.view.tuple;
        runtime->diagnostics.directProbePort_.store(5201);
        const auto directBefore = submissions.size();
        Receive(*runtime, stun);
        assert(submissions.size() == directBefore + 1 && submissions.back() == *stun.bytes);
        auto stunReply = MakePacket(false, 3478, 5201);
        Write32(stunReply.bytes->data() + 12, stun.view.tuple.remoteIp);
        Write32(stunReply.bytes->data() + 16, stun.view.tuple.localIp);
        stunReply.address.Outbound = 0;
        Receive(*runtime, stunReply);
        assert(submissions.size() == directBefore + 2 && submissions.back() == *stunReply.bytes);
        checkTunnel(MakePacket(false, 5201, 3479), 20002);
        checkTunnel(MakePacket(false, 5202, 3478), 20002);
        apply(0);
        Receive(*runtime, stun);
        assert(submissions.back() == *stun.bytes);
        apply(2);
        runtime->diagnostics.Clear();
        checkTunnel(stun, 20002);

        auto entry = MakePacket(false, 5203, 21000);
        auto scheduled = MakePacket(false, 5203, 21001);
        auto challenge = MakePacket(false, 5203, 21002);
        const auto replyTo = [&](uint16_t port, uint16_t local) {
            auto reply = MakePacket(false, port, local);
            Write32(reply.bytes->data() + 12, entry.view.tuple.remoteIp);
            Write32(reply.bytes->data() + 16, entry.view.tuple.localIp);
            reply.address.Outbound = 0;
            return reply;
        };
        checkTunnel(entry, 20002);
        const auto assertInboundDropped = [&](Packet reply) {
            const auto before = submissions.size();
            Receive(*runtime, reply);
            assert(submissions.size() == before);
        };
        assertInboundDropped(replyTo(21000, 5203));
        runtime->diagnostics.directProbeOwner_ = Identity(1202, "MIGA.exe");
        runtime->diagnostics.directProbeTuple_ = entry.view.tuple;
        runtime->diagnostics.directProbeRemotePorts_ = {21000, 21001, 21002};
        runtime->diagnostics.directProbeExpires_ = Clock::now() + std::chrono::seconds(8);
        runtime->diagnostics.directProbePort_.store(5203);
        for (auto packet : {entry, scheduled, challenge}) {
            const auto before = submissions.size();
            Receive(*runtime, packet);
            assert(submissions.size() == before + 1 && submissions.back() == *packet.bytes);
            auto reply = replyTo(packet.view.tuple.remotePort, 5203);
            Receive(*runtime, reply);
            assert(submissions.size() == before + 2 && submissions.back() == *reply.bytes);
        }
        checkTunnel(MakePacket(false, 5203, 21003), 20002);
        checkTunnel(MakePacket(false, 5204, 21000), 20002);
        auto otherHost = MakePacket(false, 5203, 21000);
        Write32(otherHost.bytes->data() + 16, entry.view.tuple.remoteIp ^ 1u);
        assert(otherHost.view.Read(otherHost.bytes->data(), otherHost.bytes->size()));
        checkTunnel(otherHost, 20002);
        assertInboundDropped(replyTo(21003, 5203));
        assertInboundDropped(replyTo(21000, 5204));
        runtime->diagnostics.directProbeExpires_ = Clock::now();
        checkTunnel(entry, 20002);
        assertInboundDropped(replyTo(21000, 5203));
        runtime->diagnostics.directProbeExpires_ = Clock::now() + std::chrono::seconds(8);
        runtime->diagnostics.ClearDirectProbe();
        checkTunnel(entry, 20002);
        assertInboundDropped(replyTo(21000, 5203));

        WSADATA winsock{};
        assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
        const SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        assert(udp != INVALID_SOCKET);
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        endpoint.sin_port = htons(3478);
        assert(connect(udp, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0);
        sockaddr_in bound{};
        int size = sizeof(bound);
        assert(getsockname(udp, reinterpret_cast<sockaddr*>(&bound), &size) == 0);
        const SocketTuple boundTuple{17, ntohl(bound.sin_addr.s_addr), ntohs(bound.sin_port), INADDR_LOOPBACK, 3478};
        WindowsSnapshot sockets;
        assert(sockets.Read(true, AF_INET) == NO_ERROR);
        assert(std::none_of(sockets.entries.begin(), sockets.entries.end(), [](const auto& entry) { return entry.tuple.ipv6; }));
        assert(std::any_of(sockets.entries.begin(), sockets.entries.end(), [&](const auto& entry) {
            return entry.pid == GetCurrentProcessId() && Matches(entry.tuple, boundTuple);
        }));
        const DiagnosticSession::Json registration{{"local_ip", boundTuple.localIp}, {"local_port", boundTuple.localPort},
            {"remote_ip", boundTuple.remoteIp}};
        assert(!runtime->diagnostics.RegisterDirectProbe(0, registration));
        assert(runtime->diagnostics.RegisterDirectProbe(GetCurrentProcessId(), registration));
        assert(runtime->diagnostics.DirectProbeMatches(boundTuple));
        runtime->diagnostics.ClearDirectProbe();
        assert(!runtime->diagnostics.DirectProbeMatches(boundTuple));
        auto entryRegistration = registration;
        entryRegistration["remote_ports"] = {3478, 21000};
        assert(!runtime->diagnostics.RegisterDirectProbe(GetCurrentProcessId(), entryRegistration, true));
        closesocket(udp);
        WSACleanup();

        checkTunnel(DnsPacket(1234, false), 20002);
        auto localDns = DnsPacket(1234, false);
        Write32(localDns.bytes->data() + 16, 0xc0a80001);
        assert(localDns.view.Read(localDns.bytes->data(), localDns.bytes->size()));
        checkTunnel(localDns, 20002);
        auto invalidDns = MakePacket(false, 53000, 53);
        Write32(invalidDns.bytes->data() + 16, 0xc0a80001);
        Receive(*runtime, invalidDns);
        assert(submissions.back() == *invalidDns.bytes);
        auto localTcp = MakePacket(true);
        Write32(localTcp.bytes->data() + 16, 0xc0a80001);
        Receive(*runtime, localTcp);
        assert(submissions.back() == *localTcp.bytes);
        auto candidate = std::make_shared<miga::v2::V2Transport>(miga::v2::Invitation{}, htonl(0xcb007101), INVALID_SOCKET);
        miga::v2::ProtocolV2SessionTestAccess::SetControl(candidate->native, 54000, 24000);
        Configuration indexed;
        for (size_t i = 0; i < 64; ++i) {
            auto peer = std::make_shared<Transport>();
            peer->destination = htonl(0xcb007100 + static_cast<uint32_t>(i % 32));
            indexed.servers.push_back({{}, peer});
        }
        indexed.Index();
        assert(indexed.controlPeers.count(0xcb007101) == 2);
        assert(!indexed.controlPeers.contains(0xc0000201));
        indexed.servers.clear();
        indexed.Index();
        assert(indexed.controlPeers.empty());
        auto candidates = std::make_shared<NetworkRuntime::Impl::PreparingSessions>();
        candidates->emplace(0xcb007101, candidate);
        runtime->preparingSessions.store(candidates);
        auto control = MakePacket(false, 54000, 24000);
        Receive(*runtime, control);
        assert(submissions.back() == *control.bytes);
        checkTunnel(MakePacket(false, 54000, 24001), 20002);

        auto directReply = DnsPacket(1234, true);
        const auto before = submissions.size();
        Receive(*runtime, directReply);
        assert(submissions.size() == before);

        const auto state = Native(runtime->config->ById(2)->transport->session).Snapshot();
        Write32(directReply.bytes->data() + 12, localDns.view.tuple.remoteIp);
        Write32(directReply.bytes->data() + 16, 0x0a420001);
        miga::v2::Bytes encrypted;
        assert(miga::v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C,
            directReply.bytes->data(), directReply.bytes->size(), encrypted));
        TunnelDatagram wrapper;
        assert(wrapper.Build(encrypted.data(), encrypted.size(), htonl(0xc6336402), htonl(0xc0000201),
            20002, 60002, 1, 1500, [&](const uint8_t* data, size_t length, size_t count, bool) {
                assert(count == 1);
                std::vector<uint8_t> outer(data, data + length);
                runtime->PacketReceived(outer.data(), outer.size(), directReply.address);
                return true;
            }));
        assert(submissions.size() == before + 1);
        assert(Read32(submissions.back().data() + 12) == localDns.view.tuple.remoteIp &&
            Read32(submissions.back().data() + 16) == 0xc0000201 &&
            Read16(submissions.back().data() + 28) == 1234);

        runtime->routes[2] = {};
        Receive(*runtime, packet);
        assert(runtime->routeWaiting.size() == 1 && submissions.size() == before + 1);
        apply(0);
        assert(runtime->routeWaiting.empty());
        Receive(*runtime, packet); Pump(*runtime);
        assert(submissions.size() == before + 2 && Read32(submissions.back().data() + 16) == 0xc6336401);
    }
    static void BatchErrorTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        runtime->api.receive = ReceiveMock; runtime->api.result = ResultMock; runtime->api.cancel = CancelMock;
        runtime->api.close = CloseMock; runtime->api.shutdown = ShutdownMock;
        ResetEvent(runtime->stop); runtime->networkCommands.Reset();
        runtime->config = std::make_shared<Configuration>(ConfigurationFixture());
        runtime->network = reinterpret_cast<HANDLE>(1); runtime->running.store(true);
        Check(runtime->reinject.Reset() && runtime->tunnel.Reset(), "send queues reset");
        runtime->networkThread = std::thread([&] {runtime->NetworkLoop();});

        auto packet = MakePacket(false); packet.address.Outbound = 0;
        const std::vector<uint8_t> one(packet.bytes->begin(), packet.bytes->end());
        const std::vector<WINDIVERT_ADDRESS> oneAddress{ToWinDivert(packet.address)};
        auto pending = WaitReceive();
        const auto capturedAtStart = runtime->captured.load();

        auto reinjectEnds = runtime->reinject.BatchEnds();
        auto tunnelEnds = runtime->tunnel.BatchEnds();
        CompleteReceive(pending, {0x45, 0x00, 0x00, 0x03}, oneAddress);
        WaitFor([&] {
            return runtime->reinject.BatchEnds() > reinjectEnds && runtime->tunnel.BatchEnds() > tunnelEnds;
        }, "invalid first packet did not close both batches");
        Check(runtime->captured.load() == capturedAtStart, "invalid first packet reached the runtime");
        Check(!runtime->reinject.Batching() && !runtime->tunnel.Batching(), "send queues stayed in batch mode");
        pending = WaitReceive(pending);
        CompleteReceive(pending, one, oneAddress);
        WaitFor([&] {return runtime->captured.load() == capturedAtStart + 1;},
            "correct batch after an invalid first packet was not processed");
        Check(!runtime->reinject.Batching() && !runtime->tunnel.Batching(), "valid batch left batching mode");

        auto captured = runtime->captured.load();
        reinjectEnds = runtime->reinject.BatchEnds();
        tunnelEnds = runtime->tunnel.BatchEnds();
        pending = WaitReceive(pending);
        CompleteReceive(pending, {}, oneAddress, false, ERROR_INVALID_HANDLE, 100);
        WaitFor([&] {
            return runtime->reinject.BatchEnds() > reinjectEnds && runtime->tunnel.BatchEnds() > tunnelEnds;
        }, "overlong batch did not close both batches");
        Check(runtime->captured.load() == captured, "overlong batch reached the runtime");
        pending = WaitReceive(pending);
        CompleteReceive(pending, one, oneAddress);
        WaitFor([&] {return runtime->captured.load() == captured + 1;},
            "correct batch after an overlong batch was not processed");

        captured = runtime->captured.load();
        reinjectEnds = runtime->reinject.BatchEnds();
        tunnelEnds = runtime->tunnel.BatchEnds();
        pending = WaitReceive(pending);
        CompleteReceive(pending, one, oneAddress, false, ERROR_INVALID_HANDLE, 0,
            static_cast<UINT>(sizeof(WINDIVERT_ADDRESS) + 1));
        WaitFor([&] {
            return runtime->reinject.BatchEnds() > reinjectEnds && runtime->tunnel.BatchEnds() > tunnelEnds;
        }, "misaligned batch did not close both batches");
        Check(runtime->captured.load() == captured, "misaligned batch reached the runtime");
        pending = WaitReceive(pending);
        CompleteReceive(pending, one, oneAddress);
        WaitFor([&] {return runtime->captured.load() == captured + 1;},
            "correct batch after a misaligned batch was not processed");

        captured = runtime->captured.load();
        reinjectEnds = runtime->reinject.BatchEnds();
        tunnelEnds = runtime->tunnel.BatchEnds();
        auto partial = one;
        partial.resize(partial.size() + 3, 0);
        const std::vector<WINDIVERT_ADDRESS> twoAddresses{ToWinDivert(packet.address), ToWinDivert(packet.address)};
        pending = WaitReceive(pending);
        CompleteReceive(pending, partial, twoAddresses);
        WaitFor([&] {
            return runtime->captured.load() == captured + 1;
        }, "valid prefix before a corrupt packet was not forwarded");
        WaitFor([&] {
            return runtime->reinject.BatchEnds() > reinjectEnds && runtime->tunnel.BatchEnds() > tunnelEnds;
        }, "partially corrupt batch did not close both batches");
        pending = WaitReceive(pending);
        CompleteReceive(pending, one, oneAddress);
        WaitFor([&] {return runtime->captured.load() == captured + 2;},
            "correct batch after a partially corrupt batch was not processed");

        pending = WaitReceive(pending);
        CompleteReceive(pending, {}, {}, true, ERROR_INVALID_HANDLE);
        WaitFor([&] {return WaitForSingleObject(runtime->stop, 0) == WAIT_OBJECT_0;},
            "fatal receive failure did not halt the network loop");
        runtime->networkThread.join();
        runtime->Stop();
        Check(receiveStates.empty(), "pending receives survived the fatal loop exit");
    }
    static void BatchUnusableTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        runtime->api.receive = ReceiveMock; runtime->api.result = ResultMock; runtime->api.cancel = CancelMock;
        runtime->api.close = CloseMock; runtime->api.shutdown = ShutdownMock;
        ResetEvent(runtime->stop); runtime->networkCommands.Reset();
        runtime->config = std::make_shared<Configuration>(ConfigurationFixture());
        runtime->network = reinterpret_cast<HANDLE>(1); runtime->running.store(true);
        Check(runtime->reinject.Reset() && runtime->tunnel.Reset(), "send queues reset");
        runtime->networkThread = std::thread([&] {runtime->NetworkLoop();});

        auto packet = MakePacket(false); packet.address.Outbound = 0;
        const std::vector<WINDIVERT_ADDRESS> oneAddress{ToWinDivert(packet.address)};
        auto pending = WaitReceive();
        for (size_t i = 0; i < Impl::MaximumConsecutiveBatchErrors; ++i) {
            CompleteReceive(pending, {0x45, 0x00, 0x00, 0x03}, oneAddress);
            if (i + 1 < Impl::MaximumConsecutiveBatchErrors) pending = WaitReceive(pending);
        }
        WaitFor([&] {return WaitForSingleObject(runtime->stop, 0) == WAIT_OBJECT_0;},
            "a run of corrupt batches did not stop the network loop");
        runtime->networkThread.join();
        runtime->Stop();
        Check(receiveStates.empty(), "pending receives survived the unusable-batch stop");
    }
    static void LoopTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        runtime->api.receive = ReceiveMock; runtime->api.result = ResultMock; runtime->api.cancel = CancelMock;
        runtime->api.close = CloseMock; runtime->api.shutdown = ShutdownMock;
        for (size_t iteration = 0; iteration < 3; ++iteration) {
            ResetEvent(runtime->stop); runtime->networkCommands.Reset();
            runtime->config = std::make_shared<Configuration>(ConfigurationFixture());
            runtime->network = reinterpret_cast<HANDLE>(1); runtime->running.store(true);
            assert(runtime->reinject.Reset() && runtime->tunnel.Reset());
            runtime->networkThread = std::thread([&] {runtime->NetworkLoop();});
            {
                std::unique_lock lock(receiveMutex);
                assert(receiveChanged.wait_for(lock, std::chrono::seconds(2), [] {return !receiveStates.empty();}));
            }
            std::promise<void> woke; auto future = woke.get_future();
            assert(runtime->networkCommands.TryPush([&] {woke.set_value();}));
            assert(future.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
            auto packet = MakePacket(false); packet.address.Outbound = 0;
            const auto before = runtime->captured.load();
            {
                std::lock_guard lock(receiveMutex);
                auto& item = *receiveStates.begin();
                std::memcpy(item.second.bytes, packet.bytes->data(), packet.bytes->size());
                item.second.addresses[0] = ToWinDivert(packet.address); *item.second.addressLength = sizeof(WINDIVERT_ADDRESS);
                item.second.length = static_cast<DWORD>(packet.bytes->size()); item.second.complete = true;
                SetEvent(item.first->hEvent);
            }
            const auto deadline = Clock::now() + std::chrono::seconds(2);
            while (runtime->captured.load() == before && Clock::now() < deadline) Sleep(1);
            assert(runtime->captured.load() > before);
            const auto stopped = Clock::now(); runtime->Stop();
            assert(Clock::now() - stopped < std::chrono::seconds(2));
            assert(receiveStates.empty());
        }
    }
};

int main(int argc, char** argv) {
    assert(miga::v2::Initialize());
    if (argc >= 2 && (std::string_view(argv[1]) == "--inheritance-vm" ||
        std::string_view(argv[1]) == "--child" || std::string_view(argv[1]) == "--live" || std::string_view(argv[1]) == "--parent" || std::string_view(argv[1]) == "--grandparent")) {
        try { return NetworkRuntimeTests::InheritanceProbe(argc, argv); }
        catch (const std::exception& error) { std::cerr << error.what() << " win32=" << GetLastError() << std::endl; return 1; }
    }
    std::filesystem::create_directories("Build/tests/runtime");
    assert(SetCurrentDirectoryW(L"Build/tests/runtime"));
    const std::string_view option = argc == 2 ? argv[1] : "";
    if (option == "--alternate-protocol") {
        Logger logger;
        ConfigManager source(&logger);
        NetworkRuntimeTests::AlternativeProtocol(logger, source);
        return 0;
    }
    if (option == "--session-admin") {
        WSADATA winsock{};
        assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
        Logger logger;
        ConfigManager source(&logger);
        NetworkRuntimeTests::AdminLifecycle(logger, source);
        WSACleanup();
        return 0;
    }
    if (option == "--packet-delay") {
        NetworkRuntimeTests::PacketDelayTests();
        return 0;
    }
    if (option == "--full-routing" || option == "--control-entry-target") {
        Logger logger;
        logger.enable(LOGGER_LEVEL_NONE, false);
        ConfigManager source(&logger);
        NetworkRuntimeTests::BootstrapDnsTests(logger, source);
        if (option == "--full-routing") {
            NetworkRuntimeTests::FullRoutingTests(logger, source);
            std::cout << "Windows full routing and scoped direct UDP probes passed\n";
        } else {
            std::cout << "Windows control entry address and active credential binding passed\n";
        }
        return 0;
    }
    if (option == "--benchmark" || option == "--benchmark-valid-checksums") {
        for (bool enabled : {false, true})
            for (bool tunnelled : {false, true})
                for (bool inbound : {false, true})
                    for (size_t bytes : {40, 1400})
                        for (bool tcp : {true, false})
                            NetworkRuntimeTests::Benchmark(tcp, tunnelled, inbound, enabled, bytes, option == "--benchmark-valid-checksums");
        return 0;
    }
    NetworkRuntimeTests::Run();
}
