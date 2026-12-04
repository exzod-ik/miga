#include "../src/V2Server.cpp"
#include "../../miga_client/include/ProtocolV2Session.h"
#include <cassert>
#include <filesystem>

static std::atomic<int64_t> offset{0};
static std::atomic<int64_t> frozenUtc{0};
static std::atomic<int64_t> bootTicks{10};
static int64_t TestBootSeconds() { return bootTicks.load(); }
extern "C" time_t __real_time(time_t*);
extern "C" time_t __wrap_time(time_t* output) {
    const auto frozen = frozenUtc.load();
    const auto value = frozen ? frozen : __real_time(nullptr) + offset.load();
    if (output) *output = value;
    return value;
}

namespace miga::v2 {
class TestTimeResponder {
public:
    explicit TestTimeResponder(std::function<int64_t()> utc, bool badOrigin = false) {
        socket_ = BindPort(123);
        assert(socket_ >= 0);
        worker_ = std::thread([this, utc = std::move(utc), badOrigin] {
            while (running_) {
                pollfd input{socket_, POLLIN, 0};
                if (poll(&input, 1, 100) != 1) continue;
                std::array<uint8_t, 48> request{};
                sockaddr_in peer{};
                socklen_t size = sizeof(peer);
                if (recvfrom(socket_, request.data(), request.size(), 0, reinterpret_cast<sockaddr*>(&peer), &size) != 48)
                    continue;
                assert(request[0] == 0x23);
                Bytes reply(24);
                reply[0] = 0x24;
                reply[1] = 2;
                Put64(reply, Get64(request.data() + 40) ^ uint64_t(badOrigin));
                const auto seconds = static_cast<uint32_t>(utc() + 2208988800LL);
                const uint64_t timestamp = uint64_t(seconds) << 32 | 1;
                Put64(reply, timestamp);
                Put64(reply, timestamp);
                assert(Send(socket_, peer, reply));
            }
        });
    }
    ~TestTimeResponder() {
        running_ = false;
        worker_.join();
        close(socket_);
    }
private:
    int socket_ = -1;
    std::atomic<bool> running_{true};
    std::thread worker_;
};

struct V2ServerTests {
    template<class F> static void Await(F check) {
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(12);
        while (!check()) {
            assert(std::chrono::steady_clock::now() < limit);
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    }
    static void CheckChallenges(V2Server::Impl& server, const Invitation& invite) {
        ClientRecord record;
        Random(record.id.data(), record.id.size());
        Random(record.secret.data(), record.secret.size());
        record.name = "negative-cases";
        assert(server.store.Add(record));
        sockaddr_in peer{};
        peer.sin_family = AF_INET;
        peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        peer.sin_port = htons(55141);
        auto other = peer;
        other.sin_port = htons(55142);
        auto fd = server.controls.at(server.portStart);
        Message query{Operation::Bootstrap, {}, Bytes(record.id.begin(), record.id.end())};
        Random(query.request.data(), query.request.size());
        auto proof = BootstrapProof(record.secret, query.operation, invite.serverKey, record.id, query.request, {});
        query.body.insert(query.body.end(), proof.begin(), proof.end());
        query.body.back() ^= 1;
        server.Bootstrap(fd, peer, query);
        assert(server.challenges.empty());
        query.body.back() ^= 1;
        server.Bootstrap(fd, peer, query);
        auto key = std::make_pair(record.id, query.request);
        auto pending = server.challenges.at(key);
        server.Bootstrap(fd, other, query);
        server.Bootstrap(fd, peer, query);
        const auto& repeated = server.challenges.at(key);
        assert(repeated.token == pending.token && repeated.until == pending.until && SamePeer(repeated.peer, peer));
        Hello hello;
        hello.client = record.id;
        NoiseHandshake noise;
        assert(noise.Start(true, invite.serverKey));
        Bytes addr{1};
        Put32(addr, 0xc0a80108);
        assert(noise.Write(addr, hello.noise));
        Message fresh{Operation::FreshHello, query.request, Bytes(pending.token.begin(), pending.token.end())};
        auto transcript = fresh.body;
        transcript.insert(transcript.end(), hello.noise.begin(), hello.noise.end());
        hello.proof = BootstrapProof(record.secret, fresh.operation, invite.serverKey, record.id, fresh.request, transcript);
        auto encoded = EncodeHello(hello);
        fresh.body.insert(fresh.body.end(), encoded.begin(), encoded.end());
        server.HelloRequest(fd, other, fresh);
        assert(server.sessions.empty() && server.challenges.count(key));
        for (const auto& listener : server.controls)
            if (listener.second != fd) {
                server.HelloRequest(listener.second, peer, fresh);
                assert(server.sessions.empty() && server.challenges.count(key));
            }
        server.challenges.at(key).until = Clock::now() - std::chrono::seconds(1);
        server.HelloRequest(fd, peer, fresh);
        assert(server.sessions.empty());
        server.challenges.clear();
        server.HelloRequest(fd, peer, fresh);
        assert(server.sessions.empty());
        assert(server.store.Revoke(record.id));
        server.Bootstrap(fd, peer, query);
        assert(server.challenges.empty());
    }
    static void CheckDailyEntry(V2Server::Impl& server, const Invitation& invite) {
        const auto portFor = [&](int64_t day) { return DailyChallengePort(server.schedule, day, invite.portStart, invite.portEnd); };
        int64_t day = 22000;
        while (std::set<uint16_t>{portFor(day), portFor(day + 1), portFor(day + 10)}.size() != 3)
            ++day;
        // Beyond the NTP era rollover, find a day whose legacy schedule picks the fixed port.
        int64_t collision = 24500;
        while (DailyPort(server.schedule, collision, invite.portStart, invite.portEnd) != invite.portStart)
            ++collision;
        assert(portFor(collision) > invite.portStart);
        assert(DailyChallengePort(server.schedule, day, invite.portStart, invite.portStart + 1) == 0);
        struct Case {
            const char* name;
            int64_t utc, hint;
            uint16_t expected;
            bool badOrigin, blockFixed, blockDaily;
        };
        const Case cases[]{
            {"day-before-midnight", (day + 1) * 86400 - 1, (day + 1) * 86400 - 1, portFor(day), false, true, false},
            {"utc-rollover", (day + 1) * 86400, (day + 1) * 86400, portFor(day + 1), false, true, false},
            {"midnight-overlap", (day + 1) * 86400, (day + 1) * 86400 - 1, portFor(day), false, true, false},
            {"reserved-port-excluded", collision * 86400 + 3600, collision * 86400 + 3600, portFor(collision), false, true, false},
            {"wrong-but-valid-time", (day + 1) * 86400, (day + 10) * 86400, 0, false, false, false},
            {"invalid-origin", (day + 1) * 86400, (day + 1) * 86400, 0, true, false, false},
            {"no-time", (day + 1) * 86400, 0, 0, false, false, false},
            {"daily-port-blocked", (day + 1) * 86400, (day + 1) * 86400, 0, false, false, true},
        };
        for (const auto& listener : server.controls) close(listener.second);
        server.controls.clear();
        for (const auto& test : cases) {
            frozenUtc = test.utc;
            // Leave a listening UDP sink on a disabled port so it cannot be reopened by maintenance.
            const auto blockedPort = test.blockDaily ? portFor(day + 1) : test.blockFixed ? invite.portStart : 0;
            const int blocker = blockedPort ? BindPort(blockedPort) : -1;
            assert(!blockedPort || blocker >= 0);
            std::atomic<bool> running{true};
            std::unique_ptr<TestTimeResponder> clock;
            if (test.hint) clock = std::make_unique<TestTimeResponder>([&] { return test.hint; }, test.badOrigin);
            server.Maintain();
            assert(server.controls.count(test.expected ? test.expected : invite.portStart));
            if (blockedPort) assert(!server.controls.count(blockedPort));
            std::thread vpn([&] { server.Run(running); });
            const int data = BindPort(0);
            assert(data >= 0);
            ProtocolV2Session client(invite, htonl(INADDR_LOOPBACK), data);
            assert(client.Start(0xc0a80109));
            const auto started = Clock::now();
            Await([&] { return test.expected ? bool(client.Snapshot()) : client.Status() == "unavailable"; });
            running = false;
            vpn.join();
            if (test.expected) {
                // A STATUS recovery is only attempted after eight seconds waiting for BIND.
                assert(Clock::now() - started < std::chrono::seconds(8));
                assert(server.sessions.size() == 1);
                const auto& admitted = *server.sessions.begin()->second;
                assert(admitted.bindReplyPort == test.expected && admitted.active && admitted.active->bound);
                server.Close(*server.sessions.begin()->second);
                server.sessions.clear();
            } else {
                assert(server.sessions.empty() && !client.Snapshot());
            }
            client.Stop();
            close(data);
            if (blocker >= 0) close(blocker);
            server.firstReplies.clear();
            server.clientBuckets.clear();
            server.ipBuckets.clear();
            for (const auto& listener : server.controls) close(listener.second);
            server.controls.clear();
            printf("sntp_entry_%s_passed\n", test.name);
        }
        frozenUtc = 0;
    }
    static void CheckFreshBusy(V2Server::Impl& server, const Invitation& invite) {
        ClientRecord record;
        assert(server.store.Get(invite.clientId, record));

        int receiver = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        assert(receiver >= 0);
        sockaddr_in peer{};
        peer.sin_family = AF_INET;
        peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(bind(receiver, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)) == 0);
        socklen_t length = sizeof(peer);
        assert(getsockname(receiver, reinterpret_cast<sockaddr*>(&peer), &length) == 0);

        Message bootstrap{Operation::Bootstrap, {}, Bytes(record.id.begin(), record.id.end())};
        Random(bootstrap.request.data(), bootstrap.request.size());
        const auto proof = BootstrapProof(record.secret, bootstrap.operation, invite.serverKey, record.id,
                                          bootstrap.request, {});
        bootstrap.body.insert(bootstrap.body.end(), proof.begin(), proof.end());
        assert(bootstrap.body.size() == 48);
        const auto fd = server.controls.at(server.portStart);
        server.Bootstrap(fd, peer, bootstrap);
        assert(server.challenges.count({record.id, bootstrap.request}) == 1);
        // Drain the bootstrap reply; only the refusal matters here.
        pollfd bootstrapReady{receiver, POLLIN, 0};
        assert(poll(&bootstrapReady, 1, 1000) == 1);
        std::array<uint8_t, MaxControl> discarded{};
        assert(recv(receiver, discarded.data(), discarded.size(), 0) > 0);

        const auto challenge = server.challenges.at({record.id, bootstrap.request});
        Hello hello;
        hello.client = record.id;
        NoiseHandshake noise;
        assert(noise.Start(true, invite.serverKey));
        Bytes addresses{1};
        Put32(addresses, 0xc0a8010a);
        assert(noise.Write(addresses, hello.noise));
        Message fresh{Operation::FreshHello, bootstrap.request, Bytes(challenge.token.begin(), challenge.token.end())};
        Bytes transcript = fresh.body;
        transcript.insert(transcript.end(), hello.noise.begin(), hello.noise.end());
        hello.proof = BootstrapProof(record.secret, fresh.operation, invite.serverKey, record.id, fresh.request, transcript);
        const auto encoded = EncodeHello(hello);
        fresh.body.insert(fresh.body.end(), encoded.begin(), encoded.end());

        const auto oldLimit = server.maxSessions;
        server.maxSessions = 0;
        server.HelloRequest(fd, peer, fresh);
        pollfd firstReady{receiver, POLLIN, 0};
        assert(poll(&firstReady, 1, 1000) == 1);
        Bytes first(65536);
        auto firstSize = recv(receiver, first.data(), first.size(), 0);
        assert(firstSize > 0);
        first.resize(static_cast<size_t>(firstSize));
        Bytes plaintext;
        Message message;
        Busy busy;
        assert(first.size() == 384);
        assert(Unseal(server.envelope, first.data(), first.size(), plaintext));
        assert(DecodeMessage(plaintext, message) && message.operation == Operation::Error &&
               message.request == fresh.request);
        const auto fingerprint = HelloFingerprint(server.envelope, fresh.body);
        assert(DecodeBusy(message.body, busy) && busy.reason == BusyReason::ServerLimit && busy.retryAfterMs == 0 &&
               VerifyBusy(busy, record.secret, invite.serverKey, record.id, fresh.request, fingerprint));
        // The challenge was consumed before the refusal. A retransmission must be served from
        // busyReplies even though no challenge exists anymore.
        assert(server.challenges.count({record.id, fresh.request}) == 0);
        server.HelloRequest(fd, peer, fresh);
        pollfd secondReady{receiver, POLLIN, 0};
        assert(poll(&secondReady, 1, 1000) == 1);
        Bytes second(65536);
        auto secondSize = recv(receiver, second.data(), second.size(), 0);
        assert(secondSize > 0);
        second.resize(static_cast<size_t>(secondSize));
        assert(second == first);
        assert(server.sessions.empty());
        // A retry of the same validated request can take a newly available seat
        // within the original challenge's lifetime.
        server.maxSessions = oldLimit;
        server.HelloRequest(fd, peer, fresh);
        assert(server.busyReplies.count({record.id, fresh.request}) == 0);
        assert(server.sessions.size() == 1);
        assert(server.firstReplies.count({record.id, fresh.request}) == 1);
        auto opened = server.sessions.begin();
        server.Close(*opened->second);
        server.sessions.erase(opened);
        server.firstReplies.erase({record.id, fresh.request});

        server.maxSessions = oldLimit;
        server.busyReplies.clear();
        server.challenges.clear();
        close(receiver);
        puts("fresh_hello_busy_cache_and_fingerprint_passed");
    }
    static void Run(const std::string& deviceDirectory = {}) {
        const auto realTick = BootSeconds();
        assert(realTick >= 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        assert(BootSeconds() > realTick);
        puts("service_boot_clock_ticked_in_real_time");
        assert(Initialize());
        char pattern[] = "/tmp/miga-clock-XXXXXX";
        const std::string directory = mkdtemp(pattern);
        for (const auto* name : {"iptables", "conntrack"}) {
            const auto path = directory + "/" + name;
            std::ofstream(path) << "#!/bin/sh\nexit 0\n";
            assert(chmod(path.c_str(), 0700) == 0);
        }
        const std::string path = directory + ":" + std::getenv("PATH");
        assert(setenv("PATH", path.c_str(), 1) == 0);
        Invitation invite;
        invite.host = "127.0.0.1";
        Key privateKey;
        assert(NoiseHandshake::GenerateKeypair(privateKey, invite.serverKey));
        Random(invite.serverSecret.data(), 32);
        Random(invite.clientSecret.data(), 32);
        Random(invite.clientId.data(), 16);
        if (!deviceDirectory.empty()) {
            invite.portStart = 30711;
            invite.portEnd = 30719;
        }
        constexpr char firstBoot[] = "00000000-0000-0000-0000-000000000001";
        constexpr char secondBoot[] = "00000000-0000-0000-0000-000000000002";
        for (int boot = 0; boot < 3; ++boot) {
            offset = (boot ? -360 : 180) * 86400;
            int tun[2];
            assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, tun) == 0);
            V2Server server;
            auto& impl = *server.impl_;
            impl.directory = directory;
            impl.firewall = true;
            impl.portStart = invite.portStart;
            impl.portEnd = invite.portEnd;
            impl.subnet = 0x0a400000;
            impl.tun = tun[0];
            impl.publicKey = invite.serverKey;
            impl.privateKey = privateKey;
            impl.shared = invite.serverSecret;
            impl.envelope = EnvelopeKey(impl.shared);
            impl.schedule = ScheduleKey(impl.shared);
            assert(impl.store.Open(directory + "/clients.sqlite3"));
            if (!boot) {
                ClientRecord record;
                record.id = invite.clientId;
                record.secret = invite.clientSecret;
                record.name = "clock-qa";
                record.maxConnections = 1;
                assert(impl.store.Add(record));
            }
            std::vector<uint32_t> reserved;
            assert(impl.store.ReservedAddresses(reserved));
            impl.allocated.insert(reserved.begin(), reserved.end());
            impl.Maintain();
            if (!boot) CheckFreshBusy(impl, invite);
            if (!boot) CheckChallenges(impl, invite);
            if (!boot && deviceDirectory.empty()) {
                CheckDailyEntry(impl, invite);
                impl.Maintain();
            }
            impl.serviceTicks = TestBootSeconds;
            if (boot == 2) bootTicks = 4; // A new kernel resets its uptime.
            assert(impl.StartServiceClock(boot == 2 ? secondBoot : firstBoot));
            const uint64_t expected = boot == 0 ? 86400 : boot == 1 ? 172804 : 259200;
            assert(impl.ServiceTime() == expected);
            ++bootTicks;
            assert(impl.ServiceTime() == expected + 1);
            printf("service_clock_%s_%llu_to_%llu\n", boot == 0 ? "start" : boot == 1 ? "restart" : "reboot",
                   static_cast<unsigned long long>(expected), static_cast<unsigned long long>(impl.ServiceTime()));
            impl.Maintain();
            assert(impl.controls.count(DailyChallengePort(impl.schedule, expected / 86400, invite.portStart, invite.portEnd)));
            // The new transport must connect and resume without an NTP responder on UDP 123.
            std::atomic<bool> running{true};
            std::thread thread([&] { impl.Run(running); });
            if (!deviceDirectory.empty()) {
                const auto file = deviceDirectory + "/invitation";
                const int descriptor = open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
                assert(descriptor >= 0);
                const auto encoded = FormatInvitation(invite);
                assert(write(descriptor, encoded.data(), encoded.size()) == ssize_t(encoded.size()));
                close(descriptor);
                for (int attempt = 0; attempt < 1200; ++attempt) {
                    pollfd ready{tun[1], POLLIN, 0};
                    if (poll(&ready, 1, 1000) <= 0) continue;
                    uint8_t packet[128];
                    const auto length = read(tun[1], packet, sizeof(packet));
                    if (length != 36 || !std::equal(packet+28, packet+36, "MIGA-QA1")) continue;
                    std::swap_ranges(packet+12, packet+16, packet+16);
                    std::swap_ranges(packet+20, packet+22, packet+22);
                    assert(write(tun[1], packet, length) == length);
                    puts("device_udp_echo"); fflush(stdout);
                }
                running = false;
                thread.join();
                close(tun[1]);
                break;
            }
            int data = BindPort(0);
            assert(data >= 0);
            constexpr uint32_t local = 0xc0a80102;
            ProtocolV2Session client(invite, htonl(INADDR_LOOPBACK), data);
            assert(client.Start(local));
            Await([&] { return bool(client.Snapshot()); });
            const auto sendData = [&] {
                const auto snapshot = client.Snapshot();
                Bytes packet(28, 0);
                packet[0] = 0x45; packet[3] = 28; packet[8] = 64; packet[9] = 17;
                const uint32_t address = htonl(snapshot->addresses.at(local));
                std::memcpy(packet.data()+12, &address, 4);
                packet[16] = 8; packet[19] = 8; packet[21] = 7; packet[23] = 53; packet[25] = 8;
                Bytes encrypted;
                assert(EncryptData(snapshot->keys.dataC2S, snapshot->keys.prefixC2S, packet.data(), packet.size(), encrypted));
                sockaddr_in destination{};
                destination.sin_family = AF_INET;
                destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                destination.sin_port = htons(snapshot->port);
                assert(Send(data, destination, encrypted));
                pollfd pending{tun[1], POLLIN, 0};
                assert(poll(&pending, 1, 2000) == 1);
                uint8_t input[64];
                assert(read(tun[1], input, sizeof(input)) == 28);
            };
            sendData();
            const auto previous = client.Snapshot();
            offset += 23 * 86400;
            if (boot == 0) bootTicks = 86414;
            std::this_thread::sleep_for(std::chrono::milliseconds(1300));
            client.RequestResume();
            Await([&] { auto next = client.Snapshot(); return next && next->generation > previous->generation; });
            assert(client.Snapshot()->session == previous->session);
            sendData();
            client.Stop();
            running = false;
            thread.join();
            if (boot == 0) assert(impl.ServiceTime() == 172804);
            if (boot == 1) assert(impl.ServiceTime() == 172805);
            close(data);
            close(tun[1]);
        }
        std::filesystem::remove_all(directory);
        puts("clock_admission_restart_resume_data_passed");
    }
};
}
int main(int argc, char** argv) {
    if (argc == 1) miga::v2::V2ServerTests::Run();
    else if (argc == 3 && std::string(argv[1]) == "--device-fixture") miga::v2::V2ServerTests::Run(argv[2]);
    else return 2;
}
