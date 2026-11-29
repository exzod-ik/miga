#include "../src/V2Server.cpp"
#include "../../miga_client/include/ProtocolV2Session.h"
#include <cassert>
#include <filesystem>

static std::atomic<int64_t> offset{0};
extern "C" time_t __real_time(time_t*);
extern "C" time_t __wrap_time(time_t* output) {
    const auto value = __real_time(nullptr) + offset.load();
    if (output) *output = value;
    return value;
}

namespace miga::v2 {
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
    static void Run(const std::string& deviceDirectory = {}) {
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
        for (int boot = 0; boot < 2; ++boot) {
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
            if (!boot) CheckChallenges(impl, invite);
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
            std::this_thread::sleep_for(std::chrono::milliseconds(1300));
            client.RequestResume();
            Await([&] { auto next = client.Snapshot(); return next && next->generation > previous->generation; });
            assert(client.Snapshot()->session == previous->session);
            sendData();
            client.Stop();
            running = false;
            thread.join();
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
