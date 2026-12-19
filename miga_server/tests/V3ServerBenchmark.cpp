#include "../src/V2ServerInternal.h"
#include "../../miga_client/include/ProtocolV3Session.h"
#include <cassert>
#include <filesystem>

namespace miga::v2
{
struct V2ServerTests
{
    static uint64_t Cpu(clockid_t clock)
    {
        timespec t{};
        assert(clock_gettime(clock, &t) == 0);
        return uint64_t(t.tv_sec) * 1000000000 + t.tv_nsec;
    }

    static uint64_t ServerCpu()
    {
        return Cpu(CLOCK_PROCESS_CPUTIME_ID) - Cpu(CLOCK_THREAD_CPUTIME_ID);
    }

    static Bytes Read(int fd)
    {
        pollfd p{fd, POLLIN, 0};
        assert(poll(&p, 1, 5000) == 1);
        Bytes bytes(2048);
        const auto n = read(fd, bytes.data(), bytes.size());
        assert(n > 0 && size_t(n) < bytes.size());
        bytes.resize(size_t(n));
        return bytes;
    }

    static void Run(const std::string &directory, unsigned idle, bool measure)
    {
        V2Server server;
        auto &s = *server.impl_;
        s.logger.setLevel(LOGGER_LEVEL_NONE);
        s.listenAddress = htonl(INADDR_LOOPBACK);
        s.maxSessions = 512;
        s.subnet = 0x0a400000;
        s.Start3();
        Random(s.shared.data(), s.shared.size());
        s.schedule = ScheduleKey(s.shared);
        assert(NoiseHandshake::GenerateKeypair(s.privateKey, s.publicKey));
        ClientRecord client;
        client.id[0] = 11;
        client.name = "benchmark";
        Random(client.secret.data(), client.secret.size());
        assert(s.store.Open(directory + "/bench.sqlite3") && s.store.Add(client));
        Invitation inv;
        inv.serverKey = s.publicKey;
        inv.serverSecret = s.shared;
        inv.clientId = client.id;
        inv.clientSecret = client.secret;
        int pair[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0);
        s.tun.Adopt(pair[0]);
        V2Server::Impl::ControlPortPlan plan;
        s.PlanControlPorts(plan, {0});
        if (!measure) plan.receiveBytes = 256 * 1024;
        plan.Execute();
        assert(!plan.failed && plan.opened.size() == 1);
        const int listener = plan.opened.extract(0).mapped();
        int actual = 0;
        socklen_t size = sizeof(actual);
        assert(getsockopt(listener, SOL_SOCKET, SO_RCVBUF, &actual, &size) == 0);
        if (measure) assert(actual >= 8 * 1024 * 1024);
        std::cout << "SO_RCVBUF " << actual << std::endl;
        const int remote = BindPort(0, 256 * 1024, s.listenAddress);
        assert(listener >= 0 && remote >= 0);
        sockaddr_in endpoint{};
        socklen_t len = sizeof(endpoint);
        assert(getsockname(listener, reinterpret_cast<sockaddr *>(&endpoint), &len) == 0);
        s.portStart = s.portEnd = ntohs(endpoint.sin_port);
        s.controls.emplace(s.portStart, listener);
        for (unsigned i = 0; i < idle; ++i)
        {
            auto session = std::make_unique<V2Server::Impl::Session>();
            session->transport3 = true;
            session->id[0] = 1;
            session->id[1] = uint8_t(i);
            session->client = session->id;
            auto &slot = s.allocations3[{0xc0000201u + i, uint16_t(10000 + i), s.portStart}];
            slot.path.session = session->id;
            slot.active = true;
            slot.client = session->client;
            s.sessions.emplace(session->id, std::move(session));
        }
        s.nextMaintenance = Clock::time_point::max();
        std::atomic<bool> running{true};
        std::thread worker([&] { s.Run(running); });
        v3::Client peer(inv);
        const auto start = Clock::now();
        assert(peer.Start(0x0a000003, 0, start));
        Bytes output;
        for (int i = 0; i < 10 && !peer.Ready(start); ++i)
        {
            assert(Send(remote, endpoint, peer.Poll(start)));
            auto reply = Read(remote);
            assert(peer.Receive(reply.data(), reply.size(), start, output) != v3::Client::Event::Ignored);
        }
        assert(peer.Ready(start));
        const auto address = peer.Current(start)->addresses.at(0x0a000003);
        for (unsigned batch : {1u, 7u, 16u})
        for (unsigned proto : {6u, 17u})
        for (unsigned length : {96u, 1200u})
        {
            if (measure ? proto != 17 : batch == 7) continue;
            Bytes packet{0x45,0};
            Put16(packet, length);
            packet.resize(12);
            packet[8] = 64;
            packet[9] = uint8_t(proto);
            Put32(packet, address);
            Put32(packet, 0xc0000201);
            Put16(packet, 10000);
            Put16(packet, 443);
            if (proto == 17) Put16(packet, length - 20);
            packet.resize(length);
            if (proto == 6) { packet[32] = 0x50; packet[33] = 0x10; }
            if (measure) miga::diagnostics::WriteProbe(packet.data() + 28, length - 28, {1, batch, 0, 0});
            auto reply = packet;
            std::swap_ranges(reply.begin() + 12, reply.begin() + 16, reply.begin() + 16);
            std::swap_ranges(reply.begin() + 20, reply.begin() + 22, reply.begin() + 22);
            Bytes wire;
            const auto run = [&](unsigned count) {
                const auto before = ServerCpu();
                for (unsigned i = 0; i < count; i += batch)
                {
                    for (unsigned j = 0; j < batch; ++j)
                    {
                        if (measure) packet[47] = uint8_t(i + j);
                        packet.back() = uint8_t(i + j);
                        assert(peer.Encode(packet.data(), length, start, wire));
                        assert(Send(remote, endpoint, wire));
                    }
                    for (unsigned j = 0; j < batch; ++j)
                    {
                        if (measure) packet[47] = uint8_t(i + j);
                        packet.back() = uint8_t(i + j);
                        assert(Read(pair[1]) == packet);
                    }
                    for (unsigned j = 0; j < batch; ++j)
                    {
                        if (measure) reply[47] = uint8_t(i + j);
                        reply.back() = uint8_t(i + j);
                        assert(write(pair[1], reply.data(), length) == ssize_t(length));
                    }
                    for (unsigned j = 0; j < batch; ++j)
                    {
                        auto incoming = Read(remote);
                        if (measure) reply[47] = uint8_t(i + j);
                        reply.back() = uint8_t(i + j);
                        assert(peer.Receive(incoming.data(), incoming.size(), start, output) == v3::Client::Event::Data);
                        assert(output == reply);
                    }
                }
                return (ServerCpu() - before) / (2 * count);
            };
            if (measure)
            {
                auto &diagnostics = s.diagnostics;
                auto &load = diagnostics.load;
                diagnostics.loadClient_.store(address);
                const unsigned count = 16 * batch;
                load.counters.Configure({{"run", "0000000000000001"}, {"step", batch},
                                         {"rate", count}, {"seconds", 1}, {"direction", 0}});
                load.enabled.store(true);
                run(count);
                const auto deadline = Clock::now() + std::chrono::seconds(2);
                auto stats = load.counters.Snapshot();
                while (stats["wire_sent"]["unique"] != count && Clock::now() < deadline)
                {
                    std::this_thread::yield();
                    stats = load.counters.Snapshot();
                }
                load.enabled.store(false);
                for (const auto *stage : {"server_received", "tun_written", "tun_read", "wire_sent"})
                {
                    const auto &row = stats.at(stage);
                    std::cout << "LOAD " << batch << " " << length << " " << stage << " " << row.dump() << std::endl;
                    assert(row["unique"] == count && row["errors"] == 0 && row["duplicates"] == 0);
                }
                assert(stats["wire_sent"]["max_ns"] > 0 && stats["tun_written"]["max_ns"] > 0);
                continue;
            }
            run(1024);
            std::cout << "DATA " << batch << " " << proto << " " << length;
            for (int i = 0; i < 5; ++i) std::cout << " " << run(8192);
            std::cout << std::endl;
        }
        running = false;
        worker.join();
        assert(!s.tun.writeErrors && !s.tun.readErrors && !s.udpSendErrors && !s.udpReceiveErrors);
        for (int i = 0; i < 5; ++i)
        {
            bool revoked = true;
            ClientRecord copy;
            const auto before = Cpu(CLOCK_THREAD_CPUTIME_ID);
            for (int j = 0; j < 4096; ++j)
                assert(s.store.Get(client.id, copy) && s.store.IsRevoked(client.id, revoked) && !revoked);
            std::cout << "STORE " << (Cpu(CLOCK_THREAD_CPUTIME_ID) - before) / 4096 << std::endl;
        }
        close(pair[1]);
        close(remote);
        close(listener);
        s.controls.clear();
    }
};
}

int main(int argc, char **argv)
{
    assert(miga::v2::Initialize());
    const bool measure = argc == 2 && std::string_view(argv[1]) == "--load";
    assert(argc == 1 || measure || (argc == 2 && std::string_view(argv[1]) == "--idle-255"));
    char dir[] = "benchmark-XXXXXX";
    assert(mkdtemp(dir));
    miga::v2::V2ServerTests::Run(dir, argc == 2 && !measure ? 255 : 0, measure);
    std::filesystem::remove_all(dir);
}
