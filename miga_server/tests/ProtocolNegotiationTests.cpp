#include "../src/V2Server.cpp"
#include "../../miga_client/include/ProtocolV2Session.h"

#include <cassert>
#include <filesystem>

namespace miga::v2
{
struct V2ServerTests
{
    static void CheckNegotiation()
    {
        assert(Initialize());
        std::filesystem::create_directories("Build/.work");
        char directory[] = "Build/.work/miga-negotiation-XXXXXX";
        assert(mkdtemp(directory));
        const auto fixture = std::filesystem::absolute(directory);
        for (const auto *name : {"iptables", "conntrack"})
        {
            const auto script = fixture / name;
            std::ofstream(script) << "#!/bin/sh\nexit 0\n";
            assert(chmod(script.c_str(), 0700) == 0);
        }
        const char *priorPath = std::getenv("PATH");
        const std::string originalPath = priorPath ? priorPath : "";
        assert(setenv("PATH", (fixture.string() + ":" + originalPath).c_str(), 1) == 0);
        {
            V2Server server;
            auto &impl = *server.impl_;
            impl.logger.setLevel(LOGGER_LEVEL_NONE);
            impl.firewall = true;
            impl.directory = directory;
            impl.listenAddress = htonl(INADDR_LOOPBACK);
            impl.subnet = 0x0a400000;
            impl.maxSessions = 1;
            impl.portStart = 26100;
            impl.portEnd = 26163;
            int tun[2];
            assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tun) == 0);
            impl.tun = tun[0];

            ClientRecord record;
            Random(record.id.data(), record.id.size());
            Random(record.secret.data(), record.secret.size());
            record.name = "Negotiation fixture";
            record.maxConnections = 1;
            assert(impl.store.Open(std::string(directory) + "/clients.sqlite3") && impl.store.Add(record));
            assert(NoiseHandshake::GenerateKeypair(impl.privateKey, impl.publicKey));
            Random(impl.shared.data(), impl.shared.size());
            impl.envelope = EnvelopeKey(impl.shared);
            impl.schedule = ScheduleKey(impl.shared);
            assert(impl.StartServiceClock("00000000-0000-4000-8000-000000000000"));

            impl.Maintain();
            assert(impl.controls.count(impl.portStart) == 1);

            Invitation issued;
            issued.host = "127.0.0.1";
            issued.portStart = impl.portStart;
            issued.portEnd = impl.portEnd;
            issued.serverKey = impl.publicKey;
            issued.serverSecret = impl.shared;
            issued.clientId = record.id;
            issued.clientSecret = record.secret;
            Invitation old;
            assert(ParseInvitation(FormatInvitation(issued), old) && !old.controlVersion);

            const int data = BindPort(0, 256 * 1024, impl.listenAddress);
            assert(data >= 0);
            ProtocolV2Session client(old, impl.listenAddress, data, ProtocolV2Session::LoginMode::LegacyUtc);
            std::atomic<bool> running{true};
            std::thread worker([&] { impl.Run(running); });
            assert(client.Start(0xc0a80102));
            const auto deadline = Clock::now() + std::chrono::seconds(12);
            while (!client.Snapshot() && Clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));

            running.store(false);
            worker.join();
            const auto active = client.Snapshot();
            if (!active || !active->upgraded || active->version != ControlVersion::V21) {
                std::cerr << "Negotiation status=" << client.Status() << " replies=" << impl.firstReplies.size()
                          << " sessions=" << impl.sessions.size() << " released=" << impl.quarantine.size() << std::endl;
            }
            assert(active && active->upgraded && active->version == ControlVersion::V21);
            assert(impl.sessions.size() == 1 && impl.sessions.begin()->second->version == ControlVersion::V21);
            assert(!impl.quarantine.empty());
            client.Stop();
            close(data);
            close(tun[1]);
        }
        assert(priorPath ? setenv("PATH", originalPath.c_str(), 1) == 0 : unsetenv("PATH") == 0);
        std::filesystem::remove_all(fixture);
        std::cout << "Linux negotiation passed: old invitation, single slot, 2.0 release and 2.1 READY" << std::endl;
    }
};
}

int main()
{
    miga::v2::V2ServerTests::CheckNegotiation();
}
