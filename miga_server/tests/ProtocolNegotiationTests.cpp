#include "../src/V2ServerInternal.h"
#include "../../miga_client/include/ProtocolV2Session.h"

#include <cassert>
#include <filesystem>
#include <sqlite3.h>

namespace miga::v2
{
struct V2ServerTests
{
    static bool ReceiveAdmin(ProtocolV2Session &client, int data, bool deliver, size_t budget = MaxAdminDatagram)
    {
        pollfd ready{data, POLLIN, 0};
        if (poll(&ready, 1, 30) != 1)
            return false;
        Bytes datagram(MaxAdminDatagram + 1), plaintext;
        sockaddr_in peer{};
        socklen_t size = sizeof(peer);
        const auto n = recvfrom(data, datagram.data(), datagram.size(), 0,
                                reinterpret_cast<sockaddr *>(&peer), &size);
        const auto state = client.Snapshot();
        if (!state || n <= 0 || size != sizeof(peer) || ntohs(peer.sin_port) != state->port ||
            !DecryptData(state->keys.dataS2C, state->keys.prefixS2C, datagram.data(), static_cast<size_t>(n), plaintext))
            return false;
        assert(static_cast<size_t>(n) <= budget);
        assert(ClassifyDataRecord(plaintext.front()) == DataRecordKind::AdminReply);
        return !deliver || client.ReceiveSessionAdmin(*state, plaintext);
    }

    static std::optional<uint64_t> FragmentCount()
    {
        std::ifstream counters("/proc/net/snmp");
        std::string names, values;
        while (std::getline(counters, names))
        {
            if (names.compare(0, 4, "Ip: ") != 0 || !std::getline(counters, values))
                continue;
            std::istringstream fields(names.substr(4)), counts(values.substr(4));
            std::string field;
            uint64_t count;
            while (fields >> field && counts >> count)
                if (field == "FragCreates")
                    return count;
            return std::nullopt;
        }
        return std::nullopt;
    }

    static std::future<std::string> BeginAdmin(ProtocolV2Session &client, const Id &id, const Json &command,
                                               size_t budget = MaxAdminDatagram)
    {
        return std::async(std::launch::async, [&client, id, budget, text = command.dump()] {
            return client.RequestSessionAdmin(id, Bytes(text.begin(), text.end()), budget);
        });
    }

    static Json CallAdmin(ProtocolV2Session &client, int data, const Id &id, const Json &command,
                          size_t routeBudget, bool loseFirst = false, size_t budget = MaxAdminDatagram)
    {
        auto pending = BeginAdmin(client, id, command, budget);
        unsigned replies = 0;
        const auto deadline = Clock::now() + std::chrono::seconds(6);
        while (Clock::now() < deadline && pending.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready)
            if (ReceiveAdmin(client, data, !loseFirst || replies != 0, std::min(routeBudget, budget)))
                ++replies;
        assert(pending.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready);
        if (loseFirst)
            assert(replies >= 2);
        return Json::parse(pending.get());
    }

    static size_t AdminTestRouteBudget()
    {
        return std::getenv("MIGA_TEST_ADMIN_MTU_1000") ? size_t{972} : MaxAdminDatagram;
    }

    static void CheckReadConflicts(ProtocolV2Session &client, int data, const Id &mutationId)
    {
        for (const auto *operation : {"list", "capabilities"})
        {
            const auto reply = CallAdmin(client, data, mutationId, Json{{"operation", operation}}, AdminTestRouteBudget());
            assert(reply.size() == 1 && reply.value("error", "") == "request_conflict");
        }
    }

    static Id CheckAdmin(ProtocolV2Session &client, int data, int tun, const ClientId &adminId,
                         const std::function<void()> &expire)
    {
        const auto routeBudget = AdminTestRouteBudget();
        const bool limitedMtu = routeBudget < MaxAdminDatagram;
        const auto fragmentsBefore = FragmentCount();
        if (limitedMtu)
            assert(fragmentsBefore.has_value());
        unsigned next = 1;
        const auto key = [&] { return Id{static_cast<uint8_t>(next++)}; };
        const auto call = [&](const Id &id, const Json &command, bool loseFirst = false, size_t budget = MaxAdminDatagram) {
            return CallAdmin(client, data, id, command, routeBudget, loseFirst, budget);
        };

        const auto path = client.Snapshot();
        const int otherPeer = BindPort(0, 256 * 1024, htonl(INADDR_LOOPBACK));
        assert(otherPeer >= 0);
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(path->port);
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sockaddr_in local{};
        socklen_t localSize = sizeof(local);
        assert(getsockname(data, reinterpret_cast<sockaddr *>(&local), &localSize) == 0);
        assert(AdminRouteDatagramLimit(data, ntohs(local.sin_port), endpoint) == routeBudget);
        const auto probe = Json{{"operation", "capabilities"}}.dump();
        Bytes foreignPacket;
        assert(EncryptAdminRecord(path->keys, false, path->wireGeneration, uint64_t{1} << 32,
                                  AdminRecord{key(), Bytes(probe.begin(), probe.end())}, foreignPacket));
        assert(Send(otherPeer, endpoint, foreignPacket));
        assert(!ReceiveAdmin(client, data, false));
        close(otherPeer);

        const auto issueId = key();
        const Json issue{{"operation", "add"}, {"name", "Test device"}, {"limit", 2}};
        assert(call(issueId, issue, false, MinAdminDatagram)["error"] == "response_too_large");
        const auto issued = call(issueId, issue, true);
        Invitation invitation;
        assert(ParseInvitation(issued.at("versioned_invitation").get<std::string>(), invitation) &&
               invitation.controlVersion == ControlVersion::V21);
        assert(call(issueId, issue) == issued);
        auto changed = issue;
        changed["limit"] = 3;
        assert(call(issueId, changed)["error"] == "request_conflict");
        assert(call(issueId, Json{{"operation", "list"}})["error"] == "request_conflict");
        const auto ownId = Base64(adminId.data(), adminId.size());
        assert(call(key(), Json{{"operation", "update"}, {"id", ownId}, {"role", "user"}})["error"] == "permission_denied");
        assert(call(key(), Json{{"operation", "revoke"}, {"id", ownId}})["error"] == "permission_denied");
        const auto updateId = key();
        const Json updateA{{"operation", "update"}, {"id", issued.at("id")}, {"name", "Version A"}};
        const Json updateB{{"operation", "update"}, {"id", issued.at("id")}, {"name", "Version B"}};
        assert(call(updateId, updateA)["ok"] == true);
        assert(call(key(), updateB)["ok"] == true);
        expire();
        CheckReadConflicts(client, data, updateId);
        assert(call(updateId, updateA)["error"] == "operation_outcome_unknown");
        assert(call(updateId, updateB)["error"] == "request_conflict");

        const Id beforeOversized{4};
        Id oversized = beforeOversized;
        oversized.back() = 1;
        const auto afterThird = Base64(beforeOversized.data(), beforeOversized.size());
        const auto oversizedId = Base64(oversized.data(), oversized.size());
        const Json withCursor{{"operation", "list"}, {"after", afterThird}};
        const auto pageId = key();
        assert(call(pageId, withCursor).at("clients").at(0).at("name") == std::string(256, char(1)));
        const auto tiny = call(pageId, withCursor, false, MinAdminDatagram);
        assert(tiny.at("clients").size() == 1 && tiny.at("clients").at(0).at("id") == oversizedId &&
               tiny.at("clients").at(0).at("name_unavailable") == true && tiny.at("next") == oversizedId);

        std::string after;
        std::vector<Bytes> clients;
        bool renamed = false, sawOversized = false, continued = false;
        unsigned pages = 0;
        for (; pages < 10; ++pages)
        {
            Json request{{"operation", "list"}};
            if (!after.empty())
                request["after"] = after;
            const auto page = call(key(), request);
            assert(!page.contains("error") && !page.at("clients").empty());
            for (const auto &row : page.at("clients"))
            {
                Bytes raw;
                assert(Unbase64(row.at("id").get<std::string>(), raw));
                assert(clients.empty() || clients.back() < raw);
                clients.push_back(std::move(raw));
                renamed |= row.at("name") == "Version B";
                if (sawOversized) continued = true;
                if (row.at("id") == oversizedId)
                {
                    assert(row.at("name") == std::string(256, char(1)));
                    sawOversized = true;
                }
            }
            if (page.at("next").is_null())
                break;
            after = page.at("next").get<std::string>();
        }
        assert(pages > 0 && pages < 10 && clients.size() == 9 && renamed && sawOversized && continued);
        if (limitedMtu)
            assert(FragmentCount() == fragmentsBefore);
        assert(call(key(), Json{{"operation", "revoke"}, {"id", issued.at("id")}})["ok"] == true);
        assert(call(issueId, issue)["error"] == "client_revoked");
        pollfd packet{tun, POLLIN, 0};
        assert(poll(&packet, 1, 0) == 0);

        const auto old = client.Snapshot();
        auto pending = BeginAdmin(client, key(), Json{{"operation", "list"}});
        const auto replyDeadline = Clock::now() + std::chrono::seconds(2);
        bool dropped = false;
        while (!dropped && Clock::now() < replyDeadline)
            dropped = ReceiveAdmin(client, data, false);
        assert(dropped);
        client.RequestResume();
        assert(pending.wait_for(std::chrono::seconds(1)) == std::future_status::ready);
        assert(Json::parse(pending.get())["error"] == "session_changed");
        const auto resumeDeadline = Clock::now() + std::chrono::seconds(10);
        while (Clock::now() < resumeDeadline)
        {
            const auto current = client.Snapshot();
            if (current && current->generation != old->generation)
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        const auto resumed = client.Snapshot();
        assert(resumed && resumed->wireGeneration > old->wireGeneration && resumed->admin && resumed->ipv6Supported);
        assert(call(key(), Json{{"operation", "capabilities"}})["client_roles"] == true);
        return updateId;
    }

    static std::shared_ptr<const SessionSnapshot> Connect(ProtocolV2Session &client)
    {
        assert(client.Start(0xc0a80102));
        const auto deadline = Clock::now() + std::chrono::seconds(12);
        while (!client.Snapshot() && Clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return client.Snapshot();
    }

    static int PrepareServer(V2Server::Impl &impl, const char *directory, const Key &privateKey,
                             const Invitation &invitation)
    {
        impl.logger.setLevel(LOGGER_LEVEL_NONE);
        impl.firewall = true;
        impl.bindSessionPort = [](uint16_t port, int, uint32_t address) {
            return BindPort(port, 256 * 1024, address);
        };
        impl.directory = directory;
        impl.listenAddress = htonl(INADDR_LOOPBACK);
        impl.host = invitation.host;
        impl.subnet = 0x0a400000;
        impl.maxSessions = 1;
        impl.portStart = invitation.portStart;
        impl.portEnd = invitation.portEnd;
        int tun[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tun) == 0);
        impl.tun.Adopt(tun[0]);
        impl.privateKey = privateKey;
        impl.publicKey = invitation.serverKey;
        impl.shared = invitation.serverSecret;
        impl.envelope = EnvelopeKey(impl.shared);
        impl.schedule = ScheduleKey(impl.shared);
        assert(impl.store.Open(std::string(directory) + "/clients.sqlite3"));
        assert(impl.StartServiceClock("00000000-0000-4000-8000-000000000000"));
        std::vector<uint32_t> retiredAddresses;
        std::vector<uint16_t> retiredPorts;
        assert(impl.store.ReservedAddresses(retiredAddresses) && impl.store.ReservedPorts(retiredPorts));
        for (const auto address : retiredAddresses)
        {
            impl.allocated.insert(address);
            impl.retiredAddresses.push_back({address, Clock::now() + std::chrono::minutes(2), false});
        }
        for (const auto port : retiredPorts)
            assert(impl.RestoreRetiredPort(port));
        impl.Maintain();
        assert(impl.controls.count(impl.portStart) == 1);
        return tun[1];
    }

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
        Invitation issued;
        issued.host = "127.0.0.1";
        issued.portStart = 26100;
        issued.portEnd = 26163;
        issued.clientId = Id{8};
        Key privateKey{};
        assert(NoiseHandshake::GenerateKeypair(privateKey, issued.serverKey));
        Random(issued.serverSecret.data(), issued.serverSecret.size());
        Random(issued.clientSecret.data(), issued.clientSecret.size());
        Id mutationId{};
        {
            V2Server server;
            auto &impl = *server.impl_;
            const auto tun = PrepareServer(impl, directory, privateKey, issued);
            ClientRecord record{issued.clientId, issued.clientSecret, "Negotiation fixture", 1, false,
                                ClientRole::Admin};
            assert(impl.store.Add(record));
            for (uint8_t index = 1; index <= 7; ++index)
            {
                ClientRecord row;
                row.id = Id{index == 3 ? uint8_t{4} : index};
                if (index == 4)
                {
                    row.id.back() = 1;
                    row.name.assign(256, char(1));
                }
                else
                    row.name.assign(240, 'x');
                assert(impl.store.Add(row));
            }

            impl.ipv6 = true;
            Invitation old;
            assert(ParseInvitation(FormatInvitation(issued), old) && !old.controlVersion);

            const int data = BindPort(0, 256 * 1024, impl.listenAddress);
            assert(data >= 0);
            ProtocolV2Session client(old, impl.listenAddress, data, ProtocolV2Session::LoginMode::LegacyUtc);
            client.SetTransportOffer(v3::Revision, [](uint32_t) { assert(false); });
            std::atomic<bool> running{true};
            std::thread worker([&] { impl.Run(running); });
            const auto active = Connect(client);
            assert(active && active->admin && active->dataProbeSupported && active->ipv6Supported && active->wireGeneration == 1);
            mutationId = CheckAdmin(client, data, tun, record.id, [&] {
                running.store(false);
                worker.join();
                impl.PollSessionAdmin(Clock::now() + SessionAdminRetention + std::chrono::seconds(1));
                running.store(true);
                worker = std::thread([&] { impl.Run(running); });
            });
            running.store(false);
            worker.join();
            if (!active || !active->upgraded || active->version != ControlVersion::V21) {
                std::cerr << "Negotiation status=" << client.Status() << " replies=" << impl.firstReplies.size()
                          << " sessions=" << impl.sessions.size() << " released=" << impl.quarantine.size() << std::endl;
            }
            assert(active && active->upgraded && active->version == ControlVersion::V21);
            assert(impl.sessions.size() == 1 && impl.sessions.begin()->second->version == ControlVersion::V21);
            assert(!impl.quarantine.empty());
            client.Stop();
            close(data);
            close(tun);
        }
        {
            V2Server upgrade;
            auto &impl = *upgrade.impl_;
            const auto tun = PrepareServer(impl, directory, privateKey, issued);
            impl.Start3();
            for (bool versioned : {false, true})
            {
                Invitation profile = issued;
                if (versioned) profile.controlVersion = ControlVersion::V21;
                const auto data = BindPort(0, 256 * 1024, impl.listenAddress);
                assert(data >= 0);
                ProtocolV2Session client(profile, impl.listenAddress, data);
                std::promise<uint32_t> transferred;
                auto result = transferred.get_future();
                client.SetTransportOffer(v3::Revision, [&](uint32_t ip) { transferred.set_value(ip); });
                std::atomic<bool> running{true};
                std::thread worker([&] { impl.Run(running); });
                assert(client.Start(0xc0a80102));
                assert(result.wait_for(std::chrono::seconds(12)) == std::future_status::ready);
                assert(result.get() == 0xc0a80102 && !client.Snapshot());
                client.Stop();
                running.store(false);
                worker.join();
                assert(impl.sessions.empty());
                close(data);
            }
            close(tun);
        }
        {
            V2Server restarted;
            auto &impl = *restarted.impl_;
            const auto tun = PrepareServer(impl, directory, privateKey, issued);
            assert(impl.adminResults.empty());
            issued.controlVersion = ControlVersion::V21;
            const auto data = BindPort(0, 256 * 1024, impl.listenAddress);
            assert(data >= 0);
            ProtocolV2Session client(issued, impl.listenAddress, data);
            std::atomic<bool> running{true};
            std::thread worker([&] { impl.Run(running); });
            const auto active = Connect(client);
            assert(active && active->admin && !active->ipv6Supported && active->wireGeneration == 1);
            CheckReadConflicts(client, data, mutationId);
            const std::array freshReads{std::make_pair(Id{100}, Json{{"operation", "capabilities"}}),
                                        std::make_pair(Id{101}, Json{{"operation", "list"}})};
            assert(CallAdmin(client, data, freshReads[0].first, freshReads[0].second,
                             AdminTestRouteBudget()).value("client_roles", false));
            assert(CallAdmin(client, data, freshReads[1].first, freshReads[1].second,
                             AdminTestRouteBudget()).contains("clients"));
            running.store(false);
            worker.join();
            sqlite3 *fault = nullptr;
            assert(sqlite3_open((std::string(directory) + "/clients.sqlite3").c_str(), &fault) == SQLITE_OK);
            assert(sqlite3_exec(fault, "DROP TABLE session_admin_mutations", nullptr, nullptr, nullptr) == SQLITE_OK);
            assert(sqlite3_close(fault) == SQLITE_OK);
            running.store(true);
            worker = std::thread([&] { impl.Run(running); });
            for (const auto &[request, command] : freshReads)
            {
                const auto result = CallAdmin(client, data, request, command, AdminTestRouteBudget());
                assert(result.size() == 1 && result.value("error", "") == "database_unavailable");
            }
            running.store(false);
            worker.join();
            client.Stop();
            close(data);
            close(tun);
        }
        assert(priorPath ? setenv("PATH", originalPath.c_str(), 1) == 0 : unsetenv("PATH") == 0);
        std::filesystem::remove_all(fixture);
        std::cout << "Linux negotiation and protected invitation administration passed" << std::endl;
    }
};
}

int main()
{
    miga::v2::V2ServerTests::CheckNegotiation();
}
