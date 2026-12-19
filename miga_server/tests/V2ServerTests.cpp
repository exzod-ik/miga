#include "../src/V2ServerInternal.h"
#include "../../miga_client/src/ProtocolPortUpdate.h"
#include <cassert>
#include <cstdlib>
#include <sqlite3.h>

namespace miga::v2
{
struct V2ServerTests
{
    struct Client
    {
        int control = -1, data = -1;
        sockaddr_in server{};
        Invitation invitation;
        Id request{};
        OpenReply parameters;
        Key hash{};
        SessionKeys keys;
        uint64_t counter = 0;
        Bytes hello;
        NoiseHandshake noise;
        Client(const Invitation &value, uint16_t port, uint32_t source = INADDR_LOOPBACK) : invitation(value)
        {
            control = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            data = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            sockaddr_in local{};
            local.sin_family = AF_INET;
            local.sin_addr.s_addr = htonl(source);
            assert(control >= 0 && data >= 0 &&
                   bind(control, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0 &&
                   bind(data, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
            server.sin_family = AF_INET;
            server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            server.sin_port = htons(port);
        }
        ~Client()
        {
            close(control);
            close(data);
        }
        bool Receive(Bytes &response, int milliseconds = 1000)
        {
            pollfd pending{control, POLLIN, 0};
            if (poll(&pending, 1, milliseconds) <= 0)
                return false;
            response.resize(65536);
            const auto count = recv(control, response.data(), response.size(), 0);
            if (count <= 0)
                return false;
            response.resize(static_cast<size_t>(count));
            return true;
        }
        bool Start(bool validSecret = true)
        {
            assert(noise.Start(true, invitation.serverKey));
            Bytes addresses{1};
            Put32(addresses, 0xc0a80102);
            Hello value;
            value.client = invitation.clientId;
            value.time = static_cast<uint64_t>(std::time(nullptr));
            assert(noise.Write(addresses, value.noise));
            Random(request.data(), request.size());
            value.proof = HelloProof(invitation.clientSecret, value.client, value.time, request, invitation.serverKey,
                                     value.noise);
            if (!validSecret)
                value.proof[0] ^= 1;
            Message message;
            message.operation = Operation::Hello;
            message.request = request;
            message.body = EncodeHello(value);
            hello = Seal(EnvelopeKey(invitation.serverSecret), EncodeMessage(message));
            return Send(control, server, hello);
        }
        bool Complete()
        {
            Bytes response, plaintext, payload;
            Message message;
            if (!Receive(response) ||
                !Unseal(EnvelopeKey(invitation.serverSecret), response.data(), response.size(), plaintext) ||
                !DecodeMessage(plaintext, message) || message.operation != Operation::HelloReply ||
                message.request != request || !noise.Read(message.body, payload) || !noise.Complete() ||
                !noise.Hash(hash) || !DecodeOpenReply(payload, parameters))
                return false;
            keys = DeriveSession(parameters.secret, hash, invitation.clientId, parameters.session);
            return true;
        }
        Bytes Control(Operation operation, const Bytes &body, Id *id = nullptr)
        {
            Message message;
            message.operation = operation;
            message.body = body;
            Random(message.request.data(), message.request.size());
            if (id)
                message.request = *id;
            return SealControl(EnvelopeKey(invitation.serverSecret), keys.controlC2S, parameters.session, ++counter,
                               message);
        }
        bool Reply(Operation expected, Message &message)
        {
            Bytes response;
            Id session{};
            uint64_t value = 0;
            return Receive(response) &&
                   UnsealControl(EnvelopeKey(invitation.serverSecret), keys.controlS2C, response.data(),
                                 response.size(), session, value, message) &&
                   session == parameters.session && message.operation == expected;
        }
        bool Bind(bool loseReady = false)
        {
            sockaddr_in destination = server;
            destination.sin_port = htons(parameters.port);
            const auto message =
                Control(Operation::Bind, Bytes(parameters.challenge.begin(), parameters.challenge.end()));
            if (!Send(data, destination, message))
                return false;
            if (loseReady)
            {
                Bytes lost;
                return Receive(lost);
            }
            Message ready;
            return Reply(Operation::Ready, ready) && ready.body.size() == 16 && Get64(ready.body.data() + 8) >= 1;
        }
        bool SendData(uint32_t source, int descriptor = -1)
        {
            Bytes packet(28, 0);
            packet[0] = 0x45;
            packet[3] = 28;
            packet[8] = 64;
            packet[9] = 17;
            packet[12] = uint8_t(source >> 24);
            packet[13] = uint8_t(source >> 16);
            packet[14] = uint8_t(source >> 8);
            packet[15] = uint8_t(source);
            packet[16] = 8;
            packet[17] = 8;
            packet[18] = 8;
            packet[19] = 8;
            packet[20] = 0x12;
            packet[21] = 0x34;
            packet[23] = 53;
            packet[25] = 8;
            Bytes encrypted;
            if (!EncryptData(keys.dataC2S, keys.prefixC2S, packet.data(), packet.size(), encrypted))
                return false;
            sockaddr_in destination = server;
            destination.sin_port = htons(parameters.port);
            return Send(descriptor < 0 ? data : descriptor, destination, encrypted);
        }
        bool ReceiveData(uint32_t destination)
        {
            pollfd ready{data, POLLIN, 0};
            if (poll(&ready, 1, 1000) <= 0)
                return false;
            std::array<uint8_t, 65536> buffer{};
            const auto size = recv(data, buffer.data(), buffer.size(), 0);
            Bytes plaintext;
            return size > 0 &&
                   DecryptData(keys.dataS2C, keys.prefixS2C, buffer.data(), static_cast<size_t>(size), plaintext) &&
                   plaintext.size() == 28 && Get32(plaintext.data() + 16) == destination;
        }
    };

    static void VerifyInvitationRoles(V2Server::Impl &impl, Client &first, Client &second, Client &control,
                                      const Client &unbound, int tun)
    {
        const auto id = Base64(first.invitation.clientId.data(), first.invitation.clientId.size());
        const auto controlId = Base64(control.invitation.clientId.data(), control.invitation.clientId.size());
        auto &firstSession = *impl.sessions.at(first.parameters.session);
        auto &secondSession = *impl.sessions.at(second.parameters.session);
        auto &controlSession = *impl.sessions.at(control.parameters.session);
        const auto &unboundSession = *impl.sessions.at(unbound.parameters.session);
        const auto invoke = [&](const V2Server::Impl::Session &session, const Json &command) {
            return impl.SessionAdminCommand(session, *session.active, command);
        };
        const Json list{{"scope", "client"}, {"operation", "list"}, {"client_id", controlId}};
        const Json elevate{{"scope", "client"}, {"operation", "update"}, {"id", id}, {"role", "admin"}};
        const Json demote{{"scope", "client"}, {"operation", "update"}, {"id", id}, {"role", "user"}};
        const Json revoke{{"scope", "client"}, {"operation", "revoke"}, {"id", id}};
        assert(invoke(firstSession, list)["error"] == "permission_denied");
        assert(invoke(secondSession, elevate)["error"] == "permission_denied");
        assert(impl.AdminCommand(elevate, geteuid() ^ 1u)["error"] == "permission_denied");
        assert(invoke(controlSession, elevate)["ok"] == true);

        const auto reply = invoke(firstSession, list);
        assert(reply["clients"].size() == 2 && invoke(secondSession, list) == reply);
        V2Server::Impl::Session detached = firstSession;
        assert(invoke(detached, list)["error"] == "permission_denied");
        assert(impl.SessionAdminCommand(firstSession, *controlSession.active, list)["error"] == "permission_denied");
        assert(invoke(firstSession, demote)["error"] == "permission_denied");
        const Json settings{{"scope", "settings"}, {"operation", "get"}};
        assert(invoke(firstSession, settings).contains("revision"));
        assert(invoke(firstSession, Json{{"scope", "server"}, {"operation", "version"}}).contains("version"));
        const Json editControl{{"scope", "client"}, {"operation", "update"}, {"id", controlId},
                               {"role", "admin"}, {"name", "Control renamed"}, {"limit", 4}};
        assert(invoke(firstSession, editControl)["ok"] == true);
        ClientRecord record;
        assert(impl.store.Get(control.invitation.clientId, record) && record.role == ClientRole::Admin &&
               record.name == "Control renamed" && record.maxConnections == 4 &&
               record.secret == control.invitation.clientSecret);

        unsigned cacheHits = 0;
        const auto lookup = [&]() -> std::optional<Json> {
            ++cacheHits;
            return reply;
        };
        assert(!unboundSession.active && unboundSession.pending);
        assert(impl.SessionAdminCommand(unboundSession, *unboundSession.pending, list, lookup)["error"] ==
               "permission_denied");
        assert(cacheHits == 0);

        const auto retired = firstSession.active;
        Bytes resume(first.keys.resume.begin(), first.keys.resume.end());
        resume.push_back(0);
        const auto resumeRequest = first.Control(Operation::Resume, resume);
        impl.Control(firstSession.controlFd, firstSession.controlPeer, resumeRequest.data(), resumeRequest.size());
        Message resumed;
        OpenReply replacement;
        assert(first.Reply(Operation::OpenReply, resumed) && DecodeOpenReply(resumed.body, replacement));
        const auto pending = firstSession.pending;
        assert(pending && firstSession.active == retired);
        assert(impl.SessionAdminCommand(firstSession, *pending, list, lookup)["error"] == "permission_denied");
        assert(cacheHits == 0);
        first.parameters = replacement;
        first.keys = DeriveSession(replacement.secret, first.hash, first.invitation.clientId, replacement.session);
        first.counter = 0;
        const auto bind = first.Control(Operation::Bind, Bytes(replacement.challenge.begin(), replacement.challenge.end()));
        Bytes outer;
        sockaddr_in dataPeer{};
        socklen_t peerLength = sizeof(dataPeer);
        assert(getsockname(first.data, reinterpret_cast<sockaddr *>(&dataPeer), &peerLength) == 0 &&
               Unseal(impl.envelope, bind.data(), bind.size(), outer));
        assert(impl.TrySessionControl(pending->fd, dataPeer, outer, pending.get()));
        Message readyReply;
        assert(first.Reply(Operation::Ready, readyReply) && firstSession.active == pending && !firstSession.pending);
        assert(impl.SessionAdminCommand(firstSession, *retired, list, lookup)["error"] == "permission_denied");
        assert(cacheHits == 0);
        assert(impl.SessionAdminCommand(firstSession, *firstSession.active, list, lookup) == reply);
        assert(impl.SessionAdminCommand(secondSession, *secondSession.active, list, lookup) == reply);
        assert(cacheHits == 2);

        impl.ipv6 = true;
        impl.dataRunning = true;
        std::thread dataThread([&] { impl.DataLoop(); });
        pollfd ready{tun, POLLIN, 0};
        const auto exchange = [&](Client &client) {
            const auto address = client.parameters.addresses.front().second;
            std::array<uint8_t, 28> packet{};
            assert(client.SendData(address) && poll(&ready, 1, 1000) > 0);
            assert(recv(tun, packet.data(), packet.size(), 0) == static_cast<ssize_t>(packet.size()) &&
                   Get32(packet.data() + 12) == address);
            std::swap_ranges(packet.begin() + 12, packet.begin() + 16, packet.begin() + 16);
            assert(send(tun, packet.data(), packet.size(), 0) == static_cast<ssize_t>(packet.size()) &&
                   client.ReceiveData(address));
        };
        const auto before = std::atomic_load(&impl.dataSnapshot);
        exchange(first);
        exchange(second);
        for (const auto protocol : {6, 17})
        {
            Bytes packet(protocol == 6 ? 60 : 48);
            packet[0] = 0x83;
            packet[5] = uint8_t(packet.size() - 40);
            packet[6] = uint8_t(protocol);
            packet[7] = 64;
            packet[24] = 0x26;
            packet[39] = 1;
            if (protocol == 6) packet[52] = 0x50;
            else { packet[45] = 8; packet[47] = 1; }
            const auto transmit = [&](const Address6& source) {
                std::copy(source.begin(), source.end(), packet.begin() + 8);
                Bytes encrypted;
                auto target = first.server;
                target.sin_port = htons(first.parameters.port);
                assert(EncryptData(first.keys.dataC2S, first.keys.prefixC2S, packet.data(), packet.size(), encrypted));
                assert(Send(first.data, target, encrypted));
            };
            transmit(Virtual6(second.parameters.addresses.front().second));
            assert(poll(&ready, 1, 150) == 0);
            const auto local = Virtual6(first.parameters.addresses.front().second);
            auto spoofed = local;
            spoofed.front() ^= 1;
            transmit(spoofed);
            assert(poll(&ready, 1, 150) == 0);
            transmit(local);
            assert(poll(&ready, 1, 1000) > 0);
            Bytes inner(packet.size());
            assert(recv(tun, inner.data(), inner.size(), 0) == ssize_t(inner.size()));
            packet[0] = 0x63;
            assert(inner == packet);
            std::swap_ranges(inner.begin() + 8, inner.begin() + 24, inner.begin() + 24);
            assert(send(tun, inner.data(), inner.size(), 0) == ssize_t(inner.size()));
            pollfd response{first.data, POLLIN, 0};
            assert(poll(&response, 1, 1000) > 0);
            Bytes encrypted(512), decoded;
            const auto count = recv(first.data, encrypted.data(), encrypted.size(), 0);
            inner[0] = 0x83;
            assert(count > 0 && DecryptData(first.keys.dataS2C, first.keys.prefixS2C, encrypted.data(), size_t(count), decoded));
            assert(decoded == inner);
        }
        assert(invoke(controlSession, demote)["ok"] == true);
        assert(impl.SessionAdminCommand(firstSession, *firstSession.active, list, lookup)["error"] == "permission_denied");
        assert(impl.SessionAdminCommand(secondSession, *secondSession.active, list, lookup)["error"] == "permission_denied");
        assert(invoke(firstSession, settings)["error"] == "permission_denied");
        assert(cacheHits == 2 && impl.sessions.size() == 4 && std::atomic_load(&impl.dataSnapshot) == before);
        exchange(first);
        exchange(second);
        exchange(control);
        assert(invoke(controlSession, revoke)["ok"] == true);
        assert(impl.sessions.size() == 1 && impl.sessions.count(control.parameters.session) == 1);
        assert(invoke(controlSession, elevate)["error"] == "client_not_found");
        assert(first.SendData(first.parameters.addresses.front().second) &&
               second.SendData(second.parameters.addresses.front().second) && poll(&ready, 1, 150) == 0);
        exchange(control);
        impl.dataRunning = false;
        dataThread.join();
    }

    static void VerifyManagement(const std::string &path)
    {
        const auto config = path + "/management-config.json";
        const auto lock = path + "/management.lock";
        const auto rules = path + "/management-dns.rules";
        const auto database = path + "/management.sqlite3";
        std::ofstream(config) << R"({"protocol":2,"dns_server":"192.0.2.10","log_level":"none","unknown_field":true})";
        assert(setenv("MIGA_TEST_DNS_RULES", rules.c_str(), 1) == 0);
        {
            V2Server::Impl impl;
            impl.configPath = config;
            impl.settingsUpdateLockPath = lock.c_str();
            impl.settings = Json{{"dns_server", "192.0.2.10"}, {"log_level", "none"}};
            impl.firewall = true;
            impl.cidr = "172.26.0.0/16";
            assert(impl.store.Open(database));
            ClientRecord admin{Id{1}, Key{}, "Administrator", 1, false, ClientRole::Admin};
            assert(impl.store.Add(admin));
            ClientRecord target{Id{9}, Key{}, "Laptop", 1, false, ClientRole::User};
            assert(impl.store.Add(target));
            impl.host = "server.example";
            const Id issueId{10};
            const Json issue{{"operation", "add"}, {"name", "Retry fixture"}, {"limit", 1}};
            std::vector<ClientRecord> beforeIssue, afterRetry;
            assert(impl.store.ListActive(nullptr, 8, beforeIssue));
            const auto issued = impl.ExecuteAdminCommand(issue, &admin.id, issueId, MaxAdminPayload);
            assert(issued.contains("versioned_invitation"));
            assert(impl.ExecuteAdminCommand(issue, &admin.id, issueId, MinAdminDatagram - AdminDatagramOverhead)["error"] ==
                   "response_too_large");
            impl.adminResults.clear();
            assert(impl.ExecuteAdminCommand(issue, &admin.id, issueId, MaxAdminPayload) == issued);
            assert(impl.store.ListActive(nullptr, 8, afterRetry) && afterRetry.size() == beforeIssue.size() + 1);

            const auto targetId = Base64(target.id.data(), target.id.size());
            const Json rename{{"scope", "client"}, {"operation", "update"}, {"id", targetId},
                              {"revision", 0}, {"name", "Laptop renamed"}};
            const Json changeLimit{{"scope", "client"}, {"operation", "update"}, {"id", targetId},
                                   {"revision", 0}, {"limit", 4}, {"request_id", AdminOperationKey(Id{8})}};
            assert(impl.ExecuteAdminCommand(rename, &admin.id, Id{8}, MaxAdminPayload)["ok"] == true);
            assert(impl.AdminCommand(changeLimit, geteuid())["ok"] == true);
            auto changedName = rename;
            changedName["name"] = "Other title";
            assert(impl.ExecuteAdminCommand(changedName, &admin.id, Id{9}, MaxAdminPayload)["error"] == "revision_conflict");
            assert(impl.store.Get(target.id, target) && target.name == "Laptop renamed" && target.maxConnections == 4);

            const Json dns{{"scope", "settings"}, {"operation", "set"}, {"revision", 0}, {"dns_server", "192.0.2.20"}};
            const Json logging{{"scope", "settings"}, {"operation", "set"}, {"revision", 0}, {"log_level", "debug"}};
            const auto changed = impl.ExecuteAdminCommand(dns, &admin.id, Id{2}, MaxAdminPayload);
            assert(changed["revision"] == 1 && changed["dns_server"] == "192.0.2.20");
            assert(impl.ExecuteAdminCommand(dns, &admin.id, Id{2}, MaxAdminPayload) == changed);
            assert(impl.ExecuteAdminCommand(logging, &admin.id, Id{2}, MaxAdminPayload)["error"] == "request_conflict");
            auto ssh = logging;
            ssh["request_id"] = AdminOperationKey(Id{2});
            assert(impl.AdminCommand(ssh, geteuid())["revision"] == 2);
            auto stale = dns;
            stale["dns_server"] = "192.0.2.30";
            assert(impl.ExecuteAdminCommand(stale, &admin.id, Id{3}, MaxAdminPayload)["error"] == "revision_conflict");
            assert(impl.logger.isEnabled(LOGGER_LEVEL_DEBUG));
            std::ifstream input(config);
            Json stored;
            input >> stored;
            assert(stored["dns_server"] == "192.0.2.20" && stored["log_level"] == "debug" &&
                   stored["admin_settings_revision"] == 2 && stored["unknown_field"] == true);
            std::ifstream installedRules(rules);
            const std::string text((std::istreambuf_iterator<char>(installedRules)), std::istreambuf_iterator<char>());
            assert(text == "*nat\n-F MIGA_V2_DNS\n-A MIGA_V2_DNS -i tun_miga -s 172.26.0.0/16 -p udp --dport 53 "
                           "-j DNAT --to-destination 192.0.2.20\nCOMMIT\n");
            impl.portStart = 10000;
            impl.controls.emplace(impl.portStart, -1);
            auto makeSession = [&](uint8_t number) {
                auto owner = std::make_unique<V2Server::Impl::Session>();
                owner->id = Id{number};
                owner->client = admin.id;
                owner->version = ControlVersion::V21;
                owner->generation = 1;
                auto socket = std::make_shared<V2Server::Impl::Socket>();
                socket->adminSession = owner->id;
                socket->adminGeneration = 1;
                socket->bound = true;
                socket->enabled = true;
                owner->active = socket;
                impl.sessions.emplace(owner->id, std::move(owner));
                return socket;
            };
            auto first = makeSession(4), second = makeSession(5);
            const Json prepare{{"scope", "udp_probe"}, {"operation", "prepare"}};
            const auto ticket = impl.ExecuteAdminCommand(prepare, &admin.id, Id{4}, MaxAdminPayload, first);
            assert(ticket.contains("key") && impl.probeTickets.size() == 1);
            assert(impl.ExecuteAdminCommand(prepare, &admin.id, Id{4}, MaxAdminPayload, second)["error"] == "probe_expired");
            Id ticketId{};
            assert(ReadEncodedId(ticket["id"].get<std::string>(), ticketId));
            Bytes probe(ProbeMinSize);
            std::copy(ticketId.begin(), ticketId.end(), probe.begin());
            first->enabled = false;
            assert(impl.HandleProbe(-1, {}, probe.data(), probe.size()) && impl.probeTickets.empty());
            assert(impl.ExecuteAdminCommand(prepare, &admin.id, Id{5}, MaxAdminPayload, second).contains("key"));
            const Json demote{{"scope", "client"}, {"operation", "update"}, {"role", "user"},
                              {"id", Base64(admin.id.data(), admin.id.size())}};
            assert(impl.AdminCommand(demote, geteuid())["ok"] && impl.probeTickets.empty());
            assert(impl.ExecuteAdminCommand(prepare, &admin.id, Id{5}, MaxAdminPayload, second)["error"] == "permission_denied");
            assert(impl.PrepareProbe().contains("key"));
            assert(impl.ExecuteAdminCommand(dns, &admin.id, Id{2}, MaxAdminPayload)["error"] == "permission_denied");
            impl.adminResults.clear();
            assert(impl.AdminCommand(ssh, geteuid())["error"] == "operation_outcome_unknown");
        }
        assert(unsetenv("MIGA_TEST_DNS_RULES") == 0);
        for (const auto *file : {&config, &lock, &rules, &database})
            assert(unlink(file->c_str()) == 0);
    }

    static void VerifySlowManagement(const std::string &path)
    {
        const auto config = path + "/slow-config.json";
        const auto lock = path + "/slow.lock";
        const auto rules = path + "/slow.rules";
        const auto release = path + "/slow.release";
        const auto database = path + "/slow.sqlite3";
        std::ofstream(config) << R"({"protocol":2,"dns_server":"192.0.2.10","log_level":"none"})";
        assert(setenv("MIGA_TEST_DNS_RULES", rules.c_str(), 1) == 0);
        assert(setenv("MIGA_TEST_DNS_RELEASE", release.c_str(), 1) == 0);
        {
            V2Server::Impl impl;
            impl.configPath = config;
            impl.settingsUpdateLockPath = lock.c_str();
            impl.settings = Json{{"dns_server", "192.0.2.10"}, {"log_level", "none"}};
            impl.firewall = true;
            impl.cidr = "172.26.0.0/16";
            impl.nextMaintenance = Clock::now() + std::chrono::minutes(1);
            assert(impl.store.Open(database));
            impl.adminPath = path + "/slow.sock";
            impl.admin = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            sockaddr_un address{};
            address.sun_family = AF_UNIX;
            std::strcpy(address.sun_path, impl.adminPath.c_str());
            assert(impl.admin >= 0 && bind(impl.admin, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
                   listen(impl.admin, 4) == 0);
            impl.adminBound = true;

            const auto loopback = htonl(INADDR_LOOPBACK);
            const int control = BindPort(0, 256 * 1024, loopback);
            const int client = BindPort(0, 256 * 1024, loopback);
            auto pending = std::make_shared<V2Server::Impl::Socket>();
            pending->fd = BindPort(0, 256 * 1024, loopback);
            assert(control >= 0 && client >= 0 && pending->fd >= 0);
            auto endpoint = [](int fd) {
                sockaddr_in result{};
                socklen_t size = sizeof(result);
                assert(getsockname(fd, reinterpret_cast<sockaddr *>(&result), &size) == 0);
                return result;
            };
            const auto controlAddress = endpoint(control);
            const auto clientAddress = endpoint(client);
            const auto pendingAddress = endpoint(pending->fd);
            pending->port = ntohs(pendingAddress.sin_port);
            impl.portStart = ntohs(controlAddress.sin_port);
            impl.controls.emplace(impl.portStart, control);
            impl.pingPortCarriesControl = true;
            auto session = std::make_unique<V2Server::Impl::Session>();
            session->id = Id{1};
            session->client = Id{2};
            session->pending = pending;
            session->version = ControlVersion::V21;
            session->controlPeer = clientAddress;
            session->bindReplyPort = impl.portStart;
            pending->challenge = Key{3};
            pending->keys = DeriveSession(Key{4}, Key{5}, session->client, session->id);
            const auto sessionId = session->id;
            impl.sessions.emplace(sessionId, std::move(session));

            std::atomic<bool> running{true};
            std::thread worker([&] { impl.Run(running); });
            const int local = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            assert(local >= 0 && connect(local, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0);
            const auto command = Json{{"scope", "settings"}, {"operation", "set"}, {"revision", 0},
                                      {"dns_server", "192.0.2.20"}, {"request_id", AdminOperationKey(Id{6})}}.dump();
            assert(send(local, command.data(), command.size(), 0) == static_cast<ssize_t>(command.size()));
            const auto started = Clock::now() + std::chrono::seconds(3);
            while (access(rules.c_str(), F_OK) != 0 && Clock::now() < started)
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            assert(access(rules.c_str(), F_OK) == 0);
            std::array<uint8_t, 2048> response{};
            const auto expectReady = [&](const sockaddr_in &destination, uint64_t sequence, const Message &request) {
                assert(Send(client, destination, SealControl(impl.envelope, pending->keys.controlC2S, sessionId, sequence, request)));
                pollfd ready{client, POLLIN, 0};
                assert(poll(&ready, 1, 1000) == 1);
                const auto count = recv(client, response.data(), response.size(), 0);
                Id replySession{};
                uint64_t counter = 0;
                Message reply;
                assert(count > 0 && UnsealControl(impl.envelope, pending->keys.controlS2C, response.data(),
                                                  static_cast<size_t>(count), replySession, counter, reply));
                assert(replySession == sessionId && reply.operation == Operation::Ready && reply.request == request.request);
            };
            expectReady(pendingAddress, 1, {Operation::Bind, Id{7},
                Bytes(pending->challenge.begin(), pending->challenge.end()), ControlVersion::V21});
            pollfd adminReady{local, POLLIN, 0};
            assert(poll(&adminReady, 1, 0) == 0);
            std::ofstream(release) << '\n';
            assert(poll(&adminReady, 1, 2000) == 1);
            auto count = recv(local, response.data(), response.size(), 0);
            assert(count > 0 && Json::parse(response.data(), response.data() + count)["revision"] == 1);
            close(local);

            sqlite3 *blocker = nullptr;
            assert(sqlite3_open(database.c_str(), &blocker) == SQLITE_OK &&
                   sqlite3_exec(blocker, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);
            const int blocked = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            assert(blocked >= 0 && connect(blocked, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0);
            const auto add = Json{{"scope", "client"}, {"operation", "add"}, {"name", "Test"},
                                  {"limit", 1}, {"request_id", AdminOperationKey(Id{8})}}.dump();
            assert(send(blocked, add.data(), add.size(), 0) == static_cast<ssize_t>(add.size()));
            pollfd blockedReady{blocked, POLLIN, 0};
            assert(poll(&blockedReady, 1, 150) == 0);
            expectReady(controlAddress, 2, {Operation::Status, Id{9}, {}, ControlVersion::V21});
            assert(sqlite3_exec(blocker, "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK && sqlite3_close(blocker) == SQLITE_OK);
            assert(poll(&blockedReady, 1, 2000) == 1);
            count = recv(blocked, response.data(), response.size(), 0);
            assert(count > 0 && Json::parse(response.data(), response.data() + count).contains("versioned_invitation"));
            close(blocked);
            close(client);
            running = false;
            worker.join();
        }
        assert(unsetenv("MIGA_TEST_DNS_RULES") == 0 && unsetenv("MIGA_TEST_DNS_RELEASE") == 0);
        for (const auto *file : {&config, &lock, &rules, &release, &database})
            assert(unlink(file->c_str()) == 0);
        unlink((path + "/iptables-port").c_str());
    }

    static inline std::atomic<unsigned> reservationBinds{0};

    static int BindTestSessionPort(uint16_t port, int, uint32_t address)
    {
        const int fd = BindPort(port, 256 * 1024, address);
        if (fd >= 0)
            ++reservationBinds;
        return fd;
    }

    static void VerifyPortReservation(const std::string &path)
    {
        const auto database = path + "/reservation.sqlite3";
        {
            V2Server::Impl impl;
            impl.listenAddress = htonl(INADDR_LOOPBACK);
            impl.bindSessionPort = BindTestSessionPort;
            impl.subnet = 0xac1a0000;
            impl.nextMaintenance = Clock::now() + std::chrono::minutes(1);
            const int listener = BindPort(0, 256 * 1024, impl.listenAddress);
            sockaddr_in local{};
            socklen_t localSize = sizeof(local);
            assert(listener >= 0 && getsockname(listener, reinterpret_cast<sockaddr *>(&local), &localSize) == 0);
            impl.portStart = impl.portEnd = ntohs(local.sin_port);
            impl.controls.emplace(impl.portStart, listener);
            impl.pingPortCarriesControl = true;
            assert(impl.store.Open(database));

            ClientRecord owner{Id{1}, Key{2}, "Reservation fixture", 0};
            assert(impl.store.Add(owner));
            Invitation access;
            access.host = "127.0.0.1";
            access.portStart = access.portEnd = impl.portStart;
            access.clientId = owner.id;
            access.clientSecret = owner.secret;
            access.serverSecret = Key{3};
            assert(NoiseHandshake::GenerateKeypair(impl.privateKey, impl.publicKey));
            access.serverKey = impl.publicKey;
            impl.envelope = EnvelopeKey(access.serverSecret);
            impl.schedule = ScheduleKey(access.serverSecret);
            reservationBinds = 0;

            std::atomic<bool> running{true};
            std::thread worker([&] { impl.Run(running); });
            Client active(access, impl.portStart);
            assert(active.Start() && active.Complete() && active.Bind());
            assert(reservationBinds == 1);

            sqlite3 *writer = nullptr;
            assert(sqlite3_open(database.c_str(), &writer) == SQLITE_OK &&
                   sqlite3_exec(writer, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) == SQLITE_OK);
            Client reconnecting(access, impl.portStart);
            assert(reconnecting.Start());
            Bytes unexpected;
            assert(!reconnecting.Receive(unexpected, 100) && reservationBinds == 1);

            Bytes resume(active.keys.resume.begin(), active.keys.resume.end());
            resume.push_back(0);
            assert(Send(active.control, active.server, active.Control(Operation::Resume, resume)));
            assert(Send(active.control, active.server, active.Control(Operation::Status, {})));
            Message reply;
            assert(active.Reply(Operation::Error, reply));
            assert(active.Reply(Operation::Ready, reply) && reservationBinds == 2);

            assert(sqlite3_exec(writer, "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK &&
                   sqlite3_close(writer) == SQLITE_OK);
            assert(Send(active.control, active.server, active.Control(Operation::Resume, resume)));
            assert(active.Reply(Operation::OpenReply, reply) && DecodeOpenReply(reply.body, active.parameters));
            active.keys = DeriveSession(active.parameters.secret, active.hash, access.clientId, active.parameters.session);
            active.counter = 0;
            assert(active.Bind());
            assert(Send(reconnecting.control, reconnecting.server, reconnecting.hello) && reconnecting.Complete() && reconnecting.Bind());
            assert(reservationBinds == 4);
            running = false;
            worker.join();
        }
        assert(unlink(database.c_str()) == 0);
    }

    static void VerifyControlPortChange(const std::string &path)
    {
        const auto configPath = path + "/online-control-config.json";
        const auto database = path + "/online-control-clients.sqlite3";
        const auto updateLock = path + "/online-control.lock";
        const auto journal = path + "/control-ports-online.json";
        const auto loopback = htonl(INADDR_LOOPBACK);
        ControlRange original{}, candidate{};
        Key serverKey{}, privateKey{};
        const Key serverSecret{4};
        Json committed;
        Json initial;
        const Id operation{9};
        const Id missingPath{8};
        const Id unconfirmed{10};
        const Id interruptedOperation{12};
        const ClientRecord owner{Id{2}, Key{3}, "Port migration administrator", 1, false, ClientRole::Admin};
        const auto getPorts = Json{{"scope", "control_ports"}, {"operation", "get"}};
        const auto requestPackage = Json{{"scope", "control_ports"}, {"operation", "package"},
                                         {"id", AdminOperationKey(operation)}};
        auto readConfig = [&] {
            std::ifstream input(configPath);
            return Json::parse(input);
        };
        {
            V2Server::Impl impl;
            impl.configPath = configPath;
            impl.directory = path;
            impl.settingsUpdateLockPath = updateLock.c_str();
            impl.host = "127.0.0.1";
            impl.listenAddress = loopback;
            impl.adminBound = true;
            impl.maxSessions = 1;
            impl.schedule = ScheduleKey(serverSecret);
            assert(NoiseHandshake::GenerateKeypair(impl.privateKey, impl.publicKey));
            serverKey = impl.publicKey;
            privateKey = impl.privateKey;
            assert(impl.store.Open(database));
            assert(impl.StartServiceClock("00000000-0000-0000-0000-000000000020"));
            const int listener = BindPort(0, 256 * 1024, loopback);
            sockaddr_in local{};
            socklen_t length = sizeof(local);
            assert(listener >= 0 && getsockname(listener, reinterpret_cast<sockaddr *>(&local), &length) == 0);
            impl.portStart = impl.portEnd = ntohs(local.sin_port);
            original = {impl.portStart, impl.portEnd};
            impl.controls.emplace(impl.portStart, listener);
            impl.Maintain();
            initial = Json{{"protocol", 2}, {"control_ports", original}, {"max_sessions", 1}};
            std::ofstream(configPath) << initial;

            auto check = Json{{"scope", "control_ports"}, {"operation", "check"},
                              {"first_port", impl.portStart}, {"last_port", impl.portEnd}};
            assert(!impl.AdminCommand(check, geteuid()).contains("error"));
            auto begin = check;
            begin["operation"] = "begin";
            begin["revision"] = 0;
            assert(impl.RunPortCommand(begin, nullptr, &operation, {}).at("error") == "control_ports_too_narrow");
            const auto utc = static_cast<uint64_t>(std::time(nullptr));
            const auto service = impl.ServiceTime();
            for (uint16_t first = 21000; first < 22000; first += 34)
            {
                for (uint16_t width = 3; width <= 32; ++width)
                {
                    const ControlRange range{first, static_cast<uint16_t>(first + width - 1)};
                    if (IncludesPort(range, original[0]) || impl.ControlEntryPorts(range, utc, service).size() != 2)
                        continue;
                    check["first_port"] = first;
                    check["last_port"] = range[1] + 1;
                    if (!impl.AdminCommand(check, geteuid()).contains("error"))
                    {
                        candidate = range;
                        check["last_port"] = candidate[1];
                        break;
                    }
                }
                if (candidate[0])
                    break;
            }
            assert(candidate[0] != 0);
            const int occupied = BindPort(candidate[1], 256 * 1024, loopback);
            assert(occupied >= 0 && impl.AdminCommand(check, geteuid()).at("error") == "control_port_occupied");
            begin["first_port"] = candidate[0];
            begin["last_port"] = candidate[1];
            assert(impl.RunPortCommand(begin, nullptr, &operation, {}).at("error") == "control_port_occupied");
            close(occupied);

            assert(impl.store.Add(owner));
            auto session = std::make_unique<V2Server::Impl::Session>();
            session->id = Id{3};
            session->client = owner.id;
            session->generation = 1;
            session->version = ControlVersion::V21;
            session->active = std::make_shared<V2Server::Impl::Socket>();
            const auto active = session->active;
            active->adminSession = session->id;
            active->adminGeneration = session->generation;
            active->bound = true;
            active->enabled = true;
            impl.sessions.emplace(session->id, std::move(session));
            {
                V2Server::Impl::ControlPortPlan allocation;
                impl.enable3 = true;
                impl.PlanControlPorts(allocation, {candidate[0]});
                assert(allocation.receiveBytes == 8 * 1024 * 1024);
                impl.enable3 = false;
                V2Server::Impl::ControlPortPlan trial;
                assert(impl.PreparePortCommand(begin, &owner.id, &operation, active, trial).empty());
                assert(impl.preparingRange && !impl.controlChange && trial.receiveBytes == 256 * 1024);
                assert(impl.RunPortCommand(begin, &owner.id, &operation, active).at("error") == "control_ports_busy");
                auto worker = std::async(std::launch::async, [&] { trial.Execute(); });
                active->enabled = false;
                worker.get();
                assert(!trial.failed && !trial.opened.empty() && !impl.controls.count(candidate[0]));
                auto result = impl.FinishPortCommand(trial, begin, AdminOperationKey(owner.id), AdminOperationKey(operation), active);
                assert(result.at("error") == "session_changed" && !impl.preparingRange && !impl.controlChange);
                active->enabled = true;
                impl.Maintain();
                assert(impl.retiringControls.empty() && readConfig() == initial);
            }
            const auto enter = [&](const Id &requestId, bool dropReturn) {
                const auto result = impl.ExecuteAdminCommand(begin, &owner.id, requestId, MaxAdminPayload, active);
                assert(result.at("state") == "pending" && impl.sessions.size() == 1);
                assert(impl.ExecuteAdminCommand(begin, &owner.id, requestId, MaxAdminPayload, active) == result);
                auto conflict = begin;
                conflict["last_port"] = uint32_t(candidate[1]) + 1;
                assert(impl.ExecuteAdminCommand(conflict, &owner.id, requestId, MaxAdminPayload, active).at("error") ==
                       "request_conflict");
                const auto &ticket = result.at("ticket");
                const auto bootstrapPort = ticket.at("bootstrap_port").get<uint16_t>();
                const auto scheduled = ticket.at("scheduled_ports").get<std::set<uint16_t>>();
                assert(bootstrapPort == candidate[0] && scheduled.size() == 2 &&
                       scheduled.count(DailyPort(impl.schedule, utc / 86400, candidate[0], candidate[1])) &&
                       scheduled.count(DailyChallengePort(impl.schedule, service / ServicePeriodSeconds,
                                                          candidate[0], candidate[1])));
                assert(impl.controls.count(original[0]) && readConfig() == initial);
                Bytes id, rawKey;
                assert(Unbase64(ticket.at("id"), id) && id.size() == Id{}.size());
                assert(Unbase64(ticket.at("key"), rawKey) && rawKey.size() == Key{}.size());
                Key key{};
                std::copy(rawKey.begin(), rawKey.end(), key.begin());
                Client probe(Invitation{}, bootstrapPort);
                sockaddr_in peer{};
                socklen_t size = sizeof(peer);
                assert(getsockname(probe.control, reinterpret_cast<sockaddr *>(&peer), &size) == 0);
                const auto bodySize = ProbeMinSize - ProbeTagSize;
                const auto packet = [&](uint8_t direction, const Key *previous = nullptr) {
                    Bytes message(ProbeMinSize);
                    Random(message.data(), message.size());
                    std::copy(id.begin(), id.end(), message.begin());
                    const auto tag = ProbeTag(key, direction, message.data(), bodySize, previous);
                    std::copy(tag.begin(), tag.end(), message.begin() + bodySize);
                    return std::make_pair(message, tag);
                };
                const auto [hello, helloTag] = packet(ControlEntryHello);
                assert(impl.HandleControlEntry(listener, peer, hello.data(), hello.size()));
                Bytes ready;
                assert(!probe.Receive(ready, 50));
                const auto bootstrap = impl.controls.at(bootstrapPort);
                assert(impl.HandleControlEntry(bootstrap, peer, hello.data(), hello.size()) && probe.Receive(ready));
                const auto readyTag = ProbeTag(key, ControlEntryReady, ready.data(), bodySize, &helloTag);
                assert(std::equal(readyTag.begin(), readyTag.end(), ready.begin() + bodySize));
                Key previousPath = readyTag;
                for (const auto port : scheduled)
                {
                    const auto fd = impl.controls.at(port);
                    const auto [checkPath, checkTag] = packet(ControlEntryCheck, &readyTag);
                    assert(impl.HandleControlEntry(fd, peer, checkPath.data(), checkPath.size()));
                    const auto wrongAck = packet(ControlEntryAck, &previousPath).first;
                    assert(impl.HandleControlEntry(fd, peer, wrongAck.data(), wrongAck.size()) &&
                           !impl.controlChange->proofs.at(port).acknowledged);
                    if (dropReturn && port == *scheduled.rbegin())
                        break;
                    Bytes pathReply;
                    assert(probe.Receive(pathReply) && pathReply.size() == ProbeMinSize);
                    const auto pathTag = ProbeTag(key, ControlEntryPath, pathReply.data(), bodySize, &checkTag);
                    assert(std::equal(pathTag.begin(), pathTag.end(), pathReply.begin() + bodySize));
                    const auto ack = packet(ControlEntryAck, &pathTag).first;
                    auto otherPeer = peer;
                    otherPeer.sin_port ^= 1;
                    assert(impl.HandleControlEntry(bootstrap, peer, ack.data(), ack.size()) &&
                           !impl.controlChange->proofs.at(port).acknowledged);
                    assert(impl.HandleControlEntry(fd, otherPeer, ack.data(), ack.size()) &&
                           !impl.controlChange->proofs.at(port).acknowledged);
                    assert(impl.HandleControlEntry(fd, peer, ack.data(), ack.size()) &&
                           impl.controlChange->proofs.at(port).acknowledged);
                    previousPath = pathTag;
                }
                assert(impl.controlChange->acknowledged == !dropReturn);
                assert(readConfig() == initial && impl.controls.count(original[0]));
            };
            enter(missingPath, true);
            impl.Maintain();
            assert(impl.controlChange && readConfig() == initial && impl.controls.count(original[0]));
            impl.controlChange->expires = Clock::now();
            impl.Maintain();
            assert(!impl.controlChange && readConfig() == initial && impl.controls.count(original[0]));
            enter(operation, false);
            impl.Maintain();
            assert(impl.portStart == candidate[0] && !impl.controls.count(original[0]) && impl.sessions.size() == 1);
            committed = impl.controlHistory.back().at("package");
            assert(committed.at("old_ports") == Json(original) && committed.at("new_ports") == Json(candidate));
            Bytes proofBytes;
            ControlPortSignature proof{};
            assert(Unbase64(committed.at("proof"), proofBytes) && proofBytes.size() == proof.size());
            std::copy(proofBytes.begin(), proofBytes.end(), proof.begin());
            const auto signedMessage = std::string(ControlPortDomain) + impl.host + "\n" +
                committed.at("server_key").get<std::string>() + "\n" + std::to_string(original[0]) + ":" +
                std::to_string(original[1]) + "\n" + std::to_string(candidate[0]) + ":" + std::to_string(candidate[1]);
            assert(VerifyControlPorts(serverKey, signedMessage, proof));
            assert(impl.ExecuteAdminCommand(begin, &owner.id, operation, MaxAdminPayload, active).at("state") == "committed");
            begin["first_port"] = candidate[0];
            begin["last_port"] = uint32_t(candidate[1]) + 1;
            begin["revision"] = 1;
            assert(impl.RunPortCommand(begin, nullptr, &unconfirmed, {}).at("state") == "pending");
            impl.controlChange->expires = Clock::now();
            impl.Maintain();
            assert(impl.controlHistory.back().at("state") == "rolled_back" && impl.portEnd == candidate[1]);
            assert(impl.RunPortCommand(begin, nullptr, &interruptedOperation, {}).at("state") == "pending");
        }
        {
            V2Server::Impl restored;
            restored.directory = path;
            restored.configPath = configPath;
            restored.settings = readConfig();
            assert(restored.RecoverControlChange());
            assert(restored.controlHistory.back().at("state") == "rolled_back");
            assert(restored.settings.at("control_ports") == Json(candidate));
            restored.portStart = candidate[0];
            restored.portEnd = candidate[1];
            restored.controlRevision = restored.settings.at("control_ports_revision").get<uint64_t>();
            restored.adminBound = true;
            assert(restored.AdminCommand(getPorts, geteuid()).at("package_id") == requestPackage.at("id"));
            assert(restored.AdminCommand(requestPackage, geteuid()) == committed);
            assert(restored.AdminCommand(requestPackage, geteuid() + 1).at("error") == "permission_denied");
            auto interrupted = Json::array({restored.controlHistory.at(1)});
            interrupted.back()["state"] = "confirmed";
            assert(SaveControlState(journal, interrupted) && SaveControlState(configPath, initial));
        }
        {
            V2Server::Impl restored;
            restored.directory = path;
            restored.configPath = configPath;
            restored.settings = readConfig();
            assert(restored.RecoverControlChange());
            assert(restored.controlHistory.back().at("state") == "committed" &&
                   restored.controlHistory.back().at("package") == committed &&
                   restored.settings.at("control_ports") == Json(candidate));
            restored.portStart = candidate[0];
            restored.portEnd = candidate[1];
            restored.controlRevision = restored.settings.at("control_ports_revision").get<uint64_t>();
            restored.adminBound = true;
            restored.listenAddress = loopback;
            restored.bindSessionPort = BindTestSessionPort;
            restored.maxSessions = 1;
            restored.subnet = 0x0a400000;
            restored.privateKey = privateKey;
            restored.publicKey = serverKey;
            restored.schedule = ScheduleKey(serverSecret);
            restored.envelope = EnvelopeKey(serverSecret);
            restored.host = "127.0.0.1";
            assert(restored.store.Open(database));
            assert(restored.StartServiceClock("00000000-0000-0000-0000-000000000020"));
            assert(restored.AdminCommand(getPorts, geteuid()).at("package_id") == requestPackage.at("id"));
            Invitation updated;
            updated.host = restored.host;
            updated.serverKey = serverKey;
            updated.serverSecret = serverSecret;
            updated.clientId = owner.id;
            updated.clientSecret = owner.secret;
            updated.portStart = original[0];
            updated.portEnd = original[1];
            assert(ApplyControlPortUpdate(restored.AdminCommand(requestPackage, geteuid()), updated));
            assert(updated.portStart == candidate[0] && updated.portEnd == candidate[1]);
            const auto port = DailyPort(restored.schedule, static_cast<uint64_t>(std::time(nullptr)) / 86400,
                                        updated.portStart, updated.portEnd);
            restored.Maintain();
            std::atomic<bool> running{true};
            std::thread worker([&] { restored.Run(running); });
            Client active(updated, port);
            assert(active.Start() && active.Complete() && active.Bind());
            running = false;
            worker.join();
        }
        for (const auto &file : {configPath, database, updateLock, journal})
            assert(unlink(file.c_str()) == 0);
    }

    static void VerifySourceNat(const std::string &path)
    {
        const auto log = path + "/nat-rules";
        assert(setenv("MIGA_TEST_NAT_RULES", log.c_str(), 1) == 0);
        for (const bool selected : {false, true})
        {
            V2Server::Impl impl;
            impl.settings = Json{{"diagnostics", {{"port", 0}}}};
            impl.host = "192.0.2.45";
            impl.interface = "ens3";
            impl.cidr = "10.64.0.0/16";
            impl.snatToHost = selected;
            assert(impl.SetupFirewall());
            std::ifstream input(log);
            const std::string rules((std::istreambuf_iterator<char>(input)), {});
            const auto has = [&](const std::string &rule) { return rules.find(rule + "\n") != std::string::npos; };
            assert(has("-A MIGA_V2_NAT -s 10.64.0.0/16 -o ens3 -j SNAT --to-source 192.0.2.45") == selected);
            assert(has("-A MIGA_V2_NAT -s 10.64.0.0/16 -o ens3 -j MASQUERADE") == !selected);
            assert(has("-I POSTROUTING -j MIGA_V2_NAT") == selected);
            assert(has("-A MIGA_V2_FORWARD -i tun_miga -s 10.64.0.0/16 -j DROP") == selected);
            assert(unlink(log.c_str()) == 0);
        }
        assert(unsetenv("MIGA_TEST_NAT_RULES") == 0);
    }

    static void Run(bool managementOnly)
    {
        assert(miga::v2::Initialize());
        char temporary[] = "/tmp/miga-v2-runtime-XXXXXX";
        const auto *directory = mkdtemp(temporary);
        assert(directory);
        const std::string path = directory;
        const auto priorPath = std::getenv("PATH");
        const std::string original = priorPath ? priorPath : "";
        const std::string iptablesPortFile = path + "/iptables-port";
        for (const auto *name : {"iptables", "conntrack", "iptables-restore"})
        {
            const auto command = path + "/" + name;
            std::ofstream file(command);
            if (std::string(name) == "iptables")
                file << R"FAKE(#!/bin/sh
if [ -n "$MIGA_TEST_NAT_RULES" ]; then
    printf '%s\n' "$*" >> "$MIGA_TEST_NAT_RULES"
fi
if [ "$MIGA_TEST_IPTABLES_FAIL" = hang ]; then
    sleep 20
fi
previous=
for argument in "$@"; do
    if [ -n "$MIGA_TEST_IPTABLES_PORT_FILE" ] && [ "$previous" = "--dport" ]; then
        printf '%s' "$argument" > "$MIGA_TEST_IPTABLES_PORT_FILE"
    fi
    previous="$argument"
done
case "$MIGA_TEST_IPTABLES_FAIL" in
    accept)
        case "$*" in *"-j ACCEPT"*) exit 1 ;; esac
        ;;
    rollback)
        case "$*" in
            *"-S MIGA_V2_UDP"*) exit 1 ;;
            *"-D MIGA_V2_UDP"*) exit 1 ;;
        esac
        ;;
esac
exit 0
)FAKE";
            else if (std::string(name) == "iptables-restore")
                file << "#!/bin/sh\ncat > \"$MIGA_TEST_DNS_RULES\"\n"
                        "if [ -n \"$MIGA_TEST_DNS_RELEASE\" ]; then\n"
                        "while [ ! -f \"$MIGA_TEST_DNS_RELEASE\" ]; do sleep 0.02; done\nfi\n";
            else
                file << "#!/bin/sh\nexit 0\n";
            file.close();
            assert(chmod(command.c_str(), 0700) == 0);
        }
        assert(setenv("PATH", (path + ":" + original).c_str(), 1) == 0);
        VerifySourceNat(path);
        assert(setenv("MIGA_TEST_IPTABLES_PORT_FILE", iptablesPortFile.c_str(), 1) == 0);
        VerifyManagement(path);
        VerifySlowManagement(path);
        VerifyPortReservation(path);
        VerifyControlPortChange(path);
        if (managementOnly)
        {
            assert(setenv("PATH", original.c_str(), 1) == 0 && unsetenv("MIGA_TEST_IPTABLES_PORT_FILE") == 0);
            for (const auto *name : {"iptables", "conntrack", "iptables-restore"})
                assert(unlink((path + "/" + name).c_str()) == 0);
            assert(rmdir(path.c_str()) == 0);
            std::cout << "v2_server_management_tests_passed" << std::endl;
            return;
        }
        int tun[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tun) == 0);
        ClientRecord record;
        Random(record.id.data(), record.id.size());
        Random(record.secret.data(), record.secret.size());
        record.name = "isolated";
        record.maxConnections = 1;
        ClientRecord secondRecord;
        Random(secondRecord.id.data(), secondRecord.id.size());
        Random(secondRecord.secret.data(), secondRecord.secret.size());
        secondRecord.name = "second";
        secondRecord.maxConnections = 0;
        Invitation invitation;
        invitation.host = "127.0.0.1";
        invitation.clientId = record.id;
        invitation.clientSecret = record.secret;
        Key privateKey;
        assert(NoiseHandshake::GenerateKeypair(privateKey, invitation.serverKey));
        Random(invitation.serverSecret.data(), invitation.serverSecret.size());
        uint16_t controlPort = 0;
        sockaddr_in originalPeer{};
        Bytes replay;
        {
            V2Server server;
            auto &impl = *server.impl_;
            impl.directory = path;
            impl.firewall = true;
            impl.subnet = 0x0a400000;
            impl.tun.Adopt(tun[0]);
            impl.maxSessions = 2;
            assert(impl.diagnostics.Configure({{"port", 0}}) && impl.diagnostics.Start());
            for (int i = 0; i < 100 && impl.diagnostics.Authorize(1).empty(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            impl.diagnostics.Revoke(1);
            impl.publicKey = invitation.serverKey;
            impl.privateKey = privateKey;
            impl.shared = invitation.serverSecret;
            impl.envelope = EnvelopeKey(impl.shared);
            impl.schedule = ScheduleKey(impl.shared);
            assert(impl.store.Open(path + "/clients.sqlite3") && impl.store.Add(record) &&
                   impl.store.Add(secondRecord));
            controlPort = DailyPort(impl.schedule, static_cast<uint64_t>(std::time(nullptr)) / 86400, 10000, 15000);
            const int listener = BindPort(controlPort);
            assert(listener >= 0);
            impl.controls[controlPort] = listener;
            impl.Maintain();
            assert(impl.controls.count(impl.portStart) == 1);
            impl.firewall = false;
            for (uint16_t port = 16001; port <= 16012; ++port)
            {
                auto retired = std::make_shared<V2Server::Impl::Socket>();
                retired->port = port;
                impl.quarantine.push_back({retired, Clock::now() + std::chrono::minutes(2)});
            }
            impl.Maintain();
            const auto attempted = [&] {
                return std::count_if(impl.quarantine.begin(), impl.quarantine.end(), [](const auto &entry) {
                    return entry.retryAt != Clock::time_point{};
                });
            };
            assert(attempted() == 8 && impl.quarantine.front().socket->port == 16009);
            impl.Maintain();
            assert(attempted() == 12 && impl.quarantine.front().socket->port == 16009);
            const auto deferred = impl.quarantine.front().retryAt;
            impl.Maintain();
            assert(impl.quarantine.front().retryAt == deferred);
            impl.quarantine.clear();
            impl.firewall = true;
            const auto recordedPort = [&] {
                std::ifstream file(iptablesPortFile);
                unsigned value = 0;
                assert(file >> value && value >= 1024 && value <= 65535);
                return static_cast<uint16_t>(value);
            };
            assert(setenv("MIGA_TEST_IPTABLES_FAIL", "accept", 1) == 0);
            assert(!impl.Reserve());
            assert(impl.quarantine.empty());
            const auto rejectedPort = recordedPort();
            {
                std::vector<uint16_t> reserved;
                assert(impl.store.ReservedPorts(reserved) &&
                       std::find(reserved.begin(), reserved.end(), rejectedPort) == reserved.end());
            }
            const int released = BindPort(rejectedPort);
            assert(released >= 0);
            close(released);
            assert(setenv("MIGA_TEST_IPTABLES_FAIL", "rollback", 1) == 0);
            assert(!impl.Reserve());
            assert(impl.quarantine.size() == 1);
            const auto deferredPort = impl.quarantine.front().socket->port;
            assert(impl.quarantine.front().socket->fd >= 0 && !impl.quarantine.front().dropped);
            assert(BindPort(deferredPort) < 0 && errno == EADDRINUSE);
            assert(impl.store.ReservePort(deferredPort) == PortReservation::Occupied);
            assert(unsetenv("MIGA_TEST_IPTABLES_FAIL") == 0);
            impl.Maintain();
            assert(impl.quarantine.size() == 1 && impl.quarantine.front().dropped);
            assert(BindPort(deferredPort) < 0 && errno == EADDRINUSE);
            impl.quarantine.front().until = Clock::now();
            impl.Maintain();
            assert(impl.quarantine.empty());
            const int cleaned = BindPort(deferredPort);
            assert(cleaned >= 0);
            close(cleaned);
            assert(impl.store.ReservePort(deferredPort) == PortReservation::Reserved && impl.store.ReleasePort(deferredPort));
            const int restoredProbe = BindPort(0, 256 * 1024, htonl(INADDR_LOOPBACK));
            assert(restoredProbe >= 0);
            sockaddr_in restoredAddress{};
            socklen_t restoredLength = sizeof(restoredAddress);
            assert(getsockname(restoredProbe, reinterpret_cast<sockaddr *>(&restoredAddress), &restoredLength) == 0);
            const uint16_t restoredPort = ntohs(restoredAddress.sin_port);
            close(restoredProbe);
            assert(restoredPort > impl.portEnd);
            assert(setenv("MIGA_TEST_IPTABLES_FAIL", "rollback", 1) == 0);
            assert(impl.store.ReservePort(restoredPort) == PortReservation::Reserved && impl.RestoreRetiredPort(restoredPort));
            assert(impl.quarantine.size() == 1 && impl.quarantine.front().socket->port == restoredPort &&
                   !impl.quarantine.front().dropped);
            assert(unsetenv("MIGA_TEST_IPTABLES_FAIL") == 0);
            impl.Maintain();
            assert(impl.quarantine.size() == 1 && impl.quarantine.front().dropped);
            impl.quarantine.front().until = Clock::now();
            impl.Maintain();
            assert(impl.quarantine.empty());
            const int restoredRelease = BindPort(restoredPort);
            assert(restoredRelease >= 0);
            close(restoredRelease);
            assert(impl.store.ReservePort(restoredPort) == PortReservation::Reserved && impl.store.ReleasePort(restoredPort));
            const int occupied = BindPort(0, 256 * 1024, htonl(INADDR_LOOPBACK));
            assert(occupied >= 0);
            sockaddr_in owner{};
            socklen_t ownerLength = sizeof(owner);
            assert(getsockname(occupied, reinterpret_cast<sockaddr *>(&owner), &ownerLength) == 0);
            const uint16_t occupiedPort = ntohs(owner.sin_port);
            assert(occupiedPort > impl.portEnd);
            assert(impl.store.ReservePort(occupiedPort) == PortReservation::Reserved && impl.RestoreRetiredPort(occupiedPort));
            assert(impl.quarantine.empty() && impl.occupiedRetiredPorts.count(occupiedPort) == 1);
            assert(impl.store.ReservePort(occupiedPort) == PortReservation::Occupied);
            impl.occupiedRetiredPorts.at(occupiedPort) = Clock::now();
            impl.Maintain();
            assert(impl.occupiedRetiredPorts.empty());
            assert(impl.store.ReservePort(occupiedPort) == PortReservation::Reserved && impl.store.ReleasePort(occupiedPort));
            assert(BindPort(occupiedPort) < 0 && errno == EADDRINUSE);
            close(occupied);
            impl.adminPath = path + "/admin.sock";
            impl.admin = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            sockaddr_un probeAdmin{};
            probeAdmin.sun_family = AF_UNIX;
            assert(impl.admin >= 0 && impl.adminPath.size() < sizeof(probeAdmin.sun_path));
            std::strcpy(probeAdmin.sun_path, impl.adminPath.c_str());
            assert(bind(impl.admin, reinterpret_cast<const sockaddr *>(&probeAdmin), sizeof(probeAdmin)) == 0);
            impl.adminBound = true;
            assert(listen(impl.admin, 8) == 0);
            const auto expired = impl.PrepareProbe();
            Bytes expiredId;
            assert(Unbase64(expired.at("id"), expiredId) && expiredId.size() == Id{}.size());
            Id expiredProbe{};
            std::copy(expiredId.begin(), expiredId.end(), expiredProbe.begin());
            impl.probeTickets.at(expiredProbe).expires = Clock::now();
            impl.ExpireProbes(Clock::now());
            assert(impl.probeTickets.empty());
            std::atomic<bool> running{true};
            std::thread thread([&] { impl.Run(running); });

            Client pinger(Invitation{}, impl.portStart);
            Bytes legacyProbe(24, 0), legacyReply;
            std::memcpy(legacyProbe.data(), "MIGAPNG1", 8);
            Random(legacyProbe.data() + 8, 16);
            assert(Send(pinger.control, pinger.server, legacyProbe) && !pinger.Receive(legacyReply, 100));

            Client wrong(invitation, controlPort);
            assert(wrong.Start(false));
            Bytes response;
            assert(!wrong.Receive(response, 150));
            Client client(invitation, controlPort);
            assert(client.Start() && client.Complete());
            replay = client.hello;
            socklen_t originalPeerLength = sizeof(originalPeer);
            assert(getsockname(client.control, reinterpret_cast<sockaddr *>(&originalPeer), &originalPeerLength) == 0);
            assert(client.parameters.addresses.size() == 1 && client.parameters.addresses[0].first == 0xc0a80102);
            assert(client.Bind(true));
            const auto recoverReady = client.Control(Operation::Status, {});
            assert(Send(client.control, client.server, recoverReady));
            Message recovered;
            assert(client.Reply(Operation::Ready, recovered) && recovered.body.size() == 16);
            assert(Get64(recovered.body.data() + 8) & DataProbeCapability);
            assert(!(Get64(recovered.body.data() + 8) & SessionAdminCapability));
            Id probeToken{};
            Random(probeToken.data(), probeToken.size());
            Bytes probe;
            assert(EncryptDataProbe(client.keys.dataC2S, client.keys.prefixC2S, probeToken, false, probe));
            auto dataPeer = client.server;
            dataPeer.sin_port = htons(client.parameters.port);
            assert(Send(client.data, dataPeer, probe));
            pollfd probeReady{client.data, POLLIN, 0};
            assert(poll(&probeReady, 1, 1000) == 1);
            std::array<uint8_t, 256> probeReply{};
            sockaddr_in replyPeer{};
            socklen_t replyPeerLength = sizeof(replyPeer);
            const auto probeSize = recvfrom(client.data, probeReply.data(), probeReply.size(), 0,
                reinterpret_cast<sockaddr*>(&replyPeer), &replyPeerLength);
            assert(probeSize > 0 && SamePeer(dataPeer, replyPeer));
            Bytes probePlaintext;
            Id receivedToken{};
            assert(DecryptData(client.keys.dataS2C, client.keys.prefixS2C, probeReply.data(), probeSize, probePlaintext));
            assert(ReadDataProbe(client.keys.dataS2C, probePlaintext, true, receivedToken) && receivedToken == probeToken);
            probePlaintext.back() ^= 1;
            assert(!ReadDataProbe(client.keys.dataS2C, probePlaintext, true, receivedToken));
            const auto diagnosticRequest = client.Control(Operation::DiagnosticOpen, {});
            assert(Send(client.control, client.server, diagnosticRequest));
            Message diagnosticReply;
            assert(client.Reply(Operation::DiagnosticReply, diagnosticReply) && diagnosticReply.body.size() == 66);
            assert(Get16(diagnosticReply.body.data()) != 0);
            const auto diagnosticParameters = diagnosticReply.body;
            assert(Send(client.control, client.server, diagnosticRequest));
            assert(client.Reply(Operation::DiagnosticReply, diagnosticReply) && diagnosticReply.body == diagnosticParameters);
            const auto snapshot = std::atomic_load(&impl.dataSnapshot);
            assert(snapshot->sockets.size() == 1);
            std::this_thread::sleep_for(std::chrono::milliseconds(1100));
            assert(std::atomic_load(&impl.dataSnapshot) == snapshot);
            int receiveBuffer = 0;
            socklen_t receiveLength = sizeof(receiveBuffer);
            assert(getsockopt(snapshot->sockets[0]->fd, SOL_SOCKET, SO_RCVBUF, &receiveBuffer, &receiveLength) == 0);
            assert(receiveBuffer >= 8 * 1024 * 1024);
            std::cout << "session_receive_buffer_bytes=" << receiveBuffer << std::endl;
            assert(Send(client.control, client.server, replay));
            assert(client.Receive(response));
            Client limited(invitation, controlPort);
            assert(limited.Start());
            assert(!limited.Receive(response, 150));
            assert(Send(limited.control, limited.server, limited.hello));
            assert(!limited.Receive(response, 150));
            Client unauthorized(invitation, controlPort);
            assert(unauthorized.Start(false));
            assert(!unauthorized.Receive(response, 150));
            const uint32_t virtualIp = client.parameters.addresses[0].second;
            {
                std::lock_guard lock(impl.diagnostics.mutex_);
                impl.diagnostics.client_ = snapshot->sockets[0]->diagnosticIdentity;
            }
            impl.diagnostics.active.store(true);
            assert(impl.diagnostics.Command({{"command", "watch"}, {"protocol", 17}, {"local_port", 0x1234},
                {"remote_port", 53}, {"remote_ip", "8.8.8.8"}})["ok"] == true);
            assert(client.SendData(virtualIp));
            pollfd ready{tun[1], POLLIN, 0};
            assert(poll(&ready, 1, 1000) > 0);
            std::array<uint8_t, 65536> inner{};
            assert(recv(tun[1], inner.data(), inner.size(), 0) == 28 && Get32(inner.data() + 12) == virtualIp);
            assert(client.SendData(virtualIp + 100));
            assert(poll(&ready, 1, 150) == 0);
            assert(client.SendData(virtualIp, client.control));
            assert(poll(&ready, 1, 150) == 0);
            Invitation secondInvitation = invitation;
            secondInvitation.clientId = secondRecord.id;
            secondInvitation.clientSecret = secondRecord.secret;
            std::this_thread::sleep_for(std::chrono::seconds(1));
            Client other(secondInvitation, controlPort);
            assert(other.Start() && other.Complete() && other.Bind());
            const auto otherVirtual = other.parameters.addresses[0].second;
            assert(otherVirtual != virtualIp);
            std::this_thread::sleep_for(std::chrono::seconds(1));
            Client full(secondInvitation, controlPort);
            assert(full.Start());
            assert(!full.Receive(response, 150));

            const auto fullSnapshot = std::atomic_load(&impl.dataSnapshot);
            assert(fullSnapshot->sockets.size() == 2);
            const int probeControl = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
            assert(probeControl >= 0 &&
                   connect(probeControl, reinterpret_cast<const sockaddr *>(&probeAdmin), sizeof(probeAdmin)) == 0);
            const auto prepare = Json{{"scope", "udp_probe"}, {"operation", "prepare"}}.dump();
            assert(send(probeControl, prepare.data(), prepare.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(prepare.size()));
            pollfd probeAdminReady{probeControl, POLLIN, 0};
            assert(poll(&probeAdminReady, 1, 2000) == 1);
            std::array<char, 4096> ticketData{};
            const auto ticketSize = recv(probeControl, ticketData.data(), ticketData.size(), 0);
            close(probeControl);
            assert(ticketSize > 0);
            const auto ticket = Json::parse(ticketData.data(), ticketData.data() + ticketSize);
            Bytes id, keyBytes;
            assert(ticket.at("port") == impl.portStart && Unbase64(ticket.at("id"), id) && id.size() == Id{}.size() &&
                   Unbase64(ticket.at("key"), keyBytes) && keyBytes.size() == Key{}.size());
            Key key{};
            std::copy(keyBytes.begin(), keyBytes.end(), key.begin());
            Bytes request(512);
            const auto bodySize = request.size() - ProbeTagSize;
            Random(request.data(), bodySize);
            std::copy(id.begin(), id.end(), request.begin());
            const auto requestTag = ProbeTag(key, 0, request.data(), bodySize);
            std::copy(requestTag.begin(), requestTag.end(), request.begin() + bodySize);
            Bytes reply;
            request.back() ^= 1;
            assert(Send(pinger.control, pinger.server, request) && !pinger.Receive(reply, 100));
            request.back() ^= 1;
            assert(Send(pinger.control, pinger.server, request) && pinger.Receive(reply) && reply.size() == request.size());
            const auto responseTag = ProbeTag(key, 1, reply.data(), bodySize, &requestTag);
            assert(std::equal(responseTag.begin(), responseTag.end(), reply.begin() + bodySize));
            assert(Send(pinger.control, pinger.server, request) && !pinger.Receive(reply, 100));
            assert(std::atomic_load(&impl.dataSnapshot) == fullSnapshot);
            assert(other.SendData(virtualIp));
            assert(poll(&ready, 1, 150) == 0);
            assert(other.SendData(otherVirtual));
            assert(poll(&ready, 1, 1000) > 0);
            assert(recv(tun[1], inner.data(), inner.size(), 0) == 28 && Get32(inner.data() + 12) == otherVirtual);
            auto respond = [&](uint32_t destination) {
                Bytes packet(28, 0);
                packet[0] = 0x45;
                packet[3] = 28;
                packet[8] = 64;
                packet[9] = 17;
                packet[12] = 8;
                packet[13] = 8;
                packet[14] = 8;
                packet[15] = 8;
                packet[16] = uint8_t(destination >> 24);
                packet[17] = uint8_t(destination >> 16);
                packet[18] = uint8_t(destination >> 8);
                packet[19] = uint8_t(destination);
                packet[21] = 53;
                packet[22] = 0x12;
                packet[23] = 0x34;
                packet[25] = 8;
                return send(tun[1], packet.data(), packet.size(), 0) == static_cast<ssize_t>(packet.size());
            };
            const auto firstReplyStarted = Clock::now();
            assert(respond(virtualIp) && client.ReceiveData(virtualIp));
            std::cout << "first_data_reply_ms="
                      << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - firstReplyStarted).count()
                      << std::endl;
            {
                const auto watched = impl.diagnostics.Command({{"command", "stats"}})["watches"][0];
                assert(watched["received"] == 1 && watched["tun_written"] == 1 && watched["tun_response"] == 1);
            }
            pollfd wrongOwner{other.data, POLLIN, 0};
            assert(poll(&wrongOwner, 1, 150) == 0);
            assert(respond(otherVirtual) && other.ReceiveData(otherVirtual));
            wrongOwner.fd = client.data;
            assert(poll(&wrongOwner, 1, 150) == 0);
            Bytes add;
            Put32(add, 0xc0a80103);
            const auto addRequest = client.Control(Operation::AddAddress, add);
            assert(Send(client.control, client.server, addRequest));
            Message mapped;
            assert(client.Reply(Operation::AddressReply, mapped) && mapped.body.size() == 8 &&
                   Get32(mapped.body.data()) == 0xc0a80103);
            const auto secondAddress = Get32(mapped.body.data() + 4);
            assert(Send(client.control, client.server, addRequest));
            assert(client.Reply(Operation::AddressReply, mapped) && Get32(mapped.body.data() + 4) == secondAddress);
            const auto status = client.Control(Operation::Status, {});
            assert(Send(client.control, client.server, status));
            Message health;
            assert(client.Reply(Operation::Ready, health) && health.body.size() == 16 &&
                   Get64(health.body.data()) == 1);
            Bytes resume(client.keys.resume.begin(), client.keys.resume.end());
            resume.push_back(0);
            const auto restore = client.Control(Operation::Resume, resume);
            assert(Send(client.control, client.server, restore));
            Message resumed;
            assert(client.Reply(Operation::OpenReply, resumed));
            OpenReply replacement;
            assert(DecodeOpenReply(resumed.body, replacement) && replacement.addresses.size() == 2 &&
                   replacement.port != client.parameters.port);
            const auto oldPort = client.parameters.port;
            client.parameters = replacement;
            client.keys = DeriveSession(replacement.secret, client.hash, invitation.clientId, replacement.session);
            client.counter = 0;
            const auto readyStarted = Clock::now();
            assert(client.Bind());
            std::cout << "ready_ms="
                      << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - readyStarted).count()
                      << std::endl;
            assert(client.SendData(virtualIp));
            assert(poll(&ready, 1, 1000) > 0);
            assert(recv(tun[1], inner.data(), inner.size(), 0) == 28);
            sockaddr_in old = client.server;
            old.sin_port = htons(oldPort);
            assert(Send(client.data, old, replay));
            assert(poll(&ready, 1, 150) == 0);
            running = false;
            thread.join();
            assert(impl.sessions.size() == 2 && impl.probeTickets.empty());
            size_t cachedForClient = 0;
            for (const auto &entry : impl.busyReplies)
                if (entry.first.first == invitation.clientId)
                    ++cachedForClient;
            assert(cachedForClient <= size_t{8});
            assert(impl.AdminCommand(
                           Json{{"scope", "client"}, {"operation", "disconnect"}, {"id", Base64(record.id.data(), 16)}},
                           geteuid())
                       .value("ok", false));
            assert(impl.sessions.size() == 1);
            assert(std::atomic_load(&impl.dataSnapshot)->routes.count(virtualIp) == 0);
        }
        close(tun[1]);
        {
            ClientStore store;
            assert(store.Open(path + "/clients.sqlite3"));
            std::vector<uint32_t> addresses;
            std::vector<uint16_t> ports;
            assert(store.ReservedAddresses(addresses) && addresses.size() == 3 && store.ReservedPorts(ports) &&
                   ports.size() == 3);
        }
        int restartedTun[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, restartedTun) == 0);
        {
            V2Server server;
            auto &impl = *server.impl_;
            impl.directory = path;
            impl.firewall = true;
            impl.subnet = 0x0a400000;
            impl.tun.Adopt(restartedTun[0]);
            impl.settings = Json::object();
            impl.host = invitation.host;
            impl.maxSessions = 5;
            assert(impl.diagnostics.Configure({{"port", 0}}) && impl.diagnostics.Start());
            for (int i = 0; i < 100 && impl.diagnostics.Authorize(1).empty(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            impl.diagnostics.Revoke(1);
            impl.publicKey = invitation.serverKey;
            impl.privateKey = privateKey;
            impl.shared = invitation.serverSecret;
            impl.envelope = EnvelopeKey(impl.shared);
            impl.schedule = ScheduleKey(impl.shared);
            assert(impl.store.Open(path + "/clients.sqlite3"));
            assert(impl.store.Update(record.id, std::nullopt, 3));
            assert(impl.store.Update(secondRecord.id, std::nullopt, std::nullopt, ClientRole::Admin));
            std::vector<uint32_t> reserved;
            assert(impl.store.ReservedAddresses(reserved));
            for (const auto address : reserved)
                impl.allocated.insert(address);
            const int listener = BindPort(controlPort);
            assert(listener >= 0);
            impl.controls[controlPort] = listener;
            impl.Maintain();
            const int recorded = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            assert(recorded >= 0);
            assert(bind(recorded, reinterpret_cast<sockaddr *>(&originalPeer), sizeof(originalPeer)) == 0);
            sockaddr_in serverPeer{};
            serverPeer.sin_family = AF_INET;
            serverPeer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            serverPeer.sin_port = htons(controlPort);
            std::atomic<bool> running{true};
            std::thread thread([&] { impl.Run(running); });
            assert(Send(recorded, serverPeer, replay));
            pollfd answer{recorded, POLLIN, 0};
            assert(poll(&answer, 1, 150) == 0);
            Client fresh(invitation, controlPort);
            assert(fresh.Start() && fresh.Complete() && fresh.Bind());
            assert(fresh.parameters.addresses[0].second >= 0x0a400005);
            Client parallel(invitation, controlPort);
            assert(parallel.Start() && parallel.Complete() && parallel.Bind());
            Invitation controlInvitation = invitation;
            controlInvitation.clientId = secondRecord.id;
            controlInvitation.clientSecret = secondRecord.secret;
            Client control(controlInvitation, controlPort);
            assert(control.Start() && control.Complete() && control.Bind());
            Client unbound(invitation, controlPort);
            assert(unbound.Start() && unbound.Complete());
            running = false;
            thread.join();
            close(recorded);
            VerifyInvitationRoles(impl, fresh, parallel, control, unbound, restartedTun[1]);
            assert(impl.AdminCommand(
                           Json{{"scope", "client"}, {"operation", "disconnect"}, {"id", Base64(secondRecord.id.data(), 16)}},
                           geteuid())
                       .value("ok", false));
            assert(impl.sessions.empty());
            const auto revoked = std::atomic_load(&impl.dataSnapshot);
            assert(revoked->sockets.empty() && revoked->routes.empty());
            impl.Maintain();
            assert(std::atomic_load(&impl.dataSnapshot) == revoked);
            const auto before = impl.firstReplies.size();
            impl.Control(listener, serverPeer, fresh.hello.data(), fresh.hello.size());
            assert(impl.firstReplies.size() == before && impl.sessions.empty());

            ClientRecord entry;
            entry.name = std::string(256, '\x01');
            for (unsigned i = 0; i < 150; ++i)
            {
                entry.id.back() = static_cast<uint8_t>(i);
                assert(impl.store.Add(entry));
            }
            assert(impl.store.Revoke(entry.id));
            Json list{{"scope", "client"}, {"operation", "list"}};
            std::set<std::string> listed;
            size_t pages = 0;
            for (;;)
            {
                const auto page = impl.AdminCommand(list, geteuid());
                assert(page.dump().size() < AdminResponseLimit && page["clients"].size() <= ClientPageSize);
                for (const auto &row : page["clients"])
                    assert(listed.insert(row.at("id").get<std::string>()).second && row["sessions"] == 0 &&
                           ParseClientRole(row.at("role").get<std::string>()).has_value());
                ++pages;
                if (page["next"].is_null())
                    break;
                assert(pages < 3);
                list["after"] = page["next"];
            }
            assert(pages == 3 && listed.size() == 150);
            assert(listed.count(Base64(record.id.data(), record.id.size())) == 0);
            assert(listed.count(Base64(entry.id.data(), entry.id.size())) == 0);
            list["after"] = "invalid";
            assert(impl.AdminCommand(list, geteuid())["error"] == "invalid_cursor");

            impl.adminPath = path + "/admin.sock";
            impl.admin = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            sockaddr_un endpoint{};
            endpoint.sun_family = AF_UNIX;
            assert(impl.admin >= 0 && impl.adminPath.size() < sizeof(endpoint.sun_path));
            std::strcpy(endpoint.sun_path, impl.adminPath.c_str());
            assert(bind(impl.admin, reinterpret_cast<const sockaddr *>(&endpoint), sizeof(endpoint)) == 0);
            impl.adminBound = true;
            assert(listen(impl.admin, 8) == 0);
            int oversized[2];
            assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, oversized) == 0);
            const Bytes oversizedRequest(4097, static_cast<uint8_t>('x'));
            assert(send(oversized[0], oversizedRequest.data(), oversizedRequest.size(), MSG_NOSIGNAL) ==
                   static_cast<ssize_t>(oversizedRequest.size()));
            impl.adminPending.emplace(oversized[1], V2Server::Impl::LocalAdminRequest{Clock::now(), geteuid()});
            impl.PollAdmin(false);
            std::array<char, 256> oversizedReply{};
            const auto oversizedLength = recv(oversized[0], oversizedReply.data(), oversizedReply.size(), 0);
            assert((oversizedLength > 0 &&
                   Json::parse(oversizedReply.data(), oversizedReply.data() + oversizedLength) ==
                       Json{{"error", "request_too_large"}}));
            close(oversized[0]);
            const auto configPath = path + "/test-config.json";
            std::ofstream(configPath) << Json{{"protocol", 2}, {"state_directory", path}};
            impl.logger.setLevel(LOGGER_LEVEL_NONE);
            running = true;
            std::thread adminThread([&] { impl.Run(running); });
            const auto cli = [&](std::vector<std::string> arguments, int expectedStatus = 0) {
                std::vector<char *> raw(arguments.size());
                for (size_t i = 0; i < arguments.size(); ++i)
                    raw[i] = arguments[i].data();
                std::ostringstream response;
                auto *output = std::cout.rdbuf(response.rdbuf());
                const auto status = V2Server::Admin(static_cast<int>(raw.size()), raw.data(), configPath);
                std::cout.rdbuf(output);
                assert(status == expectedStatus);
                return Json::parse(response.str());
            };
            std::array<int, 4> idleAdminConnections{};
            for (auto &connection : idleAdminConnections)
            {
                connection = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
                assert(connection >= 0);
                assert(connect(connection, reinterpret_cast<const sockaddr *>(&endpoint), sizeof(endpoint)) == 0);
            }
            const auto controlId = Base64(secondRecord.id.data(), secondRecord.id.size());
            assert(cli({"miga-server", "client", "update", "--id", controlId, "--role", "user"})["ok"] == true);
            const auto adminStarted = Clock::now();
            const auto all = cli({"miga-server", "client", "list", "--json"});
            assert(Clock::now() - adminStarted < std::chrono::seconds(1));
            for (const int connection : idleAdminConnections)
                close(connection);
            assert(all.is_array() && all.size() == listed.size() && all.dump().size() > 200 * 1024);
            const auto updated = std::find_if(all.begin(), all.end(), [&](const auto &client) {
                return client["id"] == controlId;
            });
            assert(updated != all.end() && (*updated)["role"] == "user" && (*updated)["name"] == "Control renamed" &&
                   (*updated)["limit"] == 4);
            const auto first = cli({"miga-server", "client", "list", "--json", "--page"});
            assert(first.at("clients").size() == ClientPageSize && first.at("next").is_string());
            Client denied(invitation, controlPort);
            Bytes deniedReply;
            assert(denied.Start() && !denied.Receive(deniedReply, 150));
            assert(cli({"miga-server", "client", "update", "--id", controlId, "--role", "admin"})["ok"] == true);
            const auto liveRow = [&](const std::string &id) {
                const auto rows = cli({"miga-server", "client", "list", "--json"});
                const auto found = std::find_if(rows.begin(), rows.end(), [&](const auto &client) {
                    return client["id"] == id;
                });
                assert(found != rows.end());
                return *found;
            };
            assert(liveRow(controlId)["role"] == "admin");

            const std::vector<std::string> add{"miga-server", "client", "add", "--request-id", std::string(32, 'c'),
                                               "--name", "New admin", "--limit", "2"};
            auto addAdmin = add;
            addAdmin.insert(addAdmin.end(), {"--role", "admin"});
            const auto issued = cli(addAdmin);
            const auto issuedId = issued.at("id").get<std::string>();
            Invitation issuedLegacy, issuedVersioned;
            assert(ParseInvitation(issued.at("invitation"), issuedLegacy) && !issuedLegacy.controlVersion &&
                   ParseInvitation(issued.at("versioned_invitation"), issuedVersioned) &&
                   issuedVersioned.controlVersion == ControlVersion::V21 &&
                   issuedLegacy.clientId == issuedVersioned.clientId && issuedLegacy.clientSecret == issuedVersioned.clientSecret);
            assert(liveRow(issuedId)["role"] == "admin");
            assert(cli({"miga-server", "client", "update", "--id", issuedId, "--name", "Other", "--limit", "0"})["ok"] == true);
            assert(liveRow(issuedId)["role"] == "admin");
            assert(cli({"miga-server", "client", "update", "--id", issuedId, "--name", "Final", "--limit", "3",
                        "--role", "user"})["ok"] == true);
            const auto edited = liveRow(issuedId);
            assert(edited["role"] == "user" && edited["name"] == "Final" && edited["limit"] == 3);
            assert(cli(addAdmin) == issued && cli(add, 1)["error"] == "request_conflict");
            assert(cli({"miga-server", "client", "update", "--id", issuedId, "--name", "", "--limit", "4", "--role",
                        "admin"}, 1)["error"] == "client_update_failed");
            assert(liveRow(issuedId) == edited);
            assert(cli({"miga-server", "client", "revoke", "--id", issuedId})["ok"] == true);
            assert(cli(addAdmin, 1)["error"] == "client_revoked");
            running = false;
            adminThread.join();
            assert(unlink(configPath.c_str()) == 0);
        }
        close(restartedTun[1]);
        assert(setenv("MIGA_TEST_IPTABLES_FAIL", "hang", 1) == 0);
        const auto commandStarted = Clock::now();
        assert(!RunCommand({"iptables", "-w", "-L"}));
        const auto elapsed = std::chrono::duration<double>(Clock::now() - commandStarted).count();
        assert(elapsed >= 4.5 && elapsed < 7);
        std::string blocked;
        const auto retryStarted = Clock::now();
        assert(!Capture({"iptables", "-w", "-S"}, blocked));
        assert(Clock::now() - retryStarted < std::chrono::milliseconds(100));
        assert(RunCommand({"conntrack", "-L"}));
        assert(setenv("PATH", original.c_str(), 1) == 0);
        assert(unsetenv("MIGA_TEST_IPTABLES_FAIL") == 0 && unsetenv("MIGA_TEST_IPTABLES_PORT_FILE") == 0);
        for (const auto *name : {"iptables", "conntrack", "iptables-restore", "iptables-port", "clients.sqlite3"})
            assert(unlink((path + "/" + name).c_str()) == 0);
        assert(rmdir(path.c_str()) == 0);
        std::cout << "v2_server_isolated_tests_passed" << std::endl;
    }
};
}

int main(int argc, char **argv)
{
    miga::v2::V2ServerTests::Run(argc == 2 && std::string_view(argv[1]) == "--management");
}
