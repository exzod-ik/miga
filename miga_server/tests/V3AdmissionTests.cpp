#include "../src/V2ServerInternal.h"
#include <cassert>
#include <filesystem>

namespace miga::v2
{
struct V2ServerTests
{
    static void Admission3(const std::string &directory)
    {
        using namespace std::chrono;
        V2Server server;
        auto &s = *server.impl_;
        s.maxSessions = 2;
        s.listenAddress = htonl(0xc0000201);
        Random(s.shared.data(), s.shared.size());
        s.schedule = ScheduleKey(s.shared);
        assert(NoiseHandshake::GenerateKeypair(s.privateKey, s.publicKey));
        s.realm3 = "turn.example.org";
        s.Start3();
        const auto now = s.started3 + seconds(1);
        const uint64_t day = 18000;
        const auto port = DailyPort(s.schedule, day, s.portStart, s.portEnd);
        const V2Server::Impl::Endpoint3 first{0xc6336402, 50000, port}, other{0xc6336402, 50001, port};
        ClientRecord client;
        client.name = "synthetic";
        client.id[0] = 1;
        Random(client.secret.data(), client.secret.size());
        Invitation inv;
        inv.serverSecret = s.shared;
        inv.serverKey = s.publicKey;
        inv.clientId = client.id;
        inv.clientSecret = client.secret;
        v3::Identity id;
        id.client = client.id;
        auto request = [&](const auto &ep, Clock::time_point at, uint64_t d) {
            v3::Stun q, response;
            Random(q.transaction.data(), q.transaction.size());
            const auto challenge = s.Admit3(ep, v3::EncodeStun(q, nullptr), at, d);
            assert(v3::ReadResponse(challenge, q, nullptr, response) && response.error == 401);
            q.realm = response.realm;
            q.nonce = response.nonce;
            Random(q.transaction.data(), q.transaction.size());
            q.username = v3::Username(inv, q, id, nullptr);
            const auto key = v3::IntegrityKey(inv.clientSecret, inv.serverKey, q.username, q.realm);
            return std::make_pair(q, key);
        };
        auto [q, key] = request(first, now, day);
        auto [competing, key2] = request(other, now, day);
        const auto allocate = v3::EncodeStun(q, &key);
        assert(s.allocations3.empty());
        assert(s.store.Open(directory + "/clients.sqlite3"));
        assert(s.Admit3(first, allocate, now, day).empty());
        assert(s.store.Add(client));
        auto tamper = allocate;
        tamper.back() ^= 1;
        assert(s.Admit3(first, tamper, now, day).empty() && s.allocations3.empty());
        auto reply = s.Admit3(first, allocate, now, day);
        v3::Stun answer;
        assert(v3::ReadResponse(reply, q, &key, answer) && !answer.error);
        assert(answer.relayed.ip == ntohl(s.listenAddress) && answer.mapped.port == first.port);
        assert(s.Admit3(first, allocate, now + seconds(1), day) == reply);
        BusyReason reason{};
        assert(s.Full(client, reason) && reason == BusyReason::InvitationLimit);
        assert(v3::ReadResponse(s.Admit3(other, v3::EncodeStun(competing, &key2), now + seconds(1), day),
                                competing, &key2, answer) && answer.error == 486);
        assert(s.allocations3.size() == 1 && s.relays3.size() == 1);
        auto bind = q;
        bind.method = v3::Method::ChannelBind;
        bind.channel = 0x4180;
        bind.peer = {0x08080808, 35000};
        assert(s.Admit3(first, v3::EncodeStun(bind, &key), now + seconds(2), day).empty());
        Random(bind.transaction.data(), bind.transaction.size());
        auto bound = s.Admit3(first, v3::EncodeStun(bind, &key), now + seconds(2), day);
        assert(v3::ReadResponse(bound, bind, &key, answer) && !answer.error);
        Random(bind.transaction.data(), bind.transaction.size());
        ++bind.peer.port;
        assert(v3::ReadResponse(s.Admit3(first, v3::EncodeStun(bind, &key), now + seconds(3), day),
                                bind, &key, answer) && answer.error == 400);
        s.Expire3(now + seconds(45) - std::chrono::milliseconds(1));
        assert(s.allocations3.size() == 1 && s.relays3.size() == 1);
        s.Expire3(now + seconds(45));
        assert(s.allocations3.empty() && s.relays3.empty() && s.expiry3.empty());
        assert(s.Admit3(first, allocate, now + seconds(46), day).empty());
        auto session = std::make_unique<V2Server::Impl::Session>();
        session->client = id.client;
        session->active = std::make_shared<V2Server::Impl::Socket>();
        s.RegisterLegacy(std::move(session));
        auto [blocked, blockedKey] = request(first, now + seconds(47), day);
        assert(v3::ReadResponse(s.Admit3(first, v3::EncodeStun(blocked, &blockedKey), now + seconds(47), day),
                                blocked, &blockedKey, answer) && answer.error == 486);
        s.Close(*s.sessions.begin()->second);
        s.sessions.clear();
        auto legacy = std::make_unique<V2Server::Impl::Session>();
        legacy->client = id.client;
        legacy->client[0] = 2;
        legacy->active = std::make_shared<V2Server::Impl::Socket>();
        s.RegisterLegacy(std::move(legacy));
        auto [fresh, freshKey] = request(first, now + seconds(48), day);
        auto freshWire = v3::EncodeStun(fresh, &freshKey);
        assert(v3::ReadResponse(s.Admit3(first, freshWire, now + seconds(48), day), fresh, &freshKey, answer) &&
               !answer.error);
        auto &slot = s.allocations3.at(first);
        s.expiry3.erase({slot.Deadline(), first});
        slot.active = true;
        s.expiry3.emplace(slot.Deadline(), first);
        s.Expire3(now + seconds(110));
        assert(s.InUse3(port));
        auto refresh = fresh;
        refresh.method = v3::Method::Refresh;
        Random(refresh.transaction.data(), refresh.transaction.size());
        assert(v3::ReadResponse(s.Admit3(first, v3::EncodeStun(refresh, &freshKey), now + seconds(111), day + 3),
                                refresh, &freshKey, answer) && !answer.error);
        refresh.nonce.back() = refresh.nonce.back() == 'A' ? 'B' : 'A';
        Random(refresh.transaction.data(), refresh.transaction.size());
        assert(v3::ReadResponse(s.Admit3(first, v3::EncodeStun(refresh, &freshKey), now + seconds(111), day + 3),
                                refresh, &freshKey, answer) && answer.error == 438);
        refresh.nonce = answer.nonce;
        Random(refresh.transaction.data(), refresh.transaction.size());
        assert(v3::ReadResponse(s.Admit3(first, v3::EncodeStun(refresh, &freshKey), now + seconds(112), day + 3),
                                refresh, &freshKey, answer) && !answer.error);
        assert(slot.expires == now + seconds(712) && s.expiry3.size() == 1);
        s.Expire3(now + seconds(712) - std::chrono::milliseconds(1));
        assert(s.InUse3(port) && s.allocations3.size() == 1);
        s.Expire3(now + seconds(712));
        assert(!s.InUse3(port) && s.expiry3.empty() && s.relays3.empty());
        auto [again, againKey] = request(first, now + seconds(713), day);
        auto nextWire = v3::EncodeStun(again, &againKey);
        assert(v3::ReadResponse(s.Admit3(first, nextWire, now + seconds(713), day), again, &againKey, answer) &&
               !answer.error && s.InUse3(port));
        assert(s.store.Revoke(client.id));
        assert(s.Admit3(first, nextWire, now + seconds(714), day).empty());
        s.Revoke3(id.client);
        s.Close(*s.sessions.begin()->second);
        s.sessions.clear();
        assert(s.slotsByClient.empty() && !s.occupiedSlots);
        s.Expire3(now + seconds(1000));
        assert(!s.InUse3(port) && s.replies3.empty() && s.replyExpiry3.empty() && s.relays3.empty());
    }
};
}

int main()
{
    assert(miga::v2::Initialize());
    char directory[] = "admission-test-XXXXXX";
    assert(mkdtemp(directory));
    miga::v2::V2ServerTests::Admission3(directory);
    std::filesystem::remove_all(directory);
    std::cout << "MIGA 3.0 allocation, shared limits, renewal, expiry and revocation passed\n";
}
