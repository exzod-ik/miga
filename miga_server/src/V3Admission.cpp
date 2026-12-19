#include "V2ServerInternal.h"

namespace miga::v2
{
using std::chrono::seconds;

void V2Server::Impl::Start3()
{
    char address[INET_ADDRSTRLEN]{};
    if (!listenAddress || !inet_ntop(AF_INET, &listenAddress, address, sizeof(address)))
        throw std::invalid_argument("transport_3_host");
    if (realm3.empty()) realm3 = address;
    if (!v3::ValidRealm(realm3)) throw std::invalid_argument("turn_realm");
    Random(boot3.data(), boot3.size());
    started3 = Clock::now();
    enable3 = true;
}

bool V2Server::Impl::Daily3(uint16_t port, uint64_t day) const
{
    return port == DailyPort(schedule, day, portStart, portEnd) ||
           (day && port == DailyPort(schedule, day - 1, portStart, portEnd)) ||
           port == DailyPort(schedule, day + 1, portStart, portEnd);
}

bool V2Server::Impl::InUse3(uint16_t port) const
{
    return std::any_of(allocations3.begin(), allocations3.end(), [port](const auto &pair) {
        return pair.first.listener == port;
    });
}

void V2Server::Impl::Remove3(const Endpoint3 &endpoint)
{
    auto it = allocations3.find(endpoint);
    if (it == allocations3.end()) return;
    const auto session = sessions.find(it->second.path.session);
    if (session != sessions.end() && session->second->transport3 && session->second->client == it->second.client)
    {
        auto &s = *session->second;
        if (it->second.recovering)
        {
            ForgetCandidate3(s);
            return;
        }
        ForgetCandidate3(s);
        Close(s);
        sessions.erase(session);
    }
    Erase3(endpoint);
}

void V2Server::Impl::Erase3(const Endpoint3 &endpoint)
{
    auto it = allocations3.find(endpoint);
    if (it == allocations3.end()) return;
    expiry3.erase({it->second.Deadline(), endpoint});
    relays3.erase(it->second.relay);
    if (!it->second.recovering) ReleaseSlot(it->second.client);
    allocations3.erase(it);
}

void V2Server::Impl::Revoke3(const Id &client)
{
    std::vector<Endpoint3> affected;
    for (const auto &item : allocations3)
        if (item.second.client == client) affected.push_back(item.first);
    for (const auto &ep : affected) Remove3(ep);
}

void V2Server::Impl::Expire3(Clock::time_point now)
{
    while (!recoveryExpiry3.empty() && recoveryExpiry3.begin()->first <= now)
    {
        const auto it = sessions.find(recoveryExpiry3.begin()->second);
        recoveryExpiry3.erase(recoveryExpiry3.begin());
        if (it != sessions.end() && it->second->recovery3 && it->second->recoveryUntil3 <= now)
            ForgetCandidate3(*it->second);
    }
    while (!replyExpiry3.empty() && replyExpiry3.begin()->first <= now)
    {
        replies3.erase(replyExpiry3.begin()->second);
        replyExpiry3.erase(replyExpiry3.begin());
    }
    while (!expiry3.empty() && expiry3.begin()->first <= now)
    {
        const auto key = expiry3.begin()->second;
        Remove3(key);
    }
}

bool V2Server::Impl::Full(const ClientRecord &client, BusyReason &reason) const
{
    const auto it = slotsByClient.find(client.id);
    if (client.maxConnections && it != slotsByClient.end() && it->second >= client.maxConnections)
    {
        reason = BusyReason::InvitationLimit;
        return true;
    }
    if (occupiedSlots < maxSessions) return false;
    reason = BusyReason::ServerLimit;
    return true;
}

Bytes V2Server::Impl::Admit3(const Endpoint3 &ep, const Bytes &wire, Clock::time_point now, uint64_t day)
{
    v3::Stun request;
    if (!enable3 || now < started3 || !v3::ParseStun(wire, request) || request.result != v3::Result::Request)
        return {};
    Expire3(now);
    const bool allocate = request.method == v3::Method::Allocate;
    auto it = allocations3.find(ep);
    const bool exists = it != allocations3.end();
    if (!exists && (!allocate || !Daily3(ep.listener, day))) return {};
    const auto elapsed = uint64_t(std::chrono::duration_cast<seconds>(now - started3).count());
    const v3::Address source{ep.ip, ep.port};
    v3::Stun response;
    response.method = request.method;
    response.transaction = request.transaction;
    response.result = v3::Result::Success;
    const auto challenge = [&](uint16_t error, const Key *key) {
        v3::Transaction iv;
        Random(iv.data(), iv.size());
        response.error = error;
        response.result = v3::Result::Error;
        response.realm = realm3;
        response.nonce = v3::Nonce(boot3, iv, elapsed, source, ep.listener);
        return v3::EncodeStun(response, key);
    };
    if (request.username.empty())
    {
        if (!allocate || !Daily3(ep.listener, day) || !challenges3.Take(100, 200, now)) return {};
        return challenge(401, nullptr);
    }
    if (request.realm != realm3) return {};
    v3::Identity identity;
    if (allocate)
    {
        if (!v3::ReadIdentity(privateKey, publicKey, request, identity)) return {};
    }
    else
    {
        if (!exists || request.username != it->second.username) return {};
        identity.client = it->second.client;
    }
    ClientRecord client;
    if (!store.Get(identity.client, client) || client.revoked) return {};
    struct SigningKey
    {
        Key value;
        ~SigningKey() { sodium_memzero(value.data(), value.size()); }
    } signer{v3::IntegrityKey(client.secret, publicKey, request.username, request.realm)};
    const auto &key = signer.value;
    if (!v3::Authenticate(wire, key, request)) return {};
    const Transaction3 tx{ep, request.transaction};
    const auto cache = replies3.find(tx);
    if (cache != replies3.end())
    {
        const auto &saved = cache->second;
        if (saved.input != wire || (saved.requiresAllocation &&
            (!exists || saved.context != it->second.path.allocation))) return {};
        return saved.output;
    }
    if (!v3::CheckNonce(boot3, request.nonce, elapsed, source, ep.listener, allocate))
        return challenge(438, &key);
    if (replies3.size() >= BusyReplyLimit()) return {};
    const auto save = [&](const Bytes &out, const Key *context) {
        replies3.emplace(tx, Cached3{wire, out, context ? *context : Key{}, context != nullptr});
        replyExpiry3.emplace(now + seconds(120), tx);
        return out;
    };
    const auto failure = [&](uint16_t code) {
        response.result = v3::Result::Error;
        response.error = code;
        return save(v3::EncodeStun(response, &key), nullptr);
    };
    if (allocate)
    {
        if (exists || !Daily3(ep.listener, day)) return failure(437);
        Session *recover = nullptr;
        if (identity.generation)
        {
            const auto existing = sessions.find(identity.session);
            if (existing == sessions.end()) return failure(437);
            auto &s = *existing->second;
            if (!s.transport3 || !s.active || s.client != client.id || s.generation != identity.generation ||
                !v3::VerifyRecovery(s.active->channel3->keys.resume, publicKey, identity, request)) return failure(403);
            if (s.recovery3 || s.pending) return failure(486);
            recover = &s;
        }
        BusyReason reason{};
        if (!recover && Full(client, reason)) return failure(reason == BusyReason::InvitationLimit ? 486 : 508);
        if (!globalBucket.Take(std::min(maxSessions, 100u), std::min(maxSessions, 100u), now) ||
            (!clientBuckets.count(client.id) && clientBuckets.size() >= 65536) ||
            !clientBuckets[client.id].Take(1, 4, now)) return {};
        uint16_t relay = 49152;
        while (relays3.count(relay))
        {
            if (relay == UINT16_MAX) return failure(508);
            ++relay;
        }
        response.relayed = {ntohl(listenAddress), relay};
        response.mapped = source;
        const auto reply = v3::EncodeStun(response, &key);
        Allocation3 slot;
        if (!v3::AllocationContext(reply, request, key, publicKey, client.id, slot.path.allocation))
            return {};
        if (recover)
        {
            slot.recovering = true;
            slot.path.session = recover->id;
            slot.path.generation = recover->generation;
            slot.path.attempt = identity.attempt;
        }
        slot.client = client.id;
        slot.username = request.username;
        slot.relay = relay;
        slot.reservedUntil = now + seconds(45);
        slot.expires = now + seconds(600);
        const auto added = allocations3.emplace(ep, std::move(slot));
        if (!added.second) return {};
        const auto &created = added.first->second;
        if (recover)
        {
            recover->recovery3 = identity.attempt;
            recover->recoveryUntil3 = created.reservedUntil;
        }
        else AddSlot(created.client);
        relays3.insert(relay);
        expiry3.emplace(created.Deadline(), ep);
        return save(reply, &created.path.allocation);
    }
    auto &slot = it->second;
    if (request.method == v3::Method::ChannelBind)
    {
        if (slot.path.channel && (slot.path.channel != request.channel ||
            slot.peer.ip != request.peer.ip || slot.peer.port != request.peer.port)) return failure(400);
        slot.path.channel = request.channel;
        slot.peer = request.peer;
        slot.boundUntil = now + seconds(600);
    }
    else
    {
        response.lifetime = request.lifetime;
        if (!request.lifetime)
        {
            Remove3(ep);
            return save(v3::EncodeStun(response, &key), nullptr);
        }
        expiry3.erase({slot.Deadline(), ep});
        slot.expires = now + seconds(600);
        expiry3.emplace(slot.Deadline(), ep);
    }
    Sync3(slot);
    return save(v3::EncodeStun(response, &key), &slot.path.allocation);
}

bool V2Server::Impl::Dispatch3(int fd, const sockaddr_in &peer, const uint8_t *data, size_t size, Clock::time_point readAt)
{
    if (size >= 4 && (data[0] >> 4) == 4 && Get16(data + 2) == size - 4 &&
        ChannelInput3(fd, peer, data, size, readAt)) return true;
    if (size < 20 || size > v3::MaxControl || Get32(data + 4) != 0x2112a442 ||
        (Get16(data) != 3 && Get16(data) != 4 && Get16(data) != 9)) return false;
    const auto now = Clock::now();
    if ((!ipBuckets.count(peer.sin_addr.s_addr) && ipBuckets.size() >= 4096) ||
        !ipBuckets[peer.sin_addr.s_addr].Take(10, 20, now)) return true;
    const Endpoint3 endpoint{ntohl(peer.sin_addr.s_addr), ntohs(peer.sin_port), AdmissionPort(fd)};
    const auto response = Admit3(endpoint, Bytes(data, data + size), now, uint64_t(std::time(nullptr)) / 86400);
    if (!response.empty()) Send(fd, peer, response);
    return true;
}
}
