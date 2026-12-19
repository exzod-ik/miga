#include "../include/ProtocolV2Session.h"
#include <array>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <stdexcept>

using namespace miga::v2;
using Clock = std::chrono::steady_clock;
namespace miga::v2 {
struct ProtocolV2SessionTestAccess {
    static void ReadyForAdmin(ProtocolV2Session& client, uint16_t port, bool supportsAdmin = true) {
        auto state = std::make_shared<SessionSnapshot>();
        state->port = port;
        state->version = ControlVersion::V21;
        state->keys = DeriveSession(Key{1}, Key{2}, Id{3}, Id{4});
        Message ready;
        Put64(ready.body, 0);
        Put64(ready.body, (supportsAdmin ? SessionAdminCapability : uint64_t{0}) | uint64_t{1});
        client.ConfigureReady(*state, ready);
        client.Publish(state);
        client.state_.store(ProtocolV2Session::State::Ready);
    }
#ifdef _WIN32
    static void SetSuspendedMillis(ProtocolV2Session& session, int64_t (*clock)()) {
        session.suspendedMillis_ = clock;
    }
#endif
    static bool CheckBootstrap(ProtocolV2Session& client, SOCKET control, uint16_t port, const Id& id,
                               bool expectResponse, bool expectAcceptance, int timeoutMs = 500) {
        using Result = ProtocolV2Session::BootstrapResult;
        client.control_ = control;
        Bytes challenge;
        const auto result = client.BootstrapAt(id, challenge, port, Clock::now() + std::chrono::milliseconds(timeoutMs), true);
        if (expectAcceptance)
            return result == Result::Ready && challenge.size() == 32;
        return result == (expectResponse ? Result::Rejected : Result::Unavailable) && challenge.empty();
    }
    static bool Bind(ProtocolV2Session& client, const SessionSnapshot& pending, uint16_t port, SOCKET control,
                     Message& response, uint64_t previousGeneration) {
        client.control_ = control;
        if (previousGeneration) client.boundSession_ = pending.session;
        client.boundGeneration_ = previousGeneration;
        return client.Control(pending, Operation::Bind, Bytes(32, 42), Operation::Ready, response,
                              pending.port, Clock::now() + std::chrono::milliseconds(900),
                              port, ProtocolV2Session::PathStage::MobileBind);
    }
};
}
namespace {
#ifdef _WIN32
using SocketLength = int;
#else
using SocketLength = socklen_t;
void closesocket(SOCKET socket) { close(socket); }
void WSACleanup() {}
SOCKET DualSocket() {
    const auto socket = ::socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    int only = 0;
    if (socket < 0 || setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only))) throw std::runtime_error("dual socket");
    sockaddr_in6 local{}; local.sin6_family = AF_INET6;
    if (bind(socket, reinterpret_cast<sockaddr*>(&local), sizeof(local))) { close(socket); throw std::runtime_error("dual bind"); }
    return socket;
}
#endif
void Require(bool value, const char* reason) { if (!value) throw std::runtime_error(reason); }
SOCKET BoundSocket(uint16_t port = 0) {
    for (int attempt = 0; attempt < 16; ++attempt) {
        SOCKET socket = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        Require(socket != INVALID_SOCKET, "socket");
        sockaddr_in local{}; local.sin_family = AF_INET; local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        local.sin_port = htons(port);
        if (bind(socket, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0) return socket;
        closesocket(socket);
    }
    throw std::runtime_error("bind loopback");
}
uint16_t Port(SOCKET socket) {
    sockaddr_in local{}; SocketLength size = sizeof(local);
    Require(getsockname(socket, reinterpret_cast<sockaddr*>(&local), &size) == 0, "getsockname");
    return ntohs(local.sin_port);
}
void Send(SOCKET socket, const sockaddr_in& peer, const Bytes& bytes) {
    Require(sendto(socket, reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0, reinterpret_cast<const sockaddr*>(&peer), sizeof(peer)) == static_cast<int>(bytes.size()), "sendto");
}

void AdminDeliveryBeforeFirstSuccessfulSend() {
    ProtocolV2Session client(Invitation{}, htonl(INADDR_LOOPBACK), INVALID_SOCKET);
    SessionAdminDelivery delivery = SessionAdminDelivery::Reply;
    const Id operation{1};
    const Bytes command{1};
    Require(client.RequestSessionAdmin(operation, command, MaxAdminDatagram, {}, &delivery) ==
            R"({"error":"session_not_ready"})" && delivery == SessionAdminDelivery::NotSent,
            "not ready must report no admin send");
    ProtocolV2SessionTestAccess::ReadyForAdmin(client, 20001, false);
    Require(client.RequestSessionAdmin(operation, command, MaxAdminDatagram, {}, &delivery) ==
            R"({"error":"session_admin_unsupported"})" && delivery == SessionAdminDelivery::NotSent,
            "unsupported session must report no admin send");
    ProtocolV2SessionTestAccess::ReadyForAdmin(client, 20001);
    Require(client.RequestSessionAdmin(operation, command, MinAdminDatagram - 1, {}, &delivery) ==
            R"({"error":"admin_path_mtu_too_small"})" && delivery == SessionAdminDelivery::NotSent,
            "MTU rejection must report no admin send");
    Require(client.RequestSessionAdmin(operation, Bytes(MaxAdminPayload, 1), MinAdminDatagram, {}, &delivery) ==
            R"({"error":"admin_payload_too_large"})" && delivery == SessionAdminDelivery::NotSent,
            "encoding rejection must report no admin send");
    Require(client.RequestSessionAdmin(operation, command, MaxAdminDatagram, {}, &delivery) ==
            R"({"error":"admin_send_failed"})" && delivery == SessionAdminDelivery::NotSent,
            "unsuccessful datagram syscalls must report no admin send");
    client.DisableSessionAdmin();
    Require(client.RequestSessionAdmin(operation, command, MaxAdminDatagram, {}, &delivery) ==
            R"({"error":"session_changed"})" && delivery == SessionAdminDelivery::NotSent,
            "retired session must report no admin send");
}

void AdminRetransmissionStopsWhenSshTakesPriority() {
    const auto sender = BoundSocket();
    const auto receiver = BoundSocket();
    {
        ProtocolV2Session client(Invitation{}, htonl(INADDR_LOOPBACK), sender);
        ProtocolV2SessionTestAccess::ReadyForAdmin(client, Port(receiver));
        const Id operation{1, 2, 3};
        const std::string json = R"({"operation":"revoke","id":"AQIDAAAAAAAAAAAAAAAAAA"})";
        const Bytes command(json.begin(), json.end());
        const auto state = client.Snapshot();
        ReplayWindow replay;
        size_t packets = 0;
        auto drain = [&](long timeoutMs = 0) {
            while (true) {
                fd_set readable;
                FD_ZERO(&readable);
                FD_SET(receiver, &readable);
                timeval timeout{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
                timeoutMs = 0;
#ifdef _WIN32
                const auto ready = select(0, &readable, nullptr, nullptr, &timeout);
#else
                const auto ready = select(receiver + 1, &readable, nullptr, nullptr, &timeout);
#endif
                Require(ready >= 0, "admin receiver select");
                if (!ready) return;
                std::array<uint8_t, MaxAdminDatagram> data{};
                sockaddr_in peer{}; SocketLength peerSize = sizeof(peer);
                const auto length = recvfrom(receiver, reinterpret_cast<char*>(data.data()),
                                             static_cast<int>(data.size()), 0,
                                             reinterpret_cast<sockaddr*>(&peer), &peerSize);
                AdminRecord record;
                Bytes plaintext;
                Require(length > 0 && DecryptData(state->keys.dataC2S, state->keys.prefixC2S, data.data(),
                                   static_cast<size_t>(length), plaintext) &&
                        ReadAdminRecord(state->keys, plaintext, false, state->wireGeneration, replay, record),
                        "admin request packet decode");
                Require(record.operation == operation && record.payload == command, "admin retry changed command or operation");
                ++packets;
            }
        };
        SessionAdminDelivery delivery = SessionAdminDelivery::Reply;
        Require(client.RequestSessionAdmin(operation, command, MaxAdminDatagram, [] { return false; }, &delivery) ==
                R"({"error":"admin_route_changed"})" && delivery == SessionAdminDelivery::NotSent,
                "invalid route before first admin send");
        drain();
        Require(packets == 0, "admin packet sent on already superseded VPN channel");

        unsigned checks = 0;
        auto changeChannel = [&] {
            ++checks;
            if (checks == 1) return true;
            drain(500);
            return false;
        };
        Require(client.RequestSessionAdmin(operation, command, MaxAdminDatagram, changeChannel, &delivery) ==
                R"({"error":"operation_outcome_unknown"})" && delivery == SessionAdminDelivery::Sent,
                "lost admin answer must remain unresolved after SSH becomes active");
        drain();
        Require(checks == 2, "admin policy was not checked before retry");
        Require(packets == 1, packets == 0 ? "admin receiver missed the first packet"
                                           : "native admin loop retransmitted after the route changed");
        auto shrinkPath = [&] {
            client.SetMaximumPayload(MinAdminDatagram - 1);
            return true;
        };
        Require(client.RequestSessionAdmin(operation, command, MaxAdminDatagram, shrinkPath, &delivery) ==
                R"({"error":"admin_path_mtu_too_small"})" && delivery == SessionAdminDelivery::Sent,
                "a new MTU error cannot invalidate an already sent admin request");
        drain(500);
        Require(packets == 2, "admin attempt before an MTU change should send one packet");
    }
    closesocket(receiver);
    closesocket(sender);
}
struct Responder {
    enum class ResumeMode { Accept, Reject, RejectConfirmation };
    enum class BootstrapReplies {
        None, OnlyStale, CurrentThenStale, StaleThenCurrent, UnknownMinor, BadCapability, Truncated, BadProof
    };
    SOCKET control = BoundSocket(), data = BoundSocket(), replacement = INVALID_SOCKET, serviceControl = INVALID_SOCKET;
    Invitation invitation;
    Key privateKey{}, hash{}, envelope{};
    OpenReply offer;
    SessionKeys keys;
    sockaddr_in controlPeer{};
    uint64_t counter = 0, generation = 0;
    bool tamper, dropBindReady;
    bool busyReply = false, tamperBusy = false;
    std::chrono::seconds dropAllDuration;
    Clock::time_point dropAllUntil{};
    Id firstSession{};
    std::atomic<unsigned> controlWarmups{0}, dataWarmups{0};
    std::atomic<unsigned> helloCount{0}, resumeCount{0}, rejectedStatusCount{0}, droppedReadyCount{0}, droppedStatusCount{0};
    std::atomic<ResumeMode> resumeMode{ResumeMode::Accept};
    std::atomic<bool> answerChallenge{false};
    std::atomic<bool> offerUpgrade{false}, releasedLegacy{false};
    std::atomic<BootstrapReplies> bootstrapReplies{BootstrapReplies::None};
    Bytes bootstrapChallenge;
    std::atomic<unsigned> protectedAttempts{0}, legacyAttempts{0};
    std::atomic<bool> acceptPrivate{false};
    uint16_t lastBoundPort = 0;
    std::atomic<bool> stopping{false}, failed{false}, closed{false}, sawHello{false};
    std::thread thread;
    explicit Responder(bool tamperReply = false, bool loseReady = false, std::chrono::seconds loseAll = std::chrono::seconds(0),
                       uint16_t dailySpan = 0, bool busy = false, bool tamperRefusal = false, bool serviceBootstrap = false)
        : tamper(tamperReply), dropBindReady(loseReady), busyReply(busy), tamperBusy(tamperRefusal),
          dropAllDuration(loseAll) {
        Require(NoiseHandshake::GenerateKeypair(privateKey, invitation.serverKey), "server keypair");
        Random(invitation.serverSecret.data(), invitation.serverSecret.size());
        Random(invitation.clientSecret.data(), invitation.clientSecret.size());
        Random(invitation.clientId.data(), invitation.clientId.size());
        invitation.host = "127.0.0.1";
        invitation.portStart = invitation.portEnd = Port(control);
        if (dailySpan) {
            invitation.portStart -= dailySpan;
            const auto day = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count()) / 86400;
            while (true) {
                const auto schedule = ScheduleKey(invitation.serverSecret);
                if (DailyPort(schedule, day, invitation.portStart, invitation.portEnd) == invitation.portEnd &&
                    DailyPort(schedule, day + 1, invitation.portStart, invitation.portEnd) == invitation.portEnd)
                    break;
                Random(invitation.serverSecret.data(), invitation.serverSecret.size());
            }
        }
        if (serviceBootstrap) serviceControl = BoundSocket(invitation.portStart);
        envelope = EnvelopeKey(invitation.serverSecret);
        thread = std::thread([this] {
            try { Run(); }
            catch (const std::exception& error) {
                std::fprintf(stderr, "Responder failure: %s\n", error.what());
                failed.store(true);
            }
        });
    }
    ~Responder() {
        stopping.store(true); if (thread.joinable()) thread.join();
        closesocket(control); closesocket(data); if (replacement != INVALID_SOCKET) closesocket(replacement);
        if (serviceControl != INVALID_SOCKET) closesocket(serviceControl);
    }
    void Ready(const Message& request) {
        if (resumeMode.load() == ResumeMode::RejectConfirmation && offer.port != Port(data)) {
            ReplyError(request);
            if (request.operation == Operation::Status) rejectedStatusCount.fetch_add(1);
            return;
        }
        if (dropAllUntil != Clock::time_point{} && Clock::now() < dropAllUntil) {
            droppedReadyCount.fetch_add(1);
            if (request.operation == Operation::Status) droppedStatusCount.fetch_add(1);
            return;
        }
        Message reply{Operation::Ready, request.request, {}, request.version};
        Put64(reply.body, 0); Put64(reply.body, generation);
        Send(control, controlPeer, SealControl(envelope, keys.controlS2C, offer.session, ++counter, reply));
    }
    void ReplyError(const Message& request) {
        const Message reply{Operation::Error, request.request, {}, request.version};
        Send(control, controlPeer, SealControl(envelope, keys.controlS2C, offer.session, ++counter, reply));
    }
    void HandleControl(const uint8_t* packet, size_t length, const sockaddr_in& peer, SOCKET input) {
        Bytes plaintext; Message request;
        const bool opened = Unseal(envelope, packet, length, plaintext);
        bool admission = opened && DecodeMessage(plaintext, request);
        if (opened && !admission && OpenPrivateLogin(invitation.serverKey, privateKey, plaintext, request)) {
            ++protectedAttempts;
            if (!acceptPrivate.load()) return;
            admission = true;
        } else if (admission && request.operation == Operation::ServiceBootstrap) {
            ++legacyAttempts;
        }
        if (admission && request.operation == Operation::ServiceBootstrap && input != serviceControl) {
            const auto replies = bootstrapReplies.load();
            if (replies == BootstrapReplies::None) return;
            const Id stale{41};
            Require(request.request != stale, "stale fixture ID matches current bootstrapping request");
            const auto sendReply = [&](Operation operation, const Id& id) {
                Message reply{operation, id, Bytes(32, 7), ControlVersion::V21};
                Put64(reply.body, 172800);
                const auto proof = BootstrapProof(invitation.clientSecret, operation, invitation.serverKey, invitation.clientId,
                                                  id, reply.body);
                Put16(reply.body, replies == BootstrapReplies::BadCapability ? 2 : ChallengeCapability);
                reply.body.insert(reply.body.end(), proof.begin(), proof.end());
                if (replies == BootstrapReplies::BadProof) reply.body.back() ^= 1;
                if (replies == BootstrapReplies::Truncated) reply.body.pop_back();
                auto encoded = EncodeMessage(reply);
                if (replies == BootstrapReplies::UnknownMinor) encoded[1] = 2;
                Send(control, peer, Seal(envelope, encoded));
            };
            if (replies == BootstrapReplies::CurrentThenStale)
                sendReply(Operation::BootstrapReply, request.request);
            sendReply(Operation::ServiceBootstrapReply, stale);
            if (replies != BootstrapReplies::OnlyStale && replies != BootstrapReplies::CurrentThenStale)
                sendReply(Operation::ServiceBootstrapReply, request.request);
            return;
        }
        if (admission && (request.operation == Operation::Bootstrap || request.operation == Operation::ServiceBootstrap)) {
            if (!answerChallenge.load()) return;
            Require(request.version == ControlVersion::V21 && request.body.size() == 50 &&
                Get16(request.body.data() + 16) == ChallengeCapability, "bootstrap body");
            const auto proof = BootstrapProof(invitation.clientSecret, request.operation, invitation.serverKey, invitation.clientId, request.request, {});
            Require(VerifyBootstrapProof(proof, request.body.data() + 18), "bootstrap proof");
            bootstrapChallenge.resize(32);
            Random(bootstrapChallenge.data(), bootstrapChallenge.size());
            Message reply{request.operation == Operation::ServiceBootstrap ? Operation::ServiceBootstrapReply : Operation::BootstrapReply,
                request.request, bootstrapChallenge, request.version};
            Put64(reply.body, static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count()));
            const auto signedReply = BootstrapProof(invitation.clientSecret, reply.operation, invitation.serverKey, invitation.clientId,
                request.request, reply.body);
            Put16(reply.body, ChallengeCapability);
            reply.body.insert(reply.body.end(), signedReply.begin(), signedReply.end());
            Send(input, peer, Seal(envelope, EncodeMessage(reply)));
            return;
        }
        if (admission && (request.operation == Operation::Hello || request.operation == Operation::FreshHello)) {
            Hello hello;
            if (request.operation == Operation::FreshHello) {
                if (offerUpgrade.load() && helloCount.load() != 0)
                    Require(releasedLegacy.load(), "new login started before releasing the legacy slot");
                Require(request.version == ControlVersion::V21, "fresh HELLO not marked v2.1");
                Require(bootstrapChallenge.size() == 32 && request.body.size() > 32 &&
                    std::equal(bootstrapChallenge.begin(), bootstrapChallenge.end(), request.body.begin()), "fresh challenge");
                Require(DecodeHello(Bytes(request.body.begin() + 32, request.body.end()), hello), "decode fresh hello");
                Bytes transcript = bootstrapChallenge;
                transcript.insert(transcript.end(), hello.noise.begin(), hello.noise.end());
                Require(hello.proof == BootstrapProof(invitation.clientSecret, request.operation, invitation.serverKey,
                    invitation.clientId, request.request, transcript), "fresh hello proof");
            } else {
                Require(request.version == ControlVersion::V20 && DecodeHello(request.body, hello), "decode legacy HELLO");
                Require(hello.client == invitation.clientId && hello.proof == HelloProof(invitation.clientSecret, hello.client, hello.time, request.request, invitation.serverKey, hello.noise), "personal hello proof");
            }
            NoiseHandshake noise; Require(noise.Start(false, invitation.serverKey, &privateKey), "noise responder start");
            Bytes payload; Require(noise.Read(hello.noise, payload) && payload.size() == 5 && payload[0] == 1, "noise hello payload");
            controlPeer = peer;
            Random(offer.session.data(), offer.session.size());
            if (helloCount.load() == 0) firstSession = offer.session;
            helloCount.fetch_add(1);
            if (busyReply) {
                Busy busy;
                busy.reason = BusyReason::InvitationLimit;
                busy.retryAfterMs = 30000;
                const auto fingerprint = HelloFingerprint(envelope, request.body);
                auto body = EncodeBusy(busy, invitation.clientSecret, invitation.serverKey, invitation.clientId,
                                       request.request, fingerprint);
                Require(!body.empty(), "busy body");
                if (tamperBusy) body.back() ^= 1;
                const Message reply{Operation::Error, request.request, body, request.version};
                Send(control, peer, Seal(envelope, EncodeMessage(reply), 384, 384));
                sawHello.store(true);
                return;
            }
            Random(offer.secret.data(), offer.secret.size()); Random(offer.challenge.data(), offer.challenge.size());
            offer.port = Port(data); offer.addresses = {{Get32(payload.data() + 1), 0x0a4d0002}};
            Message reply{Operation::HelloReply, request.request, {}, request.version};
            Require(noise.Write(EncodeOpenReply(offer), reply.body) && noise.Complete() && noise.Hash(hash), "noise reply");
            keys = DeriveSession(offer.secret, hash, invitation.clientId, offer.session);
            if (offerUpgrade.load()) reply.extension = EncodeProtocolOffer(reply, keys.controlS2C, {Revision20, Revision21, 0x0300});
            auto sealed = Seal(envelope, EncodeMessage(reply));
            if (tamper) sealed.back() ^= 1;
            Send(control, peer, sealed); sawHello.store(true); return;
        }
        Id session{}; uint64_t received = 0;
        if (!UnsealControl(envelope, keys.controlC2S, packet, length, session, received, request) || session != offer.session) return;
        if (request.operation == Operation::AddAddress) {
            Require(request.body.size() == 4, "address request");
            const uint32_t local = Get32(request.body.data());
            const uint32_t virtualIp = 0x0a4d0002 + static_cast<uint32_t>(offer.addresses.size());
            offer.addresses.emplace_back(local, virtualIp);
            Message reply{Operation::AddressReply, request.request, request.body, request.version}; Put32(reply.body, virtualIp);
            Send(control, peer, SealControl(envelope, keys.controlS2C, offer.session, ++counter, reply));
        } else if (request.operation == Operation::Resume) {
            Require(request.body.size() == 33 + offer.addresses.size() * 4 && std::equal(keys.resume.begin(), keys.resume.end(), request.body.begin()), "resume proof");
            resumeCount.fetch_add(1);
            if (resumeMode.load() == ResumeMode::Reject) { ReplyError(request); return; }
            replacement = BoundSocket();
            OpenReply next = offer;
            Random(next.secret.data(), next.secret.size()); Random(next.challenge.data(), next.challenge.size());
            next.port = Port(replacement);
            Message reply{Operation::OpenReply, request.request, EncodeOpenReply(next), request.version};
            Send(control, peer, SealControl(envelope, keys.controlS2C, offer.session, ++counter, reply));
            offer = next; keys = DeriveSession(offer.secret, hash, invitation.clientId, offer.session); counter = 0;
        } else if (request.operation == Operation::DiagnosticOpen) {
            Message reply{Operation::DiagnosticReply, request.request, Bytes(66, 7), request.version};
            Send(control, peer, SealControl(envelope, keys.controlS2C, offer.session, ++counter, reply));
        } else if (request.operation == Operation::Status) Ready(request);
        else if (request.operation == Operation::Close) {
            closed.store(true);
            if (request.version == ControlVersion::V20) releasedLegacy.store(true);
            Message reply{Operation::Close, request.request, {}, request.version};
            Send(control, peer, SealControl(envelope, keys.controlS2C, offer.session, ++counter, reply));
        }
    }
    void Run() {
        while (!stopping.load()) {
            fd_set read; FD_ZERO(&read); FD_SET(control, &read); FD_SET(data, &read);
            if (replacement != INVALID_SOCKET) FD_SET(replacement, &read);
            if (serviceControl != INVALID_SOCKET) FD_SET(serviceControl, &read);
            timeval timeout{0, 50000};
            const auto highest = (std::max)({control, data, replacement == INVALID_SOCKET ? data : replacement,
                serviceControl == INVALID_SOCKET ? data : serviceControl});
            const int selected = select(static_cast<int>(highest) + 1, &read, nullptr, nullptr, &timeout); if (selected < 0) throw std::runtime_error("select failed"); if (!selected) continue;
            const std::array<SOCKET, 4> sockets{control, data, replacement, serviceControl};
            for (auto socket : sockets) {
                if (socket == INVALID_SOCKET || !FD_ISSET(socket, &read)) continue;
                std::array<uint8_t, MaxControl + 1> packet{}; sockaddr_in peer{}; SocketLength peerSize = sizeof(peer);
                const int length = recvfrom(socket, reinterpret_cast<char*>(packet.data()), static_cast<int>(packet.size()), 0, reinterpret_cast<sockaddr*>(&peer), &peerSize);
                if (length <= 0) continue;
#ifdef _WIN32
                if (length == 1000 && std::all_of(packet.begin(), packet.begin() + length, [](uint8_t b) { return b == 0; })) {
                    (socket == control || socket == serviceControl ? controlWarmups : dataWarmups).fetch_add(1);
                    continue;
                }
#endif
                if (socket == control || socket == serviceControl)
                    HandleControl(packet.data(), static_cast<size_t>(length), peer, socket);
                else {
                    Id session{}; uint64_t received = 0; Message request;
                    if (!UnsealControl(envelope, keys.controlC2S, packet.data(), static_cast<size_t>(length), session, received, request)) {
                        Bytes plaintext;
                        Require(DecryptData(keys.dataC2S, keys.prefixC2S, packet.data(), static_cast<size_t>(length), plaintext), "data or keepalive decryption");
                        size_t actual = 0;
                        bool keepalive = false;
                        Require(ValidateInner(plaintext.data(), plaintext.size(), actual, keepalive) && keepalive, "test responder accepts only keepalive data");
                        continue;
                    }
                    Require(session == offer.session && request.operation == Operation::Bind && request.body == Bytes(offer.challenge.begin(), offer.challenge.end()), "bind challenge");
                    if (lastBoundPort != offer.port) {
                        ++generation;
                        lastBoundPort = offer.port;
                        if (generation == 1 && dropAllDuration.count() != 0)
                            dropAllUntil = Clock::now() + dropAllDuration;
                    }
                    if (!dropBindReady || generation != 1) Ready(request);
                }
            }
        }
    }
};
template<class Predicate> void Await(Predicate predicate, const Responder& server, const char* reason, std::chrono::milliseconds timeout = std::chrono::seconds(3)) {
    const auto deadline = Clock::now() + timeout;
    while (Clock::now() < deadline) {
        Require(!server.failed.load(), "responder assertion");
        if (predicate()) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw std::runtime_error(reason);
}
void ConnectedLifecycle(bool dual = false) {
    Responder server;
    SOCKET reservation = BoundSocket();
    SOCKET supplied = INVALID_SOCKET;
#ifndef _WIN32
    if (dual) { closesocket(reservation); reservation = DualSocket(); supplied = DualSocket(); }
#else
    (void)dual;
#endif
    {
        ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), reservation, ProtocolV2Session::LoginMode::LegacyUtc);
        client.SetMaximumPayload(1200);
        Require(client.Start(0, supplied), "start without route");
        Require(!client.Snapshot() && client.Status() == "connecting", "no ready status before address");
        Require(client.RequestAddress(0x7f000001), "first address request");
        Await([&] { return client.Snapshot() != nullptr; }, server, "initial session timeout");
        Require(!server.controlWarmups.load() && !server.dataWarmups.load(), "unexpected v2.0 warmup");
        Require(client.OpenDiagnostics() == Bytes(66, 7), "diagnostic parameters through authenticated control");
        auto initial = client.Snapshot();
        Require(client.Status() == "ready", "ready status after BIND");
        Require(initial->addresses.at(0x7f000001) == 0x0a4d0002 && initial->port == Port(server.data), "initial mapping and endpoint");
        Require(client.IsControlTuple(INADDR_LOOPBACK, initial->port, Port(reservation), true), "own outbound bypass");
        Require(!client.IsControlTuple(INADDR_LOOPBACK, initial->port, Port(reservation), false), "inbound data retained");
        Require(client.RequestAddress(0x7f000002), "additional address request");
        Await([&] { return client.Snapshot()->addresses.count(0x7f000002) != 0; }, server, "additional address timeout");
        auto beforeResume = client.Snapshot();
        client.RequestResume();
        Require(client.Status() == "recovering", "recovery status");
        Await([&] { auto state = client.Snapshot(); return state && state->generation > beforeResume->generation; }, server, "resume timeout");
        auto resumed = client.Snapshot();
        Require(resumed->session == initial->session && resumed->port != initial->port && resumed->addresses == beforeResume->addresses && resumed->keys.dataC2S != initial->keys.dataC2S, "resume preserves identity and mappings with fresh transport");
        client.Stop();
        Await([&] { return server.closed.load(); }, server, "authenticated close timeout", std::chrono::seconds(1));
        Require(!client.Snapshot() && client.Status() == "unavailable", "stop clears snapshot and status");
    }
    closesocket(reservation);
}
#ifdef _WIN32
std::atomic<int64_t> suspendedMillis{0};
int64_t SuspendedMillis() { return suspendedMillis.load(); }
void LongSleepRecovery(Responder::ResumeMode mode, bool alreadyPending = false) {
    Responder server;
    SOCKET reservation = BoundSocket();
    {
        ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), reservation, ProtocolV2Session::LoginMode::LegacyUtc);
        suspendedMillis.store(0);
        ProtocolV2SessionTestAccess::SetSuspendedMillis(client, SuspendedMillis);
        Require(client.Start(0x7f000001), "sleep recovery start");
        Await([&] { return client.Snapshot() != nullptr; }, server, "sleep recovery initial session");
        const auto initial = client.Snapshot();
        server.resumeMode.store(mode);
        if (alreadyPending) {
            client.RequestResume();
            Await([&] { return server.rejectedStatusCount.load() >= 2; }, server, "pending recovery before sleep");
        } else if (mode == Responder::ResumeMode::Accept) {
            suspendedMillis.store(299999);
            std::this_thread::sleep_for(std::chrono::milliseconds(600));
            Require(server.resumeCount.load() == 0, "sleep below the server idle timeout does not force recovery");
        }
        suspendedMillis.fetch_add(300000);
        Await([&] {
            const auto next = client.Snapshot();
            return next && next->generation > initial->generation;
        }, server, "recovery after five minutes of sleep");
        const auto recovered = client.Snapshot();
        const bool resumed = mode == Responder::ResumeMode::Accept;
        Require((recovered->session == initial->session) == resumed, "resume preserves the session, failure opens a fresh one");
        Require(server.helloCount.load() == (resumed ? 1u : 2u) && server.resumeCount.load() == 1, "one resume before reconnect");
        if (mode == Responder::ResumeMode::RejectConfirmation && !alreadyPending)
            Require(server.rejectedStatusCount.load() == 1, "failed resume confirmation skips pending reconciliation");
        client.Stop();
    }
    closesocket(reservation);
}
#endif
void LostReadyStatusRecovery() {
    Responder server(false, true);
    SOCKET reservation = BoundSocket();
    {
        ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), reservation, ProtocolV2Session::LoginMode::LegacyUtc);
        Require(client.Start(0x7f000001), "lost READY start");
        Await([&] { return client.Snapshot() != nullptr; }, server, "STATUS reconciles lost READY", std::chrono::seconds(10));
        Require(client.Snapshot()->addresses.at(0x7f000001) == 0x0a4d0002, "lost READY mapping");
        client.Stop();
    }
    closesocket(reservation);
}
void InitialAllConfirmationLossRecovery() {
    Responder server(false, false, std::chrono::seconds(31));
    SOCKET reservation = BoundSocket();
    {
        ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), reservation, ProtocolV2Session::LoginMode::LegacyUtc);
        const auto started = Clock::now();
        Require(client.Start(0x7f000001), "initial complete loss start");
        Await([&] { return server.sawHello.load(); }, server, "initial complete loss hello");
        const Id original = server.firstSession;
        std::this_thread::sleep_until(started + std::chrono::seconds(31));
        Require(!server.failed.load(), "complete loss responder remains valid");
        Require(!client.Snapshot() && client.Status() != "ready", "no ready snapshot after initial thirty-second loss");
        Require(server.droppedReadyCount.load() > 1 && server.droppedStatusCount.load() > 0, "all BIND and STATUS confirmations dropped");
        Require(server.helloCount.load() == 1, "no new HELLO after initial deadline");
        Await([&] { return client.Snapshot() != nullptr; }, server, "pending initial STATUS reconciliation", std::chrono::seconds(12));
        const auto recovered = client.Snapshot();
        Require(recovered->session == original && recovered->generation == 1 && recovered->port == Port(server.data), "same initial session and reservation recovered");
        Require(recovered->addresses.at(0x7f000001) == 0x0a4d0002 && client.Status() == "ready", "initial recovered mapping and status");
        Require(server.helloCount.load() == 1, "reconciliation did not allocate another handshake or session");
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count();
        std::printf("Initial confirmation loss: elapsed_ms=%lld hello_count=%u dropped_confirmations=%u dropped_status=%u same_session=true generation=1\n", static_cast<long long>(elapsed), server.helloCount.load(), server.droppedReadyCount.load(), server.droppedStatusCount.load());
        client.Stop();
        Await([&] { return server.closed.load(); }, server, "reconciled session authenticated close", std::chrono::seconds(1));
    }
    closesocket(reservation);
}
void TamperedReplyAndStop() {
    Responder server(true);
    SOCKET reservation = BoundSocket();
    {
        ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), reservation, ProtocolV2Session::LoginMode::LegacyUtc);
        Require(client.Start(0x7f000001), "tampered test start");
        Await([&] { return server.sawHello.load(); }, server, "tampered hello timeout");
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        Require(!client.Snapshot() && client.Status() != "ready", "tampered envelope cannot become ready");
        const auto before = Clock::now(); client.Stop();
        Require(Clock::now() - before < std::chrono::seconds(1), "stop cancels outstanding handshake");
    }
    closesocket(reservation);
}
}
#ifdef _WIN32
class TimeResponder {
public:
    std::atomic<bool> answering{false};
    TimeResponder() : socket_(BoundSocket(123)), worker_([this] {
        while (!stopping_) {
            fd_set inputs;
            FD_ZERO(&inputs);
            FD_SET(socket_, &inputs);
            timeval timeout{0, 100000};
            if (select(0, &inputs, nullptr, nullptr, &timeout) != 1) continue;
            std::array<uint8_t, 48> request{};
            sockaddr_in peer{};
            SocketLength length = sizeof(peer);
            if (recvfrom(socket_, reinterpret_cast<char*>(request.data()), static_cast<int>(request.size()), 0,
                         reinterpret_cast<sockaddr*>(&peer), &length) != 48 || !answering)
                continue;
            const auto utc = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            const uint64_t timestamp = uint64_t(static_cast<uint32_t>(utc + 2208988800LL)) << 32 | 1;
            Bytes reply(24);
            reply[0] = 0x24;
            reply[1] = 2;
            Put64(reply, Get64(request.data() + 40));
            Put64(reply, timestamp);
            Put64(reply, timestamp);
            sendto(socket_, reinterpret_cast<const char*>(reply.data()), static_cast<int>(reply.size()), 0,
                   reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
        }
    }) {}
    ~TimeResponder() {
        stopping_ = true;
        worker_.join();
        closesocket(socket_);
    }
private:
    SOCKET socket_;
    std::atomic<bool> stopping_{false};
    std::thread worker_;
};

void LegacyCompatibilityWithoutBootstrap(uint16_t portSpan) {
    using Confirmation = ProtocolV2Session::LoginConfirmation;
    Responder server(false, false, std::chrono::seconds(0), portSpan);
    const auto socket = BoundSocket();
    {
        std::atomic<Confirmation> stored{Confirmation::None};
        ProtocolV2Session session(server.invitation, htonl(INADDR_LOOPBACK), socket);
        session.ConfigureLoginConfirmation(Confirmation::None, [&](Confirmation mode) { stored.store(mode); return true; });
        Require(session.Start(0xc0a80102), "compatibility start");
        Await([&] { return session.Status() == "unavailable"; }, server, "unavailable Challenge", std::chrono::seconds(15));
        Require(!session.Snapshot() && server.helloCount.load() == 0 && stored.load() == Confirmation::None, "implicit protocol change");
        Require(session.RequestCompatibility(), "missing explicit legacy action");
        Await([&] { return session.Status() == "ready" && bool(session.Snapshot()); }, server, "explicit legacy READY");
        Require(stored.load() == Confirmation::LegacyUtc, "legacy confirmation was not recorded");
        session.Stop();
    }
    {
        ProtocolV2Session session(server.invitation, htonl(INADDR_LOOPBACK), socket);
        session.ConfigureLoginConfirmation(Confirmation::Challenge, [](Confirmation) { return false; });
        Require(session.Start(0xc0a80102), "confirmed Challenge start");
        Await([&] { return session.Status() == "unavailable"; }, server, "confirmed Challenge failure", std::chrono::seconds(15));
        Require(!session.RequestCompatibility() && session.CompatibilityAction().empty() && !session.Snapshot(),
                "previously confirmed Challenge offered a policy change");
        session.Stop();
    }
    closesocket(socket);
}

void UpgradeFromLegacyHello() {
    Responder server(false, false, std::chrono::seconds(0), 15, false, false, true);
    server.answerChallenge.store(true);
    server.offerUpgrade.store(true);
    const auto socket = BoundSocket();
    ProtocolV2Session session(server.invitation, htonl(INADDR_LOOPBACK), socket, ProtocolV2Session::LoginMode::LegacyUtc);
    std::atomic<ProtocolV2Session::LoginConfirmation> stored{ProtocolV2Session::LoginConfirmation::LegacyUtc};
    session.ConfigureLoginConfirmation(stored.load(), [&](auto mode) { stored.store(mode); return true; });
    Require(session.Start(0xc0a80102), "version negotiation start");
    Await([&] { return session.HasNegotiatedUpgrade() && bool(session.Snapshot()); }, server, "negotiated READY", std::chrono::seconds(20));
    Require(server.dataWarmups.load() == 1, "expected one v2.1 data warmup");
    Require(session.Snapshot()->version == ControlVersion::V21 && server.helloCount.load() == 2 &&
        server.releasedLegacy.load() && stored.load() == ProtocolV2Session::LoginConfirmation::Challenge,
        "highest common version was not confirmed after two handshakes");
    session.Stop();
    closesocket(socket);
}

void ConfirmedCompatibility() {
    using Mode = ProtocolV2Session::LoginMode;
    using Confirmation = ProtocolV2Session::LoginConfirmation;
    Responder server(false, false, std::chrono::seconds(0), 15);
    TimeResponder timeServer;
    std::atomic<Confirmation> stored{Confirmation::None};
    const auto socket = BoundSocket();
    {
        ProtocolV2Session session(server.invitation, htonl(INADDR_LOOPBACK), socket);
        session.ConfigureLoginConfirmation(Confirmation::None, [&](Confirmation mode) { stored.store(mode); return true; });
        Require(session.Start(0xc0a80102), "compatibility start");
        Require(!session.RequestCompatibility(), "legacy action before an unanswered challenge");
        Await([&] { return session.Status() == "unavailable"; }, server, "SNTP timeout", std::chrono::seconds(8));
        Require(session.CompatibilityAction() == "try_legacy", "legacy offer missing when SNTP is unavailable");
        Require(stored.load() == Confirmation::None && server.helloCount.load() == 0 && !session.Snapshot(), "implicit downgrade on silence");
        Require(session.RequestCompatibility(), "explicit legacy action");
        Await([&] { return session.Snapshot() && session.Status() == "ready"; }, server, "legacy ready");
        Require(stored.load() == Confirmation::LegacyUtc && session.CompatibilityAction().empty() &&
            !session.RequestCompatibility() && session.Status() == "ready", "confirmed legacy session offered a login action");
        session.Stop();
    }
    {
        server.answerChallenge.store(false);
        ProtocolV2Session restarted(server.invitation, htonl(INADDR_LOOPBACK), socket, Mode::Challenge);
        stored.store(Confirmation::Challenge);
        restarted.ConfigureLoginConfirmation(stored.load(), [&](Confirmation mode) { stored.store(mode); return true; });
        Require(restarted.Start(0xc0a80102), "protected restart");
        Await([&] { return restarted.Status() == "unavailable"; }, server, "protected timeout", std::chrono::seconds(35));
        Require(!restarted.RequestCompatibility() && restarted.CompatibilityAction().empty() &&
            stored.load() == Confirmation::Challenge, "protected restart accepted a legacy downgrade");
        restarted.Stop();
    }
    closesocket(socket);
    std::puts("Windows admission: pinned Noise/READY, explicit legacy and protected restart passed");
}
#endif
namespace {
enum class BindLoss { FirstBind, FirstReady, StaleStatus };

void MobileBindRecovery(BindLoss loss) {
    const SOCKET serverControl = BoundSocket(), serverData = BoundSocket();
    const SOCKET clientControl = BoundSocket(), clientData = BoundSocket();
    Invitation invitation;
    invitation.portStart = invitation.portEnd = Port(serverControl);
    Random(invitation.serverSecret.data(), invitation.serverSecret.size());
    const auto envelope = EnvelopeKey(invitation.serverSecret);
    SessionSnapshot pending;
    Random(pending.session.data(), pending.session.size());
    Key secret{}, hash{};
    Random(secret.data(), secret.size());
    Random(hash.data(), hash.size());
    pending.keys = DeriveSession(secret, hash, invitation.clientId, pending.session);
    pending.port = Port(serverData);
    ProtocolV2Session client(invitation, htonl(INADDR_LOOPBACK), clientData, ProtocolV2Session::LoginMode::LegacyUtc);
    const auto receive = [](SOCKET socket, sockaddr_in& peer, const char* reason) {
        fd_set read;
        FD_ZERO(&read);
        FD_SET(socket, &read);
        timeval timeout{0, 800000};
        const int selected = select(static_cast<int>(socket) + 1, &read, nullptr, nullptr, &timeout);
        Require(selected > 0, reason);
        Bytes packet(MaxControl);
        SocketLength size = sizeof(peer);
        const int length = recvfrom(socket, reinterpret_cast<char*>(packet.data()), static_cast<int>(packet.size()), 0,
                                    reinterpret_cast<sockaddr*>(&peer), &size);
        Require(length > 0, "mobile bind recv");
        packet.resize(static_cast<size_t>(length));
        return packet;
    };
    const uint64_t previousGeneration = loss == BindLoss::StaleStatus ? 1 : 0;
    const auto promotedGeneration = previousGeneration + 1;
    auto responder = std::async(std::launch::async, [&] {
        sockaddr_in peer{};
        const auto firstBind = receive(serverData, peer, "mobile initial BIND datagram");
        const auto retryBind = receive(serverData, peer, "mobile retried BIND datagram");
        Require(firstBind == retryBind, "mobile BIND retry changed sealed bytes");
        Id id{};
        uint64_t counter = 0;
        Message bind{};
        Require(UnsealControl(envelope, pending.keys.controlC2S, retryBind.data(), retryBind.size(), id, counter, bind) &&
                id == pending.session && bind.operation == Operation::Bind, "authenticated mobile BIND retry");
        const auto statusPacket = receive(serverControl, peer, "mobile STATUS datagram");
        Message status{};
        Require(UnsealControl(envelope, pending.keys.controlC2S, statusPacket.data(), statusPacket.size(), id, counter, status) &&
                id == pending.session && status.operation == Operation::Status && status.body.empty() &&
                status.request != bind.request && counter > 1, "fresh authenticated STATUS");
        if (loss != BindLoss::FirstBind) {
            Message answer{Operation::Ready, status.request, {}};
            Put64(answer.body, 0);
            Put64(answer.body, loss == BindLoss::StaleStatus ? previousGeneration : promotedGeneration);
            Send(serverControl, peer, SealControl(envelope, pending.keys.controlS2C, pending.session, 1, answer));
        }
        if (loss != BindLoss::FirstReady) {
            Message answer{Operation::Ready, bind.request, {}};
            Put64(answer.body, 0);
            Put64(answer.body, promotedGeneration);
            Send(serverControl, peer, SealControl(envelope, pending.keys.controlS2C, pending.session, 2, answer));
        }
    });
    Message response{};
    const bool bound = ProtocolV2SessionTestAccess::Bind(client, pending, invitation.portStart, clientControl, response, previousGeneration);
    responder.get();
    closesocket(serverControl);
    closesocket(serverData);
    closesocket(clientData);
    Require(bound && response.body.size() == 16 && Get64(response.body.data() + 8) == promotedGeneration,
            "mobile bind confirmation must describe the promoted generation");
}
}

void BusyFingerprintModes() {
    Invitation invitation;
    Random(invitation.serverKey.data(), invitation.serverKey.size());
    Random(invitation.serverSecret.data(), invitation.serverSecret.size());
    Random(invitation.clientSecret.data(), invitation.clientSecret.size());
    Random(invitation.clientId.data(), invitation.clientId.size());
    const auto envelope = EnvelopeKey(invitation.serverSecret);
    Hello hello;
    hello.client = invitation.clientId;
    hello.time = 1;
    hello.noise.assign(32, 7);
    hello.proof.fill(9);
    const auto legacy = EncodeHello(hello);
    Bytes fresh(32);
    fresh.reserve(fresh.size() + legacy.size());
    Random(fresh.data(), fresh.size());
    fresh.insert(fresh.end(), legacy.begin(), legacy.end());
    Id request{};
    Random(request.data(), request.size());
    for (const auto& body : {legacy, fresh}) {
        Busy busy;
        busy.reason = BusyReason::InvitationLimit;
        busy.retryAfterMs = 30000;
        const auto fingerprint = HelloFingerprint(envelope, body);
        const auto encoded = EncodeBusy(busy, invitation.clientSecret, invitation.serverKey, invitation.clientId,
                                        request, fingerprint);
        Require(encoded.size() == 40, "busy body size");
        Busy decoded;
        Require(DecodeBusy(encoded, decoded) && VerifyBusy(decoded, invitation.clientSecret, invitation.serverKey,
            invitation.clientId, request, fingerprint), "busy proof");
        auto wrong = body;
        wrong[0] ^= 1;
        Require(!VerifyBusy(decoded, invitation.clientSecret, invitation.serverKey, invitation.clientId, request,
            HelloFingerprint(envelope, wrong)), "busy fingerprint binding");
    }
}

void BusyRefusal() {
    Responder server(false, false, std::chrono::seconds(0), 0, true, false);
    SOCKET reservation = BoundSocket();
    {
        ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), reservation,
                                 ProtocolV2Session::LoginMode::LegacyUtc);
        Require(client.Start(0xc0a80102), "busy start");
        Await([&] { return server.helloCount.load() > 0 && client.Status() == "unavailable"; }, server, "legacy rejects v2.1 refusal");
        Require(!client.LastRefusal().present && !client.Snapshot(), "legacy accepted a v2.1 refusal");
        client.Stop();
    }
    closesocket(reservation);

    Responder tampered(false, false, std::chrono::seconds(0), 0, true, true);
    reservation = BoundSocket();
    {
        ProtocolV2Session client(tampered.invitation, htonl(INADDR_LOOPBACK), reservation,
                                 ProtocolV2Session::LoginMode::LegacyUtc);
        Require(client.Start(0xc0a80102), "tampered busy start");
        Await([&] { return tampered.helloCount.load() > 0; }, tampered, "tampered busy hello");
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        Require(!client.LastRefusal().present && !client.Snapshot(), "tampered busy must not be accepted");
        client.Stop();
    }
    closesocket(reservation);
}

void PrivateBootstrapCompatibility() {
    for (const bool modern : {true, false}) {
        Responder server;
        server.acceptPrivate.store(modern);
        server.bootstrapReplies.store(Responder::BootstrapReplies::StaleThenCurrent);
        const auto data = BoundSocket();
        {
            ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), data);
            client.SetTransportOffer(0x0300, [](uint32_t) {});
            Require(ProtocolV2SessionTestAccess::CheckBootstrap(client, BoundSocket(), server.invitation.portStart,
                    Id{55}, true, true, 3000), "automatic bootstrap deadline");
#ifdef _WIN32
            Require(server.controlWarmups.load() == 1, "expected one v2.1 control warmup across retries");
#endif
            Require(server.protectedAttempts.load() == (modern ? 1u : 2u) &&
                    server.legacyAttempts.load() == (modern ? 0u : 1u), "unexpected legacy exposure");
        }
        closesocket(data);
    }
}

void BootstrapReplyCorrelation() {
    using Replies = Responder::BootstrapReplies;
    Responder server;
    const auto control = BoundSocket();
    const auto data = BoundSocket();
    {
        ProtocolV2Session client(server.invitation, htonl(INADDR_LOOPBACK), data);
        const uint16_t port = server.invitation.portStart;
        using Access = ProtocolV2SessionTestAccess;
        server.bootstrapReplies.store(Replies::OnlyStale);
        Require(Access::CheckBootstrap(client, control, port, Id{40}, false, false),
                "stale response changed an unanswered request");
        server.bootstrapReplies.store(Replies::CurrentThenStale);
        Require(Access::CheckBootstrap(client, control, port, Id{42}, true, false),
                "stale response erased rejection of the current request");
        server.bootstrapReplies.store(Replies::StaleThenCurrent);
        Require(Access::CheckBootstrap(client, control, port, Id{43}, true, true),
                "valid current reply after stale response was ignored");
        for (auto reply : {Replies::UnknownMinor, Replies::BadCapability, Replies::Truncated, Replies::BadProof}) {
            server.bootstrapReplies.store(reply);
            Require(Access::CheckBootstrap(client, control, port, Id{44}, true, false),
                "invalid v2.1 response was accepted or treated as silence");
        }
        Require(!server.failed.load(), "bootstrap responder failed");
    }
    closesocket(data);
}

int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return 1;
#endif
    if (!Initialize()) return 1;
    try {
        AdminDeliveryBeforeFirstSuccessfulSend();
        AdminRetransmissionStopsWhenSshTakesPriority();
        std::puts("Session admin: per-datagram route check suppressed retransmission after SSH took priority");
        PrivateBootstrapCompatibility();
        std::puts("Private bootstrap and legacy compatibility within three seconds passed");
        BootstrapReplyCorrelation();
        std::puts("Bootstrap: stale replies, rejection and current authenticated response passed");
#ifdef _WIN32
        if (argc == 2 && std::string_view(argv[1]) == "--protocol-negotiation") {
            UpgradeFromLegacyHello();
            std::puts("Protocol negotiation passed: 2.0 invitation, 3.0 offer, release and successful 2.1 login");
            WSACleanup();
            return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--windows-compatibility") {
            LegacyCompatibilityWithoutBootstrap(0);
            LegacyCompatibilityWithoutBootstrap(1);
            LegacyCompatibilityWithoutBootstrap(15);
            std::puts("Windows admission: explicit LegacyUtc and protected policy for 1, 2 and 16 ports passed");
            WSACleanup();
            return 0;
        }
#else
        (void)argc;
        (void)argv;
#endif
        AndroidSendActivity activity(1000);
        Require(!activity.Stale(90999) && activity.Stale(91000), "initial Android activity deadline");
        activity.lastData.store(50000);
        activity.lastKeepalive.store(80000);
        Require(!activity.Stale(169999) && activity.Stale(170000), "Android keepalive extends activity deadline");
        activity.lastData.store(150000);
        Require(!activity.Stale(239999) && activity.Stale(240000), "Android data extends activity deadline");
        MobileBindRecovery(BindLoss::FirstBind);
        MobileBindRecovery(BindLoss::FirstReady);
        MobileBindRecovery(BindLoss::StaleStatus);
        std::puts("Mobile BIND: lost BIND, lost READY, and stale STATUS passed");
        BusyFingerprintModes();
        BusyRefusal();
        std::puts("BUSY: fingerprint, authentication and v2.0 rejection passed");
        ConnectedLifecycle();
#ifndef _WIN32
        ConnectedLifecycle(true);
#else
        LegacyCompatibilityWithoutBootstrap(0);
        LegacyCompatibilityWithoutBootstrap(1);
        ConfirmedCompatibility();
        LongSleepRecovery(Responder::ResumeMode::Accept);
        LongSleepRecovery(Responder::ResumeMode::Reject);
        LongSleepRecovery(Responder::ResumeMode::RejectConfirmation);
        LongSleepRecovery(Responder::ResumeMode::RejectConfirmation, true);
        std::puts("ProtocolV2Session: short and long sleep, resume rejection and pending recovery passed");
#endif
        LostReadyStatusRecovery(); InitialAllConfirmationLossRecovery(); TamperedReplyAndStop();
        std::puts("ProtocolV2Session: loopback Noise/BIND/ADD_ADDRESS/RESUME/CLOSE lost READY/STATUS and tampered reply/Stop passed");
    } catch (const std::exception& error) { std::fprintf(stderr, "ProtocolV2Session failure: %s\n", error.what()); WSACleanup(); return 1; }
    WSACleanup(); return 0;
}
