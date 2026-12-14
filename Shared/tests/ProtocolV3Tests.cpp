#include "ProtocolV3.h"
#include <sodium.h>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>

using namespace miga::v3;
using namespace miga;

namespace {
std::map<std::string, Bytes> vectors;

void Check(bool ok, const char* name) {
    if (!ok) throw std::runtime_error(name);
}

void Load(const char* path) {
    std::ifstream input(path);
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto pos = line.find('=');
        Check(pos != std::string::npos && line.size() > pos + 1, "bad vector line");
        const auto hex = line.substr(pos + 1);
        Bytes b(hex.size() / 2);
        Check(!sodium_hex2bin(b.data(), b.size(), hex.data(), hex.size(), nullptr, nullptr, nullptr), "bad hex");
        Check(vectors.emplace(line.substr(0, pos), std::move(b)).second, "duplicate vector");
    }
    Check(vectors.size() == 30, "vector count");
}

template<class T> T Sample(const std::string& label) {
    const auto value = "synthetic/" + label;
    Key hash{};
    crypto_hash_sha256(hash.data(), reinterpret_cast<const uint8_t*>(value.data()), value.size());
    T result{};
    std::copy_n(hash.begin(), result.size(), result.begin());
    return result;
}
template<class T> void Expect(const char* field, const T& value) {
    const auto& ref = vectors.at(field);
    Check(value.size() == ref.size() && std::equal(value.begin(), value.end(), ref.begin()), field);
}

Path Allocation(const v2::Invitation& inv) {
    Stun req, reply;
    req.transaction = Sample<Transaction>("initial");
    auto wire = EncodeStun(req, nullptr);
    Expect("initial", wire);
    Check(ReadResponse(vectors.at("challenge401"), req, nullptr, reply) && reply.error == 401, "challenge");
    const Address source{0xc6336402, 50000};
    auto boot = Sample<Key>("nonce-key");
    req.realm = reply.realm;
    req.nonce = reply.nonce;
    Check(CheckNonce(boot, req.nonce, 1059, source, 3478), "nonce");
    auto generated = Nonce(boot, Sample<Transaction>("fresh"), 1000, source, 3478);
    Check(CheckNonce(boot, generated, 4599, source, 3478, false) &&
          !CheckNonce(boot, generated, 4600, source, 3478, false), "renewal nonce lifetime");
    Check(!CheckNonce(boot, req.nonce, 1060, source, 3478) && !CheckNonce(boot, req.nonce, 999, source, 3478) &&
          !CheckNonce(boot, req.nonce, 1000, source, 3479), "nonce scope");
    req.transaction = Sample<Transaction>("allocate");
    Identity id;
    id.client = inv.clientId;
    Stun fixture;
    Check(ParseStun(vectors.at("allocate"), fixture), "allocate vector");
    req.username = fixture.username;
    const auto key = IntegrityKey(inv.clientSecret, inv.serverKey, req.username, req.realm);
    Expect("integrity", key);
    wire = EncodeStun(req, &key);
    Check(Authenticate(vectors.at("allocate"), key, fixture), "reference allocation");
    Stun parsed;
    Check(Authenticate(wire, key, parsed) && ReadIdentity(Sample<Key>("static"), inv.serverKey, parsed, id) &&
          id.client == inv.clientId && id.generation == 0, "allocate identity");
    Check(!ReadIdentity(inv.serverSecret, inv.serverKey, parsed, id), "other invitation");
    auto another = req;
    another.username = Username(inv, another, id, nullptr);
    Check(another.username != req.username && ReadIdentity(Sample<Key>("static"), inv.serverKey, another, id) &&
          id.client == inv.clientId, "fresh ephemeral");
    another.transaction[0] ^= 1;
    Check(!ReadIdentity(Sample<Key>("static"), inv.serverKey, another, id), "transaction substitution");
    auto invalid = vectors.at("allocate");
    const auto algorithmList = invalid.size() - 36 - 16;
    invalid[algorithmList + 1] = 0x11;
    Check(!ParseStun(invalid, parsed), "missing algorithm list");
    invalid = vectors.at("allocate");
    invalid[algorithmList + 5] = 1;
    Check(!ParseStun(invalid, parsed), "modified algorithm list");
    invalid = vectors.at("challenge401");
    const auto cookieOffset = invalid.size() - 8 - ((req.nonce.size() + 3u) & ~size_t(3));
    invalid[cookieOffset] ^= 1;
    Check(!ParseStun(invalid, parsed), "missing nonce cookie");
    invalid = vectors.at("fingerprinted");
    Check(Authenticate(invalid, key, parsed), "fingerprint and adjusted integrity length");
    invalid.back() ^= 1;
    Check(!ParseStun(invalid, parsed), "wrong fingerprint");
    invalid = wire;
    invalid.back() ^= 1;
    Check(!Authenticate(invalid, key, parsed), "bad MAC");
    invalid = wire;
    invalid[22] = 255;
    Check(!ParseStun(invalid, parsed), "overflow");
    invalid = vectors.at("allocate");
    invalid.insert(invalid.begin() + 20, vectors.at("allocate").begin() + 20, vectors.at("allocate").begin() + 28);
    invalid[3] += 8;
    Check(!ParseStun(invalid, parsed), "duplicate TLV");
    invalid = vectors.at("allocate");
    invalid[24] = 6;
    Check(!ParseStun(invalid, parsed), "non UDP");
    for (size_t i = 0; i < wire.size(); ++i)
        Check(!ParseStun(Bytes(wire.begin(), wire.begin() + i), parsed), "truncated STUN");
    const auto& success = vectors.at("success");
    Check(ReadResponse(success, req, &key, reply), "success auth");
    Check(Authenticate(EncodeStun(reply, &key), key, parsed) && parsed.mapped.ip == reply.mapped.ip, "encoded success");
    Path path;
    path.channel = 0x4123;
    path.generation = 1;
    path.attempt = Sample<Id>("attempt");
    path.session = Sample<Id>("session");
    Check(AllocationContext(success, req, key, inv.serverKey, id.client, path.allocation), "allocation context");
    Expect("context", path.allocation);
    invalid = success;
    invalid.back() ^= 1;
    Key unused{};
    Check(!AllocationContext(invalid, req, key, inv.serverKey, id.client, unused), "success tamper");
    req.transaction = Sample<Transaction>("bind");
    Check(!ReadResponse(success, req, &key, reply), "wrong transaction");
    req.method = Method::ChannelBind;
    req.channel = path.channel;
    req.peer = {0xcb007103, 47000};
    Check(Authenticate(vectors.at("channel_bind"), key, parsed) && parsed.channel == req.channel &&
        Authenticate(EncodeStun(req, &key), key, parsed) && parsed.peer.ip == req.peer.ip, "channel_bind");
    Check(ReadResponse(vectors.at("channel_bound"), req, &key, reply), "channel bound");
    Expect("channel_bound", EncodeStun(reply, &key));
    req.channel = 0x5000;
    Check(EncodeStun(req, &key).empty(), "channel range");
    req.method = Method::Refresh;
    for (uint32_t life : {0u, 600u}) {
        req.lifetime = life;
        Check(Authenticate(EncodeStun(req, &key), key, parsed) && parsed.lifetime == life, "refresh");
    }
    req.lifetime = 601;
    Check(EncodeStun(req, &key).empty(), "refresh duration");
    return path;
}

void Handshake(const v2::Invitation& inv, const Path& path, const Keys& keys) {
    for (Stage stage : {Stage::Hello, Stage::HelloReply, Stage::Resume, Stage::OpenReply}) {
        const bool request = stage == Stage::Hello || stage == Stage::Resume;
        const auto dir = request ? Direction::ToServer : Direction::ToClient;
        const Key* old = stage == Stage::Resume ? &keys.resume : nullptr;
        const auto& plain = vectors.at(request ? "request_plain" : "response_plain");
        NoisePayload body;
        Check(ReadNoisePayload(request ? Stage::Hello : Stage::HelloReply, plain, body), "Noise decode");
        if (stage == Stage::Resume) {
            body.session = path.session;
            body.generation = 1;
            body.addresses.clear();
        } else if (stage == Stage::OpenReply) body.generation = 2;
        auto encoded = EncodeNoisePayload(stage, body);
        Check(ReadNoisePayload(stage, encoded, body), "Noise round trip");
        if (stage == Stage::Hello || stage == Stage::HelloReply) Check(encoded == plain, "Noise payload vector");
        for (size_t n = 0; n < encoded.size(); ++n)
            Check(!ReadNoisePayload(stage, Bytes(encoded.begin(), encoded.begin() + n), body), "truncated Noise");
        Greeting greeting, received;
        greeting.stage = stage;
        greeting.attempt = path.attempt;
        greeting.noise = vectors.at(request ? "noise1" : "noise2");
        auto salt = Sample<Id>(request ? "hello" : "reply");
        salt[0] ^= uint8_t(stage == Stage::Resume || stage == Stage::OpenReply);
        auto packet = SealGreeting(inv, path, greeting, salt, old);
        if (stage == Stage::Hello) Expect("hello", packet);
        if (stage == Stage::HelloReply) Expect("hello_reply", packet);
        Check(ReadGreeting(inv, path, dir, packet, old, received) &&
            received.stage == stage && received.attempt == path.attempt && received.noise == greeting.noise, "greeting");
        if (stage == Stage::Hello) Expect("hello_proof", received.proof);
        auto wrong = path;
        wrong.allocation[0] ^= 1;
        Check(!ReadGreeting(inv, wrong, dir, packet, old, received), "foreign greeting");
        if (old) {
            auto other = *old;
            other[1] ^= 1;
            Check(!ReadGreeting(inv, path, dir, packet, &other, received), "bad proof");
            auto stale = path;
            ++stale.generation;
            Check(!ReadGreeting(inv, stale, dir, packet, old, received), "stale resume");
        }
        packet.back() ^= 1;
        Check(!ReadGreeting(inv, path, dir, packet, old, received), "changed greeting");
    }
    const auto& wire = vectors.at("resume_allocate");
    Stun request;
    Identity id;
    Check(ParseStun(wire, request) && ReadIdentity(Sample<Key>("static"), inv.serverKey, request, id), "resume identity");
    Check(VerifyRecovery(keys.resume, inv.serverKey, id, request), "resume binding");
    Expect("resume_proof", id.proof);
    auto fresh = request;
    fresh.username = Username(inv, request, id, &keys.resume);
    Check(fresh.username != request.username && !ReadIdentity(inv.serverSecret, inv.serverKey, fresh, id) &&
        ReadIdentity(Sample<Key>("static"), inv.serverKey, fresh, id) &&
        VerifyRecovery(keys.resume, inv.serverKey, id, fresh), "resume username");
    auto key = IntegrityKey(inv.clientSecret, inv.serverKey, request.username, request.realm);
    Stun parsed;
    Check(Authenticate(wire, key, parsed) && Authenticate(EncodeStun(request, &key), key, parsed), "resume_allocate");
    ++id.generation;
    Check(!VerifyRecovery(keys.resume, inv.serverKey, id, request), "old generation");
}

void Records(const Path& path, const Keys& keys) {
    for (auto dir : {Direction::ToServer, Direction::ToClient}) {
        const bool request = dir == Direction::ToServer;
        auto& traffic = request ? keys.toServer : keys.toClient;
        ReplayWindow replay;
        uint32_t n = 0;
        for (auto name : request ? std::array{"bind", "probe", "commit"} :
                                  std::array{"prepared", "probe_reply", "committed"}) {
            auto wire = vectors.at(name);
            Bytes plain, temp;
            auto wrong = path;
            ++wrong.generation;
            Check(!OpenPacket(traffic, wrong, dir, wire.data(), wire.size(), replay, plain), "generation");
            wrong = path;
            wrong.allocation[1] ^= 1;
            Check(!OpenPacket(traffic, wrong, dir, wire.data(), wire.size(), replay, plain), "context");
            for (size_t j = 0; j < wire.size(); ++j) {
                wire[j] ^= 1;
                Check(!OpenPacket(traffic, path, dir, wire.data(), wire.size(), replay, plain), "wire tamper");
                wire[j] ^= 1;
                Check(!OpenPacket(traffic, path, dir, wire.data(), j, replay, plain), "truncated channel");
            }
            Check(OpenPacket(traffic, path, dir, wire.data(), wire.size(), replay, plain), name);
            Check(SealPacket(traffic, path, dir, ++n, plain.data(), plain.size(), temp), "seal");
            Expect(name, temp);
            Check(!OpenPacket(traffic, path, dir, wire.data(), wire.size(), replay, plain), "replay");
        }
        for (const auto size : {size_t(1280), size_t(1448), MaxInner}) {
            for (bool ipv6 : {false, true}) {
                Bytes data(size), wire, plain;
                data[0] = ipv6 ? 0x60 : 0x45;
                const size_t header = ipv6 ? 40 : 20;
                const uint16_t ipLength = uint16_t(ipv6 ? size - header : size);
                data[ipv6 ? 4 : 2] = uint8_t(ipLength >> 8);
                data[ipv6 ? 5 : 3] = uint8_t(ipLength);
                data[ipv6 ? 6 : 9] = 17;
                data[header + 4] = uint8_t((size - header) >> 8);
                data[header + 5] = uint8_t(size - header);
                data[header + 7] = 1;
                Check(SealPacket(traffic, path, dir, ++n, data.data(), size, wire) &&
                    wire.size() == size + RecordOverhead, "packet overhead");
                Check(OpenPacket(traffic, path, dir, wire.data(), wire.size(), replay, plain) && plain == data, "IP");
                Check(!SealPacket(traffic, path, dir, ++n, data.data(), size - 1, wire), "short IP");
            }
        }
    }
    ReplayWindow w;
    Check(w.Accept(1026) && w.Accept(3) && !w.Accept(2) && !w.Accept(3) && w.Accept(1025) &&
          w.Accept(4096) && !w.Accept(1026) && !w.Accept(0), "window");
    Check(InnerLimit(52) == 0 && InnerLimit(1500) == 1448 && InnerLimit(65536) == 65483, "MTU");
}
}

int main(int argc, char** argv) {
    try {
        Check(argc == 2 && v2::Initialize(), "usage: protocol-v3-tests ProtocolV3Vectors.txt");
        Load(argv[1]);
        v2::Invitation inv;
        inv.clientId = Sample<Id>("client");
        inv.serverSecret = Sample<Key>("shared");
        inv.clientSecret = Sample<Key>("personal");
        const auto secret = Sample<Key>("static");
        Check(!crypto_scalarmult_curve25519_base(inv.serverKey.data(), secret.data()), "server key");
        Expect("server", inv.serverKey);
        Expect("client", inv.clientId);
        v2::Message login{v2::Operation::Hello, Sample<Id>("login"), Bytes(inv.clientId.begin(), inv.clientId.end())}, opened;
        auto protectedLogin = v2::PrivateLogin(inv.serverKey, login);
        Check(!v2::DecodeMessage(protectedLogin, opened) &&
              !v2::OpenPrivateLogin(inv.serverKey, inv.serverSecret, protectedLogin, opened) &&
              v2::OpenPrivateLogin(inv.serverKey, secret, protectedLogin, opened) &&
              opened.body == login.body, "private negotiation");
        const auto path = Allocation(inv);
        Key transcript;
        const auto& hash = vectors.at("transcript");
        Check(hash.size() == transcript.size(), "hash");
        std::copy(hash.begin(), hash.end(), transcript.begin());
        const auto keys = DeriveKeys(Sample<Key>("secret"), transcript, inv.clientId, path);
        Expect("resume_key", keys.resume);
        Handshake(inv, path, keys);
        Records(path, keys);
        std::cout << "Protocol 3.0 STUN, Noise envelopes, key schedule, recovery, replay, IPv4/IPv6 passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
