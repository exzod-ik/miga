#include "ProtocolV3.h"
#include <sodium.h>
#include <algorithm>
#include <cstring>

namespace miga::v3 {
using v2::Get16;
using v2::Get32;
using v2::Get64;
using v2::Put16;
using v2::Put32;
using v2::Put64;

TrafficKeys::~TrafficKeys() {
    sodium_memzero(packet.data(), packet.size());
    sodium_memzero(hp.data(), hp.size());
}
Keys::~Keys() { sodium_memzero(resume.data(), resume.size()); }
NoisePayload::~NoisePayload() { sodium_memzero(secret.data(), secret.size()); }

size_t InnerLimit(size_t mtu) {
    return mtu > PathOverhead ? std::min(mtu - PathOverhead, MaxInner) : 0;
}

bool ReplayWindow::Accept(uint32_t n) {
    if (!n) return false;
    if (n > highest) {
        seen <<= n - highest;
        highest = n;
    }
    const auto delta = highest - n;
    if (delta >= seen.size() || seen[delta]) return false;
    seen.set(delta);
    return true;
}

namespace {
constexpr uint32_t Cookie = 0x2112a442;
constexpr Transaction Zero{};

template<class T> void Add(Bytes& bytes, const T& value) {
    bytes.insert(bytes.end(), value.begin(), value.end());
}
Bytes Text(std::string_view s) { return Bytes(s.begin(), s.end()); }
template<class T> void Wipe(T& t) { sodium_memzero(t.data(), t.size()); }
template<class T> std::string Encode(const T& t) { return v2::Base64(t.data(), t.size()); }
template<class T> bool Equal(const T& t, const uint8_t* p) {
    return sodium_memcmp(t.data(), p, t.size()) == 0;
}
bool Channel(uint16_t n) { return n >= 0x4000 && n <= 0x4fff; }
bool ValidAddress(Address a) { return a.ip && a.port; }
bool Request(Stage stage) { return stage == Stage::Hello || stage == Stage::Resume; }

Key Hash(const Bytes& data) {
    Key result{};
    crypto_hash_sha256(result.data(), data.data(), data.size());
    return result;
}

Key Kdf(const Key& secret, const Key& salt, Bytes info) {
    auto prk = v2::Hmac(salt, secret.data(), secret.size());
    info.push_back(1);
    const auto key = v2::Hmac(prk, info.data(), info.size());
    Wipe(prk);
    return key;
}

Bytes Encrypt(const Key& key, const Transaction& nonce, const Bytes& plain, const Bytes& aad) {
    Bytes cipher(plain.size() + 16);
    if (crypto_aead_chacha20poly1305_ietf_encrypt(cipher.data(), nullptr, plain.data(), plain.size(),
            aad.data(), aad.size(), nullptr, nonce.data(), key.data()) != 0) return {};
    return cipher;
}

Bytes Decrypt(const Key& key, const Transaction& nonce, const uint8_t* input, size_t size, const Bytes& aad) {
    if (size <= 16) return {};
    Bytes plain(size - 16);
    if (crypto_aead_chacha20poly1305_ietf_decrypt(plain.data(), nullptr, nullptr, input, size,
            aad.data(), aad.size(), nonce.data(), key.data()) != 0) return {};
    return plain;
}

Bytes Endpoint(Address peer, uint16_t listener) {
    Bytes data;
    Put32(data, peer.ip);
    Put16(data, peer.port);
    Put16(data, listener);
    return data;
}

Bytes NameFields(const Identity& identity) {
    Bytes data{3, uint8_t(identity.generation ? 1 : 0)};
    Add(data, identity.client);
    if (identity.generation) {
        Add(data, identity.session);
        Put64(data, identity.generation);
        Add(data, identity.attempt);
    }
    return data;
}

Key RecoveryProof(const Key& resume, const Key& server, const Identity& identity, const Stun& m) {
    auto data = Text("miga/3/recover");
    Add(data, server);
    Add(data, NameFields(identity));
    Add(data, m.nonce);
    Add(data, m.transaction);
    return v2::Hmac(resume, data.data(), data.size());
}

constexpr std::string_view NonceCookie = "obMatJos2gAAA";

bool CredentialNonce(const std::string& nonce) {
    return nonce.size() > NonceCookie.size() && nonce.size() <= 127 &&
        nonce.compare(0, NonceCookie.size(), NonceCookie) == 0 &&
        std::all_of(nonce.begin(), nonce.end(), [](unsigned char c) { return c >= 33 && c <= 126; });
}

bool UserKey(const Key& secret, const Key& remote, const Key& server, const Key& ephemeral, Key& out) {
    Key dh{};
    if (crypto_scalarmult_curve25519(dh.data(), secret.data(), remote.data()) != 0) return false;
    auto info = Text("miga/3/user/x25519");
    Add(info, ephemeral);
    out = Kdf(dh, server, info);
    Wipe(dh);
    return true;
}

Bytes UserContext(const Stun& m) {
    Bytes aad;
    Put16(aad, uint16_t(m.realm.size()));
    Add(aad, m.realm);
    Add(aad, m.nonce);
    return aad;
}
}

bool ValidRealm(const std::string& name) {
    if (name.empty() || name.size() > 127) return false;
    return std::all_of(name.begin(), name.end(), [](unsigned char c) {
        return c >= 33 && c <= 126 && c != ':' && c != '"' && c != '\\';
    });
}

std::string Nonce(const Key& boot, const Transaction& iv, uint64_t issued, Address source, uint16_t listener) {
    Bytes time, data;
    Put64(time, issued);
    time.resize(8 + randombytes_uniform(17));
    Add(data, iv);
    Add(data, Encrypt(boot, iv, time, Endpoint(source, listener)));
    return std::string(NonceCookie) + Encode(data);
}

bool CheckNonce(const Key& boot, const std::string& nonce, uint64_t now, Address source, uint16_t listener,
                bool allocation) {
    Bytes data;
    if (!CredentialNonce(nonce) || !v2::Unbase64(nonce.substr(NonceCookie.size()), data) ||
        data.size() < 36 || data.size() > 52) return false;
    Transaction iv{};
    std::copy_n(data.data(), iv.size(), iv.data());
    const auto time = Decrypt(boot, iv, data.data() + 12, data.size() - 12, Endpoint(source, listener));
    if (time.size() < 8) return false;
    const auto issued = Get64(time.data());
    return now >= issued && now - issued < (allocation ? 60u : 3600u);
}

std::string Username(const v2::Invitation& inv, const Stun& m, const Identity& id, const Key* resume) {
    if (!ValidRealm(m.realm) || !CredentialNonce(m.nonce) || id.client != inv.clientId ||
        (id.generation != 0) != (resume != nullptr)) return {};
    auto data = NameFields(id);
    if (resume) Add(data, RecoveryProof(*resume, inv.serverKey, id, m));
    data.resize(90 + randombytes_uniform(32));
    Key secret{}, ephemeral{}, key{};
    randombytes_buf(secret.data(), secret.size());
    const bool ok = crypto_scalarmult_curve25519_base(ephemeral.data(), secret.data()) == 0 &&
        UserKey(secret, inv.serverKey, inv.serverKey, ephemeral, key);
    Wipe(secret);
    if (!ok) return {};
    auto cipher = Encrypt(key, m.transaction, data, UserContext(m));
    Wipe(data);
    Wipe(key);
    if (cipher.empty()) return {};
    cipher.insert(cipher.begin(), ephemeral.begin(), ephemeral.end());
    return Encode(cipher);
}

bool ReadIdentity(const Key& privateKey, const Key& server, const Stun& m, Identity& id) {
    Bytes cipher;
    if (m.method != Method::Allocate || m.result != Result::Request || !ValidRealm(m.realm) ||
        !CredentialNonce(m.nonce) || !v2::Unbase64(m.username, cipher) ||
        cipher.size() < 138 || cipher.size() > 169) return false;
    Key ephemeral{}, key{};
    std::copy_n(cipher.begin(), ephemeral.size(), ephemeral.begin());
    if (!UserKey(privateKey, ephemeral, server, ephemeral, key)) return false;
    auto data = Decrypt(key, m.transaction, cipher.data() + 32, cipher.size() - 32, UserContext(m));
    Wipe(key);
    if (data.size() < 90 || data[0] != 3 || data[1] > 1) return false;
    Identity next;
    std::copy_n(data.data() + 2, 16, next.client.data());
    if (data[1]) {
        std::copy_n(data.data() + 18, 16, next.session.data());
        next.generation = Get64(data.data() + 34);
        if (!next.generation || next.generation == UINT64_MAX) return false;
        std::copy_n(data.data() + 42, 16, next.attempt.data());
        std::copy_n(data.data() + 58, 32, next.proof.data());
    }
    Wipe(data);
    id = next;
    return true;
}

bool VerifyRecovery(const Key& resume, const Key& server, const Identity& id, const Stun& m) {
    return id.generation && id.generation != UINT64_MAX && CredentialNonce(m.nonce) &&
        Equal(RecoveryProof(resume, server, id, m), id.proof.data());
}

Key IntegrityKey(const Key& personal, const Key& server, const std::string& username, const std::string& realm) {
    auto key = Kdf(personal, server, Text("miga/turn/allocate/v1"));
    auto password = Encode(key);
    auto data = Text(username + ":" + realm + ":");
    Add(data, password);
    const auto hash = Hash(data);
    Wipe(data);
    Wipe(password);
    Wipe(key);
    return hash;
}

namespace {
std::string_view Reason(uint16_t code) {
    switch (code) {
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 437: return "Allocation Mismatch";
    case 438: return "Stale Nonce";
    case 441: return "Wrong Credentials";
    case 486: return "Allocation Quota Reached";
    case 508: return "Insufficient Capacity";
    default: return {};
    }
}

template<class T> void Field(Bytes& data, uint16_t tag, const T& value) {
    Put16(data, tag);
    Put16(data, uint16_t(value.size()));
    Add(data, value);
    while (data.size() % 4) data.push_back(0);
}

void XorAddress(Bytes& data, uint16_t tag, Address addr) {
    Bytes value{0, 1};
    Put16(value, uint16_t(addr.port ^ (Cookie >> 16)));
    Put32(value, addr.ip ^ Cookie);
    Field(data, tag, value);
}

bool HasMac(const Stun& m) {
    if (m.result == Result::Request) return m.method != Method::Allocate || !m.username.empty();
    return m.result != Result::Error || m.error != 401;
}

bool Credentials(const Stun& m) {
    return ValidRealm(m.realm) && CredentialNonce(m.nonce);
}

Bytes StunPrefix(const Stun& m) {
    if (m.method != Method::Allocate && m.method != Method::Refresh && m.method != Method::ChannelBind) return {};
    Bytes data;
    Put16(data, uint16_t(uint16_t(m.method) + uint16_t(m.result)));
    Put16(data, 0);
    Put32(data, Cookie);
    Add(data, m.transaction);
    if (m.result == Result::Error) {
        const auto reason = Reason(m.error);
        if (reason.empty() || (m.error == 401 && m.method != Method::Allocate)) return {};
        Bytes value{0, 0, uint8_t(m.error / 100), uint8_t(m.error % 100)};
        Add(value, reason);
        Field(data, 9, value);
        if (m.error == 401 || m.error == 438) {
            if (!Credentials(m)) return {};
            Field(data, 0x14, m.realm);
            Field(data, 0x15, m.nonce);
            Field(data, 0x8002, Bytes{0, 2, 0, 0});
        }
    } else if (m.result == Result::Request || m.result == Result::Success) {
        if (m.method == Method::Allocate) {
            if (m.result == Result::Request) Field(data, 0x19, Bytes{17, 0, 0, 0});
            else {
                if (!ValidAddress(m.relayed) || !ValidAddress(m.mapped) || m.lifetime != 600)
                    return {};
                XorAddress(data, 0x16, m.relayed);
                XorAddress(data, 0x20, m.mapped);
            }
        }
        if (m.method == Method::Refresh || (m.method == Method::Allocate && m.result == Result::Success)) {
            if (m.lifetime && m.lifetime != 600) return {};
            Bytes duration;
            Put32(duration, m.lifetime);
            Field(data, 0xd, duration);
        }
        if (m.method == Method::ChannelBind && m.result == Result::Request) {
            if (!Channel(m.channel) || !ValidAddress(m.peer)) return {};
            Bytes value;
            Put16(value, m.channel);
            Put16(value, 0);
            Field(data, 0xc, value);
            XorAddress(data, 0x12, m.peer);
        }
        if (m.result == Result::Request && HasMac(m)) {
            Bytes decoded;
            if (!Credentials(m) || (m.username.empty() || m.username.size() > 508) ||
                !v2::Unbase64(m.username, decoded)) return {};
            Field(data, 6, m.username);
            Field(data, 0x14, m.realm);
            Field(data, 0x15, m.nonce);
            Field(data, 0x8002, Bytes{0, 2, 0, 0});
            Field(data, 0x1d, Bytes{0, 2, 0, 0});
        }
    } else return {};
    const size_t length = data.size() - 20 + (HasMac(m) ? 36 : 0);
    if (length + 20 > MaxControl) return {};
    std::vector<size_t> offsets;
    for (size_t i = 20; i < data.size(); i += 4 + ((Get16(data.data() + i + 2) + 3u) & ~3u))
        offsets.push_back(i);
    if (offsets.size() > 1) {
        Bytes ordered(data.begin(), data.begin() + 20);
        ordered.reserve(data.size() + 36);
        while (!offsets.empty()) {
            const auto index = randombytes_uniform(uint32_t(offsets.size()));
            const auto start = offsets[index];
            const auto end = start + 4 + ((Get16(data.data() + start + 2) + 3u) & ~3u);
            ordered.insert(ordered.end(), data.begin() + start, data.begin() + end);
            offsets[index] = offsets.back();
            offsets.pop_back();
        }
        data.swap(ordered);
    }
    data[2] = uint8_t(length >> 8);
    data[3] = uint8_t(length);
    return data;
}
}

Bytes EncodeStun(const Stun& m, const Key* key) {
    if ((key != nullptr) != HasMac(m)) return {};
    auto data = StunPrefix(m);
    if (data.empty()) return {};
    if (key) Field(data, 0x1c, v2::Hmac(*key, data.data(), data.size()));
    return data;
}

namespace {
uint32_t Fingerprint(const Bytes& data, size_t size) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (unsigned j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
    }
    return ~crc ^ 0x5354554eu;
}

bool ParseAttributes(const Bytes& data, Stun& message, size_t& integrityOffset) {
    if (data.size() < 20 || data.size() > MaxControl || data.size() % 4 ||
        Get16(data.data() + 2) != data.size() - 20 || Get32(data.data() + 4) != Cookie) return false;
    Stun m;
    const auto type = Get16(data.data());
    m.method = Method(type & 15);
    m.result = Result(type & 0xfff0);
    if ((m.method != Method::Allocate && m.method != Method::Refresh && m.method != Method::ChannelBind) ||
        (m.result != Result::Request && m.result != Result::Success && m.result != Result::Error)) return false;
    std::copy_n(data.data() + 8, 12, m.transaction.data());
    constexpr uint32_t user = 1, error = 2, channel = 4, lifetime = 8, peer = 16, realm = 32, nonce = 64,
        relay = 128, transport = 256, integrity = 512, algorithm = 1024, mapped = 2048, algorithms = 4096;
    uint32_t found = 0;
    integrityOffset = 0;
    for (size_t pos = 20; pos < data.size();) {
        const auto tag = Get16(data.data() + pos);
        const size_t n = Get16(data.data() + pos + 2);
        pos += 4;
        if (n > data.size() - pos || (integrityOffset && tag != 0x8028)) return false;
        const auto p = data.data() + pos;
        const auto str = reinterpret_cast<const char*>(p);
        uint32_t field = 0;
        switch (tag) {
        case 6:
            if (!n || n > 508) return false;
            m.username.assign(str, n);
            field = user;
            break;
        case 9:
            if (n < 4 || p[2] < 3 || p[2] > 6 || p[3] > 99) return false;
            m.error = uint16_t(100 * p[2] + p[3]);
            field = error;
            break;
        case 0xc:
            if (n != 4 || !Channel(Get16(p))) return false;
            m.channel = Get16(p);
            field = channel;
            break;
        case 0xd:
            if (n != 4) return false;
            m.lifetime = Get32(p);
            field = lifetime;
            break;
        case 0x12: case 0x16: case 0x20: {
            if (n != 8 || p[1] != 1) return false;
            auto& addr = tag == 0x12 ? m.peer : tag == 0x16 ? m.relayed : m.mapped;
            addr = {Get32(p + 4) ^ Cookie, uint16_t(Get16(p + 2) ^ (Cookie >> 16))};
            if (!ValidAddress(addr)) return false;
            field = tag == 0x12 ? peer : tag == 0x16 ? relay : mapped;
            break;
        }
        case 0x14: m.realm.assign(str, n); field = realm; break;
        case 0x15: m.nonce.assign(str, n); field = nonce; break;
        case 0x1c:
            if (n != 32) return false;
            integrityOffset = pos - 4;
            std::copy_n(p, n, m.integrity.data());
            field = integrity;
            break;
        case 0x19:
            if (n != 4 || p[0] != 17) return false;
            field = transport;
            break;
        case 0x1d: case 0x8002:
            if (n != 4 || Get32(p) != 0x00020000) return false;
            field = tag == 0x1d ? algorithm : algorithms;
            break;
        case 0x8028:
            if (n != 4 || pos + 4 != data.size() || Get32(p) != Fingerprint(data, pos - 4)) return false;
            break;
        default:
            if (tag < 0x8000) return false;
        }
        if (found & field) return false;
        found |= field;
        pos += (n + 3) & ~size_t(3);
    }
    uint32_t required = HasMac(m) ? integrity : 0;
    if (m.result == Result::Error) {
        if (m.error == 401 && m.method != Method::Allocate) return false;
        required |= error;
        if (m.error == 401 || m.error == 438) required |= realm | nonce | algorithms;
    } else if (m.result == Result::Request) {
        if (HasMac(m)) required |= user | realm | nonce | algorithm | algorithms;
        required |= m.method == Method::Allocate ? transport :
            m.method == Method::Refresh ? lifetime : channel | peer;
    } else if (m.method == Method::Allocate) required |= relay | mapped | lifetime;
    else if (m.method == Method::Refresh) required |= lifetime;
    if (found != required || ((found & realm) && !Credentials(m)) ||
        ((found & lifetime) && m.lifetime != 600 && (m.method != Method::Refresh || m.lifetime != 0))) return false;
    message = std::move(m);
    return true;
}
}

bool ParseStun(const Bytes& data, Stun& message) {
    size_t offset;
    return ParseAttributes(data, message, offset);
}

bool Authenticate(const Bytes& wire, const Key& key, Stun& message) {
    Stun checked;
    size_t offset;
    if (!ParseAttributes(wire, checked, offset) || !offset) return false;
    Bytes prefix(wire.begin(), wire.begin() + offset);
    const auto length = offset + 36 - 20;
    prefix[2] = uint8_t(length >> 8);
    prefix[3] = uint8_t(length);
    if (!Equal(v2::Hmac(key, prefix.data(), prefix.size()), checked.integrity.data())) return false;
    message = std::move(checked);
    return true;
}

bool ReadResponse(const Bytes& wire, const Stun& request, const Key* key, Stun& response) {
    Stun checked;
    if (request.result != Result::Request || HasMac(request) != (key != nullptr)) return false;
    if (key ? !Authenticate(wire, *key, checked) : !ParseStun(wire, checked)) return false;
    if (checked.method != request.method || checked.transaction != request.transaction ||
        checked.result == Result::Request || (!key && checked.error != 401) ||
        (checked.result == Result::Success && checked.method == Method::Refresh &&
         checked.lifetime != request.lifetime)) return false;
    response = std::move(checked);
    return true;
}

bool AllocationContext(const Bytes& wire, const Stun& request, const Key& key,
                       const Key& server, const Id& client, Key& context) {
    Stun checked;
    if (request.method != Method::Allocate || !ReadResponse(wire, request, &key, checked) ||
        checked.result != Result::Success) return false;
    auto input = Text("miga/3/alloc");
    Add(input, server);
    Add(input, client);
    Add(input, request.transaction);
    Add(input, checked.integrity);
    context = Hash(input);
    return true;
}

namespace {
struct Reader {
    const Bytes& bytes;
    size_t offset = 0;
    template<class T> bool Read(T& value) {
        if (bytes.size() - offset < value.size()) return false;
        std::copy_n(bytes.data() + offset, value.size(), value.data());
        offset += value.size();
        return true;
    }
    bool Number(uint64_t& n) {
        if (bytes.size() - offset < 8) return false;
        n = Get64(bytes.data() + offset);
        offset += 8;
        return true;
    }
};
bool ValidStage(Stage stage) {
    return stage >= Stage::Hello && stage <= Stage::OpenReply;
}
bool ValidPayload(Stage stage, const NoisePayload& body) {
    if (!ValidStage(stage) || (body.capabilities & ~7)) return false;
    if (stage == Stage::Resume) return body.generation && body.generation != UINT64_MAX && body.addresses.empty();
    if ((stage == Stage::HelloReply && body.generation != 1) ||
        (stage == Stage::OpenReply && body.generation < 2)) return false;
    if (body.addresses.empty() || body.addresses.size() > 16) return false;
    for (auto it = body.addresses.begin(); it != body.addresses.end(); ++it) {
        if (!it->first || (stage == Stage::Hello ? it->second != 0 : it->second == 0)) return false;
        for (auto prev = body.addresses.begin(); prev != it; ++prev)
            if (prev->first == it->first || (it->second && prev->second == it->second)) return false;
    }
    return true;
}

Bytes Label(std::string_view name, Direction direction) {
    auto info = Text(name);
    Add(info, std::string_view(direction == Direction::ToServer ? "c2s" : "s2c"));
    return info;
}
Key EarlyKey(const Key& personal, const Key& context, Direction direction, const Id& salt) {
    auto info = Label("miga/3/early/", direction);
    Add(info, salt);
    return Kdf(personal, context, info);
}

Key Proof(const v2::Invitation& inv, const Path& path, const Bytes& body, const Key* old) {
    auto data = Text(old ? "miga/3/resume-hello" : "miga/3/hello");
    Add(data, inv.serverKey);
    Add(data, inv.clientId);
    if (old) {
        Add(data, path.session);
        Put64(data, path.generation);
    }
    Add(data, path.allocation);
    Add(data, body);
    return v2::Hmac(old ? *old : inv.clientSecret, data.data(), data.size());
}

bool Frame(const uint8_t* wire, size_t size, uint16_t channel) {
    return wire && size >= 4 && size <= MaxDatagram && Channel(channel) &&
        Get16(wire) == channel && Get16(wire + 2) == size - 4;
}
}

Bytes EncodeNoisePayload(Stage stage, const NoisePayload& body) {
    if (!ValidPayload(stage, body)) return {};
    Bytes b;
    if (Request(stage)) {
        b.push_back(3);
        Add(b, body.client);
        Add(b, body.attempt);
        Add(b, body.context);
        if (stage == Stage::Resume) {
            Add(b, body.session);
            Put64(b, body.generation);
        }
    } else {
        Add(b, body.session);
        Put64(b, body.generation);
        Add(b, body.attempt);
        Add(b, body.secret);
        Add(b, body.challenge);
        Put16(b, body.capabilities);
    }
    if (stage != Stage::Resume) {
        b.push_back(uint8_t(body.addresses.size()));
        for (auto entry : body.addresses) {
            Put32(b, entry.first);
            if (!Request(stage)) Put32(b, entry.second);
        }
    }
    if (Request(stage)) Put16(b, body.capabilities);
    return b;
}

bool ReadNoisePayload(Stage stage, const Bytes& b, NoisePayload& body) {
    if (!ValidStage(stage) || b.empty() || b.size() > MaxControl) return false;
    Reader r{b};
    NoisePayload next;
    if (Request(stage)) {
        if (b[r.offset++] != 3 || !r.Read(next.client) || !r.Read(next.attempt) || !r.Read(next.context)) return false;
        if (stage == Stage::Resume && (!r.Read(next.session) || !r.Number(next.generation))) return false;
    } else {
        if (!r.Read(next.session) || !r.Number(next.generation) || !r.Read(next.attempt) ||
            !r.Read(next.secret) || !r.Read(next.challenge) || b.size() - r.offset < 2) return false;
        next.capabilities = Get16(b.data() + r.offset);
        r.offset += 2;
    }
    if (stage != Stage::Resume) {
        if (r.offset == b.size()) return false;
        const auto count = b[r.offset++];
        const size_t width = Request(stage) ? 4 : 8;
        if (!count || count > 16 || b.size() - r.offset < count * width) return false;
        for (unsigned i = 0; i < count; ++i) {
            const auto p = b.data() + r.offset;
            next.addresses.emplace_back(Get32(p), Request(stage) ? 0 : Get32(p + 4));
            r.offset += width;
        }
    }
    if (Request(stage)) {
        if (b.size() - r.offset != 2) return false;
        next.capabilities = Get16(b.data() + r.offset);
        r.offset += 2;
    }
    if (r.offset != b.size() || !ValidPayload(stage, next)) return false;
    body = std::move(next);
    return true;
}

Bytes SealGreeting(const v2::Invitation& inv, const Path& path, const Greeting& m,
                   const Id& salt, const Key* old) {
    if (!ValidStage(m.stage) || !Channel(path.channel) || m.noise.size() < 48 ||
        m.noise.size() > MaxControl - 55 - (Request(m.stage) ? 32 : 0) ||
        (m.stage == Stage::Resume) != (old != nullptr) ||
        (old && (!path.generation || path.generation == UINT64_MAX))) return {};
    Bytes body{uint8_t(m.stage)};
    Add(body, m.attempt);
    Put16(body, uint16_t(m.noise.size()));
    Add(body, m.noise);
    if (Request(m.stage)) Add(body, Proof(inv, path, body, old));
    Bytes frame;
    Put16(frame, path.channel);
    Put16(frame, uint16_t(body.size() + 32));
    Bytes aad = frame;
    Add(aad, path.allocation);
    Add(aad, salt);
    auto key = EarlyKey(inv.clientSecret, path.allocation,
                        Request(m.stage) ? Direction::ToServer : Direction::ToClient, salt);
    auto encrypted = Encrypt(key, Zero, body, aad);
    Wipe(key);
    if (encrypted.empty()) return {};
    Add(frame, salt);
    Add(frame, encrypted);
    return frame;
}

bool ReadGreeting(const v2::Invitation& inv, const Path& path, Direction dir,
                  const Bytes& wire, const Key* old, Greeting& result) {
    if (wire.size() < 103 || wire.size() > MaxControl || !Frame(wire.data(), wire.size(), path.channel)) return false;
    Id salt;
    std::copy_n(wire.data() + 4, 16, salt.data());
    auto key = EarlyKey(inv.clientSecret, path.allocation, dir, salt);
    Bytes aad(wire.begin(), wire.begin() + 4);
    Add(aad, path.allocation);
    Add(aad, salt);
    auto body = Decrypt(key, Zero, wire.data() + 20, wire.size() - 20, aad);
    Wipe(key);
    if (body.size() < 67) return false;
    Greeting next;
    next.stage = Stage(body[0]);
    if (!ValidStage(next.stage) || Request(next.stage) != (dir == Direction::ToServer) ||
        (next.stage == Stage::Resume) != (old != nullptr) ||
        (old && (!path.generation || path.generation == UINT64_MAX))) return false;
    const size_t len = Get16(body.data() + 17);
    if (len < 48 || body.size() != 19 + len + (Request(next.stage) ? 32 : 0)) return false;
    std::copy_n(body.data() + 1, 16, next.attempt.data());
    if (Request(next.stage)) {
        std::copy_n(body.data() + 19 + len, 32, next.proof.data());
        body.resize(19 + len);
        if (!Equal(Proof(inv, path, body, old), next.proof.data())) return false;
    }
    next.noise.assign(body.begin() + 19, body.end());
    result = std::move(next);
    return true;
}

Keys DeriveKeys(const Key& secret, const Key& h, const Id& client, const Path& path) {
    auto info = Text("miga/3/session");
    Add(info, path.allocation);
    Add(info, client);
    Add(info, path.session);
    Put64(info, path.generation);
    Add(info, path.attempt);
    auto root = Kdf(secret, h, info);
    Keys keys;
    keys.resume = Kdf(root, h, Text("miga/3/resume"));
    for (auto dir : {Direction::ToServer, Direction::ToClient}) {
        auto& output = dir == Direction::ToServer ? keys.toServer : keys.toClient;
        output.packet = Kdf(root, h, Label("miga/3/packet/", dir));
        output.hp = Kdf(root, h, Label("miga/3/hp/", dir));
    }
    Wipe(root);
    return keys;
}

bool ValidPlaintext(const uint8_t* p, size_t n, Direction direction, const Path& path) {
    if (!p || !n || n > MaxInner || !path.generation) return false;
    size_t actual = 0;
    bool keepalive = false;
    if ((p[0] >> 4) == 4)
        return v2::ValidateInner(p, n, actual, keepalive) && !keepalive && actual == n;
    if ((p[0] >> 4) == 6) return v2::ValidateIpv6(p, n, actual) && actual == n;
    if (n > MaxControl - RecordOverhead) return false;
    const auto type = Type(*p);
    if (type == Type::Keepalive) return n == 1;
    if (type == Type::Error) return n == 20 && p[17] >= 0x10 && p[17] <= 0x1e &&
        !(p[17] & 1) && Get16(p + 18) >= 1 && Get16(p + 18) <= 6;
    if (p[0] < 0x10 || p[0] > 0x1f || (p[0] % 2 == 0) != (direction == Direction::ToServer)) return false;
    if (type <= Type::StatusReply) {
        const size_t offset = type >= Type::Status ? 17 : 1;
        if (n < offset + 24 || !Equal(path.attempt, p + offset) ||
            Get64(p + offset + 16) != path.generation) return false;
    }
    switch (type) {
    case Type::Bind: case Type::ProbeReply: case Type::Commit: return n == 57;
    case Type::Prepared: case Type::AddressReply: return n == 25;
    case Type::Probe: case Type::Status: return n == 41;
    case Type::Committed: return n == 27 && Get16(p + 25) <= 7;
    case Type::StatusReply: return n == 44 && p[41] <= 3 && Get16(p + 42) <= 7;
    case Type::AddAddress: return n == 21 && Get32(p + 17);
    case Type::Close: case Type::Closed: case Type::DiagnosticOpen: return n == 17;
    case Type::DiagnosticReply: return n == 83 && Get16(p + 17);
    case Type::AdminRequest:
        return n > 21 && Get16(p + 17) >= 192 && Get16(p + 17) <= MaxControl && Get16(p + 19) == n - 21;
    case Type::AdminReply: return n > 19 && Get16(p + 17) == n - 19;
    default: return false;
    }
}

namespace {
using Aad = std::array<uint8_t, 64>;
void Write32(uint8_t* p, uint32_t n) {
    for (unsigned i = 0; i < 4; ++i) p[i] = uint8_t(n >> (24 - 8*i));
}
Aad PacketAad(const Path& path, const uint8_t* header, uint32_t n) {
    Aad aad{};
    std::copy_n(header, 4, aad.data());
    std::copy_n(path.allocation.data(), 32, aad.data() + 4);
    std::copy_n(path.session.data(), 16, aad.data() + 36);
    Write32(aad.data() + 52, uint32_t(path.generation >> 32));
    Write32(aad.data() + 56, uint32_t(path.generation));
    Write32(aad.data() + 60, n);
    return aad;
}
uint32_t Mask(const Key& hp, const uint8_t* cipher) {
    const uint32_t counter = uint32_t(cipher[0]) | uint32_t(cipher[1]) << 8 |
        uint32_t(cipher[2]) << 16 | uint32_t(cipher[3]) << 24;
    uint8_t mask[4]{};
    crypto_stream_chacha20_ietf_xor_ic(mask, mask, 4, cipher + 4, counter, hp.data());
    return Get32(mask);
}
}

bool SealPacket(const TrafficKeys& keys, const Path& path, Direction dir, uint32_t number,
                const uint8_t* data, size_t size, Bytes& wire) {
    wire.clear();
    if (!number || !Channel(path.channel) || !ValidPlaintext(data, size, dir, path)) return false;
    Transaction nonce{};
    Write32(nonce.data() + 8, number);
    wire.resize(size + RecordOverhead);
    Write32(wire.data(), (uint32_t(path.channel) << 16) | uint32_t(wire.size() - 4));
    const auto aad = PacketAad(path, wire.data(), number);
    if (crypto_aead_chacha20poly1305_ietf_encrypt(wire.data() + 8, nullptr, data, size, aad.data(),
            aad.size(), nullptr, nonce.data(), keys.packet.data()) != 0) {
        wire.clear();
        return false;
    }
    Write32(wire.data() + 4, number ^ Mask(keys.hp, wire.data() + 8));
    return true;
}

bool OpenPacket(const TrafficKeys& keys, const Path& path, Direction dir, const uint8_t* wire,
                size_t size, ReplayWindow& replay, Bytes& plain) {
    plain.clear();
    if (size <= RecordOverhead || !Frame(wire, size, path.channel)) return false;
    const auto number = Get32(wire + 4) ^ Mask(keys.hp, wire + 8);
    if (!number) return false;
    Transaction nonce{};
    Write32(nonce.data() + 8, number);
    const auto aad = PacketAad(path, wire, number);
    plain.resize(size - RecordOverhead);
    if (crypto_aead_chacha20poly1305_ietf_decrypt(plain.data(), nullptr, nullptr, wire + 8, size - 8, aad.data(),
            aad.size(), nonce.data(), keys.packet.data()) != 0 ||
        !ValidPlaintext(plain.data(), plain.size(), dir, path) || !replay.Accept(number)) {
        plain.clear();
        return false;
    }
    return true;
}
}
