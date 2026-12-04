#pragma once
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace miga::v2 {
using Bytes = std::vector<uint8_t>;
using Key = std::array<uint8_t, 32>;
using Id = std::array<uint8_t, 16>;
using Prefix = std::array<uint8_t, 4>;
constexpr size_t MaxControl = 1200;
constexpr size_t MaxInner = 65499;
constexpr uint64_t DataProbeCapability = uint64_t{1} << 63;
// Set by the server when it accepts authenticated data datagrams, so a client may roam.
constexpr uint64_t DataAuthCapability = uint64_t{1} << 62;
constexpr uint64_t GenerationMask = DataAuthCapability - 1;
enum class Operation : uint16_t { Hello = 1, HelloReply, Open, OpenReply, Bind, Ready, AddAddress, AddressReply, Resume, Close, Status, Error, DiagnosticOpen, DiagnosticReply, Bootstrap, BootstrapReply, FreshHello, ServiceBootstrap, ServiceBootstrapReply };
struct Invitation {
    ~Invitation();
    std::string host;
    uint16_t portStart = 10000, portEnd = 15000;
    Key serverKey{}, serverSecret{}, clientSecret{};
    Id clientId{};
};
struct Message { Operation operation = Operation::Error; Id request{}; Bytes body; };
struct SessionKeys {
    ~SessionKeys();
    Key dataC2S{}, dataS2C{}, controlC2S{}, controlS2C{}, resume{};
    // Dedicated keys for the data datagram MAC: authenticating with a key that never encrypts
    // keeps the two uses independent.
    Key dataAuthC2S{}, dataAuthS2C{};
    Prefix prefixC2S{}, prefixS2C{};
};
struct Hello { Id client{}; uint64_t time = 0; Bytes noise; Key proof{}; };
// Admission refusal carried by Operation::Error before a session exists. It is deliberately not
// a new operation: released clients reject unknown operation codes in DecodeMessage, while ERROR
// is already accepted by every shipped client. The proof binds the refusal to this invitation,
// this server, this request and this exact HELLO; the envelope alone is shared by the whole fleet
// and cannot authenticate an answer to one client.
enum class BusyReason : uint16_t { ServerLimit = 1, InvitationLimit = 2 };
struct Busy {
    uint16_t version = 1;
    BusyReason reason = BusyReason::ServerLimit;
    uint32_t retryAfterMs = 0;
    Key proof{};
};
struct OpenReply { ~OpenReply(); Id session{}; Key secret{}, challenge{}; uint16_t port = 0; std::vector<std::pair<uint32_t, uint32_t>> addresses; };
struct ReplayWindow {
    uint64_t highest = 0, bitmap = 0;
    bool Accept(uint64_t counter);
};
// Receive-side replay window for one authenticated data direction. Unlike ReplayWindow it accepts
// the first value of a generation unconditionally: an older server numbers its first S2C datagram
// with zero and a counter may restart anywhere after a key change, so a fixed initial value would
// silently drop the whole direction. The window is bound to the session and generation that
// produced the datagram; a different pair resets it, so a new work port, key or session never
// inherits counters from the previous one.
struct ReceiveReplayWindow {
    uint64_t highest = 0, bitmap = 0;
    Id boundSession{};
    uint64_t boundGeneration = 0;
    bool initialized = false;
    bool Accept(const Id& session, uint64_t generation, uint64_t counter);
};
bool Initialize();
void Random(uint8_t* output, size_t length);
std::string Base64(const uint8_t* data, size_t length);
bool Unbase64(const std::string& value, Bytes& result);
bool ParseInvitation(const std::string& text, Invitation& invitation);
std::string FormatInvitation(const Invitation& invitation);
Key Hmac(const Key& key, const uint8_t* data, size_t length);
// Canonical binding of a refusal to the exact HELLO/FreshHello body. Both sides must use this
// helper so the transcript cannot drift between the server and the client.
Bytes HelloFingerprint(const Key& envelope, const Bytes& helloBody);
Bytes Hkdf(const Key& secret, const std::string& label, const Bytes& context, size_t length);
Key ScheduleKey(const Key& secret);
Key EnvelopeKey(const Key& secret);
uint16_t DailyPort(const Key& schedule, uint64_t day, uint16_t start, uint16_t end);
uint16_t DailyChallengePort(const Key& schedule, uint64_t day, uint16_t start, uint16_t end);
SessionKeys DeriveSession(const Key& secret, const Key& handshakeHash, const Id& client, const Id& session);
Bytes EncodeMessage(const Message& message);
bool DecodeMessage(const Bytes& bytes, Message& message);
Bytes Seal(const Key& key, const Bytes& plaintext, size_t minimum = 384, size_t maximum = 768);
bool Unseal(const Key& key, const uint8_t* data, size_t length, Bytes& plaintext);
Bytes EncodeHello(const Hello& hello);
bool DecodeHello(const Bytes& body, Hello& hello);
Key BootstrapProof(const Key& secret, Operation operation, const Key& serverKey, const Id& client, const Id& request, const Bytes& payload);
bool VerifyBootstrapProof(const Key& expected, const uint8_t* received);
// ERROR body for a pre-session refusal. `helloFingerprint` is HMAC(envelope, exact HELLO body),
// so the client cannot mistake a refusal for another request or for a replayed one.
Bytes EncodeBusy(const Busy& busy, const Key& clientSecret, const Key& serverKey, const Id& client, const Id& request, const Bytes& helloFingerprint);
bool DecodeBusy(const Bytes& body, Busy& busy);
bool VerifyBusy(const Busy& busy, const Key& clientSecret, const Key& serverKey, const Id& client, const Id& request, const Bytes& helloFingerprint);
const char* BusyReasonName(BusyReason reason);
Key HelloProof(const Key& secret, const Id& client, uint64_t time, const Id& request, const Key& serverKey, const Bytes& noise);
Bytes EncodeOpenReply(const OpenReply& reply);
bool DecodeOpenReply(const Bytes& body, OpenReply& reply);
Bytes SealControl(const Key& envelope, const Key& control, const Id& session, uint64_t counter, const Message& message);
bool UnsealControl(const Key& envelope, const Key& control, const uint8_t* data, size_t length, Id& session, uint64_t& counter, Message& message);
// A data datagram can carry an 8-byte MAC over its own bytes. With it the server authenticates
// the sender instead of trusting the source address, so a client whose carrier translation
// changed keeps working without a full RESUME (WireGuard-style endpoint roaming).
constexpr size_t DataTagSize = 8;
// The 8-byte field in front of the ciphertext is a random nonce by default. When a counter is
// supplied it becomes a monotonically increasing value covered by the MAC, which lets the peer
// reject replayed datagrams. The counter must be shared by every sender that uses the same key.
size_t EncryptDataInto(const Key& key, const Prefix& prefix, const uint8_t* packet, size_t length, uint8_t* output, size_t capacity, size_t maximumPayload = 65507, const Key* auth = nullptr, uint64_t* counter = nullptr);
bool EncryptData(const Key& key, const Prefix& prefix, const uint8_t* packet, size_t length, Bytes& output, size_t maximumPayload = 65507, const Key* auth = nullptr, uint64_t* counter = nullptr);
bool EncryptKeepalive(const Key& key, const Prefix& prefix, Bytes& output, size_t maximumPayload = 65507, const Key* auth = nullptr, uint64_t* counter = nullptr);
bool EncryptDataProbe(const Key& key, const Prefix& prefix, const Id& token, bool reply, Bytes& output, const Key* auth = nullptr, uint64_t* counter = nullptr);
bool ReadDataProbe(const Key& key, const Bytes& plaintext, bool reply, Id& token);
// `counter`, when supplied, receives the value from the datagram field. It is meaningful only when
// the function returns true and `tagged` is true: without the MAC the field is the random nonce and
// must not be used by a replay window.
bool DecryptData(const Key& key, const Prefix& prefix, const uint8_t* packet, size_t length, Bytes& output, bool* tagged = nullptr, const Key* auth = nullptr, uint64_t* counter = nullptr);
bool ValidateInner(const uint8_t* packet, size_t available, size_t& length, bool& keepalive);
bool TranslateAddress(uint8_t* packet, size_t length, uint32_t oldAddress, uint32_t newAddress, bool source);
void Put16(Bytes& bytes, uint16_t value);
void Put32(Bytes& bytes, uint32_t value);
void Put64(Bytes& bytes, uint64_t value);
uint16_t Get16(const uint8_t* bytes);
uint32_t Get32(const uint8_t* bytes);
uint64_t Get64(const uint8_t* bytes);
class NoiseHandshake {
public:
    NoiseHandshake();
    ~NoiseHandshake();
    NoiseHandshake(const NoiseHandshake&) = delete;
    NoiseHandshake& operator=(const NoiseHandshake&) = delete;
    bool Start(bool initiator, const Key& serverKey, const Key* privateKey = nullptr);
    bool Write(const Bytes& payload, Bytes& message);
    bool Read(const Bytes& message, Bytes& payload);
    bool Complete() const;
    bool Hash(Key& hash) const;
    static bool GenerateKeypair(Key& privateKey, Key& publicKey);
private:
    void* state_ = nullptr;
};
}
