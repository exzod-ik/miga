#pragma once
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace miga::v2 {
using Bytes = std::vector<uint8_t>;
using Key = std::array<uint8_t, 32>;
using Id = std::array<uint8_t, 16>;
using Prefix = std::array<uint8_t, 4>;
constexpr size_t MaxControl = 1200;
constexpr size_t MaxInner = 65499;
constexpr size_t MaxKeepalivePlaintext = 256 - 8;
constexpr uint64_t DataProbeCapability = uint64_t{1} << 63;
constexpr uint64_t SessionAdminCapability = uint64_t{1} << 62;
constexpr size_t MinAdminDatagram = 192;
constexpr size_t MaxAdminDatagram = 1200;
constexpr size_t AdminRecordHeader = 1 + sizeof(uint64_t) * 3 + Id{}.size() + sizeof(uint16_t);
constexpr size_t AdminDatagramOverhead = 8 + AdminRecordHeader + 16;
constexpr size_t MaxAdminPayload = MaxAdminDatagram - AdminDatagramOverhead;
constexpr uint64_t GenerationMask = (uint64_t{1} << 62) - 1;
enum class Operation : uint16_t { Hello = 1, HelloReply, Open, OpenReply, Bind, Ready, AddAddress, AddressReply, Resume, Close, Status, Error, DiagnosticOpen, DiagnosticReply, Bootstrap, BootstrapReply, FreshHello, ServiceBootstrap, ServiceBootstrapReply };
enum class ControlVersion : uint16_t { V20 = 0x0002, V21 = 0x0201 };
struct Invitation {
    ~Invitation();
    std::string host;
    uint16_t portStart = 10000, portEnd = 15000;
    Key serverKey{}, serverSecret{}, clientSecret{};
    Id clientId{};
    std::optional<ControlVersion> controlVersion;
};
constexpr uint16_t ChallengeCapability = 1;
constexpr size_t BootstrapHintSize = Key{}.size() + sizeof(uint64_t);
struct Message {
    Operation operation = Operation::Error;
    Id request{};
    Bytes body;
    ControlVersion version = ControlVersion::V20;
    Bytes extension{};
};
constexpr uint16_t Revision20 = 0x0200, Revision21 = 0x0201, Revision22 = 0x0202;
struct SessionKeys {
    ~SessionKeys();
    Key dataC2S{}, dataS2C{}, controlC2S{}, controlS2C{}, resume{};
    Key adminC2S{}, adminS2C{};
    Prefix prefixC2S{}, prefixS2C{};
};
struct Hello { Id client{}; uint64_t time = 0; Bytes noise; Key proof{}; };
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
bool Initialize();
void Random(uint8_t* output, size_t length);
std::string Base64(const uint8_t* data, size_t length);
bool Unbase64(const std::string& value, Bytes& result);
bool ParseInvitation(const std::string& text, Invitation& invitation);
std::string FormatInvitation(const Invitation& invitation);
Key Hmac(const Key& key, const uint8_t* data, size_t length);
Bytes HelloFingerprint(const Key& envelope, const Bytes& helloBody);
Bytes Hkdf(const Key& secret, const std::string& label, const Bytes& context, size_t length);
Key ScheduleKey(const Key& secret);
Key EnvelopeKey(const Key& secret);
uint16_t DailyPort(const Key& schedule, uint64_t day, uint16_t start, uint16_t end);
uint16_t DailyChallengePort(const Key& schedule, uint64_t day, uint16_t start, uint16_t end);
SessionKeys DeriveSession(const Key& secret, const Key& handshakeHash, const Id& client, const Id& session);
Bytes EncodeMessage(const Message& message);
bool DecodeMessage(const Bytes& bytes, Message& message);
Bytes EncodeProtocolOffer(const Message& reply, const Key& key, const std::vector<uint16_t>& revisions);
bool OffersProtocol(const Message& reply, const Key& key, uint16_t revision);
bool HasControlRequest(const Bytes& bytes, const Id& request);
Bytes PrivateLogin(const Key& server, const Message& request);
bool OpenPrivateLogin(const Key& server, const Key& secret, const Bytes& outer, Message& request);
Bytes Seal(const Key& key, const Bytes& plaintext, size_t minimum = 384, size_t maximum = 768);
bool Unseal(const Key& key, const uint8_t* data, size_t length, Bytes& plaintext);
Bytes EncodeHello(const Hello& hello);
bool DecodeHello(const Bytes& body, Hello& hello);
Key BootstrapProof(const Key& secret, Operation operation, const Key& serverKey, const Id& client, const Id& request, const Bytes& payload);
bool VerifyBootstrapProof(const Key& expected, const uint8_t* received);
Bytes EncodeBusy(const Busy& busy, const Key& clientSecret, const Key& serverKey, const Id& client, const Id& request, const Bytes& helloFingerprint);
bool DecodeBusy(const Bytes& body, Busy& busy);
bool VerifyBusy(const Busy& busy, const Key& clientSecret, const Key& serverKey, const Id& client, const Id& request, const Bytes& helloFingerprint);
const char* BusyReasonName(BusyReason reason);
Key HelloProof(const Key& secret, const Id& client, uint64_t time, const Id& request, const Key& serverKey, const Bytes& noise);
Bytes EncodeOpenReply(const OpenReply& reply);
bool DecodeOpenReply(const Bytes& body, OpenReply& reply);
Bytes SealControl(const Key& envelope, const Key& control, const Id& session, uint64_t counter, const Message& message);
bool UnsealControl(const Key& envelope, const Key& control, const uint8_t* data, size_t length, Id& session, uint64_t& counter, Message& message);
bool UnsealControl(const Key& control, const Bytes& outer, Id& session, uint64_t& counter, Message& message);
size_t EncryptDataInto(const Key& key, const Prefix& prefix, const uint8_t* packet, size_t length, uint8_t* output, size_t capacity, size_t maximumPayload = 65507);
bool EncryptData(const Key& key, const Prefix& prefix, const uint8_t* packet, size_t length, Bytes& output, size_t maximumPayload = 65507);
bool EncryptKeepalive(const Key& key, const Prefix& prefix, Bytes& output, size_t maximumPayload = 65507);
bool EncryptDataProbe(const Key& key, const Prefix& prefix, const Id& token, bool reply, Bytes& output);
bool ReadDataProbe(const Key& key, const Bytes& plaintext, bool reply, Id& token);
bool DecryptData(const Key& key, const Prefix& prefix, const uint8_t* packet, size_t length, Bytes& output);
enum class DataRecordKind { Unknown, IPv4, IPv6, Keepalive, ProbeRequest, ProbeReply, AdminRequest, AdminReply };
struct AdminRecord {
    Id operation{};
    Bytes payload;
    uint64_t sequence = 0;
    uint64_t requestSequence = 0;
    uint16_t replyBudget = MaxAdminDatagram;
};
bool EncryptAdminRecord(const SessionKeys& keys, bool reply, uint64_t generation, uint64_t sequence,
                        const AdminRecord& record, Bytes& output, size_t maximumPayload = MaxAdminDatagram);
bool ReadAdminRecord(const SessionKeys& keys, const Bytes& plaintext, bool reply, uint64_t generation,
                     ReplayWindow& replay, AdminRecord& record);
DataRecordKind ClassifyDataRecord(uint8_t firstByte);
bool ValidateInner(const uint8_t* packet, size_t available, size_t& length, bool& keepalive);
using Address6 = std::array<uint8_t, 16>;
Address6 Virtual6(uint32_t address);
bool ValidateIpv6(const uint8_t* packet, size_t available, size_t& length);
bool Translate6(uint8_t* packet, size_t length, const Address6& from, const Address6& to, bool source, bool legacyTag = true);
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
