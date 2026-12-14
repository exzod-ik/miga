#pragma once
#include "ProtocolV2.h"
#include <bitset>
#include <string_view>

namespace miga::v3 {
using v2::Bytes;
using v2::Id;
using v2::Key;
using v2::NoiseHandshake;
using Transaction = std::array<uint8_t, 12>;
constexpr uint16_t Revision = 0x0300;
constexpr size_t MaxControl = 1200, MaxDatagram = 65507, RecordOverhead = 24, PathOverhead = 52;
constexpr size_t MaxInner = MaxDatagram - RecordOverhead;
constexpr uint32_t RotateAt = 0xf0000000u;
constexpr uint16_t Ipv6 = 1, Administration = 2, Diagnostics = 4;

enum class Method : uint16_t { Allocate = 3, Refresh = 4, ChannelBind = 9 };
enum class Result : uint16_t { Request = 0, Success = 0x100, Error = 0x110 };
enum class Direction { ToServer, ToClient };
enum class Stage : uint8_t { Hello = 1, HelloReply, Resume, OpenReply };
enum class Type : uint8_t {
    Bind = 0x10, Prepared, Probe, ProbeReply, Commit, Committed, Status, StatusReply,
    AddAddress, AddressReply, Close, Closed, DiagnosticOpen, DiagnosticReply, AdminRequest, AdminReply,
    Keepalive, Error
};

struct Address { uint32_t ip = 0; uint16_t port = 0; };
struct Stun {
    Method method = Method::Allocate;
    Result result = Result::Request;
    Transaction transaction{};
    std::string username, realm, nonce;
    Address relayed, mapped, peer;
    uint32_t lifetime = 600;
    uint16_t channel = 0, error = 0;
    Key integrity{};
};

struct Identity {
    Id client{}, session{}, attempt{};
    uint64_t generation = 0;
    Key proof{};
};

struct Path {
    Key allocation{};
    Id session{}, attempt{};
    uint64_t generation = 0;
    uint16_t channel = 0;
};

struct TrafficKeys {
    Key packet{}, hp{};
    ~TrafficKeys();
};

struct Keys {
    TrafficKeys toServer, toClient;
    Key resume{};
    ~Keys();
};

struct ReplayWindow {
    uint32_t highest = 0;
    std::bitset<1024> seen;
    bool Accept(uint32_t number);
};

struct Greeting {
    Stage stage = Stage::Hello;
    Id attempt{};
    Bytes noise;
    Key proof{};
};

struct NoisePayload {
    Id client{}, session{}, attempt{};
    Key context{}, secret{}, challenge{};
    uint64_t generation = 0;
    uint16_t capabilities = 0;
    std::vector<std::pair<uint32_t,uint32_t>> addresses;
    ~NoisePayload();
};

size_t InnerLimit(size_t mtu);
bool ValidRealm(const std::string& realm);
std::string Nonce(const Key& boot, const Transaction& iv, uint64_t issued, Address source, uint16_t listener);
bool CheckNonce(const Key& boot, const std::string& nonce, uint64_t now, Address source, uint16_t listener, bool allocation = true);
std::string Username(const v2::Invitation& invitation, const Stun& request, const Identity& identity, const Key* resume);
bool ReadIdentity(const Key& privateKey, const Key& server, const Stun& request, Identity& identity);
bool VerifyRecovery(const Key& resume, const Key& server, const Identity& identity, const Stun& request);
Key IntegrityKey(const Key& personal, const Key& server, const std::string& username, const std::string& realm);
Bytes EncodeStun(const Stun& message, const Key* key);
bool ParseStun(const Bytes& wire, Stun& message);
bool Authenticate(const Bytes& wire, const Key& key, Stun& message);
bool ReadResponse(const Bytes& wire, const Stun& request, const Key* key, Stun& response);
bool AllocationContext(const Bytes& wire, const Stun& request, const Key& key,
                       const Key& server, const Id& client, Key& context);

Bytes EncodeNoisePayload(Stage stage, const NoisePayload& data);
bool ReadNoisePayload(Stage stage, const Bytes& encoded, NoisePayload& data);
Bytes SealGreeting(const v2::Invitation& invitation, const Path& path, const Greeting& message,
                   const Id& salt, const Key* oldResume);
bool ReadGreeting(const v2::Invitation& invitation, const Path& path, Direction direction,
                  const Bytes& wire, const Key* oldResume, Greeting& result);
Keys DeriveKeys(const Key& secret, const Key& transcript, const Id& client, const Path& path);
bool ValidPlaintext(const uint8_t* data, size_t size, Direction direction, const Path& path);
bool SealPacket(const TrafficKeys& keys, const Path& path, Direction direction, uint32_t number,
                const uint8_t* data, size_t size, Bytes& wire);
bool OpenPacket(const TrafficKeys& keys, const Path& path, Direction direction, const uint8_t* wire,
                size_t size, ReplayWindow& replay, Bytes& plaintext);
}
