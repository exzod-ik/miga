#pragma once
#include <winsock2.h>
#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <vector>
#include "TunnelDatagram.h"

struct ServerConfig;

namespace miga::runtime {
using OperationId = std::array<uint8_t, 16>;
using Fingerprint = std::array<uint8_t, 32>;
using Buffer = std::vector<uint8_t>;

struct SessionStatus {
    std::string state;
    std::string reason;
    uint32_t retryAfterMs = 0;
    std::string protocol;
    bool adminReady = false;
    uint64_t generation = 0;
    bool ipv6 = false;
    std::string stage{};
};

struct DiagnosticAccess {
    uint16_t port = 0;
    std::string fingerprint, ticket;
};

struct DatagramOutput {
    TunnelDatagram& builder;
    uint32_t source, destination;
    uint16_t localPort;
    uint16_t& packetId;
    uint32_t mtu;
    bool dontFragment;
    void* context;
    void (*prepare)(void*);
    bool (*submit)(void*, const uint8_t*, size_t, size_t, bool);
};

struct DecodedPacket {
    uint8_t* bytes = nullptr;
    size_t length = 0;
    const char* error = nullptr;
};

class ClientSession {
public:
    virtual ~ClientSession() = default;
    virtual bool Start(uint32_t localAddress) = 0;
    virtual void Stop() = 0;
    virtual void RequestResume() = 0;
    virtual void ResumeOnNetwork(uint32_t, bool) { RequestResume(); }
    virtual void SetMaximumPayload(size_t payload) = 0;
    virtual uint32_t Overhead() const = 0;
    virtual bool HasAddress(uint32_t local) const = 0;
    virtual bool HasAddress6(const std::array<uint8_t, 16>&) const { return false; }
    virtual bool AcceptsPort(uint16_t port) const = 0;
    virtual bool IsControlTuple(uint32_t, uint16_t, uint16_t, bool) const { return false; }
    virtual const char* Send(uint8_t* packet, size_t size, uint32_t local, DatagramOutput& output,
                             Buffer& icmp, bool& pending) = 0;
    virtual DecodedPacket Decode(const uint8_t* packet, size_t size, uint16_t port, bool adminOnly,
                                 Buffer& decoded, std::string& fragmentContext) = 0;
    virtual std::string Status() const = 0;
    virtual SessionStatus Details() const = 0;
    virtual bool HasNegotiatedUpgrade() const { return false; }
    virtual bool MatchesUpgrade(const ServerConfig&) const { return false; }
    virtual bool RememberUpgrade(const std::string&) const { return false; }
    virtual DiagnosticAccess OpenDiagnostics() { return {}; }
    virtual std::string CompatibilityAction() const { return {}; }
    virtual bool RequestCompatibility() { return false; }
    virtual void SetControlPortRange(uint16_t, uint16_t) {}
    virtual void DisableSessionAdmin() {}
    virtual bool MatchesAdminIdentity(const Fingerprint&, const OperationId&) const { return false; }
    virtual std::string RequestSessionAdmin(const OperationId&, const Buffer&) {
        return R"({"error":"session_admin_unsupported"})";
    }
};
}
