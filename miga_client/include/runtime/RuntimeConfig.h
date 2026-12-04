#pragma once

#include "RuntimeTypes.h"
#include "../ConfigManager.h"
#include "../TunnelRouteCache.h"
#include "../ProtocolV2Session.h"
#include <cctype>

namespace miga::runtime {
struct Transport {
    size_t id = 0;
    uint32_t destination = 0;
    uint16_t localPort = 0;
    SOCKET reservation = INVALID_SOCKET;
    std::shared_ptr<miga::v2::ProtocolV2Session> session;
    // Generation in which the server first proved that it tags its S2C datagrams. From then on an
    // untagged reply in the same generation is treated as an attempt to strip the authentication.
    std::atomic<uint64_t> taggedGeneration{0};
    // Replay window over the numbered authenticated S2C datagrams. It is bound to the session
    // snapshot that decrypted the datagram, so a new work port, key or session starts fresh.
    miga::v2::ReceiveReplayWindow receiveWindow;
    ~Transport();
};
struct Server {
    ServerConfig rules;
    std::shared_ptr<Transport> transport;
};
struct Configuration {
    uint64_t version = 0;
    uint16_t mss = 1400;
    int logLevel = LOGGER_LEVEL_WARNING;
    std::vector<Server> servers;
    std::unordered_map<std::string, size_t> processes;
    std::unordered_map<size_t, size_t> transports;
    std::unordered_map<uint16_t, size_t> inboundPorts;
    bool dnsResolverEnabled = false;
    bool dnsResolverReserveRange = false;
    uint32_t dnsResolverReservedThrough = 0xc613ffff;
    bool hasDomainRules = false;
    size_t fullRoutingServerId = 0;
    void Index();
    static std::string Lower(std::string value);
    const Server* Process(const std::string& name) const;
    const Server* Domain(const std::string& name) const;
    const Server* ById(size_t id) const;
};
bool PrivateIpv4(uint32_t ip);
bool Local(uint32_t ip);
uint16_t Read16(const uint8_t* data);
uint32_t Read32(const uint8_t* data);
void Write16(uint8_t* data, uint16_t value);
void Write32(uint8_t* data, uint32_t value);
bool ClampMss(uint8_t* data, const PacketView& view, uint16_t maximum);
}
