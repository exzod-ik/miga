#pragma once

#include "RuntimeTypes.h"
#include "../ConfigManager.h"
#include "../TunnelRouteCache.h"
#include "../ClientProtocol.h"
#include <cctype>

namespace miga::runtime {
struct Transport {
    size_t id = 0;
    uint32_t destination = 0;
    uint16_t localPort = 0;
    SOCKET reservation = INVALID_SOCKET;
    std::shared_ptr<ClientSession> session;
    bool ReadyForDns() const { return session && session->Status() == "ready"; }
    ~Transport();
};
struct Server {
    ServerConfig rules;
    std::shared_ptr<Transport> transport;
};
class ProcessHistory;
struct Configuration {
    uint64_t version = 0;
    uint16_t mss = 1400;
    int logLevel = LOGGER_LEVEL_WARNING;
    std::vector<Server> servers;
    std::unordered_map<std::string, size_t> processes;
    std::unordered_map<size_t, size_t> transports;
    std::unordered_map<uint16_t, size_t> inboundPorts;
    std::unordered_multimap<uint32_t, size_t> controlPeers;
    bool dnsResolverEnabled = false;
    bool dnsResolverReserveRange = false;
    uint32_t dnsResolverReservedThrough = 0xc613ffff;
    std::unordered_set<std::string> childProcesses;
    std::shared_ptr<ProcessHistory> history;
    bool hasDomainRules = false;
    size_t fullRoutingServerId = 0;
    bool kernelRules = true;
    void Index();
    static std::string Lower(std::string value);
    const Server* Process(const std::string& name) const;
    const Server* Domain(const std::string& name) const;
    const Server* ById(size_t id) const;
};
struct RoutingTransition {
    bool resetFlows;
    bool resetPending;
    bool invalidateUdp;
    static bool SamePolicy(const Server& a, const Server& b) {
        const auto& left = a.rules;
        const auto& right = b.rules;
        return a.transport == b.transport && left.profileId == right.profileId &&
            left.processRules == right.processRules && left.childProcesses == right.childProcesses &&
            left.staticIPRule.ipRanges == right.staticIPRule.ipRanges &&
            left.domainRules == right.domainRules && left.wildcardDomainSuffixes == right.wildcardDomainSuffixes;
    }
    static RoutingTransition Between(const Configuration& current, const Configuration& next) {
        const bool modeChanged = current.fullRoutingServerId != next.fullRoutingServerId;
        const bool dnsChanged = current.dnsResolverReserveRange != next.dnsResolverReserveRange ||
                                current.dnsResolverEnabled != next.dnsResolverEnabled;
        const bool invalidateUdp = modeChanged || dnsChanged || current.hasDomainRules != next.hasDomainRules ||
            current.dnsResolverReservedThrough != next.dnsResolverReservedThrough ||
            !std::equal(current.servers.begin(), current.servers.end(), next.servers.begin(), next.servers.end(), SamePolicy);
        return {modeChanged, modeChanged || dnsChanged, invalidateUdp};
    }
};
bool PrivateIpv4(uint32_t ip);
bool Local(uint32_t ip);
uint16_t Read16(const uint8_t* data);
uint32_t Read32(const uint8_t* data);
void Write16(uint8_t* data, uint16_t value);
void Write32(uint8_t* data, uint32_t value);
bool ClampMss(uint8_t* data, const PacketView& view, uint16_t maximum);
}
