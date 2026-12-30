#pragma once

#include <cstdint>
#include "PacketTypes.h"
#include <optional>
#include <string>
#include <vector>
#include "Logger.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <unordered_set>
#include <functional>
#include "ProtocolCatalog.h"

using json = nlohmann::json;

struct IPRange {
    uint32_t startIP;
    uint32_t endIP;

    bool operator==(const IPRange&) const = default;
    bool contains(uint32_t ip) const;
};

struct IPRule {
    std::vector<IPRange> ipRanges;
    std::vector<std::pair<Ip6, Ip6>> ranges6;
    bool matches6(const Ip6& ip) const;

    bool matches(uint32_t ip) const;

    void Normalize();

};

struct ServerConfig {
    std::string serverIP;
    std::string profileId;
    std::string credentialId;
    const miga::runtime::ProtocolProvider* provider = nullptr;
    std::optional<std::string> controlVersion;
    std::string transportMode = "auto";
    uint16_t portStart = 10000;
    uint16_t portEnd = 15000;


    std::vector<std::string> processRules;
    std::vector<std::string> childProcesses;
    IPRule staticIPRule;
    std::vector<std::string> domainRules;
    std::vector<std::string> wildcardDomainSuffixes;

    bool SameTransport(const ServerConfig& other, bool negotiatedVersionMatches = false) const;
};

class ConfigManager {
private:
    std::vector<ServerConfig> m_Servers;

    Logger* m_Logger;
    std::function<bool(const std::string&, miga::runtime::ProfileEndpoint&)> loadProfile_;
    int m_LogLevel;
    uint16_t m_TunnelMaxMss = 1400;
    std::string m_FullRoutingProfileId;
    bool m_KernelRules = true;
    bool m_DnsResolverEnabled = false;
    std::string m_ConfigPath;
    std::string m_Revision;

    bool ParseServer(const json& serverJson, ServerConfig& server);
    bool ParseProcessRules(const json& config, ServerConfig& server);
    bool ParseIPRules(const json& config, ServerConfig& server);
    bool ParseDomainRules(const json& config, ServerConfig& server);

public:
    ConfigManager(Logger* logger, std::function<bool(const std::string&, miga::runtime::ProfileEndpoint&)> loadProfile = {});

    bool Load(const std::string& configPath);

    const std::vector<ServerConfig>& GetServers() const;


    int GetLogLevel() const;
    uint16_t GetTunnelMaxMss() const;
    bool GetKernelRules() const { return m_KernelRules; }
    bool GetDnsResolverEnabled() const { return m_DnsResolverEnabled; }
    const std::string& GetRevision() const { return m_Revision; }
    const std::string& GetConfigPath() const { return m_ConfigPath; }
    const std::string& GetFullRoutingProfileId() const { return m_FullRoutingProfileId; }
};
