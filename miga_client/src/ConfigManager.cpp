#include <ws2tcpip.h>
#include <iterator>
#include <filesystem>
#include <sodium/crypto_hash_sha256.h>
#include <sodium/utils.h>
#include "ConfigManager.h"
#include "ProtocolCatalog.h"

using namespace std;

namespace {
std::string ConfigRevision(const std::string& bytes) {
    unsigned char hash[crypto_hash_sha256_BYTES];
    char hex[sizeof(hash) * 2 + 1];
    crypto_hash_sha256(hash, reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
    sodium_bin2hex(hex, sizeof(hex), hash, sizeof(hash));
    return hex;
}
}

bool ServerConfig::IsDomainRedirect(std::string domain) const {
    transform(domain.begin(), domain.end(), domain.begin(), ::tolower);

    for (const auto& rule : domainRules) {
        if (rule == domain) {
            return true;
        }
    }

    for (const auto& suffix : wildcardDomainSuffixes) {
        if (domain.size() > suffix.size() &&
            domain[domain.size() - suffix.size() - 1] == '.' &&
            domain.compare(domain.size() - suffix.size(), suffix.size(), suffix) == 0) {
            return true;
        }
        if (domain == suffix) return true;
    }
    return false;
}

ConfigManager::ConfigManager(Logger* logger, std::function<bool(const std::string&, miga::runtime::ProfileEndpoint&)> loadProfile)
    : m_Logger(logger)
    , loadProfile_(std::move(loadProfile))
    , m_LogLevel(LOGGER_LEVEL_NONE) {
}

bool ConfigManager::ParseProcessRules(const json& config, ServerConfig& server) {
    if (config.contains("child_processes")) {
        if (!config["child_processes"].is_array()) return false;
        for (const auto& value : config["child_processes"]) {
            if (!value.is_string()) return false;
            server.childProcesses.push_back(value.get<string>());
        }
    }
    if (config.contains("redirect_processes") && config["redirect_processes"].is_array()) {
        for (const auto& procJson : config["redirect_processes"]) {
            string procName = procJson.get<string>();
            for (auto& character : procName)
                if (character >= 'A' && character <= 'Z') character += 'a' - 'A';
            server.processRules.push_back(procName);
            m_Logger->log(LOGGER_LEVEL_INFO, "process_rule_loaded process=" + LogValue(procName));
        }
    }
    return true;
}

bool ConfigManager::ParseIPRules(const json& config, ServerConfig& server) {
    if (config.contains("redirect_ips") && config["redirect_ips"].is_array()) {
        for (const auto& ipJson : config["redirect_ips"]) {
            string ipStr = ipJson.get<string>();
            size_t dashPos = ipStr.find('-');

            if (ipStr.find(':') != string::npos) {
                const auto slash = ipStr.find('/');
                const auto split = (std::min)(dashPos, slash);
                Ip6 first{}, last{};
                if (inet_pton(AF_INET6, ipStr.substr(0, split).c_str(), first.data()) != 1) return false;
                last = first;
                if (slash != string::npos) {
                    const auto prefix = ipStr.substr(slash + 1);
                    if (prefix.empty() || prefix.size() > 3 || prefix.find_first_not_of("0123456789") != string::npos) return false;
                    const int bits = std::stoi(prefix);
                    if (bits < 3 || bits > 128) return false;
                    for (int i = bits; i < 128; ++i) {
                        const auto mask = uint8_t(0x80 >> (i % 8));
                        first[i / 8] &= uint8_t(~mask);
                        last[i / 8] |= mask;
                    }
                } else if (dashPos != string::npos &&
                    inet_pton(AF_INET6, ipStr.substr(dashPos + 1).c_str(), last.data()) != 1) return false;
                if (first > last || (first[0] & 0xe0) != 0x20 || (last[0] & 0xe0) != 0x20) return false;
                server.staticIPRule.ranges6.emplace_back(first, last);
                continue;
            }
            IPRange range;
            if (dashPos != string::npos) {
                string startStr = ipStr.substr(0, dashPos);
                string endStr = ipStr.substr(dashPos + 1);
                struct in_addr addr;
                if (inet_pton(AF_INET, startStr.c_str(), &addr) == 1) {
                    range.startIP = ntohl(addr.s_addr);
                }
                else {
                    m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid field=redirect_ips reason=invalid_ipv4 value=" + LogValue(startStr));
                    return false;
                }
                if (inet_pton(AF_INET, endStr.c_str(), &addr) == 1) {
                    range.endIP = ntohl(addr.s_addr);
                }
                else {
                    m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid field=redirect_ips reason=invalid_ipv4 value=" + LogValue(endStr));
                    return false;
                }
                m_Logger->log(LOGGER_LEVEL_INFO, "ip_range_loaded start=" + LogValue(startStr) + " end=" + LogValue(endStr));
            }
            else {
                struct in_addr addr;
                if (inet_pton(AF_INET, ipStr.c_str(), &addr) == 1) {
                    range.startIP = ntohl(addr.s_addr);
                }
                else {
                    m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid field=redirect_ips reason=invalid_ipv4 value=" + LogValue(ipStr));
                    return false;
                }
                range.endIP = range.startIP;
                m_Logger->log(LOGGER_LEVEL_INFO, "ip_rule_loaded ip=" + LogValue(ipStr));
            }

            server.staticIPRule.ipRanges.push_back(range);
        }
    }
    server.staticIPRule.Normalize();
    return true;
}

bool ConfigManager::ParseDomainRules(const json& config, ServerConfig& server) {
    if (config.contains("redirect_domains") && config["redirect_domains"].is_array()) {
        for (const auto& domainJson : config["redirect_domains"]) {
            string domain = domainJson.get<std::string>();
            transform(domain.begin(), domain.end(), domain.begin(), ::tolower);

            if (domain.size() > 2 && domain[0] == '*' && domain[1] == '.') {
                string suffix = domain.substr(2); // remove "*."
                server.wildcardDomainSuffixes.push_back(suffix);
                m_Logger->log(LOGGER_LEVEL_INFO, "domain_rule_loaded kind=wildcard suffix=" + LogValue(suffix));
            }
            else {
                server.domainRules.push_back(domain);
                m_Logger->log(LOGGER_LEVEL_INFO, "domain_rule_loaded kind=exact domain=" + LogValue(domain));
            }
        }
    }
    return true;
}

bool ConfigManager::ParseServer(const json& serverJson, ServerConfig& server) {
    const auto protocol = serverJson.find("protocol");
    if (serverJson.contains("encryption") || serverJson.contains("server_ports") || protocol == serverJson.end())
        return false;
    if (const auto mode = serverJson.find("transport"); mode != serverJson.end()) {
        if (!mode->is_string() || (*mode != "auto" && *mode != "v2" && *mode != "3.0")) return false;
        server.transportMode = mode->get<std::string>();
    }
    server.provider = miga::runtime::protocols.Find(*protocol);
    if (!server.provider) {
        m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid reason=unsupported_protocol");
        return false;
    }
    if (protocol->is_string()) server.controlVersion = protocol->get<std::string>();
    if (serverJson.contains("requires_invitation") && !serverJson["requires_invitation"].is_boolean()) return false;
    if (serverJson.value("requires_invitation", false)) {
        if ((serverJson.contains("profile_id") && serverJson["profile_id"] != "") ||
            serverJson.contains("credential_id")) return false;
        return ParseProcessRules(serverJson, server) && ParseIPRules(serverJson, server) && ParseDomainRules(serverJson, server);
    }
    server.profileId = serverJson.value("profile_id", "");
    server.credentialId = serverJson.value("credential_id", server.profileId);
    if (serverJson.contains("credential_id") && (server.profileId.empty() || server.credentialId.size() != 32 ||
        server.credentialId.find_first_not_of("0123456789abcdef") != std::string::npos)) return false;
    miga::runtime::ProfileInfo invitation;
    if (loadProfile_) {
        if (!loadProfile_(server.credentialId, invitation)) return false;
    } else if (miga::runtime::LoadProfile(server.credentialId, invitation) != server.provider) return false;
    server.serverIP = invitation.host;
    server.portStart = invitation.portStart;
    server.portEnd = invitation.portEnd;
    return ParseProcessRules(serverJson, server) && ParseIPRules(serverJson, server) && ParseDomainRules(serverJson, server);
}

bool ConfigManager::Load(const string& configPath) {
    m_Logger->log(LOGGER_LEVEL_INFO, "config_loading path=" + LogValue(configPath));

    int logLevel = LOGGER_LEVEL_NONE;
    try {
        ifstream configFile(configPath, ios::binary);
        if (!configFile.is_open()) {
            m_Logger->log(LOGGER_LEVEL_ERROR, "config_open_failed");
            return false;
        }

        const string bytes{istreambuf_iterator<char>(configFile), istreambuf_iterator<char>()};
        auto config = json::parse(bytes);
        const auto version = config.find("config_version");
        const auto legacyVersion = config.find("protocol");
        if ((version == config.end() && legacyVersion == config.end()) ||
            (version != config.end() && (!version->is_number_integer() || *version != 2)) ||
            (legacyVersion != config.end() && (!legacyVersion->is_number_integer() || *legacyVersion != 2))) {
            m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid reason=unsupported_config_version expected=2");
            return false;
        }
        auto revision = ConfigRevision(bytes);

        const auto dnsResolver = config.find("dns_resolver_enabled");
        if (dnsResolver != config.end() && !dnsResolver->is_boolean()) {
            m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid field=dns_resolver_enabled expected=boolean");
            return false;
        }
        const bool dnsResolverEnabled = dnsResolver == config.end() || dnsResolver->get<bool>();
        auto loadedPath = configPath;

        uint16_t tunnelMaxMss = 1400;
        if (config.contains("tunnel_max_mss")) {
            const auto& value = config["tunnel_max_mss"];
            if (!value.is_number_integer() || value < 1 || value > 65535) {
                m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid field=tunnel_max_mss expected=integer min=1 max=65535");
                return false;
            }
            tunnelMaxMss = value.get<uint16_t>();
        }

        if (config.contains("log_level")) {
            string levelStr = config["log_level"];
            if (levelStr == "error") {
                logLevel = LOGGER_LEVEL_ERROR;
            }
            else if (levelStr == "warning") {
                logLevel = LOGGER_LEVEL_WARNING;
            }
            else if (levelStr == "info") {
                logLevel = LOGGER_LEVEL_INFO;
            }
            else if (levelStr == "debug") {
                logLevel = LOGGER_LEVEL_DEBUG;
            }
            else {
                logLevel = LOGGER_LEVEL_NONE;
            }
            m_Logger->log(LOGGER_LEVEL_INFO, "log_level_selected level=" + LogValue(levelStr));
        }
        else {
            logLevel = LOGGER_LEVEL_NONE;
        }

        if (!config.contains("servers") || !config["servers"].is_array()) {
            m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid reason=missing_array field=servers");
            return false;
        }

        const auto maximum = config.find("max_protocol_version");
        std::string transport;
        if (maximum != config.end()) {
            if (*maximum == "auto" || *maximum == "3.0") transport = "auto";
            else if (*maximum == "2.1") transport = "v2";
            else if (*maximum == "2.0") transport = "2.0";
            else {
                m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid field=max_protocol_version");
                return false;
            }
        }
        vector<ServerConfig> newServers;
        newServers.reserve(config["servers"].size());

        bool invitationsPending = false;
        for (const auto& serverJson : config["servers"]) {
            const auto enabled = serverJson.find("enabled");
            if (enabled != serverJson.end() && !enabled->is_boolean()) {
                m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid field=enabled expected=boolean");
                return false;
            }
            if (enabled != serverJson.end() && !enabled->get<bool>()) continue;
            ServerConfig server;
            if (!ParseServer(serverJson, server))
                return false;
            if (!transport.empty()) server.transportMode = transport;
            invitationsPending = invitationsPending || serverJson.value("requires_invitation", false);
            newServers.push_back(move(server));
        }

        const auto routingMode = config.value("routing_mode", std::string("split"));
        auto fullProfileId = config.value("full_routing_profile_id", std::string());
        if ((routingMode != "split" && routingMode != "full") ||
            (routingMode == "split" && !fullProfileId.empty()) ||
            (routingMode == "full" && (fullProfileId.empty() || invitationsPending ||
                std::count_if(newServers.begin(), newServers.end(), [&](const auto& server) {
                    return server.profileId == fullProfileId;
                }) != 1))) {
            m_Logger->log(LOGGER_LEVEL_ERROR, "config_invalid reason=invalid_routing_mode_or_profile");
            return false;
        }

        if (invitationsPending) {
            newServers.clear();
            m_Logger->log(LOGGER_LEVEL_WARNING, "config_pending_invitation forwarding=disabled");
        }
        m_LogLevel = logLevel;
        m_Servers = move(newServers);
        m_TunnelMaxMss = tunnelMaxMss;
        m_FullRoutingProfileId = std::move(fullProfileId);
        m_DnsResolverEnabled = dnsResolverEnabled && m_FullRoutingProfileId.empty() && !m_Servers.empty();
        m_ConfigPath = std::move(loadedPath);
        m_Revision = std::move(revision);

        m_Logger->log(LOGGER_LEVEL_INFO, "config_loaded server_count=" +
            to_string(m_Servers.size()));

        return true;

    }
    catch (const exception& e) {
        m_Logger->log(LOGGER_LEVEL_ERROR, "config_parse_failed error=" + LogValue(e.what()));
        return false;
    }
}

bool IPRange::contains(uint32_t ip) const {
    return (ip >= startIP && ip <= endIP);
}

bool IPRule::matches(uint32_t ip) const {
    auto it = std::upper_bound(ipRanges.begin(), ipRanges.end(), ip,
        [](uint32_t value, const IPRange& range) { return value < range.startIP; });
    return it != ipRanges.begin() && std::prev(it)->contains(ip);
}

bool IPRule::matches6(const Ip6& ip) const {
    const auto it = std::upper_bound(ranges6.begin(), ranges6.end(), ip,
        [](const Ip6& value, const auto& range) { return value < range.first; });
    return it != ranges6.begin() && ip <= std::prev(it)->second;
}

void IPRule::Normalize() {
    std::sort(ranges6.begin(), ranges6.end());
    size_t merged = 0;
    for (const auto& range : ranges6) {
        if (merged && range.first <= ranges6[merged - 1].second)
            ranges6[merged - 1].second = (std::max)(ranges6[merged - 1].second, range.second);
        else ranges6[merged++] = range;
    }
    ranges6.resize(merged);
    std::sort(ipRanges.begin(), ipRanges.end(), [](const IPRange& a, const IPRange& b) {
        return a.startIP < b.startIP;
    });
    size_t count = 0;
    for (const auto range : ipRanges) {
        if (range.startIP > range.endIP) continue;
        if (count && uint64_t(range.startIP) <= uint64_t(ipRanges[count - 1].endIP) + 1) {
            ipRanges[count - 1].endIP = (std::max)(ipRanges[count - 1].endIP, range.endIP);
        }
        else {
            ipRanges[count++] = range;
        }
    }
    ipRanges.resize(count);
}

bool ServerConfig::SameTransport(const ServerConfig& other, bool negotiatedVersionMatches) const {
    return provider == other.provider && transportMode == other.transportMode &&
        profileId == other.profileId && credentialId == other.credentialId &&
        serverIP == other.serverIP && portStart == other.portStart &&
        portEnd == other.portEnd && (negotiatedVersionMatches || controlVersion == other.controlVersion);
}

const std::vector<ServerConfig>& ConfigManager::GetServers() const { return m_Servers; }

int ConfigManager::GetLogLevel() const { return m_LogLevel; }

uint16_t ConfigManager::GetTunnelMaxMss() const { return m_TunnelMaxMss; }
