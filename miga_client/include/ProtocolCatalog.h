#pragma once
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <cstdint>
#include <nlohmann/json.hpp>

struct ServerConfig;
namespace miga::runtime {
class ClientSession;
struct ProfileEndpoint {
    std::string host;
    uint16_t portStart = 0, portEnd = 0;
};
struct ProfileInfo : ProfileEndpoint {
    std::string identity;
};
struct ProtocolProvider {
    std::string_view prefix;
    bool (*accepts)(const nlohmann::json&);
    bool (*parse)(const std::string&, ProfileInfo&, std::string*);
    std::shared_ptr<ClientSession> (*create)(const ServerConfig&, uint32_t, uintptr_t);
    int (*admin)(const char*, std::string_view, std::string_view) = nullptr;
    bool (*updatePorts)(const std::string&, const nlohmann::json&, bool, ProfileEndpoint&, std::string&) = nullptr;
};

class ProtocolRegistry {
public:
    explicit constexpr ProtocolRegistry(std::span<const ProtocolProvider* const> providers) : providers_(providers) {}
    const ProtocolProvider* Find(const nlohmann::json& protocol) const;
    const ProtocolProvider* Parse(const std::string& text, ProfileInfo& result, std::string* canonical = nullptr) const;
private:
    std::span<const ProtocolProvider* const> providers_;
};

extern const ProtocolRegistry protocols;
const ProtocolProvider* LoadProfile(const std::string& id, ProfileInfo& result, std::string* canonical = nullptr);
}
