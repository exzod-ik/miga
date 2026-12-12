#include "V2Transport.h"

namespace miga::runtime {
namespace {
constexpr const ProtocolProvider* providers[] = {&v2::provider};
}

constinit const ProtocolRegistry protocols(providers);

const ProtocolProvider* ProtocolRegistry::Find(const nlohmann::json& protocol) const {
    const ProtocolProvider* selected = nullptr;
    for (const auto* provider : providers_) {
        if (!provider->accepts(protocol)) continue;
        if (selected) return nullptr;
        selected = provider;
    }
    return selected;
}

const ProtocolProvider* ProtocolRegistry::Parse(const std::string& text, ProfileInfo& result, std::string* canonical) const {
    const ProtocolProvider* selected = nullptr;
    for (const auto* provider : providers_) {
        if (!text.starts_with(provider->prefix)) continue;
        if (selected) return nullptr;
        selected = provider;
    }
    if (!selected || !selected->parse(text, result, canonical) || result.identity.empty()) return nullptr;
    return selected;
}
}
