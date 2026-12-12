#pragma once
#include <atomic>
#include <fstream>
#include <string>
#include <nlohmann/json.hpp>

namespace miga::server {
struct ServerProtocol {
    int id;
    bool (*run)(const std::string&, const std::atomic<bool>&);
    int (*admin)(int, char**, const std::string&);
    int (*signPorts)(const std::string&, const std::string&);
};

template<class Server>
bool Run(const std::string& path, const std::atomic<bool>& running) {
    Server instance;
    if (!instance.Initialize(path)) return false;
    instance.Run(running);
    return true;
}

template<size_t N>
const ServerProtocol* SelectProtocol(const nlohmann::json& settings, const ServerProtocol (&providers)[N]) {
    const auto version = settings.find("protocol");
    if (version == settings.end() || !version->is_number_integer()) return nullptr;
    const ServerProtocol* selected = nullptr;
    for (const auto& provider : providers) {
        if (*version != provider.id) continue;
        if (selected) return nullptr;
        selected = &provider;
    }
    return selected;
}

const ServerProtocol* ConfiguredProtocol(const std::string& path);
}
