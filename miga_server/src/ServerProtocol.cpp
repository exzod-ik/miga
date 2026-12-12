#include "ServerProtocol.h"
#include "V2Server.h"

namespace miga::server {
const ServerProtocol* ConfiguredProtocol(const std::string& path) {
    static constexpr ServerProtocol providers[] = {
        {2, Run<v2::V2Server>, v2::V2Server::Admin, v2::V2Server::SignControlPortUpdate}
    };
    std::ifstream input(path);
    if (!input) return nullptr;
    const auto settings = nlohmann::json::parse(input, nullptr, false);
    return SelectProtocol(settings, providers);
}
}
