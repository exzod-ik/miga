#include "V2Transport.h"
#include "ProtocolProfiles.h"
#include "TunnelRouteCache.h"
#include <sodium.h>
#include <iostream>

namespace miga::v2 {
int RunProfileAdminSession(const char* profile, std::string_view fingerprintText, std::string_view clientText) {
    using Json = nlohmann::json;
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return 1;
    struct WinsockCleanup { ~WinsockCleanup() { WSACleanup(); } } cleanup;
    Invitation invitation;
    Key fingerprint{};
    Id initiator{};
    const auto readHex = [](std::string_view text, auto& output) {
        return text.size() == output.size() * 2 && sodium_hex2bin(output.data(), output.size(),
            text.data(), text.size(), nullptr, nullptr, nullptr) == 0;
    };
    if (!Initialize() || !readHex(fingerprintText, fingerprint) || !readHex(clientText, initiator) ||
        !(std::string_view(profile).starts_with("miga2:") ? ParseInvitation(profile, invitation) :
          ProtocolProfiles::Load(profile, invitation))) return 1;
    IN_ADDR ip{};
    if (InetPtonA(AF_INET, invitation.host.c_str(), &ip) != 1) {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo* addresses = nullptr;
        if (getaddrinfo(invitation.host.c_str(), nullptr, &hints, &addresses) != 0 || !addresses) return 1;
        ip = reinterpret_cast<const sockaddr_in*>(addresses->ai_addr)->sin_addr;
        freeaddrinfo(addresses);
    }
    TunnelRouteCache routing;
    TunnelRouteCache::Route path;
    if (routing.Resolve(ip.S_un.S_addr, path) != NO_ERROR) return 1;
    struct DataSocket {
        SOCKET value = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ~DataSocket() { if (value != INVALID_SOCKET) closesocket(value); }
    } data;
    if (data.value == INVALID_SOCKET) return 1;
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = path.path.source;
    const DWORD timeout = 150;
    if (::bind(data.value, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0 ||
        setsockopt(data.value, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) != 0) return 1;
    ProtocolV2Session session(std::move(invitation), ip.S_un.S_addr, data.value);
    if (!session.MatchesAdminIdentity(fingerprint, initiator) || !session.Start(ntohl(path.path.source))) return 1;
    std::jthread receiver([&](std::stop_token stop) {
        std::array<uint8_t, MaxAdminDatagram> buffer{};
        Bytes plaintext;
        while (!stop.stop_requested()) {
            sockaddr_in peer{};
            int peerSize = sizeof(peer);
            const int size = recvfrom(data.value, reinterpret_cast<char*>(buffer.data()),
                static_cast<int>(buffer.size()), 0, reinterpret_cast<sockaddr*>(&peer), &peerSize);
            if (size == SOCKET_ERROR) {
                if (WSAGetLastError() != WSAETIMEDOUT) std::this_thread::sleep_for(std::chrono::milliseconds(25));
                continue;
            }
            if (size == 0 || peer.sin_addr.s_addr != ip.S_un.S_addr) continue;
            const auto state = session.Snapshot();
            if (state && ntohs(peer.sin_port) == state->port &&
                DecryptData(state->keys.dataS2C, state->keys.prefixS2C, buffer.data(), size, plaintext))
                session.ReceiveSessionAdmin(*state, plaintext);
        }
    });
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(12);
    for (;;) {
        const auto state = session.Snapshot();
        if (state && session.HasReadySessionAdmin(*state)) break;
        if (std::chrono::steady_clock::now() >= until) return 1;
        std::this_thread::sleep_for(std::chrono::milliseconds(75));
    }
    std::cout << "ready" << std::endl;
    char input[32 + 1 + MaxAdminPayload + 1]{};
    while (std::cin.getline(input, sizeof(input))) {
        const std::string_view line(input);
        Id operation{};
        if (line.size() <= 33 || line[32] != ' ' || !readHex(line.substr(0, 32), operation)) return 1;
        const auto command = line.substr(33);
        const size_t limit = path.mtu > 28 ? path.mtu - 28 : 0;
        SessionAdminDelivery delivery{};
        auto reply = Json::parse(session.RequestSessionAdmin(operation, Bytes(command.begin(), command.end()),
            limit, {}, &delivery), nullptr, false);
        if (!reply.is_object()) reply = Json{{"error", delivery == SessionAdminDelivery::NotSent ?
            "session_not_ready" : "operation_outcome_unknown"}};
        std::cout << reply.dump() << std::endl;
    }
    return 0;
}
}
