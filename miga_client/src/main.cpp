#include <winsock2.h>
#include "MigaClient.h"
#include "ServiceManager.h"
#include "ProtocolProfiles.h"
#include "ProtocolV2Session.h"
#include "TunnelRouteCache.h"
#include "nlohmann/json.hpp"
#include <sodium.h>
#include <array>
#include <string_view>
#include <thread>

using namespace std;

CMigaClient* g_Client = nullptr;

void PrintHelp() {
    cout << "Miga Client - traffic redirector\n"
        << "Usage:\n"
        << "  miga_client.exe [options]\n\n"
        << "Options:\n"
        << "  --service           Run as Windows service\n"
        << "  --log               Enable logging\n"
        << "  --config <file>     Configuration file (default: config.json)\n"
        << "  --install           Install as Windows service\n"
        << "  --uninstall         Uninstall Windows service\n"
        << "  --help              Show this help\n";
}

int ReadQrCamera() noexcept;

namespace {
int RunProfileAdminSession(const char* profile, std::string_view fingerprintText, std::string_view clientText) {
    using namespace miga::v2;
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
        !ProtocolProfiles::Load(profile, invitation)) return 1;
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

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string_view(argv[1]) == "--qr-camera")
        return ReadQrCamera();

    if (argc == 5 && std::string_view(argv[1]) == "--profile-admin-session")
        return RunProfileAdminSession(argv[2], argv[3], argv[4]);

    if (argc == 3 && std::string_view(argv[1]) == "--export-profile") {
        miga::v2::Invitation invitation;
        if (!ProtocolProfiles::Load(argv[2], invitation)) return 1;
        auto text = miga::v2::FormatInvitation(invitation);
        std::cout << text << '\n';
        SecureZeroMemory(text.data(), text.size());
        return 0;
    }
    if (argc == 3 && std::string_view(argv[1]) == "--remove-unreferenced-profile")
        return ProtocolProfiles::RemoveUnreferenced(argv[2]) ? 0 : 1;

    if (argc == 2 && std::string_view(argv[1]) == "--import-profile") {
        char input[4098]{};
        if (!std::cin.getline(input, sizeof(input))) return 1;
        std::string invitation(input);
        miga::v2::Invitation requested;
        if (!miga::v2::ParseInvitation(invitation, requested)) return 1;

        char profile[34]{};
        std::string id;
        for (int count = 0; count < 1000 && std::cin.getline(profile, sizeof(profile)); ++count) {
            miga::v2::Invitation existing;
            if (id.empty() && ProtocolProfiles::Load(profile, existing) && existing.clientId == requested.clientId &&
                existing.serverKey == requested.serverKey) id = profile;
        }
        if (id.empty() && !ProtocolProfiles::Save(invitation, id)) return 1;
        std::cout << id << '\n';
        return 0;
    }


    bool serviceMode = false;
    string configPath = CONFIG_FILE_NAME;

    for (int i = 1; i < argc; i++) {
        string arg = argv[i];

        if (arg == "--service") {
            serviceMode = true;
        }
        else if (arg == "--config" && i + 1 < argc) {
            configPath = argv[++i];
        }
        else if (arg == "--install") {
            return ServiceManager::Install() ? 0 : 1;
        }
        else if (arg == "--uninstall") {
            return ServiceManager::Uninstall() ? 0 : 1;
        }
        else if (arg == "--help") {
            PrintHelp();
            return 0;
        }
        else {
            cerr << "cli_invalid_option option=" << LogValue(arg) << endl;
            PrintHelp();
            return 1;
        }
    }

    CMigaClient client;
    g_Client = &client;

    if (serviceMode) {
        client.GetLogger().log(LOGGER_LEVEL_INFO, "client_starting mode=service");
        return ServiceManager::Run() ? 0 : 1;
    }
    else {
        if (!client.Initialize(configPath, !serviceMode)) {
            cerr << "client_init_failed" << endl;
            return 1;
        }
        client.GetLogger().log(LOGGER_LEVEL_INFO, "client_starting mode=console");
        client.RunConsole();
    }

    return 0;
}
