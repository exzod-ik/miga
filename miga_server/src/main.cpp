#include "ServerProtocol.h"
#include <iostream>
#include <csignal>
#include <atomic>
#include <string>

constexpr auto ServerVersion =
#include "../ServerVersion.inc"
    ;

std::atomic<bool> g_running(true);

void signalHandler(int) {
    g_running = false;
}

int main(int argc, char* argv[]) {
    std::signal(SIGINT, signalHandler);
    std::signal(SIGTERM, signalHandler);
    std::string configPath = "/etc/miga/config.json";
    for (int i = 1; i + 1 < argc; ++i)
        if (std::string(argv[i]) == "--config") configPath = argv[i + 1];
    if (argc > 1) {
        const std::string scope = argv[1];
        if (scope == "client" || scope == "settings" || scope == "server" || scope == "session" ||
            scope == "udp_probe" || scope == "control_ports")
        {
            const auto* provider = miga::server::ConfiguredProtocol(configPath);
            return provider && provider->admin ? provider->admin(argc, argv, configPath) : 1;
        }
    }
    if (argc == 2 && std::string(argv[1]) == "--admin-capabilities") {
        std::cout << "control-ports-v2-lock" << std::endl;
        return 0;
    }
    if (argc == 5 && std::string(argv[1]) == "--sign-control-ports" && std::string(argv[2]) == "--config")
    {
        const auto* provider = miga::server::ConfiguredProtocol(argv[3]);
        return provider && provider->signPorts ? provider->signPorts(argv[3], argv[4]) : 1;
    }
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--config" && i + 1 < argc) { ++i; continue; }
        if (arg == "--version") { std::cout << ServerVersion << std::endl; return 0; }
        if (arg == "--help") {
            std::cout << "M.I.G.A. Server\n"
                "Usage: miga_server [--config PATH] [--version|--help]\n"
                "Administration: miga_server client ... | settings ... | server ... | session ... | udp_probe ...\n"
                "Client list: miga_server client list [--page [--after ID]] [--json]\n"
                "Client add: miga_server client add --name NAME --limit N [--role user|admin] [--request-id ID]\n"
                "Client update: miga_server client update --id ID [--name NAME] [--limit N] [--role user|admin]\n"
                "Runtime settings: miga_server settings get | settings set --revision N [--dns-server IP] [--log-level LEVEL] [--max-sessions N]\n"
                "Server checks: miga_server server status|version|network|time|sync_time\n"
                "Sessions: miga_server session list [--after ID] | session disconnect --id ID\n"
                "UDP ticket: miga_server udp_probe prepare\n"
                "Control ports: miga_server control_ports get|check|begin|status|package\n"
                "Check and begin accept --first-port N --last-port N. Begin requires --revision N and --request-id ID.\n"
                "Status and package accept --id ID.\n"
                "Mutations accept --request-id ID (32 lowercase hex digits). Client edits also accept --revision N.\n"
                "The --role option requires a running server that supports invitation roles.\n";
            return 0;
        }
        std::cerr << "argument_invalid" << std::endl;
        return 1;
    }
    const auto* provider = miga::server::ConfiguredProtocol(configPath);
    if (!provider || !provider->run(configPath, g_running)) {
        std::cerr << "server_init_failed" << std::endl;
        return 1;
    }
    return 0;
}
