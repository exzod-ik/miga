#include "MigaClient.h"
#include "ServiceManager.h"
#include "ProtocolProfiles.h"
#include <string_view>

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

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string_view(argv[1]) == "--qr-camera")
        return ReadQrCamera();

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