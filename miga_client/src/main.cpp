#include <winsock2.h>
#include "MigaClient.h"
#include "ClientInstance.h"
#include "ServiceManager.h"
#include "ProtocolProfiles.h"
#include "ProtocolCatalog.h"
#include <string_view>
#include <iostream>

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

    if (argc == 4 && std::string_view(argv[1]) == "--invitation-admin-session") {
        char input[4098]{};
        if (!std::cin.getline(input, sizeof(input))) return 1;
        miga::runtime::ProfileInfo info;
        const auto* provider = miga::runtime::protocols.Parse(input, info);
        return provider && provider->admin ? provider->admin(input, argv[2], argv[3]) : 1;
    }

    if (argc == 5 && std::string_view(argv[1]) == "--profile-admin-session") {
        miga::runtime::ProfileInfo info;
        const auto* provider = miga::runtime::LoadProfile(argv[2], info);
        return provider && provider->admin ? provider->admin(argv[2], argv[3], argv[4]) : 1;
    }

    if (argc == 3 && std::string_view(argv[1]) == "--export-profile") {
        miga::runtime::ProfileInfo invitation;
        std::string text;
        if (!miga::runtime::LoadProfile(argv[2], invitation, &text)) return 1;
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
        miga::runtime::ProfileInfo requested;
        const auto* provider = miga::runtime::protocols.Parse(invitation, requested);
        if (!provider) return 1;

        char profile[34]{};
        std::string id;
        for (int count = 0; count < 1000 && std::cin.getline(profile, sizeof(profile)); ++count) {
            miga::runtime::ProfileInfo existing;
            if (id.empty() && miga::runtime::LoadProfile(profile, existing) == provider &&
                existing.identity == requested.identity) id = profile;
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

    ClientInstance instance;
    if (instance.Error() == ERROR_ALREADY_EXISTS) {
        constexpr wchar_t message[] = L"\u041a\u043b\u0438\u0435\u043d\u0442 MIGA \u0443\u0436\u0435 \u0437\u0430\u043f\u0443\u0449\u0435\u043d\r\n";
        DWORD written = 0;
        if (!WriteConsoleW(GetStdHandle(STD_ERROR_HANDLE), message, _countof(message) - 1, &written, nullptr))
            cerr << reinterpret_cast<const char*>(u8"\u041a\u043b\u0438\u0435\u043d\u0442 MIGA \u0443\u0436\u0435 \u0437\u0430\u043f\u0443\u0449\u0435\u043d") << endl;
        return 1;
    }
    if (instance.Error() != ERROR_SUCCESS) {
        cerr << "client_instance_check_failed error=" << instance.Error() << endl;
        return 1;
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
