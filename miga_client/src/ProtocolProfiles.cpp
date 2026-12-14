#include "ProtocolV2Session.h"
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <wincrypt.h>
#include <shlobj.h>
#include <array>
#include "ProtocolProfiles.h"
#include "TunnelControl.h"
#include "ProtocolCatalog.h"
#include "nlohmann/json.hpp"
#include <filesystem>
#include <fstream>
#include <sodium.h>

namespace {
std::filesystem::path Root() {
    wchar_t value[MAX_PATH]{};
    if (SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, SHGFP_TYPE_CURRENT, value) != S_OK)
        return {};
    return std::filesystem::path(value) / L"MIGA" / L"profiles";
}
bool RegularPath(const std::filesystem::path &path) {
    const auto attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
}
bool TrustedOwnerSid(PSID owner) {
    return owner && (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
}
bool TrustedOwner(const std::filesystem::path &path) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr,
                              &descriptor) != ERROR_SUCCESS)
        return false;
    const bool trusted = TrustedOwnerSid(owner);
    LocalFree(descriptor);
    return trusted;
}
bool TrustNewProfilePath(const std::filesystem::path& path) {
    if (TrustedOwner(path)) return true;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BA", SDDL_REVISION_1, &descriptor, nullptr))
        return false;
    const bool assigned = SetFileSecurityW(path.c_str(), OWNER_SECURITY_INFORMATION, descriptor) != FALSE;
    LocalFree(descriptor);
    return assigned && TrustedOwner(path);
}

bool ValidId(const std::string &id) {
    return id.size() == 32 && id.find_first_not_of("0123456789abcdef") == std::string::npos;
}
bool Secure(const std::filesystem::path &path, bool directory) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const auto *sddl = directory ? L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)" : L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr))
        return false;
    const bool result =
        SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, descriptor) != FALSE;
    LocalFree(descriptor);
    return result;
}

bool WriteProfile(const std::filesystem::path& root, const std::string& text, const std::string& id, bool replace,
                  const char* suffix = ".dpapi")
{
    DATA_BLOB input{static_cast<DWORD>(text.size()), reinterpret_cast<BYTE *>(const_cast<char *>(text.data()))}, output{};
    if (!CryptProtectData(&input, L"MIGA protocol profile v2", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &output))
        return false;
    miga::runtime::OperationId random{};
    miga::v2::Random(random.data(), random.size());
    const auto temporary = root / (miga::v2::Base64(random.data(), random.size()) + ".tmp");
    const auto path = root / (id + suffix);
    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool success = false;
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        success = WriteFile(file, output.pbData, output.cbData, &written, nullptr) && written == output.cbData && FlushFileBuffers(file);
        if (!CloseHandle(file)) success = false;
    }
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    if (success)
        success = TrustNewProfilePath(temporary) && Secure(temporary, false) &&
            MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0));
    if (!success && file != INVALID_HANDLE_VALUE) {
        std::error_code error;
        std::filesystem::remove(temporary, error);
    }
    return success;
}
}
ProtocolProfiles::~ProtocolProfiles() {
    Stop();
}
void ProtocolProfiles::Start(Status status, Diagnostic diagnostic, Compatibility compatibility, Admin admin,
                             PortsUpdated portsUpdated, ControlEntryTarget controlEntryTarget, OnlinePortsTarget onlinePortsTarget,
                             BoundAdmin boundAdmin) {
    Stop();
    status_ = std::move(status);
    diagnostic_ = std::move(diagnostic);
    compatibility_ = std::move(compatibility);
    admin_ = std::move(admin);
    boundAdmin_ = std::move(boundAdmin);
    portsUpdated_ = std::move(portsUpdated);
    controlEntryTarget_ = std::move(controlEntryTarget);
    onlinePortsTarget_ = std::move(onlinePortsTarget);
    stopping_.store(false);
    thread_ = std::thread([this] { Serve(); });
}
void ProtocolProfiles::StartStorage() {
    Stop();
    stopping_.store(false);
    thread_ = std::thread([this] { Serve(true); });
}
void ProtocolProfiles::Stop() {
    stopping_.store(true);
    if (thread_.joinable()) {
        while (WaitForSingleObject(thread_.native_handle(), 10) == WAIT_TIMEOUT)
            CancelSynchronousIo(thread_.native_handle());
        thread_.join();
    }
}
bool ProtocolProfiles::Save(const std::string &text, std::string &id) {
    miga::runtime::ProfileInfo invitation;
    if (!miga::runtime::protocols.Parse(text, invitation))
        return false;
    auto root = Root();
    if (root.empty())
        return false;
    const auto parent = root.parent_path();
    const auto create = [](const std::filesystem::path &path) {
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes != INVALID_FILE_ATTRIBUTES)
            return (attributes & FILE_ATTRIBUTE_DIRECTORY) && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT) && TrustedOwner(path) && Secure(path, true);
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)", SDDL_REVISION_1, &descriptor,
                                                                  nullptr))
            return false;
        SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
        const bool created = CreateDirectoryW(path.c_str(), &security) != FALSE;
        LocalFree(descriptor);
        return created && RegularPath(path) && TrustNewProfilePath(path);
    };
    if (!RegularPath(parent.parent_path()) || !create(parent) || !create(root))
        return false;
    miga::runtime::OperationId random;
    miga::v2::Random(random.data(), random.size());
    const char *hex = "0123456789abcdef";
    for (auto byte : random) {
        id += hex[byte >> 4];
        id += hex[byte & 15];
    }
    return WriteProfile(root, text, id, false);
}
bool ProtocolProfiles::RemoveUnreferenced(const std::string& id) {
    if (!ValidId(id)) return false;
    std::filesystem::path config = "config.json";
    std::error_code error;
    const bool configExists = std::filesystem::exists(config, error);
    if (error) return false;
    if (configExists) {
        std::ifstream input(config, std::ios::binary);
        auto document = nlohmann::json::parse(input, nullptr, false);
        if (!document.is_object() || !document.contains("servers") || !document["servers"].is_array()) return false;
        for (const auto& row : document["servers"]) {
            if (!row.is_object()) return false;
            auto ref = row.find("credential_id");
            if (ref == row.end()) ref = row.find("profile_id");
            if (ref != row.end() && (!ref->is_string() || *ref == id)) return false;
        }
    }

    const auto root = Root();
    if (root.empty() || !RegularPath(root.parent_path()) || !TrustedOwner(root.parent_path()) ||
        !RegularPath(root) || !TrustedOwner(root)) return false;
    const auto path = root / (id + ".dpapi");
    if (!RegularPath(path) || !TrustedOwner(path)) return false;
    if (!DeleteFileW(path.c_str())) return false;
    const auto policy = root / (id + ".login");
    if (RegularPath(policy) && TrustedOwner(policy)) DeleteFileW(policy.c_str());
    const auto version = root / (id + ".version");
    if (RegularPath(version) && TrustedOwner(version)) DeleteFileW(version.c_str());
    return true;
}


namespace {
bool ReadProfile(const std::string& id, const char* suffix, std::string& plaintext) {
    if (!ValidId(id))
        return false;
    const auto root = Root();
    if (root.empty())
        return false;
    const auto path = root / (id + suffix);
    if (!RegularPath(root.parent_path()) || !TrustedOwner(root.parent_path()) || !RegularPath(root) || !TrustedOwner(root) ||
        !RegularPath(path) || !TrustedOwner(path))
        return false;
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return false;
    std::array<char, 16385> buffer{};
    file.read(buffer.data(), buffer.size());
    const auto size = file.gcount();
    if (size <= 0 || size > 16384)
        return false;
    std::string encrypted(buffer.data(), static_cast<size_t>(size));
    DATA_BLOB input{static_cast<DWORD>(encrypted.size()), reinterpret_cast<BYTE *>(encrypted.data())}, output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output))
        return false;
    plaintext.assign(reinterpret_cast<char *>(output.pbData), output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return true;
}
using Confirmation = ProtocolProfiles::LoginConfirmation;
std::mutex loginStorageMutex;

std::string LoginIdentity(const miga::v2::Invitation& invitation) {
    return miga::v2::Base64(invitation.serverKey.data(), invitation.serverKey.size()) + ":" +
        miga::v2::Base64(invitation.clientId.data(), invitation.clientId.size()) + ":";
}
Confirmation ReadConfirmation(const std::string& id, const miga::v2::Invitation& invitation) {
    const auto root = Root();
    if (!ValidId(id) || root.empty() || !RegularPath(root.parent_path()) || !TrustedOwner(root.parent_path()) ||
        !RegularPath(root) || !TrustedOwner(root)) return Confirmation::Blocked;
    if (GetFileAttributesW((root / (id + ".login")).c_str()) == INVALID_FILE_ATTRIBUTES)
        return GetLastError() == ERROR_FILE_NOT_FOUND ? Confirmation::None : Confirmation::Blocked;
    std::string text;
    if (!ReadProfile(id, ".login", text)) return Confirmation::Blocked;
    const auto prefix = LoginIdentity(invitation);
    if (text == prefix + "challenge") return Confirmation::Challenge;
    if (text == prefix + "legacy") return Confirmation::LegacyUtc;
    if (text == prefix + "none") return Confirmation::None;
    return Confirmation::Blocked;
}
}
ProtocolProfiles::LoginConfirmation ProtocolProfiles::LoadLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation) {
    std::lock_guard guard(loginStorageMutex);
    return ReadConfirmation(id, invitation);
}
bool ProtocolProfiles::SaveLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation, LoginConfirmation mode) {
    std::lock_guard guard(loginStorageMutex);
    miga::v2::Invitation stored;
    if ((mode != Confirmation::Challenge && mode != Confirmation::LegacyUtc) || !Load(id, stored) || LoginIdentity(stored) != LoginIdentity(invitation)) return false;
    const auto current = ReadConfirmation(id, invitation);
    if (current == mode) return true;
    if (mode == Confirmation::LegacyUtc && current != Confirmation::None) return false;
    const auto value = mode == Confirmation::Challenge ? "challenge" : "legacy";
    return WriteProfile(Root(), LoginIdentity(stored) + value, id, true, ".login");
}
bool ProtocolProfiles::HasNegotiatedV21(const std::string& id, const miga::v2::Invitation& invitation) {
    std::string record;
    return ReadProfile(id, ".version", record) && record == LoginIdentity(invitation) + "2.1";
}

bool ProtocolProfiles::HasNegotiatedV3(const std::string& id, const miga::v2::Invitation& invitation) {
    std::string record;
    return ReadProfile(id, ".version", record) && record == LoginIdentity(invitation) + "3.0";
}

bool ProtocolProfiles::RememberNegotiatedV3(const std::string& id, const miga::v2::Invitation& invitation, bool enabled) {
    miga::v2::Invitation stored;
    if (!Load(id, stored) || LoginIdentity(stored) != LoginIdentity(invitation)) return false;
    if (HasNegotiatedV3(id, stored) == enabled) return true;
    return WriteProfile(Root(), LoginIdentity(stored) + (enabled ? "3.0" : "2"), id, true, ".version");
}

bool ProtocolProfiles::RememberNegotiatedV21(const std::string& id) {
    miga::v2::Invitation invitation;
    return Load(id, invitation) && (HasNegotiatedV21(id, invitation) ||
        WriteProfile(Root(), LoginIdentity(invitation) + "2.1", id, true, ".version"));
}

const miga::runtime::ProtocolProvider* miga::runtime::LoadProfile(const std::string& id, ProfileInfo& result, std::string* canonical) {
    std::string plaintext;
    if (!ReadProfile(id, ".dpapi", plaintext)) return nullptr;
    const auto* provider = protocols.Parse(plaintext, result, canonical);
    SecureZeroMemory(plaintext.data(), plaintext.size());
    return provider;
}

bool ProtocolProfiles::Load(const std::string &id, miga::v2::Invitation &invitation) {
    std::string plaintext;
    if (!ReadProfile(id, ".dpapi", plaintext)) return false;
    const auto success = miga::v2::ParseInvitation(plaintext, invitation);
    SecureZeroMemory(plaintext.data(), plaintext.size());
    return success;
}
namespace {
bool SaveConfig(HANDLE pipe, const nlohmann::json& request, bool& conflict) {
    const auto size = request.at("size").get<size_t>();
    if (!size || size > 64 * 1024 * 1024) return false;
    std::string data(size, '\0');
    for (size_t offset = 0; offset < size;) {
        DWORD count = 0;
        if (!ReadFile(pipe, data.data() + offset, static_cast<DWORD>(size - offset), &count, nullptr) || !count)
            return false;
        offset += count;
    }
    const auto config = nlohmann::json::parse(data, nullptr, false);
    if (!config.is_object() || config.value("config_version", 0) != 2 || !config.at("servers").is_array()) return false;
    struct File {
        HANDLE handle;
        ~File() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    };
    File lock{CreateFileW(L"config.json.write-lock", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
        FILE_FLAG_DELETE_ON_CLOSE, nullptr)};
    if (lock.handle == INVALID_HANDLE_VALUE) return false;
    if (request.contains("expected")) {
        const auto& expected = request.at("expected");
        const bool exists = std::filesystem::exists(L"config.json");
        conflict = exists != !expected.is_null();
        if (exists && !conflict) {
            std::ifstream input("config.json", std::ios::binary);
            if (!input) return false;
            std::string current{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
            unsigned char hash[crypto_hash_sha256_BYTES];
            char hex[sizeof(hash) * 2 + 1];
            crypto_hash_sha256(hash, reinterpret_cast<const unsigned char*>(current.data()), current.size());
            sodium_bin2hex(hex, sizeof(hex), hash, sizeof(hash));
            conflict = expected != hex;
        }
        if (conflict) return false;
    }
    constexpr auto temporary = L"config.json.service.tmp";
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    output.write(data.data(), static_cast<std::streamsize>(data.size()));
    output.close();
    if (output && MoveFileExW(temporary, L"config.json", MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING)) return true;
    DeleteFileW(temporary);
    return false;
}
}

void ProtocolProfiles::Serve(bool storage) {
    if (!miga::v2::Initialize())
        return;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!miga::service::ControlDescriptor(false, &descriptor))
        return;
    SECURITY_ATTRIBUTES security{sizeof(security), descriptor, FALSE};
    while (!stopping_.load()) {
        HANDLE pipe =
            CreateNamedPipeW(storage ? L"\\\\.\\pipe\\MigaStorage-v1" : L"\\\\.\\pipe\\MigaProfiles-v2", PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                             PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 8192, 8192, 0, &security);
        if (pipe == INVALID_HANDLE_VALUE)
            break;
        if ((ConnectNamedPipe(pipe, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED) && !stopping_.load()) {
            std::string line;
            char byte;
            DWORD count = 0;
            while (!stopping_.load() && line.size() <= (storage ? 65536u : 8192u) && ReadFile(pipe, &byte, 1, &count, nullptr) && count) {
                if (byte == '\n')
                    break;
                line.push_back(byte);
            }
            nlohmann::json response = {{"ok", false}, {"error", "profile_import_failed"}};
            try {
                auto request = nlohmann::json::parse(line);
                const auto operation = request.value("operation", "");
                if (storage && operation == "save_config") {
                    bool conflict = false;
                    const bool saved = SaveConfig(pipe, request, conflict);
                    response = {{"ok", saved}, {"conflict", conflict}};
                } else if (storage && operation == "remove_unreferenced") {
                    response = {{"ok", RemoveUnreferenced(request.value("profile_id", ""))}};
                } else if (operation == "import" && request.contains("invitation") && request["invitation"].is_string()) {
                    std::string id;
                    auto invitation = request["invitation"].get<std::string>();
                    miga::runtime::ProfileInfo requested;
                    const auto* provider = miga::runtime::protocols.Parse(invitation, requested);
                    if (provider && request.contains("existing")) {
                        for (const auto& item : request.at("existing")) {
                            miga::runtime::ProfileInfo existing;
                            const auto profile = item.get<std::string>();
                            if (ValidId(profile) && miga::runtime::LoadProfile(profile, existing) == provider &&
                                existing.identity == requested.identity) {
                                id = profile;
                                break;
                            }
                        }
                    }
                    if (!id.empty() || Save(invitation, id))
                        response = {{"ok", true}, {"profile_id", id}};
                    SecureZeroMemory(invitation.data(), invitation.size());
                } else if (operation == "update_ports" || operation == "control_ports_target") {
                    const auto credential = request.value("profile_id", "");
                    const bool online = request.contains("session_profile_id");
                    const auto session = request.value("session_profile_id", "");
                    const bool bound = online && !session.empty() && ValidId(credential) && onlinePortsTarget_ &&
                        onlinePortsTarget_(session, credential, request.value("host", ""));
                    if (operation == "control_ports_target") {
                        response = {{"ok", bound}};
                    } else if (!online || bound) {
                        miga::runtime::ProfileInfo current;
                        const auto* provider = miga::runtime::LoadProfile(credential, current);
                        std::string text;
                        miga::runtime::ProfileEndpoint endpoint;
                        if (provider && provider->updatePorts &&
                            provider->updatePorts(credential, request.at("update"), bound, endpoint, text) &&
                            WriteProfile(Root(), text, credential, true)) {
                            if (portsUpdated_) portsUpdated_(credential, endpoint.portStart, endpoint.portEnd);
                            response = {{"ok", true}};
                        }
                        SecureZeroMemory(text.data(), text.size());
                    }
                } else if (operation == "export") {
                    const auto profile = request.value("profile_id", "");
                    miga::runtime::ProfileInfo invitation;
                    std::string text;
                    if (ValidId(profile) && miga::runtime::LoadProfile(profile, invitation, &text))
                        response = {{"ok", true}, {"invitation", std::move(text)}};
                } else if (operation == "session_admin" || operation == "session_admin_bound") {
                    const bool bound = operation == "session_admin_bound";
                    const auto profile = request.value("profile_id", "");
                    const auto operationId = request.value("operation_id", "");
                    miga::runtime::OperationId id{};
                    const auto& command = request.at("command");
                    miga::runtime::Fingerprint fingerprint{};
                    miga::runtime::OperationId client{};
                    bool targetValid = true;
                    if (bound) {
                        const auto hashText = request.value("server_key_sha256", "");
                        const auto clientText = request.value("client_id", "");
                        targetValid = hashText.size() == fingerprint.size() * 2 && ValidId(clientText) &&
                            sodium_hex2bin(fingerprint.data(), fingerprint.size(), hashText.data(), hashText.size(),
                                           nullptr, nullptr, nullptr) == 0 &&
                            sodium_hex2bin(client.data(), client.size(), clientText.data(), clientText.size(),
                                           nullptr, nullptr, nullptr) == 0;
                    }
                    if (targetValid && ValidId(profile) && ValidId(operationId) && command.is_object() &&
                        (bound ? bool(boundAdmin_) : bool(admin_)) &&
                        sodium_hex2bin(id.data(), id.size(), operationId.data(), operationId.size(),
                                       nullptr, nullptr, nullptr) == 0 && id != miga::runtime::OperationId{}) {
                        const auto payload = command.dump();
                        const miga::runtime::Buffer bytes(payload.begin(), payload.end());
                        auto result = bound ? boundAdmin_(profile, id, bytes, fingerprint, client) : admin_(profile, id, bytes);
                        response = {{"profile_id", profile}, {"result", nlohmann::json::parse(result)}};
                        SecureZeroMemory(result.data(), result.size());
                    } else {
                        response = {{"ok", false}, {"error", "invalid_request"}};
                    }
                } else if (operation == "control_entry_target") {
                    const auto profile = request.value("profile_id", "");
                    const auto host = request.value("host", "");
                    ULONG pid = 0;
                    if (!controlEntryTarget_ || !GetNamedPipeClientProcessId(pipe, &pid) || host.empty() ||
                        host.size() > 254 ||
                        (!profile.empty() && !ValidId(profile))) {
                        response = {{"ok", false}, {"error", "control_entry_target_unavailable"}};
                    } else {
                        auto ipv4 = controlEntryTarget_(pid, host, profile);
                        response = ipv4.empty() ?
                            nlohmann::json{{"ok", false}, {"error", "control_entry_target_unavailable"}} :
                            nlohmann::json{{"ok", true}, {"ipv4", std::move(ipv4)}};
                    }
                } else if (operation == "diagnostics") {
                    const auto profile = request.value("profile_id", "");
                    const auto result = ValidId(profile) && diagnostic_ ? diagnostic_(profile) : std::string();
                    response = result.empty() ? nlohmann::json{{"ok", false}, {"error", "diagnostics_unavailable"}} : nlohmann::json::parse(result);
                } else if (operation == "status") {
                    const auto profile = request.value("profile_id", "");
                    const auto detail = ValidId(profile) && status_ ? status_(profile) : ProfileStatus{};
                    if (!detail.state.empty())
                    {
                        response = {{"ok", true}, {"state", detail.state},
                            {"login_action", compatibility_ ? compatibility_(profile, "") : std::string()}};
                        if (!detail.protocol.empty()) {
                            response["protocol"] = detail.protocol;
                            response["session_admin_ready"] = detail.adminReady;
                            response["generation"] = detail.generation;
                            response["ipv6"] = detail.ipv6;
                            if (!detail.stage.empty()) response["stage"] = detail.stage;
                        }
                        if (!detail.reason.empty())
                        {
                            response["reason"] = detail.reason;
                            response["retry_after_ms"] = detail.retryAfterMs;
                        }
                    }
                    else
                        response = {{"ok", false}, {"error", "profile_not_configured"}};
                } else if (operation == "try_legacy") {
                    const auto profile = request.value("profile_id", "");
                    response = {{"ok", ValidId(profile) && compatibility_ && compatibility_(profile, operation) == "accepted"}};
                }
            } catch (...) {
            }
            SecureZeroMemory(line.data(), line.size());
            auto text = response.dump() + "\n";
            if (WriteFile(pipe, text.data(), static_cast<DWORD>(text.size()), &count, nullptr))
                FlushFileBuffers(pipe);
            SecureZeroMemory(text.data(), text.size());
            auto& privateResult = response.contains("result") ? response["result"] : response;
            for (const auto* field : {"invitation", "versioned_invitation"}) {
                if (privateResult.contains(field) && privateResult[field].is_string()) {
                    auto& invitationText = privateResult[field].get_ref<std::string&>();
                    SecureZeroMemory(invitationText.data(), invitationText.size());
                }
            }
            response.clear();
        }
        CloseHandle(pipe);
    }
    LocalFree(descriptor);
}
