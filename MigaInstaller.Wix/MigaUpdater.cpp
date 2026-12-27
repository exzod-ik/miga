#define WIN32_LEAN_AND_MEAN
#define UNICODE
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <msiquery.h>
#include <shellapi.h>
#include <string>
#include <cstdio>
#include <memory>

namespace {
struct InstallerResult {
    DWORD code;
    bool completed;
    constexpr bool Installed() const {
        return completed && (code == ERROR_SUCCESS || code == ERROR_SUCCESS_REBOOT_REQUIRED);
    }
    constexpr bool NeedsReboot() const { return completed && code == ERROR_SUCCESS_REBOOT_REQUIRED; }
    static constexpr InstallerResult Failed(DWORD error) {
        return {error == ERROR_SUCCESS ? DWORD(ERROR_INSTALL_FAILURE) : error, false};
    }
};

static_assert(InstallerResult{ERROR_SUCCESS, true}.Installed());
static_assert(InstallerResult{3010, true}.NeedsReboot());
static_assert(!InstallerResult{1603, true}.Installed());
static_assert(InstallerResult::Failed(ERROR_CANCELLED).code == ERROR_CANCELLED);
static_assert(!InstallerResult::Failed(ERROR_INVALID_HANDLE).completed);
static_assert(InstallerResult::Failed(ERROR_SUCCESS).code == ERROR_INSTALL_FAILURE);

InstallerResult WaitForInstaller(HANDLE process) {
    const auto waited = WaitForSingleObject(process, INFINITE);
    if (waited != WAIT_OBJECT_0)
        return InstallerResult::Failed(waited == WAIT_FAILED ? GetLastError() : ERROR_INSTALL_FAILURE);
    DWORD code;
    if (!GetExitCodeProcess(process, &code)) return InstallerResult::Failed(GetLastError());
    return {code, true};
}

bool SignedByPublisher(const wchar_t* path, HANDLE handle) {
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path;
    file.hFile = handle;
    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &file;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const auto result = WinVerifyTrust(nullptr, &policy, &trust);
    bool match = false;
    if (result == ERROR_SUCCESS || result == static_cast<LONG>(CERT_E_UNTRUSTEDROOT)) {
        auto data = WTHelperProvDataFromStateData(trust.hWVTStateData);
        auto signer = data ? WTHelperGetProvSignerFromChain(data, 0, FALSE, 0) : nullptr;
        auto leaf = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
        if (leaf && leaf->pCert && signer->psSigner && signer->psSigner->HashAlgorithm.pszObjId &&
            strcmp(signer->psSigner->HashAlgorithm.pszObjId, szOID_NIST_sha256) == 0 &&
            CertVerifyTimeValidity(nullptr, leaf->pCert->pCertInfo) == 0) {
            const auto& key = leaf->pCert->pCertInfo->SubjectPublicKeyInfo.PublicKey;
            BYTE digest[32]{};
            DWORD size = sizeof(digest);
            if (CryptHashCertificate2(L"SHA256", 0, nullptr, key.pbData, key.cbData, digest, &size)) {
                char text[65]{};
                for (int i = 0; i < 32; ++i) sprintf_s(text + i * 2, 3, "%02X", digest[i]);
                match = strcmp(text, MIGA_PUBLISHER) == 0;
            }
        }
    }
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust);
    return match;
}

std::wstring Property(MSIHANDLE db, const wchar_t* name) {
    PMSIHANDLE view, row;
    std::wstring query = L"SELECT `Value` FROM `Property` WHERE `Property`='";
    query += name;
    query += L"'";
    wchar_t value[128]{};
    DWORD size = _countof(value);
    if (MsiDatabaseOpenViewW(db, query.c_str(), &view) || MsiViewExecute(view, 0) ||
        MsiViewFetch(view, &row) || MsiRecordGetStringW(row, 1, value, &size)) return {};
    return value;
}

bool CheckPackage(const wchar_t* path, const wchar_t* version) {
    PMSIHANDLE db, summary;
    if (MsiOpenDatabaseW(path, MSIDBOPEN_READONLY, &db) || MsiGetSummaryInformationW(db, nullptr, 0, &summary)) return false;
    wchar_t platform[128]{};
    DWORD size = _countof(platform);
    UINT type = 0;
    if (MsiSummaryInfoGetPropertyW(summary, 7, &type, nullptr, nullptr, platform, &size)) return false;
    return wcsncmp(platform, L"x64;", 4) == 0 && Property(db, L"ProductVersion") == version &&
        Property(db, L"UpgradeCode") == L"{2654C1FC-1389-4A26-8E91-7BC1FEF638DC}";
}

bool CheckBundle(const wchar_t* path, const wchar_t* version) {
    DWORD binary = 0;
    if (!GetBinaryTypeW(path, &binary) || binary != SCS_64BIT_BINARY) return false;
    const DWORD size = GetFileVersionInfoSizeW(path, nullptr);
    if (!size || size > 1024 * 1024) return false;
    auto data = std::make_unique<BYTE[]>(size);
    if (!GetFileVersionInfoW(path, 0, size, data.get())) return false;
    struct Translation { WORD language, codepage; };
    void* translations = nullptr;
    UINT length = 0;
    if (!VerQueryValueW(data.get(), L"\\VarFileInfo\\Translation", &translations, &length) ||
        length < sizeof(Translation)) return false;
    const auto& entry = *static_cast<const Translation*>(translations);
    const auto matches = [&](const wchar_t* field, const wchar_t* expected) {
        wchar_t key[128]{};
        swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\%s", entry.language, entry.codepage, field);
        void* value = nullptr;
        UINT count = 0;
        return VerQueryValueW(data.get(), key, &value, &count) && count >= wcslen(expected) + 1 &&
            wmemcmp(static_cast<const wchar_t*>(value), expected, wcslen(expected) + 1) == 0;
    };
    return matches(L"ProductName", L"M.I.G.A.") && matches(L"CompanyName", L"Exzod") &&
        matches(L"OriginalFilename", L"MIGA-Setup.exe") && matches(L"InternalName", L"burn") &&
        matches(L"ProductVersion", version) && matches(L"FileVersion", version);
}

struct Close { void operator()(HANDLE h) const { CloseHandle(h); } };
using Handle = std::unique_ptr<void, Close>;

int Run(int count, wchar_t** args) {
    if (count != 4 && count != 6) return ERROR_INVALID_PARAMETER;
    const bool verifyMsi = count == 4 && wcscmp(args[1], L"--verify-msi") == 0;
    if (count == 4 && !verifyMsi && wcscmp(args[1],L"--verify")) return ERROR_INVALID_PARAMETER;
    if (count == 6 && wcscmp(args[1],L"--install")) return ERROR_INVALID_PARAMETER;
    const std::wstring path = args[2];
    if (path.size() < 5 || path.substr(path.size()-4) != (verifyMsi ? L".msi" : L".exe") || path.find(L'"') != std::wstring::npos)
        return ERROR_INVALID_PARAMETER;
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) { file.release(); return ERROR_FILE_NOT_FOUND; }
    if (!SignedByPublisher(path.c_str(),file.get())) return ERROR_INVALID_DATA;
    if (!(verifyMsi ? CheckPackage : CheckBundle)(path.c_str(), args[3])) return ERROR_INSTALL_PACKAGE_INVALID;
    if (count == 4) return 0;

    Handle parent(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, wcstoul(args[4],nullptr,10)));
    Handle started(OpenEventW(EVENT_MODIFY_STATE,FALSE,args[5]));
    wchar_t client[MAX_PATH]{}, system[MAX_PATH]{};
    DWORD size = _countof(client);
    if (!parent || !started || !QueryFullProcessImageNameW(parent.get(),0,client,&size) ||
        !GetSystemDirectoryW(system,_countof(system))) return ERROR_INVALID_PARAMETER;
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch);
    launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    launch.lpVerb = L"open";
    launch.lpFile = path.c_str();
    launch.lpDirectory = system;
    launch.lpParameters = L"/install /norestart";
    launch.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&launch)) return static_cast<int>(InstallerResult::Failed(GetLastError()).code);
    Handle installer(launch.hProcess);
    if (!installer) return ERROR_INVALID_HANDLE;
    SetEvent(started.get());
    const auto result = WaitForInstaller(installer.get());
    const DWORD code = result.code;
    file.reset();
    if (result.Installed()) {
        DeleteFileW(path.c_str());
        if (result.NeedsReboot()) {
            MessageBoxW(nullptr,L"Для завершения обновления перезагрузите компьютер.",L"M.I.G.A.",MB_ICONINFORMATION);
            return static_cast<int>(code);
        }
    } else if (code != ERROR_INSTALL_USEREXIT && code != ERROR_CANCELLED) {
        std::wstring message = L"Не удалось обновить M.I.G.A. Код установщика: " + std::to_wstring(code);
        MessageBoxW(nullptr,message.c_str(),L"M.I.G.A.",MB_ICONERROR);
    }
    if (result.completed && WaitForSingleObject(parent.get(),30000) == WAIT_OBJECT_0 &&
        reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"open",client,nullptr,nullptr,SW_SHOWNORMAL)) <= 32)
        MessageBoxW(nullptr,L"Запустите M.I.G.A. из меню «Пуск».",L"M.I.G.A.",MB_ICONWARNING);
    return static_cast<int>(code);
}
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int count = 0;
    auto args = CommandLineToArgvW(GetCommandLineW(),&count);
    if (!args) return ERROR_INVALID_PARAMETER;
    const int result = Run(count,args);
    LocalFree(args);
    return result;
}
