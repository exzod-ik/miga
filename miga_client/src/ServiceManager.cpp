#include "MigaClient.h"
#include "ServiceManager.h"
#include "ServiceRecovery.h"
#include "TunnelControl.h"
#include <mutex>
#include <system_error>

#pragma comment(lib , "Advapi32.lib")

typedef BOOL (WINAPI *DnsFlushResolverCacheFn)();

bool ServiceManager::FlushDnsCache() {
    HMODULE hDns = LoadLibraryW(L"Dnsapi.dll");
    if (!hDns) return false;
    auto fn = reinterpret_cast<DnsFlushResolverCacheFn>(GetProcAddress(hDns, "DnsFlushResolverCache"));
    const bool flushed = fn && fn();
    const auto error = flushed ? ERROR_SUCCESS : GetLastError();
    FreeLibrary(hDns);
    SetLastError(error);
    return flushed;
}

using namespace std;

const wchar_t* ServiceManager::SERVICE_NAME = L"MigaClient";
const wchar_t* ServiceManager::DISPLAY_NAME = L"Miga Client - Traffic Redirector";
const wchar_t* ServiceManager::DESCRIPTION = L"Redirects traffic of specified processes and IP addresses";

SERVICE_STATUS ServiceManager::m_Status;
SERVICE_STATUS_HANDLE ServiceManager::m_StatusHandle;

extern CMigaClient* g_Client;
namespace {
std::mutex serviceStatusMutex;
}

bool ServiceManager::Install() {
    SC_HANDLE scm = OpenSCManager(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        cerr << "service_manager_open_failed win32_error=" << GetLastError() << endl;
        return false;
    }

    WCHAR path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);

    wstring cmdLine = L"\"" + wstring(path) + L"\" --service";

    SC_HANDLE service = CreateServiceW(
        scm,
        SERVICE_NAME,
        DISPLAY_NAME,
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL,
        cmdLine.c_str(),
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr);

    if (service) {
        alignas(TOKEN_USER) BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
        DWORD size = 0;
        LPWSTR sid = nullptr;
        if (!GetTokenInformation(GetCurrentProcessToken(), TokenUser, buffer, sizeof(buffer), &size) ||
            !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid, &sid) ||
            miga::service::WriteSetting(L"OperatorSid", sid) != ERROR_SUCCESS) {
            LocalFree(sid);
            DeleteService(service);
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            return false;
        }
        LocalFree(sid);
        SERVICE_DESCRIPTIONW desc;
        desc.lpDescription = (LPWSTR)DESCRIPTION;
        ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &desc);
        if (!miga::service::ConfigureRecovery(service)) {
            cerr << "service_recovery_config_failed win32_error=" << GetLastError() << endl;
        }

        cout << "service_installed" << endl;
        CloseServiceHandle(service);
    }
    else {
        cerr << "service_install_failed win32_error=" << GetLastError() << endl;
        CloseServiceHandle(scm);
        return false;
    }

    CloseServiceHandle(scm);
    return true;
}

bool ServiceManager::Uninstall() {
    SC_HANDLE scm = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        cerr << "service_manager_open_failed" << endl;
        return false;
    }

    SC_HANDLE service = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
    if (!service) {
        cerr << "service_open_failed reason=not_found" << endl;
        CloseServiceHandle(scm);
        return false;
    }

    SERVICE_STATUS status;
    if (ControlService(service, SERVICE_CONTROL_STOP, &status)) {
        cout << "service_stopping" << endl;
        int waitSeconds = 0;
        while (waitSeconds < 30) {
            if (!QueryServiceStatus(service, &status)) break;
            if (status.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(1000);
            waitSeconds++;
        }
        if (status.dwCurrentState != SERVICE_STOPPED) {
            cerr << "service_stop_timeout timeout_seconds=30" << endl;
        }
        else {
            cout << "service_stopped" << endl;
        }
    }

    if (DeleteService(service)) {
        cout << "service_uninstalled" << endl;
    }
    else {
        cerr << "service_delete_failed win32_error=" << GetLastError() << endl;
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        return false;
    }

    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return true;
}

bool ServiceManager::IsInstalled() {
    SC_HANDLE scm = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;

    SC_HANDLE service = OpenServiceW(scm, SERVICE_NAME, SERVICE_QUERY_STATUS);
    if (!service) {
        CloseServiceHandle(scm);
        return false;
    }

    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return true;
}

bool ServiceManager::PublishStatus(DWORD state, DWORD error) {
    const bool pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    m_Status = {SERVICE_WIN32_OWN_PROCESS, state, state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0u,
        error, 0, pending ? 1u : 0u, pending ? 30'000u : 0u};
    return SetServiceStatus(m_StatusHandle, &m_Status) != FALSE;
}

bool ServiceManager::ReportRunning() {
    std::lock_guard lock(serviceStatusMutex);
    return m_Status.dwCurrentState == SERVICE_START_PENDING && PublishStatus(SERVICE_RUNNING);
}

void ServiceManager::ReportStopping() {
    std::lock_guard lock(serviceStatusMutex);
    if (m_Status.dwCurrentState != SERVICE_STOP_PENDING) PublishStatus(SERVICE_STOP_PENDING);
}

bool ServiceManager::ConfigureRecovery() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) throw std::runtime_error("service_manager_open_failed");
    SC_HANDLE service = OpenServiceW(scm, SERVICE_NAME, SERVICE_CHANGE_CONFIG | SERVICE_START | WRITE_DAC);
    if (!service) {
        const auto error = GetLastError();
        CloseServiceHandle(scm);
        throw std::system_error(error, std::system_category());
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const bool secured = miga::service::ControlDescriptor(true, &descriptor) &&
        SetServiceObjectSecurity(service, DACL_SECURITY_INFORMATION, descriptor);
    LocalFree(descriptor);
    if (!secured) {
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        throw std::runtime_error("service_access_configuration_failed");
    }
    const bool configured = miga::service::ConfigureRecovery(service);
    const auto error = configured ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    SetLastError(error);
    return configured;
}

void WINAPI ServiceManager::ServiceMain(DWORD, LPWSTR*) {
    if (!g_Client) return;

    m_StatusHandle = RegisterServiceCtrlHandlerExW(
        SERVICE_NAME,
        ServiceCtrlHandler,
        nullptr);

    if (!m_StatusHandle) return;

    {
        std::lock_guard lock(serviceStatusMutex);
        if (!PublishStatus(SERVICE_START_PENDING)) return;
    }
    DWORD result = ERROR_SUCCESS;
    WCHAR path[MAX_PATH]{};
    const DWORD length = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    if (!length) result = GetLastError();
    else if (length >= ARRAYSIZE(path)) result = ERROR_FILENAME_EXCED_RANGE;
    else if (auto* slash = wcsrchr(path, L'\\')) {
        *slash = L'\0';
        if (!SetCurrentDirectoryW(path)) result = GetLastError();
    } else result = ERROR_INVALID_NAME;
    if (result == ERROR_SUCCESS) {
        try {
            if (!ConfigureRecovery())
                g_Client->GetLogger().log(LOGGER_LEVEL_WARNING,
                    "service_recovery_config_failed win32_error=" + std::to_string(GetLastError()));
            result = g_Client->RunService(ReportRunning, ReportStopping);
        }
        catch (...) {
            ReportStopping();
            try { g_Client->Stop(); } catch (...) {}
            result = ERROR_UNHANDLED_EXCEPTION;
        }
    }
    if (result == ERROR_UNHANDLED_EXCEPTION) FlushDnsCache();
    g_Client->GetLogger().stopAsync();
    std::lock_guard lock(serviceStatusMutex);
    PublishStatus(SERVICE_STOPPED, result);
}

DWORD WINAPI ServiceManager::ServiceCtrlHandler(DWORD control, DWORD, LPVOID, LPVOID) {
    std::lock_guard lock(serviceStatusMutex);
    switch (control) {
    case SERVICE_CONTROL_STOP:
        if (m_Status.dwCurrentState == SERVICE_STOP_PENDING) return NO_ERROR;
        if (m_Status.dwCurrentState != SERVICE_RUNNING && m_Status.dwCurrentState != SERVICE_START_PENDING)
            return ERROR_SERVICE_NOT_ACTIVE;
        if (g_Client) {
            g_Client->RequestStop();
        }
        PublishStatus(SERVICE_STOP_PENDING);
        return NO_ERROR;

    case miga::service::Reload:
    case miga::service::Connect:
    case miga::service::Disconnect:
        if (m_Status.dwCurrentState != SERVICE_RUNNING || !g_Client) return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
        return g_Client->RequestTunnelCommand(control);

    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;

    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

bool ServiceManager::Run() {
    SERVICE_TABLE_ENTRYW serviceTable[] = {
        { (LPWSTR)SERVICE_NAME, ServiceMain },
        { nullptr, nullptr }
    };
    return StartServiceCtrlDispatcherW(serviceTable) ? true : false;
}
