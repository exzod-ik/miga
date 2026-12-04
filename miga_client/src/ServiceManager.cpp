#include "MigaClient.h"
#include "ServiceManager.h"
#include "ServiceRecovery.h"
#include <mutex>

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
    if (!scm) return false;
    SC_HANDLE service = OpenServiceW(scm, SERVICE_NAME, SERVICE_CHANGE_CONFIG | SERVICE_START);
    if (!service) {
        const auto error = GetLastError();
        CloseServiceHandle(scm);
        SetLastError(error);
        return false;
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
    // Best effort, one attempt, deliberately outside serviceStatusMutex: repair recovery
    // settings for installs created before recovery support or after a lost configuration.
    if (!ConfigureRecovery()) {
        if (g_Client) g_Client->GetLogger().log(LOGGER_LEVEL_WARNING,
            "service_recovery_config_failed win32_error=" + std::to_string(GetLastError()));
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
        try { result = g_Client->RunService(ReportRunning, ReportStopping); }
        catch (...) {
            ReportStopping();
            try { g_Client->Stop(); } catch (...) {}
            result = ERROR_UNHANDLED_EXCEPTION;
        }
    }
    FlushDnsCache();
    std::lock_guard lock(serviceStatusMutex);
    // Do not publish SERVICE_STOPPED for a fatal result. SCM treats a service process
    // that exits without this status as failed and runs the bounded recovery actions.
    // A normal STOP keeps result == ERROR_SUCCESS and stays stopped.
    if (result == ERROR_SUCCESS) PublishStatus(SERVICE_STOPPED, result);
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

    case 128:
        if (m_Status.dwCurrentState != SERVICE_RUNNING) return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
        if (g_Client) {
            g_Client->RequestReloadConfig();
        }
        return NO_ERROR;

    case SERVICE_CONTROL_INTERROGATE:
        SetServiceStatus(m_StatusHandle, &m_Status);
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
