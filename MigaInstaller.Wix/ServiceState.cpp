#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <msiquery.h>
#include <cwchar>
#include <initializer_list>

namespace {
constexpr wchar_t ServiceName[] = L"MigaClient";
constexpr ULONGLONG TransitionTimeout = 30'000;

struct ServiceHandle {
    SC_HANDLE value;
    ~ServiceHandle() { if (value) CloseServiceHandle(value); }
};

UINT Fail(MSIHANDLE install, const wchar_t* operation, DWORD error) {
    if (const auto record = MsiCreateRecord(2)) {
        MsiRecordSetStringW(record, 0, L"MigaClient service state: [1] failed (Win32 error [2]).");
        MsiRecordSetStringW(record, 1, operation);
        MsiRecordSetInteger(record, 2, static_cast<int>(error));
        MsiProcessMessage(install, INSTALLMESSAGE_INFO, record);
        MsiCloseHandle(record);
    }
    return ERROR_INSTALL_FAILURE;
}

// Take a stable snapshot rather than turning a pending stop into a start on upgrade.
DWORD StableState(SC_HANDLE service, DWORD& state) {
    const auto deadline = GetTickCount64() + TransitionTimeout;
    SERVICE_STATUS status{};
    for (;;) {
        if (!QueryServiceStatus(service, &status)) return GetLastError();
        state = status.dwCurrentState;
        if (state == SERVICE_RUNNING || state == SERVICE_STOPPED) return ERROR_SUCCESS;
        if (state != SERVICE_START_PENDING && state != SERVICE_STOP_PENDING) return ERROR_INVALID_STATE;
        if (GetTickCount64() >= deadline) return ERROR_SERVICE_REQUEST_TIMEOUT;
        Sleep(100);
    }
}

UINT SetRunning(MSIHANDLE install, bool running, bool allowAbsent) {
    const ServiceHandle manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!manager.value) return Fail(install, L"open service manager", GetLastError());
    const ServiceHandle service{OpenServiceW(manager.value, ServiceName,
        SERVICE_QUERY_STATUS | (running ? SERVICE_START : SERVICE_STOP))};
    if (!service.value) {
        const auto error = GetLastError();
        if (allowAbsent && error == ERROR_SERVICE_DOES_NOT_EXIST) return ERROR_SUCCESS;
        return Fail(install, L"open service", error);
    }
    DWORD state = 0;
    if (const auto error = StableState(service.value, state)) return Fail(install, L"query service", error);
    const DWORD expected = running ? SERVICE_RUNNING : SERVICE_STOPPED;
    if (state == expected) return ERROR_SUCCESS;
    if (running) {
        if (!StartServiceW(service.value, 0, nullptr)) {
            const auto error = GetLastError();
            if (error != ERROR_SERVICE_ALREADY_RUNNING) return Fail(install, L"start service", error);
        }
    } else {
        SERVICE_STATUS stopped{};
        if (!ControlService(service.value, SERVICE_CONTROL_STOP, &stopped)) {
            const auto error = GetLastError();
            if (error != ERROR_SERVICE_NOT_ACTIVE) return Fail(install, L"stop service", error);
        }
    }
    if (const auto error = StableState(service.value, state)) return Fail(install, L"wait for service", error);
    return state == expected ? ERROR_SUCCESS : Fail(install, L"verify service", ERROR_INVALID_STATE);
}
}

extern "C" __declspec(dllexport) UINT WINAPI CaptureServiceState(MSIHANDLE install) {
    wchar_t disabled[2]{};
    DWORD length = ARRAYSIZE(disabled);
    const auto property = MsiGetPropertyW(install, L"RollbackDisabled", disabled, &length);
    if (property != ERROR_SUCCESS || length != 0)
        return Fail(install, L"require rollback for upgrade", property ? property : ERROR_INSTALL_REJECTED);

    const ServiceHandle manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!manager.value) return Fail(install, L"open service manager", GetLastError());
    const ServiceHandle service{OpenServiceW(manager.value, ServiceName, SERVICE_QUERY_STATUS)};
    if (!service.value) {
        const auto error = GetLastError();
        if (error == ERROR_SERVICE_DOES_NOT_EXIST) return ERROR_SUCCESS;
        return Fail(install, L"open previous service", error);
    }
    DWORD state = 0;
    if (const auto error = StableState(service.value, state)) return Fail(install, L"capture service state", error);
    const auto value = state == SERVICE_RUNNING ? L"running" : L"stopped";
    for (const auto name : {L"MigaPriorServiceState", L"RestoreOldMigaService", L"RestoreNewMigaService"}) {
        if (const auto error = MsiSetPropertyW(install, name, value))
            return Fail(install, L"save service state", error);
    }
    return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT WINAPI RestoreServiceState(MSIHANDLE install) {
    wchar_t value[8]{};
    DWORD length = ARRAYSIZE(value);
    if (const auto error = MsiGetPropertyW(install, L"CustomActionData", value, &length))
        return Fail(install, L"read service state", error);
    if (std::wcscmp(value, L"running") == 0) return SetRunning(install, true, false);
    if (std::wcscmp(value, L"stopped") == 0) return SetRunning(install, false, false);
    return Fail(install, L"validate service state", ERROR_INVALID_DATA);
}

extern "C" __declspec(dllexport) UINT WINAPI StopReplacementService(MSIHANDLE install) {
    return SetRunning(install, false, true);
}
