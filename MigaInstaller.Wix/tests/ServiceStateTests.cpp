#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <msiquery.h>
#include <map>
#include <string>
#include <cstdio>
#include <cstdlib>

namespace {
std::map<std::wstring, std::wstring> properties;
DWORD serviceState;
DWORD openError;
DWORD startError;
DWORD stopError;
ULONGLONG now;
unsigned starts;
unsigned stops;
unsigned failures;

void Require(bool condition, const char* reason) {
    if (!condition) {
        std::fprintf(stderr, "%s\n", reason);
        std::exit(1);
    }
}

SC_HANDLE FakeOpenManager(LPCWSTR, LPCWSTR, DWORD) { return reinterpret_cast<SC_HANDLE>(1); }
SC_HANDLE FakeOpenService(SC_HANDLE, LPCWSTR name, DWORD) {
    Require(std::wstring(name) == L"MigaClient", "unexpected service name");
    SetLastError(openError);
    return openError ? nullptr : reinterpret_cast<SC_HANDLE>(2);
}
BOOL FakeClose(SC_HANDLE) { return TRUE; }
BOOL FakeQuery(SC_HANDLE, LPSERVICE_STATUS status) {
    status->dwCurrentState = serviceState;
    return TRUE;
}
BOOL FakeStart(SC_HANDLE, DWORD, LPCWSTR*) {
    ++starts;
    SetLastError(startError);
    if (!startError) serviceState = SERVICE_RUNNING;
    return startError == 0;
}
BOOL FakeStop(SC_HANDLE, DWORD requested, LPSERVICE_STATUS) {
    Require(requested == SERVICE_CONTROL_STOP, "unexpected service control request");
    ++stops;
    SetLastError(stopError);
    if (!stopError) serviceState = SERVICE_STOPPED;
    return stopError == 0;
}
ULONGLONG FakeTick() { return now; }
void FakeSleep(DWORD millis) { now += millis; }
UINT FakeGetProperty(MSIHANDLE, LPCWSTR name, LPWSTR value, LPDWORD size) {
    const auto& result = properties[name];
    if (result.size() >= *size) return ERROR_MORE_DATA;
    result.copy(value, result.size());
    value[result.size()] = 0;
    *size = static_cast<DWORD>(result.size());
    return ERROR_SUCCESS;
}
UINT FakeSetProperty(MSIHANDLE, LPCWSTR name, LPCWSTR value) {
    properties[name] = value;
    return ERROR_SUCCESS;
}
int FakeLog(MSIHANDLE, INSTALLMESSAGE, MSIHANDLE) { ++failures; return 0; }
}

// Compile the real action code and fake only the MSI and SCM boundaries. No real services
// or installer transactions are touched by this test.
#define OpenSCManagerW FakeOpenManager
#define OpenServiceW FakeOpenService
#define CloseServiceHandle FakeClose
#define QueryServiceStatus FakeQuery
#define StartServiceW FakeStart
#define ControlService FakeStop
#define GetTickCount64 FakeTick
#define Sleep FakeSleep
#define MsiGetPropertyW FakeGetProperty
#define MsiSetPropertyW FakeSetProperty
#define MsiProcessMessage FakeLog
#include "../ServiceState.cpp"

namespace {
void Reset(DWORD initialState) {
    properties.clear();
    serviceState = initialState;
    openError = startError = stopError = ERROR_SUCCESS;
    now = starts = stops = failures = 0;
}
UINT Restore(const wchar_t* action) {
    properties[L"CustomActionData"] = properties[action];
    return RestoreServiceState(1);
}
}

int main() {
    Reset(SERVICE_RUNNING);
    Require(CaptureServiceState(1) == ERROR_SUCCESS && properties[L"MigaPriorServiceState"] == L"running", "capture running");
    serviceState = SERVICE_STOPPED; // MSI has installed the replacement.
    Require(Restore(L"RestoreNewMigaService") == ERROR_SUCCESS && serviceState == SERVICE_RUNNING && starts == 1,
        "upgrade restores running");
    Require(StopReplacementService(1) == ERROR_SUCCESS && serviceState == SERVICE_STOPPED && stops == 1,
        "rollback stops replacement before MSI restores files");
    Require(Restore(L"RestoreOldMigaService") == ERROR_SUCCESS && serviceState == SERVICE_RUNNING && starts == 2,
        "rollback restores old running");

    Reset(SERVICE_STOPPED);
    Require(CaptureServiceState(1) == ERROR_SUCCESS && properties[L"MigaPriorServiceState"] == L"stopped", "capture stopped");
    Require(Restore(L"RestoreNewMigaService") == ERROR_SUCCESS && starts == 0, "upgrade keeps stopped");
    serviceState = SERVICE_RUNNING;
    Require(Restore(L"RestoreOldMigaService") == ERROR_SUCCESS && serviceState == SERVICE_STOPPED,
        "rollback restores old stopped even if its installer starts it");

    Reset(SERVICE_RUNNING);
    Require(CaptureServiceState(1) == ERROR_SUCCESS, "capture for failure");
    serviceState = SERVICE_STOPPED;
    startError = ERROR_ACCESS_DENIED;
    Require(Restore(L"RestoreNewMigaService") == ERROR_INSTALL_FAILURE && failures == 1,
        "start failure signals MSI to roll back");
    startError = ERROR_SUCCESS;
    Require(StopReplacementService(1) == ERROR_SUCCESS && Restore(L"RestoreOldMigaService") == ERROR_SUCCESS &&
        serviceState == SERVICE_RUNNING, "failed upgrade restores old process");

    Reset(SERVICE_STOPPED);
    openError = ERROR_SERVICE_DOES_NOT_EXIST;
    Require(CaptureServiceState(1) == ERROR_SUCCESS && !properties.count(L"MigaPriorServiceState") &&
        StopReplacementService(1) == ERROR_SUCCESS, "absent service does not schedule restore");
    properties[L"RollbackDisabled"] = L"1";
    Require(CaptureServiceState(1) == ERROR_INSTALL_FAILURE, "refuse upgrade without rollback");

    Reset(SERVICE_STOP_PENDING);
    Require(CaptureServiceState(1) == ERROR_INSTALL_FAILURE && !properties.count(L"MigaPriorServiceState"),
        "a timed-out pending stop does not become running");
    std::puts("MSI service-state handlers: running, stopped, absent, error and rollback scenarios passed");
}
