#include "MigaClient.h"
#include "ServiceManager.h"
#include "ServiceRecovery.h"
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
enum class Startup { MissingConfig, Ready, RuntimeFailure, Exception };

Startup scenario;
bool cleanupComplete;
bool logDrained;
LPHANDLER_FUNCTION_EX handler;
std::vector<SERVICE_STATUS> statuses;

void Check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

struct FakeLogger {
    void log(int, const std::string&) {}
    void stopAsync() { logDrained = true; }
};

class FakeClient {
public:
    DWORD RunService(bool (*ready)(), void (*stopping)()) {
        Check(statuses.size() == 1 && statuses.back().dwCurrentState == SERVICE_START_PENDING,
            "initialization must start after publishing START_PENDING");
        if (scenario == Startup::MissingConfig) {
            cleanupComplete = true;
            return ERROR_INVALID_DATA;
        }
        if (scenario == Startup::Exception) throw std::runtime_error("test runtime failure");

        Check(ready(), "prepared runtime must be allowed to report ready");
        if (scenario == Startup::Ready) {
            for (DWORD code : {129u, 128u, 130u})
                Check(handler(code, 0, nullptr, nullptr) == NO_ERROR && lastCommand == code && !stopRequested &&
                    statuses.back().dwCurrentState == SERVICE_RUNNING, "tunnel control stopped the service");
            Check(handler(131, 0, nullptr, nullptr) == ERROR_CALL_NOT_IMPLEMENTED, "unknown control accepted");
            Check(handler(SERVICE_CONTROL_STOP, 0, nullptr, nullptr) == NO_ERROR && stopRequested,
                "a running service must accept STOP");
            Check(handler(129, 0, nullptr, nullptr) == ERROR_SERVICE_CANNOT_ACCEPT_CTRL, "control during shutdown");
        }
        stopping();
        Stop();
        return scenario == Startup::RuntimeFailure ? ERROR_GEN_FAILURE : ERROR_SUCCESS;
    }

    void Stop() {
        Check(statuses.back().dwCurrentState == SERVICE_STOP_PENDING, "runtime cleanup must precede STOPPED");
        cleanupComplete = true;
    }

    void RequestStop() { stopRequested = true; }
    DWORD lastCommand = 0;
    DWORD RequestTunnelCommand(DWORD code) { lastCommand = code; return NO_ERROR; }
    FakeLogger& GetLogger() { return logger; }

private:
    bool stopRequested = false;
    FakeLogger logger;
};

SERVICE_STATUS_HANDLE WINAPI FakeRegister(LPCWSTR name, LPHANDLER_FUNCTION_EX callback, LPVOID) {
    Check(std::wstring(name) == L"MigaClient", "unexpected registration name");
    handler = callback;
    return reinterpret_cast<SERVICE_STATUS_HANDLE>(1);
}

BOOL WINAPI FakeSetStatus(SERVICE_STATUS_HANDLE handle, LPSERVICE_STATUS status) {
    Check(handle == reinterpret_cast<SERVICE_STATUS_HANDLE>(1), "invalid status handle");
    Check(statuses.empty() || statuses.back().dwCurrentState != SERVICE_STOPPED, "status published after STOPPED");
    if (status->dwCurrentState == SERVICE_STOPPED)
        Check(cleanupComplete && logDrained && status->dwCheckPoint == 0 && status->dwWaitHint == 0,
            "terminal status must follow runtime and log cleanup");
    if (status->dwCurrentState == SERVICE_RUNNING)
        Check(status->dwControlsAccepted == SERVICE_ACCEPT_STOP, "RUNNING must accept STOP");
    else
        Check(status->dwControlsAccepted == 0, "unexpected control outside RUNNING");
    statuses.push_back(*status);
    return TRUE;
}

BOOL WINAPI FakeDispatch(const SERVICE_TABLE_ENTRYW* serviceTable) {
    Check(std::wstring(serviceTable[0].lpServiceName) == L"MigaClient", "dispatcher did not receive normal service entry");
    serviceTable[0].lpServiceProc(0, nullptr);
    if (statuses.back().dwCurrentState == SERVICE_STOPPED)
        Check(handler(SERVICE_CONTROL_INTERROGATE, 0, nullptr, nullptr) == NO_ERROR, "interrogate failed");
    return TRUE;
}

SC_HANDLE WINAPI FakeOpenManager(LPCWSTR, LPCWSTR, DWORD) { return reinterpret_cast<SC_HANDLE>(2); }
SC_HANDLE WINAPI FakeOpenService(SC_HANDLE, LPCWSTR, DWORD) { return reinterpret_cast<SC_HANDLE>(3); }
BOOL WINAPI FakeClose(SC_HANDLE) { return TRUE; }
HMODULE WINAPI FakeLoadLibrary(LPCWSTR) { return nullptr; }
}

FakeClient* fakeClient;

namespace miga::service {
bool ConfigureRecovery(SC_HANDLE service, const RecoveryApi&) {
    Check(service == reinterpret_cast<SC_HANDLE>(3), "expected service handle for recovery");
    return true;
}
}

static BOOL FakeSecurity(SC_HANDLE, SECURITY_INFORMATION info, PSECURITY_DESCRIPTOR descriptor) {
    Check(info == DACL_SECURITY_INFORMATION && IsValidSecurityDescriptor(descriptor), "invalid service DACL");
    return TRUE;
}

#define SetServiceObjectSecurity FakeSecurity
#define CMigaClient FakeClient
#define g_Client fakeClient
#define RegisterServiceCtrlHandlerExW FakeRegister
#define SetServiceStatus FakeSetStatus
#define StartServiceCtrlDispatcherW FakeDispatch
#define OpenSCManagerW FakeOpenManager
#define OpenServiceW FakeOpenService
#define CloseServiceHandle FakeClose
#define LoadLibraryW FakeLoadLibrary
#include "../src/ServiceManager.cpp"

int main() {
    try {
        auto checkScenario = [](Startup next, const std::vector<DWORD>& expected, DWORD expectedError) {
            scenario = next;
            statuses.clear();
            cleanupComplete = false;
            logDrained = false;
            FakeClient client;
            fakeClient = &client;
            Check(ServiceManager::Run(), "service dispatcher did not run");
            Check(statuses.size() == expected.size(), "wrong number of SCM statuses");
            for (size_t i = 0; i < expected.size(); ++i)
                Check(statuses[i].dwCurrentState == expected[i], "unexpected SCM state transition");
            Check(statuses.back().dwWin32ExitCode == expectedError && statuses.back().dwServiceSpecificExitCode == 0,
                "SCM did not receive the final Win32 exit code");
        };

        checkScenario(Startup::MissingConfig, {SERVICE_START_PENDING, SERVICE_STOPPED}, ERROR_INVALID_DATA);
        checkScenario(Startup::Ready, {SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED}, ERROR_SUCCESS);
        checkScenario(Startup::RuntimeFailure,
            {SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED}, ERROR_GEN_FAILURE);
        checkScenario(Startup::Exception, {SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED}, ERROR_UNHANDLED_EXCEPTION);
        std::cout << "service lifecycle: missing config, ready and stopped, runtime failure, and exception passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
