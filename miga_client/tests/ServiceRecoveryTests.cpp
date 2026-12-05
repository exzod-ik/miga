#include "ServiceRecovery.h"
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

void Check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

struct Recorded {
    std::vector<DWORD> levels;
    DWORD reset = 0;
    std::vector<SC_ACTION> actions;
    bool recoverOnReportedError = false;
    DWORD failingLevel = 0;
};

Recorded recorded;

BOOL WINAPI FakeChangeServiceConfig2W(SC_HANDLE service, DWORD level, LPVOID info) {
    Check(service == reinterpret_cast<SC_HANDLE>(1), "unexpected service handle");
    Check(info != nullptr, "missing recovery configuration");
    recorded.levels.push_back(level);
    if (level == SERVICE_CONFIG_FAILURE_ACTIONS) {
        auto* failure = static_cast<SERVICE_FAILURE_ACTIONSW*>(info);
        recorded.reset = failure->dwResetPeriod;
        recorded.actions.assign(failure->lpsaActions, failure->lpsaActions + failure->cActions);
    } else if (level == SERVICE_CONFIG_FAILURE_ACTIONS_FLAG) {
        recorded.recoverOnReportedError = static_cast<SERVICE_FAILURE_ACTIONS_FLAG*>(info)->fFailureActionsOnNonCrashFailures != FALSE;
    } else {
        Check(false, "unexpected service configuration");
    }
    if (level == recorded.failingLevel) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return TRUE;
}

}

int main() {
    miga::service::RecoveryApi api;
    api.change = FakeChangeServiceConfig2W;
    const auto service = reinterpret_cast<SC_HANDLE>(1);
    const auto configure = [&] {
        return miga::service::ConfigureRecovery(service, api);
    };

    recorded = {};
    Check(configure(), "recovery actions are configured");
    const std::vector<DWORD> expectedLevels{SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG};
    Check(recorded.levels == expectedLevels && recorded.recoverOnReportedError,
        "recovery applies to crashes and reported errors");
    Check(recorded.reset == 3600, "reset period is one hour");
    Check(recorded.actions.size() == 3, "three bounded actions");
    Check(recorded.actions[0].Type == SC_ACTION_RESTART && recorded.actions[0].Delay == 5000,
        "first failure restarts after five seconds");
    Check(recorded.actions[1].Type == SC_ACTION_RESTART && recorded.actions[1].Delay == 30000,
        "second failure restarts after thirty seconds");
    Check(recorded.actions[2].Type == SC_ACTION_NONE, "last action stops the restart loop");

    recorded = {};
    Check(configure(), "recovery configuration is repeatable");
    Check(recorded.levels == expectedLevels && recorded.actions.size() == 3 && recorded.recoverOnReportedError,
        "repeat call has the same shape");

    recorded = {};
    recorded.failingLevel = SERVICE_CONFIG_FAILURE_ACTIONS;
    Check(!configure(), "failure to set actions is propagated");
    Check(GetLastError() == ERROR_ACCESS_DENIED && recorded.levels.size() == 1, "actions failure stops configuration");

    recorded = {};
    recorded.failingLevel = SERVICE_CONFIG_FAILURE_ACTIONS_FLAG;
    Check(!configure(), "failure to enable recovery on reported errors is propagated");
    Check(GetLastError() == ERROR_ACCESS_DENIED && recorded.levels == expectedLevels, "flag error is preserved");

    recorded = {};
    Check(!miga::service::ConfigureRecovery(nullptr, api), "null service is rejected");
    Check(GetLastError() == ERROR_INVALID_HANDLE, "null service reports an invalid handle");
    Check(recorded.levels.empty(), "null service does not reach SCM");

    std::cout << "service recovery tests passed\n";
}
