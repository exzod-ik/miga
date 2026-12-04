#include "ServiceRecovery.h"
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

void Check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

struct Recorded {
    int calls = 0;
    DWORD reset = 0;
    std::vector<SC_ACTION> actions;
    bool fail = false;
};

Recorded recorded;

BOOL WINAPI FakeChangeServiceConfig2W(SC_HANDLE service, DWORD level, LPVOID info) {
    ++recorded.calls;
    Check(service == reinterpret_cast<SC_HANDLE>(1), "unexpected service handle");
    Check(level == SERVICE_CONFIG_FAILURE_ACTIONS, "only failure actions may be configured");
    auto* failure = static_cast<SERVICE_FAILURE_ACTIONSW*>(info);
    Check(failure != nullptr, "missing failure actions");
    recorded.reset = failure->dwResetPeriod;
    recorded.actions.assign(failure->lpsaActions, failure->lpsaActions + failure->cActions);
    if (recorded.fail) {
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
    Check(recorded.calls == 1, "exactly one ChangeServiceConfig2 call");
    Check(recorded.reset == 3600, "reset period is one hour");
    Check(recorded.actions.size() == 3, "three bounded actions");
    Check(recorded.actions[0].Type == SC_ACTION_RESTART && recorded.actions[0].Delay == 5000,
        "first failure restarts after five seconds");
    Check(recorded.actions[1].Type == SC_ACTION_RESTART && recorded.actions[1].Delay == 30000,
        "second failure restarts after thirty seconds");
    Check(recorded.actions[2].Type == SC_ACTION_NONE, "last action stops the restart loop");

    recorded = {};
    Check(configure(), "recovery configuration is repeatable");
    Check(recorded.calls == 1 && recorded.actions.size() == 3, "repeat call has the same shape");

    recorded = {};
    recorded.fail = true;
    Check(!configure(), "change failure is propagated");
    Check(GetLastError() == ERROR_ACCESS_DENIED, "change error is preserved");

    recorded = {};
    Check(!miga::service::ConfigureRecovery(nullptr, api), "null service is rejected");
    Check(GetLastError() == ERROR_INVALID_HANDLE, "null service reports an invalid handle");
    Check(recorded.calls == 0, "null service does not reach SCM");

    std::cout << "service recovery tests passed\n";
}
