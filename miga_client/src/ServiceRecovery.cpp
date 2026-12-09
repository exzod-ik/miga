#include "ServiceRecovery.h"

namespace miga::service {

bool ConfigureRecovery(SC_HANDLE service, const RecoveryApi& api) {
    if (!service) {
        SetLastError(ERROR_INVALID_HANDLE);
        return false;
    }
    std::array<SC_ACTION, FailureActions.size()> actions = FailureActions;
    SERVICE_FAILURE_ACTIONSW failure{};
    failure.dwResetPeriod = FailureResetPeriodSeconds;
    failure.cActions = static_cast<DWORD>(actions.size());
    failure.lpsaActions = actions.data();
    if (!api.change(service, SERVICE_CONFIG_FAILURE_ACTIONS, &failure)) return false;

    SERVICE_FAILURE_ACTIONS_FLAG flag{TRUE};
    return api.change(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag) != FALSE;
}

}
