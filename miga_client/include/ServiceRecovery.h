#pragma once

#include <windows.h>
#include <winsvc.h>
#include <array>

namespace miga::service {

// Bounded SCM recovery: three actions, then "take no action". SCM repeats the last
// action when a service fails again, so SC_ACTION_NONE is the stop condition that
// prevents an endless restart loop. A zero reset period would also make the actions
// repeat forever; keep it at one hour of stability before re-arming.
inline constexpr DWORD FailureResetPeriodSeconds = 3600;
inline constexpr std::array<SC_ACTION, 3> FailureActions{{
    {SC_ACTION_RESTART, 5000},
    {SC_ACTION_RESTART, 30000},
    {SC_ACTION_NONE, 0},
}};

struct RecoveryApi {
    decltype(&ChangeServiceConfig2W) change = &ChangeServiceConfig2W;
};

// Applies SERVICE_CONFIG_FAILURE_ACTIONS only. Deliberately does not set
// SERVICE_CONFIG_FAILURE_ACTIONS_FLAG: a fatal path in ServiceMain returns without
// publishing SERVICE_STOPPED, so SCM treats it as an abnormal termination immediately.
bool ConfigureRecovery(SC_HANDLE service, const RecoveryApi& api = {});

}
