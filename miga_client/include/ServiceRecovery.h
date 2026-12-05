#pragma once

#include <windows.h>
#include <winsvc.h>
#include <array>

namespace miga::service {

inline constexpr DWORD FailureResetPeriodSeconds = 3600;
inline constexpr std::array<SC_ACTION, 3> FailureActions{{
    {SC_ACTION_RESTART, 5000},
    {SC_ACTION_RESTART, 30000},
    {SC_ACTION_NONE, 0},
}};

struct RecoveryApi {
    decltype(&ChangeServiceConfig2W) change = &ChangeServiceConfig2W;
};

bool ConfigureRecovery(SC_HANDLE service, const RecoveryApi& api = {});

}
