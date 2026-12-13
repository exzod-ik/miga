#pragma once

#include <windows.h>
#include <sddl.h>
#include <string>

namespace miga::service {
constexpr DWORD Reload = 128;
constexpr DWORD Connect = 129;
constexpr DWORD Disconnect = 130;
constexpr wchar_t ControlKey[] = L"SOFTWARE\\MIGA\\Tunnel";

inline std::wstring ReadSetting(const wchar_t* name) {
    wchar_t value[256]{};
    DWORD bytes = sizeof(value);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, ControlKey, name, RRF_RT_REG_SZ, nullptr, value, &bytes) != ERROR_SUCCESS)
        return {};
    return value;
}

inline DWORD WriteSetting(const wchar_t* name, const std::wstring& value) {
    return RegSetKeyValueW(HKEY_LOCAL_MACHINE, ControlKey, name, REG_SZ, value.c_str(),
        static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
}

inline std::wstring OperatorSid() {
    const auto value = ReadSetting(L"OperatorSid");
    PSID sid = nullptr;
    if (!value.starts_with(L"S-1-") || !ConvertStringSidToSidW(value.c_str(), &sid)) return {};
    LPWSTR canonical = nullptr;
    const bool valid = ConvertSidToStringSidW(sid, &canonical) && value == canonical;
    LocalFree(canonical);
    LocalFree(sid);
    return valid ? value : std::wstring{};
}

inline bool ControlDescriptor(bool service, PSECURITY_DESCRIPTOR* descriptor) {
    const auto sid = OperatorSid();
    std::wstring acl = service ? L"D:P(D;;0x100;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)" : L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    if (!sid.empty()) acl += (service ? L"(A;;0x104;;;" : L"(A;;GRGW;;;") + sid + L")";
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, descriptor, nullptr) != FALSE;
}
}
