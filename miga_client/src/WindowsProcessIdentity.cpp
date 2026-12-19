#include "WindowsProcessIdentity.h"
#include <string_view>

namespace {
std::shared_ptr<void> OpenIdentityHandle(uint32_t processId) {
    return {OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, processId),
            [](void* value) { if (value) CloseHandle(value); }};
}

bool InstalledAgent(const std::shared_ptr<void>& handle) {
    static const auto agentPath = [] {
        wchar_t path[32768];
        const DWORD size = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
        if (!size || size >= ARRAYSIZE(path)) return std::wstring();
        const std::wstring_view module(path, size);
        const auto slash = module.find_last_of(L"\\/");
        return slash == std::wstring_view::npos ? std::wstring() :
            std::wstring(module.substr(0, slash + 1)) + L"MIGA.exe";
    }();
    wchar_t path[32768];
    DWORD size = ARRAYSIZE(path);
    if (agentPath.empty() || !QueryFullProcessImageNameW(handle.get(), 0, path, &size) ||
        _wcsicmp(path, agentPath.c_str()) != 0)
        return false;
    return true;
}

ProcessOwner LoadIdentity(uint32_t processId, const std::shared_ptr<void>& handle) {
    auto alive = [handle] { return handle && WaitForSingleObject(handle.get(), 0) == WAIT_TIMEOUT; };
    auto readName = [handle]() -> std::string {
        if (!handle) return "unknown";
        wchar_t path[32768];
        DWORD length = static_cast<DWORD>(sizeof(path) / sizeof(path[0]));
        if (!QueryFullProcessImageNameW(handle.get(), 0, path, &length)) return "unknown";
        std::wstring_view filename(path, length);
        const auto pos = filename.find_last_of(L"\\/");
        if (pos != std::wstring_view::npos) filename.remove_prefix(pos + 1);
        const int characters = static_cast<int>(filename.size());
        const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, filename.data(), characters,
            nullptr, 0, nullptr, nullptr);
        if (bytes == 0) return "unknown";
        std::string utf8(bytes, '\0');
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, filename.data(), characters,
            utf8.data(), bytes, nullptr, nullptr)) return "unknown";
        return utf8;
    };
    FILETIME start{}, end{}, kernel{}, user{};
    if (handle && !GetProcessTimes(handle.get(), &start, &end, &kernel, &user)) start = {};
    const auto created = (static_cast<uint64_t>(start.dwHighDateTime) << 32) | start.dwLowDateTime;
    return std::make_shared<const ProcessIdentity>(processId, std::move(alive), std::move(readName), created,
        [handle] { return InstalledAgent(handle); });
}
}

ProcessOwner LoadWindowsProcessIdentity(uint32_t processId) {
    return LoadIdentity(processId, OpenIdentityHandle(processId));
}

ProcessOwner LoadInstalledMigaAgentIdentity(uint32_t processId) {
    const auto handle = OpenIdentityHandle(processId);
    if (!handle) return {};
    auto process = LoadIdentity(processId, handle);
    return process->IsInstalledAgent() ? process : ProcessOwner{};
}
