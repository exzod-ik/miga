#include "WindowsProcessIdentity.h"
#include <string_view>

ProcessOwner LoadWindowsProcessIdentity(uint32_t processId) {
    std::shared_ptr<void> handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
        FALSE, processId), [](void* value) { if (value) CloseHandle(value); });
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
    return std::make_shared<const ProcessIdentity>(processId, std::move(alive), std::move(readName));
}
