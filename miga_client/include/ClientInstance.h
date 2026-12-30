#pragma once

#include <windows.h>

class ClientInstance final {
    HANDLE handle = nullptr;
    DWORD error = ERROR_SUCCESS;
public:
    explicit ClientInstance(const wchar_t* name = L"Global\\MIGA.Client.NetworkRuntime") {
        SetLastError(ERROR_SUCCESS);
        handle = CreateMutexExW(nullptr, name, 0, SYNCHRONIZE);
        const DWORD status = GetLastError();
        if (!handle || status == ERROR_ALREADY_EXISTS) {
            error = status;
            if (handle) CloseHandle(handle);
            handle = nullptr;
        }
    }
    ClientInstance(const ClientInstance&) = delete;
    ClientInstance& operator=(const ClientInstance&) = delete;
    ~ClientInstance() { if (handle) CloseHandle(handle); }
    DWORD Error() const { return error; }
};
