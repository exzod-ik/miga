#pragma once
#include <Windows.h>
#include <string>
#include <string_view>

namespace miga::runtime::lab253 {
class Reference {
    std::string key, state;
    bool pending = false;

public:
    template<class Apply, class Publish>
    void Process(std::string_view command, Apply apply, Publish publish) {
        if (command.size() < 35 || command.substr(0, 32).find_first_not_of("0123456789abcdef") != std::string_view::npos ||
            command[32] != ' ' || command[33] < '1' || command[33] > '7') return;
        const auto id = command.substr(0, 34);
        const bool on = command.substr(34) == " ON";
        if (!on && command.substr(34) != " OFF") return;
        if (id != key) {
            if (!key.empty() && state != "OFF") {
                publish(std::string(id) + " ERROR");
                return;
            }
            key = id;
            state.clear();
        }
        if (state.empty() || (!on && state == "ON")) {
            const bool ok = (!on && state.empty()) || apply(unsigned(command[33] - '0'), on);
            state = ok ? (on ? "ON" : "OFF") : "ERROR";
            pending = true;
        }
        if (pending) pending = !publish(key + " " + state);
    }

    template<class Apply>
    void Poll(Apply apply) {
        const auto file = CreateFileW(LR"(C:\Program Files\MIGA-253\reference.txt)", GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return;
        char buf[64];
        DWORD n = 0;
        const auto read = ReadFile(file, buf, sizeof(buf), &n, nullptr);
        CloseHandle(file);
        if (!read) return;
        Process(std::string_view(buf, n), apply, [](const std::string& ack) {
            constexpr auto tmp = LR"(C:\Program Files\MIGA-253\reference.ack.tmp)";
            constexpr auto path = LR"(C:\Program Files\MIGA-253\reference.ack)";
            const auto out = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (out == INVALID_HANDLE_VALUE) return false;
            DWORD written = 0;
            const auto ok = WriteFile(out, ack.data(), static_cast<DWORD>(ack.size()), &written, nullptr);
            return CloseHandle(out) && ok && written == ack.size() &&
                MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        });
    }
};
}
