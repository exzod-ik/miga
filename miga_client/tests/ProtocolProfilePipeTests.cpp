#include <winsock2.h>
#include <windows.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

namespace {
std::wstring isolatedName;
std::atomic<HANDLE> serverPipe{INVALID_HANDLE_VALUE};
HANDLE serverClosed = nullptr;
HANDLE CreateIsolatedPipe(LPCWSTR, DWORD openMode, DWORD pipeMode, DWORD instances, DWORD outputSize,
                          DWORD inputSize, DWORD timeout, LPSECURITY_ATTRIBUTES security) {
    assert(security && security->lpSecurityDescriptor);
    HANDLE pipe = CreateNamedPipeW(isolatedName.c_str(), openMode, pipeMode, instances, outputSize, inputSize, timeout, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) std::cerr << "pipe create error=" << GetLastError() << std::endl;
    serverPipe.store(pipe);
    return pipe;
}
BOOL CloseIsolatedHandle(HANDLE handle) {
    const bool matches = handle == serverPipe.load();
    const auto result = CloseHandle(handle);
    if (matches) SetEvent(serverClosed);
    return result;
}
}
#define CreateNamedPipeW CreateIsolatedPipe
#define CloseHandle CloseIsolatedHandle
#include "../src/ProtocolProfiles.cpp"
#undef CloseHandle
#undef CreateNamedPipeW

namespace {
HANDLE Connect() {
    const auto deadline = GetTickCount64() + 2000;
    while (GetTickCount64() < deadline) {
        auto pipe = CreateFileW(isolatedName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) return pipe;
        Sleep(1);
    }
    assert(false);
    return INVALID_HANDLE_VALUE;
}
void Send(HANDLE pipe, const std::string& request) {
    DWORD written = 0;
    assert(WriteFile(pipe, request.data(), static_cast<DWORD>(request.size()), &written, nullptr));
    assert(written == request.size());
}
DWORD Receive(HANDLE pipe, char (&data)[512]) {
    const auto deadline = GetTickCount64() + 2000;
    DWORD available = 0;
    while (available == 0 && GetTickCount64() < deadline) {
        assert(PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr));
        if (!available) Sleep(1);
    }
    DWORD count = 0;
    assert(available && ReadFile(pipe, data, sizeof(data), &count, nullptr));
    assert(WaitForSingleObject(serverClosed, 2000) == WAIT_OBJECT_0);
    return count;
}
void StopBounded(ProtocolProfiles& profiles) {
    const auto start = GetTickCount64();
    profiles.Stop();
    assert(GetTickCount64() - start < 1000);
}
}
int main() {
    isolatedName = L"\\\\.\\pipe\\MigaProfiles-regression-" + std::to_wstring(GetCurrentProcessId());
    serverClosed = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    assert(serverClosed);
    assert(miga::v2::Initialize());
    ProtocolProfiles profiles;
    std::atomic<int> attempts{0};
    std::atomic<int> adminRequests{0};
    std::atomic<int> boundAdminRequests{0};
    std::atomic<int> targetRequests{0};
    std::atomic<int> portTargetRequests{0};
    profiles.Start([](const std::string&) { return ProtocolProfiles::ProfileStatus{"ready", {}, 0, "3.0", true, 2, true, "ready"}; }, {}, [&](const std::string& profile, const std::string& action) {
        assert(profile == std::string(32, '0'));
        if (action.empty()) return std::string("try_legacy");
        if (action == "try_legacy") {
            ++attempts;
            return std::string("accepted");
        }
        return std::string();
    }, [&](const std::string& profile, const miga::v2::Id& operation, const miga::v2::Bytes& command) {
        ++adminRequests;
        assert(profile == std::string(32, 'a') && operation == miga::v2::Id{1});
        assert(nlohmann::json::parse(command).at("operation") == "list");
        return std::string(R"({"clients":[],"next":null})");
    }, {}, [&](uint32_t pid, const std::string& host, const std::string& profile) {
        assert(pid == GetCurrentProcessId() && host == "vps.example");
        ++targetRequests;
        return profile.empty() ? std::vector<std::string>{"192.0.2.20", "192.0.2.21"} :
            std::vector<std::string>{"192.0.2.30"};
    }, [&](const std::string& profile, const std::string& credential, const std::string& host) {
        ++portTargetRequests;
        return profile == std::string(32, 'a') && credential == std::string(32, 'b') && host == "vps.example";
    }, [&](const std::string& profile, const miga::v2::Id& operation, const miga::v2::Bytes& command,
           const miga::v2::Key& fingerprint, const miga::v2::Id& initiator) {
        ++boundAdminRequests;
        assert(profile == std::string(32, 'a') && operation == miga::v2::Id{1});
        assert(nlohmann::json::parse(command).at("operation") == "capabilities");
        assert(fingerprint.front() == 0xbb && fingerprint.back() == 0xbb && initiator.front() == 0xcc);
        return std::string(R"({"client_roles":true})");
    });
    for (int attempt = 0; attempt < 30; ++attempt) {
        HANDLE pipe = Connect();
        Send(pipe, "{\"operation\":\"status\",\"profile_id\":\"00000000000000000000000000000000\"}\n");
        char data[512]{};
        const auto count = Receive(pipe, data);
        const auto status = nlohmann::json::parse(data, data + count);
        assert(status.at("login_action") == "try_legacy" && status.at("ok") == true && status.at("state") == "ready");
        assert(status.at("protocol") == "3.0" && status.at("session_admin_ready") == true &&
            status.at("generation") == 2 && status.at("ipv6") == true && status.at("stage") == "ready");
        CloseHandle(pipe);
    }
    for (const auto* id : {"00000000000000000000000000000000", "../wrong"}) {
        const auto pipe = Connect();
        Send(pipe, std::string("{\"operation\":\"try_legacy\",\"profile_id\":\"") + id + "\"}\n");
        char data[512]{};
        const auto count = Receive(pipe, data);
        assert(std::string(data, count) == (std::string(id).size() == 32 ? "{\"ok\":true}\n" : "{\"ok\":false}\n"));
        CloseHandle(pipe);
    }
    assert(attempts.load() == 1);
    for (const auto* id : {"01000000000000000000000000000000", "00000000000000000000000000000000"}) {
        const auto pipe = Connect();
        const std::string profile(32, 'a');
        auto request = nlohmann::json{{"operation", "session_admin"}, {"profile_id", profile},
            {"operation_id", id}, {"command", {{"operation", "list"}}}};
        Send(pipe, request.dump() + "\n");
        char data[512]{};
        const auto count = Receive(pipe, data);
        const auto reply = nlohmann::json::parse(data, data + count);
        if (id[1] == '1') {
            assert(reply.at("profile_id") == profile);
            assert(reply.at("result").at("clients").empty() && reply.at("result").at("next").is_null());
        } else {
            assert(reply.at("error") == "invalid_request");
        }
        CloseHandle(pipe);
    }
    assert(adminRequests.load() == 1);
    for (const auto& fingerprint : {std::string(64, 'b'), std::string(63, 'b'), std::string(64, 'z')}) {
        const auto pipe = Connect();
        const auto request = nlohmann::json{{"operation", "session_admin_bound"}, {"profile_id", std::string(32, 'a')},
            {"operation_id", "01000000000000000000000000000000"}, {"server_key_sha256", fingerprint},
            {"client_id", std::string(32, 'c')}, {"command", {{"operation", "capabilities"}}}};
        Send(pipe, request.dump() + "\n");
        char data[512]{};
        const auto count = Receive(pipe, data);
        const auto reply = nlohmann::json::parse(data, data + count);
        if (fingerprint == std::string(64, 'b')) assert(reply.at("result").at("client_roles") == true);
        else assert(reply.at("error") == "invalid_request");
        CloseHandle(pipe);
    }
    assert(adminRequests.load() == 1 && boundAdminRequests.load() == 1);
    for (const auto& profile : {std::string(), std::string(32, 'a'), std::string("../wrong")}) {
        const auto pipe = Connect();
        const auto request = nlohmann::json{{"operation", "control_entry_target"}, {"profile_id", profile},
                                            {"host", "vps.example"}};
        Send(pipe, request.dump() + "\n");
        char data[512]{};
        const auto count = Receive(pipe, data);
        const auto reply = nlohmann::json::parse(data, data + count);
        if (profile.empty() || profile.size() == 32) {
            const auto expected = profile.empty() ? nlohmann::json::array({"192.0.2.20", "192.0.2.21"}) :
                nlohmann::json::array({"192.0.2.30"});
            assert(reply.at("ok") == true && reply.at("ipv4") == expected);
        }
        else
            assert(reply.at("error") == "control_entry_target_unavailable");
        CloseHandle(pipe);
    }
    assert(targetRequests.load() == 2);
    for (const auto* credential : {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "../wrong"}) {
        const auto pipe = Connect();
        const auto request = nlohmann::json{{"operation", "control_ports_target"}, {"profile_id", credential},
            {"session_profile_id", std::string(32, 'a')}, {"host", "vps.example"}};
        Send(pipe, request.dump() + "\n");
        char data[512]{};
        const auto count = Receive(pipe, data);
        assert(nlohmann::json::parse(data, data + count).at("ok") == (credential[0] == 'b'));
        CloseHandle(pipe);
    }
    assert(portTargetRequests.load() == 2);
    HANDLE disconnected = Connect();
    CloseHandle(disconnected);
    assert(WaitForSingleObject(serverClosed, 2000) == WAIT_OBJECT_0);
    HANDLE idle = Connect();
    StopBounded(profiles);
    CloseHandle(idle);
    profiles.Start();
    StopBounded(profiles);
    CloseHandle(serverClosed);
    std::cout << "Profile pipe delayed reads, repeated listeners, control entry target, disconnected peer and bounded stop passed\n";
}
