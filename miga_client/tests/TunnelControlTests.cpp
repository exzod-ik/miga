#include <winsock2.h>
#include "MigaClient.h"
#include "ServiceManager.h"
#include "TunnelControl.h"
#include "ProtocolProfiles.h"
#include <filesystem>
#include <future>

namespace {
std::mutex gate;
std::condition_variable changed;
std::wstring mode;
std::wstring state;
std::string events;
bool running = false;
bool configured = false;
bool flushOk = true;

void Check(bool value, const char* reason) {
    if (!value) { std::cerr << reason << std::endl; std::exit(1); }
}

void Await(const std::wstring& expected) {
    std::unique_lock lock(gate);
    Check(changed.wait_for(lock, std::chrono::seconds(3), [&] { return state.ends_with(expected); }),
        "tunnel did not publish the expected transition");
}
}

namespace miga::service {
std::wstring TestRead(const wchar_t*) { return mode; }
DWORD TestWrite(const wchar_t* name, const std::wstring& value) {
    std::lock_guard lock(gate);
    if (std::wstring(name) == L"Mode") mode = value;
    else state = value;
    changed.notify_one();
    return ERROR_SUCCESS;
}
}

#define ReadSetting TestRead
#define WriteSetting TestWrite
#include "../src/MigaClient.cpp"

Logger::Logger() = default;
Logger::~Logger() = default;
void Logger::log(int, const std::string&, std::chrono::system_clock::time_point) {}
void Logger::enable(int, bool) {}
void Logger::startAsync() {}
ConfigManager::ConfigManager(Logger*, std::function<bool(const std::string&, miga::runtime::ProfileEndpoint&)>) {}
bool ConfigManager::Load(const std::string&) { m_Revision = "test"; return configured; }
int ConfigManager::GetLogLevel() const { return 0; }
struct NetworkRuntime::Impl {};
NetworkRuntime::NetworkRuntime(ConfigManager*, Logger*) {}
NetworkRuntime::~NetworkRuntime() = default;
bool NetworkRuntime::Start() { return false; }
bool NetworkRuntime::StartFromConfig() { events += "start "; running = true; return true; }
void NetworkRuntime::Stop() { events += "stop "; running = false; }
bool NetworkRuntime::IsRunning() const { return running; }
bool NetworkRuntime::IsFullRouting() const { return false; }
bool NetworkRuntime::ReloadConfig(const std::string&, std::string* revision) {
    events += "reload "; *revision = "updated"; return true;
}
void NetworkRuntime::RememberNegotiatedProfiles(std::unordered_set<std::string>&) const {}
bool ServiceManager::FlushDnsCache() { events += "flush "; return flushOk; }
ProtocolProfiles::~ProtocolProfiles() = default;
void ProtocolProfiles::StartStorage() {}
void ProtocolProfiles::Stop() {}

int main() {
    namespace fs = std::filesystem;
    const auto path = fs::path("tunnel-test-" + std::to_string(GetCurrentProcessId()));
    Check(fs::create_directory(path), "test directory");
    fs::current_path(path);
    CMigaClient client;
    auto service = std::async(std::launch::async, [&] { return client.RunService([] { return true; }, [] {}); });
    Await(L":1:1:0");
    Check(events.empty(), "idle controller touched the network");
    auto send = [&](DWORD command) { Check(!client.RequestTunnelCommand(command), "control rejected"); };
    send(129);
    Await(L":3:1:13");
    Check(!running && mode == L"stopped", "missing configuration");
    configured = true;
    events.clear();
    send(129);
    Await(L":5:4:0");
    Check(events == "start flush " && fs::exists(appliedConfig) && mode == L"running", "start DNS or receipt");
    send(128);
    Await(L":6:4:0");
    send(130);
    Await(L":8:1:0");
    Check(events == "start flush reload flush stop flush " && !fs::exists(appliedConfig) && mode == L"stopped",
        "stop must flush DNS after network shutdown");
    flushOk = false;
    send(129);
    Await(L":10:1:31");
    Check(!running && !fs::exists(appliedConfig), "failed flush must not confirm startup");
    flushOk = true;
    events.clear();
    send(129);
    Await(L":12:4:0");
    client.RequestStop();
    Check(service.get() == ERROR_SUCCESS && mode == L"running" && events == "start flush stop flush ",
        "SCM shutdown must preserve desired state and flush DNS");
    fs::current_path("..");
    Check(fs::remove(path), "receipt cleanup");
    std::cout << "Tunnel control, retries, DNS ordering, receipts and SCM shutdown passed\n";
}
