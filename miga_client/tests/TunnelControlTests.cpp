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
std::wstring publishedStatus;
std::string events;
bool running = false;
std::atomic<miga::runtime::CaptureState> simulatedCapture;
bool configured = false;
bool flushOk = true;

void Check(bool value, const char* reason) {
    if (!value) { std::cerr << reason << std::endl; std::exit(1); }
}

void Await(const std::wstring& expected) {
    std::unique_lock lock(gate);
    Check(changed.wait_for(lock, std::chrono::seconds(3), [&] { return publishedStatus.ends_with(expected); }),
        "tunnel did not publish the expected transition");
}
}

namespace miga::service {
std::wstring TestRead(const wchar_t*) { return mode; }
DWORD TestWrite(const wchar_t* name, const std::wstring& value) {
    std::lock_guard lock(gate);
    if (std::wstring(name) == L"Mode") mode = value;
    else publishedStatus = value;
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
bool NetworkRuntime::StartFromConfig() {
    events += "start ";
    running = simulatedCapture == miga::runtime::CaptureState::Healthy;
    return running;
}
void NetworkRuntime::Stop() { events += "stop "; running = false; }
bool NetworkRuntime::IsRunning() const { return running; }
miga::runtime::CaptureState NetworkRuntime::CheckCapture() { return simulatedCapture.load(); }
bool NetworkRuntime::CanRetryCapture() { return simulatedCapture.load() == miga::runtime::CaptureState::Healthy; }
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
    simulatedCapture = miga::runtime::CaptureState::ReaderStopped;
    Await(L":13:4:0:ReaderStopped");
    simulatedCapture = miga::runtime::CaptureState::Healthy;
    Await(L":14:4:0");
    Check(events == "start flush stop flush start flush ", "reader recovery");
    simulatedCapture = miga::runtime::CaptureState::Conflict;
    Await(L":15:4:0:Conflict");
    send(130);
    Await(L":17:1:0");
    simulatedCapture = miga::runtime::CaptureState::Healthy;
    Check(!running && mode == L"stopped" && !fs::exists(appliedConfig), "recovery was not cancelled");
    events.clear();
    simulatedCapture = miga::runtime::CaptureState::Conflict;
    send(129);
    Await(L":19:4:0:Conflict");
    Check(!running && !fs::exists(appliedConfig), "conflicting startup published a receipt");
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    simulatedCapture = miga::runtime::CaptureState::Healthy;
    Await(L":20:4:0");
    Check(running && fs::exists(appliedConfig), "startup did not recover after conflict");
    simulatedCapture = miga::runtime::CaptureState::Lost;
    Await(L":21:4:0:Lost");
    std::this_thread::sleep_for(std::chrono::milliseconds(350));
    simulatedCapture = miga::runtime::CaptureState::WaitingNetwork;
    Await(L":22:4:0:WaitingNetwork");
    std::this_thread::sleep_for(std::chrono::milliseconds(1300));
    simulatedCapture = miga::runtime::CaptureState::Healthy;
    Await(L":23:4:0");
    Check(running && events == "start stop flush start flush ", "link loss restarted established sessions");
    client.RequestStop();
    Check(service.get() == ERROR_SUCCESS && mode == L"running" && events == "start stop flush start flush stop flush ",
        "SCM shutdown must preserve desired state and flush DNS");
    fs::current_path("..");
    Check(fs::remove(path), "receipt cleanup");
    std::cout << "Tunnel control, retries, DNS ordering, receipts and SCM shutdown passed\n";
}
