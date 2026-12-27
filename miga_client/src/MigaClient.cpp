#include <winsock2.h>
#include "MigaClient.h"
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "ServiceManager.h"
#include "TunnelControl.h"
#include "ProtocolProfiles.h"
#include <chrono>
#include <fstream>

using namespace std;

namespace {
const wchar_t* CaptureSuffix(miga::runtime::CaptureState capture) {
    using miga::runtime::CaptureState;
    switch (capture) {
    case CaptureState::Missing: return L":Missing";
    case CaptureState::Conflict: return L":Conflict";
    case CaptureState::Incompatible: return L":Incompatible";
    case CaptureState::SetupFailed: return L":SetupFailed";
    case CaptureState::ReaderStopped: return L":ReaderStopped";
    case CaptureState::Lost: return L":Lost";
    case CaptureState::WaitingNetwork: return L":WaitingNetwork";
    default: return L"";
    }
}

constexpr wchar_t appliedConfig[] = L"config.applied.sha256";
constexpr wchar_t temporaryReceipt[] = L"config.applied.sha256.tmp";

bool RecordAppliedConfig(const std::string& revision, bool fullRouting) {
    std::ofstream receipt(temporaryReceipt, std::ios::binary | std::ios::trunc);
    static unsigned long long sequence = 0;
    receipt << revision << '\n' << GetCurrentProcessId() << ':' << ++sequence
        << "\nrouting_mode=" << (fullRouting ? "full" : "split");
    receipt.close();
    if (receipt && MoveFileExW(temporaryReceipt, appliedConfig, MOVEFILE_REPLACE_EXISTING))
        return true;
    DeleteFileW(temporaryReceipt);
    return false;
}
}

CMigaClient::CMigaClient()
    : m_Config(&m_Logger)
    , m_NetworkRuntime(&m_Config, &m_Logger) {
    m_Logger.log(LOGGER_LEVEL_INFO, "client_created");
}

CMigaClient::~CMigaClient() {
    Stop();
    m_Logger.log(LOGGER_LEVEL_INFO, "client_destroyed");
}

bool CMigaClient::Initialize(const string& configPath, bool consoleOutput) {
    m_Logger.log(LOGGER_LEVEL_INFO, "client_initializing");

    if (!m_Config.Load(configPath)) {
        m_Logger.log(LOGGER_LEVEL_ERROR, "config_load_failed");
        return false;
    }

    m_Logger.enable(m_Config.GetLogLevel(), consoleOutput);
    m_Logger.startAsync();

    m_Logger.log(LOGGER_LEVEL_INFO, "client_initialized");
    return true;
}

void CMigaClient::RunConsole() {
    m_Logger.log(LOGGER_LEVEL_INFO, "client_starting mode=console");

    if (!m_NetworkRuntime.Start())
        return;

    m_Logger.log(LOGGER_LEVEL_INFO, "client_running mode=console stop_action=press_enter");
    cin.get();

    Stop();
}

std::uint32_t CMigaClient::StartTunnel() {
    if (!Initialize(CONFIG_FILE_NAME, false)) return ERROR_INVALID_DATA;
    if (!m_NetworkRuntime.StartFromConfig()) return ERROR_NOT_READY;
    if (!ServiceManager::FlushDnsCache()) {
        m_Logger.log(LOGGER_LEVEL_WARNING, "dns_cache_flush_failed error=" + std::to_string(GetLastError()));
        return ERROR_GEN_FAILURE;
    }
    if (!RecordAppliedConfig(m_Config.GetRevision(), m_NetworkRuntime.IsFullRouting())) return ERROR_WRITE_FAULT;
    if (!m_NetworkRuntime.IsRunning()) return ERROR_NOT_READY;
    return miga::service::WriteSetting(L"Mode", L"running");
}

std::uint32_t CMigaClient::StopTunnel() {
    m_NetworkRuntime.Stop();
    m_RememberedNegotiations.clear();
    DeleteFileW(appliedConfig);
    if (ServiceManager::FlushDnsCache()) return ERROR_SUCCESS;
    const auto error = GetLastError();
    m_Logger.log(LOGGER_LEVEL_WARNING, "dns_cache_flush_failed error=" + std::to_string(error));
    return error ? error : ERROR_GEN_FAILURE;
}

void CMigaClient::NetworkAvailable() {
    std::lock_guard guard(m_ServiceMutex);
    m_NetworkAvailable = true;
    m_ServiceWake.notify_one();
}

std::uint32_t CMigaClient::RunService(bool (*reportReady)(), void (*reportStopping)()) {
    using namespace miga::service;
    DeleteFileW(appliedConfig);
    ProtocolProfiles storage;
    storage.StartStorage();
    using namespace miga::runtime;
    unsigned long long sequence = 0;
    CaptureState capture = CaptureState::Healthy;
    TunnelRecovery recovery;
    auto publish = [&](DWORD state, DWORD error = ERROR_SUCCESS) {
        return WriteSetting(L"Status", std::to_wstring(GetCurrentProcessId()) + L":" + std::to_wstring(++sequence)
            + L":" + std::to_wstring(state) + L":" + std::to_wstring(error) + CaptureSuffix(capture));
    };
    bool active = false;
    uint64_t nextCheck = 0;
    uint64_t rebindDeadline = 0;
    if (ReadSetting(L"Mode") == L"running") m_TunnelCommand = Connect;
    DWORD result = publish(m_TunnelCommand ? SERVICE_START_PENDING : SERVICE_STOPPED);
    if (result != ERROR_SUCCESS) return result;
    if (!reportReady()) return ERROR_NOT_READY;
    HANDLE availability = nullptr, link = nullptr;
    NotifyUnicastIpAddressChange(AF_INET, [](PVOID context, PMIB_UNICASTIPADDRESS_ROW row, MIB_NOTIFICATION_TYPE change) {
        if (row && change != MibDeleteInstance) static_cast<CMigaClient*>(context)->NetworkAvailable();
    }, this, FALSE, &availability);
    NotifyIpInterfaceChange(AF_INET, [](PVOID context, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE change) {
        if (row && row->Connected && change != MibDeleteInstance) static_cast<CMigaClient*>(context)->NetworkAvailable();
    }, this, FALSE, &link);
    std::unique_lock lock(m_ServiceMutex);
    while (!m_StopRequested) {
        m_ServiceWake.wait_for(lock, std::chrono::milliseconds(active ? 250 : 1000), [this] { return m_StopRequested || m_TunnelCommand || m_NetworkAvailable; });
        if (m_StopRequested) break;
        const auto command = m_TunnelCommand;
        const bool available = m_NetworkAvailable && capture == CaptureState::WaitingNetwork;
        m_NetworkAvailable = false;
        m_TunnelCommand = 0;
        m_CommandBusy = command != 0;
        lock.unlock();
        DWORD error = ERROR_SUCCESS;
        const auto now = GetTickCount64();
        const bool pending = !active && capture != CaptureState::Healthy;
        const bool retry = !command && pending && (recovery.Due(now, available) ||
            ((capture == CaptureState::Conflict || capture == CaptureState::Incompatible) &&
                now >= nextCheck && m_NetworkRuntime.CanRetryCapture()));
        if (pending && now >= nextCheck) nextCheck = now + 2000;
        if (retry || (command == Connect && !active && !pending)) {
            if (!retry) {
                result = publish(SERVICE_START_PENDING);
                if (result != ERROR_SUCCESS) break;
            }
            error = StartTunnel();
            active = error == ERROR_SUCCESS;
            capture = error == ERROR_NOT_READY ? m_NetworkRuntime.CheckCapture() : CaptureState::Healthy;
            if (!active) {
                StopTunnel();
                if (capture != CaptureState::Healthy && WriteSetting(L"Mode", L"running") == ERROR_SUCCESS) {
                    recovery.Failed(capture, GetTickCount64());
                    error = ERROR_SUCCESS;
                } else {
                    capture = CaptureState::Healthy;
                    WriteSetting(L"Mode", L"stopped");
                }
            }
            if (capture == CaptureState::Healthy) recovery.Reset();
        } else if (command == Disconnect && (active || pending)) {
            result = publish(SERVICE_STOP_PENDING);
            if (result != ERROR_SUCCESS) break;
            error = WriteSetting(L"Mode", L"stopped");
            if (error == ERROR_SUCCESS) {
                recovery.Reset();
                capture = CaptureState::Healthy;
                if (active) error = StopTunnel();
                active = false;
            }
        } else if (command == Reload && active) {
            error = ReloadConfig();
        } else if (command == Reload && pending) {
            error = ERROR_NOT_READY;
        } else if (!command && active) {
            const auto previous = capture;
            capture = m_NetworkRuntime.CheckCapture();
            if (capture != previous) result = publish(SERVICE_RUNNING);
            if (capture == CaptureState::Lost && previous != capture) rebindDeadline = now + 2000;
            if (capture == CaptureState::WaitingNetwork ||
                (capture == CaptureState::Lost && now < rebindDeadline)) {
                nextCheck = now;
            } else if (capture != CaptureState::Healthy) {
                StopTunnel();
                active = false;
                recovery.Failed(capture, GetTickCount64());
            } else if (now >= nextCheck) {
                RememberNegotiatedProtocols();
                nextCheck = now + 1000;
            }
        }
        lock.lock();
        if (command || retry) result = publish(active || capture != CaptureState::Healthy ? SERVICE_RUNNING : SERVICE_STOPPED, error);
        m_CommandBusy = false;
        if (result != ERROR_SUCCESS) break;
    }
    if (lock.owns_lock()) lock.unlock();
    if (availability) CancelMibChangeNotify2(availability);
    if (link) CancelMibChangeNotify2(link);
    reportStopping();
    storage.Stop();
    if (active) StopTunnel();
    return result;
}

void CMigaClient::Stop() {
    RequestStop();
    m_Logger.log(LOGGER_LEVEL_INFO, "client_stopping");
    m_NetworkRuntime.Stop();
    m_Logger.log(LOGGER_LEVEL_INFO, "client_stopped");
}

void CMigaClient::RequestStop() {
    {
        std::lock_guard lock(m_ServiceMutex);
        m_StopRequested = true;
    }
    m_ServiceWake.notify_one();
}

std::uint32_t CMigaClient::RequestTunnelCommand(std::uint32_t command) {
    {
        std::lock_guard lock(m_ServiceMutex);
        if (m_StopRequested || m_CommandBusy || m_TunnelCommand) return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
        m_TunnelCommand = command;
    }
    m_ServiceWake.notify_one();
    return NO_ERROR;
}

void CMigaClient::RememberNegotiatedProtocols() {
    m_NetworkRuntime.RememberNegotiatedProfiles(m_RememberedNegotiations);
}

std::uint32_t CMigaClient::ReloadConfig() {
    m_Logger.log(LOGGER_LEVEL_INFO, "config_reloading");
    std::string revision;
    if (!m_NetworkRuntime.ReloadConfig(CONFIG_FILE_NAME, &revision)) {
        m_Logger.log(LOGGER_LEVEL_ERROR, "config_reload_failed");
        return ERROR_INVALID_DATA;
    }
    if (!ServiceManager::FlushDnsCache()) {
        const auto error = GetLastError();
        m_Logger.log(LOGGER_LEVEL_WARNING, "dns_cache_flush_failed error=" + std::to_string(error));
    }
    if (!RecordAppliedConfig(revision, m_NetworkRuntime.IsFullRouting())) {
        m_Logger.log(LOGGER_LEVEL_ERROR, "config_receipt_write_failed");
        return ERROR_WRITE_FAULT;
    }
    m_Logger.log(LOGGER_LEVEL_INFO, "config_reloaded");
    return ERROR_SUCCESS;
}
extern CMigaClient* g_Client;

Logger& CMigaClient::GetLogger() { return m_Logger; }
