#include <winsock2.h>
#include "MigaClient.h"
#include "ServiceManager.h"
#include "TunnelControl.h"
#include "ProtocolProfiles.h"
#include <chrono>
#include <fstream>

using namespace std;

namespace {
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

std::uint32_t CMigaClient::RunService(bool (*reportReady)(), void (*reportStopping)()) {
    using namespace miga::service;
    DeleteFileW(appliedConfig);
    ProtocolProfiles storage;
    storage.StartStorage();
    unsigned long long sequence = 0;
    auto publish = [&](DWORD state, DWORD error = ERROR_SUCCESS) {
        return WriteSetting(L"Status", std::to_wstring(GetCurrentProcessId()) + L":" + std::to_wstring(++sequence)
            + L":" + std::to_wstring(state) + L":" + std::to_wstring(error));
    };
    bool active = false;
    if (ReadSetting(L"Mode") == L"running") m_TunnelCommand = Connect;
    DWORD result = publish(m_TunnelCommand ? SERVICE_START_PENDING : SERVICE_STOPPED);
    if (result != ERROR_SUCCESS) return result;
    if (!reportReady()) return ERROR_NOT_READY;
    std::unique_lock lock(m_ServiceMutex);
    while (!m_StopRequested) {
        m_ServiceWake.wait_for(lock, std::chrono::seconds(1), [this] { return m_StopRequested || m_TunnelCommand; });
        if (m_StopRequested) break;
        const auto command = m_TunnelCommand;
        m_TunnelCommand = 0;
        m_CommandBusy = command != 0;
        lock.unlock();
        if (active && !m_NetworkRuntime.IsRunning()) {
            result = ERROR_GEN_FAILURE;
            break;
        }
        DWORD error = ERROR_SUCCESS;
        if (command == Connect && !active) {
            result = publish(SERVICE_START_PENDING);
            if (result != ERROR_SUCCESS) break;
            error = StartTunnel();
            active = error == ERROR_SUCCESS;
            if (!active) {
                StopTunnel();
                WriteSetting(L"Mode", L"stopped");
            }
        } else if (command == Disconnect && active) {
            result = publish(SERVICE_STOP_PENDING);
            if (result != ERROR_SUCCESS) break;
            error = WriteSetting(L"Mode", L"stopped");
            if (error == ERROR_SUCCESS) {
                error = StopTunnel();
                active = false;
            }
        } else if (command == Reload && active) {
            error = ReloadConfig();
        } else if (!command && active) {
            RememberNegotiatedProtocols();
        }
        lock.lock();
        if (command) result = publish(active ? SERVICE_RUNNING : SERVICE_STOPPED, error);
        m_CommandBusy = false;
        if (result != ERROR_SUCCESS) break;
    }
    if (lock.owns_lock()) lock.unlock();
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
