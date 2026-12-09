#include "MigaClient.h"
#include "ServiceManager.h"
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

std::uint32_t CMigaClient::RunService(bool (*reportReady)(), void (*reportStopping)()) {
    DeleteFileW(appliedConfig);
    struct ReceiptLifetime { ~ReceiptLifetime() { DeleteFileW(appliedConfig); } } receiptLifetime;
    if (!Initialize(CONFIG_FILE_NAME, false)) return ERROR_INVALID_DATA;
    m_Logger.log(LOGGER_LEVEL_INFO, "client_starting mode=service");

    if (!m_NetworkRuntime.Start()) {
        m_Logger.log(LOGGER_LEVEL_ERROR, "network_runtime_start_failed");
        return ERROR_NOT_READY;
    }

    if (!ServiceManager::FlushDnsCache()) {
        const auto error = GetLastError();
        m_Logger.log(LOGGER_LEVEL_WARNING, "dns_cache_flush_failed error=" + std::to_string(error));
    }
    DWORD result = ERROR_SUCCESS;
    if (!RecordAppliedConfig(m_Config.GetRevision(), m_NetworkRuntime.IsFullRouting())) {
        m_Logger.log(LOGGER_LEVEL_ERROR, "config_receipt_write_failed");
        result = ERROR_WRITE_FAULT;
    } else if (!m_NetworkRuntime.IsRunning()) {
        result = ERROR_NOT_READY;
    } else if (reportReady()) {
        m_Logger.log(LOGGER_LEVEL_INFO, "client_running mode=service stop_action=signal");
        std::unique_lock lock(m_ServiceMutex);
        while (!m_StopRequested && m_NetworkRuntime.IsRunning()) {
            if (m_ServiceWake.wait_for(lock, std::chrono::seconds(1), [this] {
                return m_StopRequested || m_ReloadConfigRequested;
            }) && !m_StopRequested) {
                m_ReloadConfigRequested = false;
                lock.unlock();
                ReloadConfig();
                lock.lock();
            } else if (!m_StopRequested) {
                lock.unlock();
                RememberNegotiatedProtocols();
                lock.lock();
            }
        }
        if (!m_StopRequested) result = ERROR_GEN_FAILURE;
    } else {
        std::lock_guard lock(m_ServiceMutex);
        if (!m_StopRequested) result = ERROR_NOT_READY;
    }

    reportStopping();
    Stop();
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

void CMigaClient::RequestReloadConfig() {
    {
        std::lock_guard lock(m_ServiceMutex);
        m_ReloadConfigRequested = true;
    }
    m_ServiceWake.notify_one();
}

void CMigaClient::RememberNegotiatedProtocols() {
    for (const auto& profile : m_NetworkRuntime.NegotiatedProfiles()) {
        if (m_RememberedNegotiations.count(profile) == 0 && ProtocolProfiles::RememberNegotiatedV21(profile))
            m_RememberedNegotiations.insert(profile);
    }
}

void CMigaClient::ReloadConfig() {
    m_Logger.log(LOGGER_LEVEL_INFO, "config_reloading");
    std::string revision;
    if (!m_NetworkRuntime.ReloadConfig(CONFIG_FILE_NAME, &revision)) {
        m_Logger.log(LOGGER_LEVEL_ERROR, "config_reload_failed");
        return;
    }
    if (!ServiceManager::FlushDnsCache()) {
        const auto error = GetLastError();
        m_Logger.log(LOGGER_LEVEL_WARNING, "dns_cache_flush_failed error=" + std::to_string(error));
    }
    if (!RecordAppliedConfig(revision, m_NetworkRuntime.IsFullRouting())) m_Logger.log(LOGGER_LEVEL_ERROR, "config_receipt_write_failed");
    m_Logger.log(LOGGER_LEVEL_INFO, "config_reloaded");
}
extern CMigaClient* g_Client;

Logger& CMigaClient::GetLogger() { return m_Logger; }
