#pragma once

#include "Logger.h"
#include "ConfigManager.h"
#include "NetworkRuntime.h"
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <unordered_set>
#include <vector>

class CMigaClient {
private:
    Logger m_Logger;
    ConfigManager m_Config;
    NetworkRuntime m_NetworkRuntime;
    bool m_StopRequested = false;
    bool m_ReloadConfigRequested = false;
    std::mutex m_ServiceMutex;
    std::condition_variable m_ServiceWake;
    std::unordered_set<std::string> m_RememberedNegotiations;
    void RememberNegotiatedProtocols();

public:
    CMigaClient();
    ~CMigaClient();

    bool Initialize(const std::string& configPath, bool consoleOutput);
    void RunConsole();
    std::uint32_t RunService(bool (*reportReady)(), void (*reportStopping)());
    void Stop();

    void RequestStop();
    void RequestReloadConfig();
    void ReloadConfig();

    Logger& GetLogger();
};

extern CMigaClient* g_Client;
