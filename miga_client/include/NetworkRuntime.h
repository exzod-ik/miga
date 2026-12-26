#pragma once

#include "CaptureState.h"
#include <memory>
#include <string>
#include <unordered_set>

class ConfigManager;
class Logger;

class NetworkRuntime {
public:
    NetworkRuntime(ConfigManager* configuration, Logger* logger);
    ~NetworkRuntime();
    bool Start();
    bool StartFromConfig();
    void Stop();
    bool ReloadConfig(const std::string& path, std::string* revision = nullptr);
    bool IsRunning() const;
    miga::runtime::CaptureState CheckCapture();
    bool CanRetryCapture();
    bool IsFullRouting() const;
    void RememberNegotiatedProfiles(std::unordered_set<std::string>& remembered) const;
private:
    friend struct NetworkRuntimeTests;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
