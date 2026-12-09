#pragma once

#include <memory>
#include <string>
#include <vector>

class ConfigManager;
class Logger;

class NetworkRuntime {
public:
    NetworkRuntime(ConfigManager* configuration, Logger* logger);
    ~NetworkRuntime();
    bool Start();
    void Stop();
    bool ReloadConfig(const std::string& path, std::string* revision = nullptr);
    bool IsRunning() const;
    bool IsFullRouting() const;
    std::vector<std::string> NegotiatedProfiles() const;
private:
    friend struct NetworkRuntimeTests;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
