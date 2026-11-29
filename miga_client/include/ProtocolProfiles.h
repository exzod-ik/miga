#pragma once
#include "ProtocolV2.h"
#include <atomic>
#include <thread>
#include <functional>

namespace miga::v2 { enum class LoginConfirmation; }

class ProtocolProfiles {
public:
    ~ProtocolProfiles();
    using Status = std::function<std::string(const std::string&)>;
    using Diagnostic = std::function<std::string(const std::string&)>;
    using Compatibility = std::function<std::string(const std::string&, const std::string&)>;
    using LoginConfirmation = miga::v2::LoginConfirmation;
    void Start(Status status = {}, Diagnostic diagnostic = {}, Compatibility compatibility = {});
    void Stop();
    static bool Load(const std::string& id, miga::v2::Invitation& invitation);
    static LoginConfirmation LoadLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation);
    static bool SaveLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation, LoginConfirmation confirmation);
    static bool Save(const std::string& text, std::string& id);
    static bool RemoveUnreferenced(const std::string& id);
private:
    std::atomic<bool> stopping_{true};
    std::thread thread_;
    Status status_;
    Diagnostic diagnostic_;
    Compatibility compatibility_;
    void Serve();

};
