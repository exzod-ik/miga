#pragma once
#include "ProtocolV2.h"
#include <atomic>
#include <cstdint>
#include <thread>
#include <functional>
#include <string>

namespace miga::v2 { enum class LoginConfirmation; }

class ProtocolProfiles {
public:
    ~ProtocolProfiles();
    struct ProfileStatus {
        std::string state;
        std::string reason;
        uint32_t retryAfterMs = 0;
    };
    using Status = std::function<ProfileStatus(const std::string&)>;
    using Diagnostic = std::function<std::string(const std::string&)>;
    using Compatibility = std::function<std::string(const std::string&, const std::string&)>;
    using LoginConfirmation = miga::v2::LoginConfirmation;
    void Start(Status status = {}, Diagnostic diagnostic = {}, Compatibility compatibility = {});
    void Stop();
    static bool Load(const std::string& id, miga::v2::Invitation& invitation);
    static LoginConfirmation LoadLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation);
    static bool SaveLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation, LoginConfirmation confirmation);
    static bool HasNegotiatedV21(const std::string& id, const miga::v2::Invitation& invitation);
    static bool RememberNegotiatedV21(const std::string& id);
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
