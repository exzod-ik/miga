#pragma once
#include "ClientProtocol.h"
#include "ProtocolV2.h"
#include <atomic>
#include <cstdint>
#include <thread>
#include <functional>
#include <string>
#include <vector>

namespace miga::v2 { enum class LoginConfirmation; }

class ProtocolProfiles {
public:
    ~ProtocolProfiles();
    using ProfileStatus = miga::runtime::SessionStatus;
    using Status = std::function<ProfileStatus(const std::string&)>;
    using Diagnostic = std::function<std::string(const std::string&)>;
    using Compatibility = std::function<std::string(const std::string&, const std::string&)>;
    using LoginConfirmation = miga::v2::LoginConfirmation;
    using Admin = std::function<std::string(const std::string&, const miga::runtime::OperationId&, const miga::runtime::Buffer&)>;
    using BoundAdmin = std::function<std::string(const std::string&, const miga::runtime::OperationId&, const miga::runtime::Buffer&,
                                                 const miga::runtime::Fingerprint&, const miga::runtime::OperationId&)>;
    using PortsUpdated = std::function<void(const std::string&, uint16_t, uint16_t)>;
    using ControlEntryTarget = std::function<std::vector<std::string>(uint32_t, const std::string&, const std::string&)>;
    using OnlinePortsTarget = std::function<bool(const std::string&, const std::string&, const std::string&)>;
    void Start(Status status = {}, Diagnostic diagnostic = {}, Compatibility compatibility = {}, Admin admin = {},
               PortsUpdated portsUpdated = {}, ControlEntryTarget controlEntryTarget = {}, OnlinePortsTarget onlinePortsTarget = {},
               BoundAdmin boundAdmin = {});
    void StartStorage();
    void Stop();
    static bool Load(const std::string& id, miga::v2::Invitation& invitation);
    static LoginConfirmation LoadLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation);
    static bool SaveLoginConfirmation(const std::string& id, const miga::v2::Invitation& invitation, LoginConfirmation confirmation);
    static bool HasNegotiatedV21(const std::string& id, const miga::v2::Invitation& invitation);
    static bool RememberNegotiatedV21(const std::string& id);
    static bool HasNegotiatedV3(const std::string& id, const miga::v2::Invitation& invitation);
    static bool RememberNegotiatedV3(const std::string& id, const miga::v2::Invitation& invitation, bool enabled);
    static bool Save(const std::string& text, std::string& id);
    static bool RemoveUnreferenced(const std::string& id);
private:
    std::atomic<bool> stopping_{true};
    std::thread thread_;
    Status status_;
    Diagnostic diagnostic_;
    Compatibility compatibility_;
    Admin admin_;
    BoundAdmin boundAdmin_;
    PortsUpdated portsUpdated_;
    ControlEntryTarget controlEntryTarget_;
    OnlinePortsTarget onlinePortsTarget_;
    void Serve(bool storage = false);

};
