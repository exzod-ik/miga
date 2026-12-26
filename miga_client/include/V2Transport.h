#pragma once
#include "ClientProtocol.h"
#include "ProtocolV2Session.h"
#include "ProtocolCatalog.h"
#include "ConfigManager.h"

namespace miga::v2 {
class V2Transport final : public runtime::ClientSession {
    std::vector<Address6> local6_;
    static constexpr uint32_t Local6Base = 0xf0000000;
public:
    ProtocolV2Session native;
    bool HasAddress6(const Address6& local) const override {
        const auto it = std::find(local6_.begin(), local6_.end(), local);
        return it != local6_.end() && HasAddress(Local6Base + uint32_t(it - local6_.begin()));
    }
    V2Transport(Invitation invitation, uint32_t serverIp, SOCKET reservation,
                ProtocolV2Session::LoginMode mode = ProtocolV2Session::LoginMode::Challenge)
        : native(std::move(invitation), serverIp, reservation, mode) {}
    bool Start(uint32_t local) override { return native.Start(local); }
    void Stop() override { native.Stop(); }
    void RequestResume() override { native.RequestResume(); }
    void ResumeOnNetwork(uint32_t local, bool) override {
        native.RequestAddress(local);
        native.RequestResume();
    }
    void SetMaximumPayload(size_t payload) override { native.SetMaximumPayload(payload); }
    uint32_t Overhead() const override { return 36; }
    bool HasAddress(uint32_t local) const override {
        const auto state = native.Snapshot();
        return state && state->addresses.count(local);
    }
    bool AcceptsPort(uint16_t port) const override {
        const auto state = native.Snapshot();
        return state && state->port == port;
    }
    bool IsControlTuple(uint32_t ip, uint16_t remote, uint16_t local, bool outbound) const override {
        return native.IsControlTuple(ip, remote, local, outbound);
    }
    const char* Send(uint8_t*, size_t, uint32_t, runtime::DatagramOutput&, Bytes&, bool&) override;
    runtime::DecodedPacket Decode(const uint8_t*, size_t, uint16_t, bool, Bytes&, std::string&) override;
    std::string Status() const override { return native.Status(); }
    runtime::SessionStatus Details() const override;
    bool HasNegotiatedUpgrade() const override { return native.HasNegotiatedUpgrade(); }
    bool MatchesUpgrade(const ServerConfig& rules) const override {
        return rules.controlVersion == "2.1" && HasNegotiatedUpgrade();
    }
    bool RememberUpgrade(const std::string& id) const override;
    runtime::DiagnosticAccess OpenDiagnostics() override;
    std::string CompatibilityAction() const override { return native.CompatibilityAction(); }
    bool RequestCompatibility() override { return native.RequestCompatibility(); }
    void SetControlPortRange(uint16_t first, uint16_t last) override { native.SetControlPortRange(first, last); }
    void DisableSessionAdmin() override { native.DisableSessionAdmin(); }
    bool MatchesAdminIdentity(const Key& key, const Id& id) const override { return native.MatchesAdminIdentity(key, id); }
    std::string RequestSessionAdmin(const Id& operation, const Bytes& command) override {
        return native.RequestSessionAdmin(operation, command);
    }
};
int RunProfileAdminSession(const char*, std::string_view, std::string_view);
extern const runtime::ProtocolProvider provider;
}
