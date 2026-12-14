#include "V2Transport.h"
#include "V3Transport.h"
#include "ProtocolProfiles.h"
#include "ProtocolV2Packets.h"
#include "ProtocolPortUpdate.h"

namespace miga::v2 {
namespace {
bool UpdatePorts(const std::string& profile, const nlohmann::json& update, bool bound,
                 runtime::ProfileEndpoint& endpoint, std::string& text) {
    Invitation invitation;
    if (!ProtocolProfiles::Load(profile, invitation) || !ApplyControlPortUpdate(update, invitation, bound)) return false;
    endpoint = {invitation.host, invitation.portStart, invitation.portEnd};
    text = FormatInvitation(invitation);
    return true;
}

bool Accepts(const nlohmann::json& value) {
    return (value.is_number_integer() && value == 2) || value == "2.0" || value == "2.1";
}

bool Parse(const std::string& text, runtime::ProfileInfo& result, std::string* canonical) {
    Invitation invitation;
    if (!Initialize() || !ParseInvitation(text, invitation)) return false;
    result.host = invitation.host;
    result.portStart = invitation.portStart;
    result.portEnd = invitation.portEnd;
    result.identity = Base64(invitation.serverKey.data(), invitation.serverKey.size()) + ":" +
        Base64(invitation.clientId.data(), invitation.clientId.size());
    if (canonical) *canonical = FormatInvitation(invitation);
    return true;
}

std::shared_ptr<runtime::ClientSession> Create(const ServerConfig& rules, uint32_t destination, uintptr_t reservation) {
    miga::v2::Invitation invitation;
    if (!ProtocolProfiles::Load(rules.credentialId, invitation)) return {};
    const bool remembered = ProtocolProfiles::HasNegotiatedV3(rules.credentialId, invitation);
    if (rules.transportMode == "3.0" || (rules.transportMode == "auto" && remembered))
        return std::make_shared<v3::Transport>(invitation, destination, reservation, rules.credentialId, nullptr);
    const bool limitToV20 = rules.transportMode == "2.0";
    if ((limitToV20 || rules.transportMode == "v2") && remembered)
        ProtocolProfiles::RememberNegotiatedV3(rules.credentialId, invitation, false);
    using Session = miga::v2::ProtocolV2Session;
    const bool knownV21 = rules.controlVersion == "2.1" ||
        ProtocolProfiles::HasNegotiatedV21(rules.credentialId, invitation);
    const auto confirmation = rules.controlVersion || knownV21 ? Session::LoginConfirmation::None
        : ProtocolProfiles::LoadLoginConfirmation(rules.credentialId, invitation);
    const bool legacy = !knownV21 && (rules.controlVersion == "2.0" ||
        confirmation == Session::LoginConfirmation::None || confirmation == Session::LoginConfirmation::LegacyUtc);
    const auto loginMode = legacy ? Session::LoginMode::LegacyUtc : Session::LoginMode::Challenge;
    auto session = std::make_shared<V2Transport>(invitation, destination, reservation, loginMode);
    if (limitToV20) session->native.LimitToV20();
    else if (!rules.controlVersion && !knownV21) {
        session->native.ConfigureLoginConfirmation(confirmation,
            [profile = rules.credentialId, serverKey = invitation.serverKey, clientId = invitation.clientId](auto mode) {
                miga::v2::Invitation identity;
                identity.serverKey = serverKey;
                identity.clientId = clientId;
                return ProtocolProfiles::SaveLoginConfirmation(profile, identity, mode);
            });
    }
    if (rules.transportMode == "auto")
        return std::make_shared<v3::Transport>(invitation, destination, reservation, rules.credentialId, session);
    return session;
}
}

const runtime::ProtocolProvider provider{"miga2:", Accepts, Parse, Create, RunProfileAdminSession, UpdatePorts};

bool V2Transport::RememberUpgrade(const std::string& id) const {
    return ProtocolProfiles::RememberNegotiatedV21(id);
}

runtime::SessionStatus V2Transport::Details() const {
    const auto refusal = native.LastRefusal();
    const auto snapshot = native.Snapshot();
    return {native.Status(), refusal.present ? std::string(BusyReasonName(refusal.reason)) : std::string(),
        refusal.present ? refusal.nextRetryMs : 0,
        snapshot ? (snapshot->version == ControlVersion::V21 ? "2.1" : "2.0") : "",
        snapshot && native.HasReadySessionAdmin(*snapshot), snapshot ? snapshot->wireGeneration : 0,
        snapshot && snapshot->ipv6Supported};
}

runtime::DiagnosticAccess V2Transport::OpenDiagnostics() {
    const auto bytes = native.OpenDiagnostics();
    if (bytes.size() != 66) return {};
    return {Get16(bytes.data()), Base64(bytes.data() + 2, 32), Base64(bytes.data() + 34, 32)};
}

const char* V2Transport::Send(uint8_t* work, size_t size, uint32_t local, runtime::DatagramOutput& output,
                              Bytes& icmp, bool& pending) {
    const auto state = native.Snapshot();
    const bool v6 = size && (work[0] >> 4) == 6;
    Address6 source{};
    if (v6) {
        if (size < 40 || size > MaxInner) return "v2_ipv6_invalid";
        if (state && !state->ipv6Supported) return "v2_ipv6_unavailable";
        std::copy_n(work + 8, 16, source.begin());
        auto it = std::find(local6_.begin(), local6_.end(), source);
        local = Local6Base + uint32_t(it - local6_.begin());
        if (it == local6_.end()) {
            if (local6_.size() >= 16) return "v2_ipv6_address_limit";
            local6_.push_back(source);
        }
    }
    if (!state || !state->addresses.count(local)) {
        native.RequestAddress(local);
        pending = true;
        return nullptr;
    }
    output.prepare(output.context);
    const auto transmit = [&](uint8_t* packet, size_t length, bool lastInner) {
        const auto id = state->addresses.at(local);
        if (v6) {
            if (!Translate6(packet, length, source, Virtual6(id), true)) return false;
        } else if (!TranslateAddress(packet, length, local, id, true)) return false;
        const auto maximumPayload = output.mtu > 28 ? output.mtu - 28 : 0;
        const auto capacity = (std::max)(length + 8, (std::min)(size_t(256), size_t(maximumPayload)));
        return output.builder.BuildGenerated(capacity, [&](uint8_t* data, size_t available) {
            return EncryptDataInto(state->keys.dataC2S, state->keys.prefixC2S,
                packet, length, data, available, maximumPayload);
        }, output.source, output.destination, output.localPort, state->port, ++output.packetId,
            output.mtu, [&](const uint8_t* data, size_t bytes, size_t count, bool lastOuter) {
                return output.submit(output.context, data, bytes, count, lastInner && lastOuter);
            }, output.dontFragment);
    };
    if (size > MaxInner) {
        std::vector<Bytes> fragments;
        if (!FragmentInner(work, size, fragments, icmp)) return "v2_fragment_invalid";
        if (!icmp.empty()) return nullptr;
        for (auto& fragment : fragments)
            if (!transmit(fragment.data(), fragment.size(), &fragment == &fragments.back())) return "v2_send_failed";
    } else if (!transmit(work, size, true)) return "v2_send_failed";
    native.MarkActivity();
    return nullptr;
}

runtime::DecodedPacket V2Transport::Decode(const uint8_t* packet, size_t size, uint16_t port, bool adminOnly,
                                           Bytes& decoded, std::string& context) {
    const auto state = native.Snapshot();
    if (adminOnly && (!state || !state->admin || size > MaxAdminDatagram))
        return {nullptr, 0, "full_routing_wrong_server"};
    if (size < 28) return {nullptr, 0, "invalid_tunnel_payload"};
    if (!state || port != state->port ||
        !DecryptData(state->keys.dataS2C, state->keys.prefixS2C, packet, size, decoded))
        return {nullptr, 0, "v2_invalid_payload"};
    if (native.ReceiveSessionAdmin(*state, decoded)) return {};
    if (adminOnly) return {nullptr, 0, "full_routing_wrong_server"};
    auto* inner = decoded.data();
    if (!decoded.empty() && ClassifyDataRecord(inner[0]) == DataRecordKind::IPv6) {
        if (!state->ipv6Supported || decoded.size() < 40) return {nullptr, 0, "v2_ipv6_unavailable"};
        const auto id = Get32(inner + 36);
        for (const auto& [local, assigned] : state->addresses) {
            const auto index = local - Local6Base;
            if (id == assigned && index < local6_.size() &&
                Translate6(inner, decoded.size(), Virtual6(id), local6_[index], false))
                return {inner, decoded.size()};
        }
        return {nullptr, 0, "v2_unknown_address"};
    }
    if (decoded.size() < 20 || (inner[0] >> 4) != 4) return {nullptr, 0, "v2_invalid_response"};
    const auto virtualIp = Get32(inner + 16);
    const auto original = std::find_if(state->addresses.begin(), state->addresses.end(),
        [&](const auto& item) { return item.second == virtualIp; });
    if (original == state->addresses.end() || !TranslateAddress(inner, decoded.size(), virtualIp, original->first, false))
        return {nullptr, 0, "v2_unknown_address"};
    if (Get16(inner + 6) & 0x3fff) {
        context.assign(reinterpret_cast<const char*>(state->session.data()), state->session.size());
        context.append(reinterpret_cast<const char*>(&state->generation), sizeof(state->generation));
    }
    return {inner, decoded.size()};
}
}
