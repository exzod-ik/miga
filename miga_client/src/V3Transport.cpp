#include "V3Transport.h"
#include "CaptureState.h"
#include "ProtocolProfiles.h"
#include "ProtocolV2Packets.h"
#include <sodium.h>
#include <ctime>

namespace miga::v3 {
using std::chrono::seconds;
using std::chrono::milliseconds;
Transport::Transport(const v2::Invitation& inv, uint32_t server, SOCKET socket, std::string profile,
                     std::shared_ptr<v2::V2Transport> legacy)
    : invitation_(inv), server_(server), socket_(socket), profile_(std::move(profile)), legacy_(std::move(legacy)) {
    if (legacy_) legacy_->native.SetTransportOffer(Revision, [this](uint32_t address) { Start3(address); });
}

Transport::~Transport() { Stop(); }

bool Transport::Start(uint32_t local) {
    sockaddr_in source{};
    int size = sizeof(source);
    if (socket_ == INVALID_SOCKET || getsockname(socket_, reinterpret_cast<sockaddr*>(&source), &size) != 0)
        return false;
    localPort_ = ntohs(source.sin_port);
    return Legacy() ? legacy_->Start(local) : Start3(local);
}

bool Transport::Start3(uint32_t local) {
    std::lock_guard guard(lock_);
    if (worker_.joinable() || stop_ || !v2::Initialize()) return false;
    local_ = local;
    client_ = std::make_unique<Client>(invitation_);
    active_ = true;
    worker_ = std::thread(&Transport::Run, this);
    return true;
}

bool Transport::Suspended() const {
    if (!candidate_) return false;
    const auto phase = candidate_->Phase();
    return phase == Client::State::Commit || phase == Client::State::Status ||
           phase == Client::State::Uncertain || phase == Client::State::Ready;
}

void Transport::Transmit(const Bytes& bytes) {
    if (bytes.empty()) return;
    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_addr.s_addr = server_;
    target.sin_port = htons(port_.load());
    sendto(socket_, reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0,
           reinterpret_cast<const sockaddr*>(&target), sizeof(target));
}

void Transport::Run() {
    runtime::RetryDelays retries;
    std::unique_lock guard(lock_);
    while (!stop_) {
        const auto now = Clock::now();
        if (!local_ && !missing_.empty()) local_ = missing_.front();
        if (client_->Phase() == Client::State::Failed && !candidate_ && retry_ == Clock::time_point{})
            retry_ = now + retries.Next();
        if (local_ && (client_->Phase() == Client::State::Idle || client_->Phase() == Client::State::Failed) &&
            now >= retry_ && !candidate_) {
            client_ = std::make_unique<Client>(invitation_);
            port_ = client_->EntryPort(uint64_t(std::time(nullptr)) / 86400);
            client_->Start(local_, uint16_t(Administration | Diagnostics | (maximum_ >= 1304 ? Ipv6 : 0)), now);
            retry_ = {};
            recover_ = changedPath_ = false;
            nextProbe_ = now + seconds(20);
            probeUntil_ = {};
        }
        auto outgoing = client_->Poll(now);
        if (client_->Ready(now) && !candidate_) {
            if (!recover_) retries = {};
            if (!saved_ && !profile_.empty() && now >= saveAfter_) {
                const auto invitation = invitation_;
                guard.unlock();
                const bool saved = ProtocolProfiles::RememberNegotiatedV3(profile_, invitation, true);
                guard.lock();
                saved_ = saved;
                if (!saved_) saveAfter_ = now + seconds(30);
            }
            if (probeUntil_ != Clock::time_point{} && now >= probeUntil_) {
                probeUntil_ = {};
                recover_ = true;
            }
            if (recover_ && now >= retry_ && !awaiting_) {
                retry_ = {};
                auto next = std::make_unique<Client>(invitation_);
                if (next->Recover(*client_, !changedPath_, now)) candidate_ = std::move(next);
                recover_ = false;
            } else if (!recover_ && !awaiting_ && outgoing.empty() && (!missing_.empty() || now >= nextProbe_)) {
                Id request;
                v2::Random(request.data(), request.size());
                const auto state = client_->Current(now);
                while (!missing_.empty() && state->addresses.count(missing_.front())) missing_.pop_front();
                if (!missing_.empty()) {
                    Bytes arg;
                    v2::Put32(arg, missing_.front());
                    if (client_->Request(Type::AddAddress, request, arg, now)) outgoing = client_->Poll(now);
                } else if (now >= nextProbe_ && client_->Request(Type::Probe, request, {}, now)) {
                    outgoing = client_->Poll(now);
                    probeUntil_ = now + seconds(5);
                    nextProbe_ = now + seconds(20);
                }
            }
        }
        Bytes recovery;
        if (candidate_) {
            recovery = candidate_->Poll(now);
            if (candidate_->Phase() == Client::State::Failed) {
                candidate_.reset();
                if (client_->Ready(now)) {
                    changedPath_ = true;
                    recover_ = true;
                    retry_ = now + retries.Next();
                } else {
                    changedPath_ = false;
                    recover_ = false;
                }
            }
        }
        guard.unlock();
        Transmit(outgoing);
        Transmit(recovery);
        guard.lock();
        wake_.wait_for(guard, milliseconds(100));
    }
    const auto now = Clock::now();
    Id close;
    v2::Random(close.data(), close.size());
    if (client_ && client_->Request(Type::Close, close, {}, now)) Transmit(client_->Poll(now));
    if (client_) client_->Cancel();
    candidate_.reset();
}

void Transport::Stop() {
    if (stop_.exchange(true)) return;
    wake_.notify_all();
    if (legacy_) legacy_->Stop();
    if (worker_.joinable()) worker_.join();
}

bool Transport::AcceptsPort(uint16_t port) const {
    return Legacy() ? legacy_->AcceptsPort(port) : port && port == port_.load();
}
bool Transport::IsControlTuple(uint32_t ip, uint16_t remote, uint16_t local, bool outbound) const {
    if (Legacy()) return legacy_->IsControlTuple(ip, remote, local, outbound);
    return outbound && ip == ntohl(server_) && remote == port_.load() && local == localPort_.load();
}
void Transport::SetMaximumPayload(size_t size) {
    maximum_ = size;
    if (Legacy()) legacy_->SetMaximumPayload(size);
}
uint32_t Transport::Overhead() const { return Legacy() ? legacy_->Overhead() : uint32_t(PathOverhead); }
void Transport::RequestResume() { ResumeOnNetwork(0, false); }

void Transport::ResumeOnNetwork(uint32_t local, bool rebound) {
    if (Legacy()) { legacy_->ResumeOnNetwork(local, rebound); return; }
    std::lock_guard guard(lock_);
    if (local) local_ = local;
    nextProbe_ = Clock::now();
    if (rebound && client_ && client_->Ready(nextProbe_) && !candidate_) {
        recover_ = changedPath_ = true;
        probeUntil_ = {};
    }
    retry_ = nextProbe_;
    wake_.notify_one();
}
bool Transport::HasAddress(uint32_t local) const {
    if (Legacy()) return legacy_->HasAddress(local);
    std::lock_guard guard(lock_);
    const auto state = client_ ? client_->Current(Clock::now()) : nullptr;
    return state && !Suspended() && state->addresses.count(local);
}
bool Transport::HasAddress6(const v2::Address6& local) const {
    if (Legacy()) return legacy_->HasAddress6(local);
    const auto it = std::find(local6_.begin(), local6_.end(), local);
    return it != local6_.end() && HasAddress(Local6 + uint32_t(it - local6_.begin()));
}

const char* Transport::Send(uint8_t* work, size_t size, uint32_t local, runtime::DatagramOutput& out,
                            Bytes& icmp, bool& pending) {
    if (Legacy()) return legacy_->Send(work, size, local, out, icmp, pending);
    std::lock_guard guard(lock_);
    const auto now = Clock::now();
    if (!client_ || stop_ || !size) return "v3_unavailable";
    const auto state = client_->Current(now);
    const bool ipv6 = (work[0] >> 4) == 6;
    v2::Address6 original{};
    if (ipv6) {
        if (size < 40 || (state && !(state->capabilities & Ipv6))) return "v3_ipv6_unavailable";
        std::copy_n(work + 8, 16, original.begin());
        auto pos = std::find(local6_.begin(), local6_.end(), original);
        local = Local6 + uint32_t(pos - local6_.begin());
        if (pos == local6_.end()) {
            if (local6_.size() == 16) return "v3_address_limit";
            local6_.push_back(original);
        }
    }
    if (!state || Suspended() || !state->addresses.count(local)) {
        if (state && state->addresses.size() >= 16 && !state->addresses.count(local)) return "v3_address_limit";
        if (missing_.size() < 16 && std::find(missing_.begin(), missing_.end(), local) == missing_.end())
            missing_.push_back(local);
        pending = true;
        wake_.notify_one();
        return nullptr;
    }
    const auto id = state->addresses.at(local);
    const auto limit = InnerLimit(out.mtu);
    if (!limit || (ipv6 && size > limit)) return "v3_mtu";
    out.prepare(out.context);
    const auto transmit = [&](uint8_t* packet, size_t length, bool last) {
        if (ipv6 ? !v2::Translate6(packet, length, original, v2::Virtual6(id), true, false) :
            !v2::TranslateAddress(packet, length, local, id, true)) return false;
        if (!client_->Encode(packet, length, now, output_)) return false;
        return out.builder.Build(output_.data(), output_.size(), out.source, out.destination, out.localPort,
            port_.load(), ++out.packetId, out.mtu, [&](const uint8_t* data, size_t bytes, size_t count, bool end) {
                return out.submit(out.context, data, bytes, count, last && end);
            }, out.dontFragment);
    };
    if (size > limit) {
        std::vector<Bytes> parts;
        if (!v2::FragmentInner(work, size, parts, icmp, limit)) return "v3_fragment";
        if (!icmp.empty()) return nullptr;
        for (auto& part : parts)
            if (!transmit(part.data(), part.size(), &part == &parts.back())) return "v3_send";
    } else if (!transmit(work, size, true)) return "v3_send";
    return nullptr;
}

runtime::DecodedPacket Transport::Decode(const uint8_t* input, size_t size, uint16_t port, bool adminOnly,
                                         Bytes& decoded, std::string& context) {
    if (Legacy()) return legacy_->Decode(input, size, port, adminOnly, decoded, context);
    std::lock_guard guard(lock_);
    if (!client_ || port != port_ || stop_) return {};
    const auto now = Clock::now();
    auto event = client_->Receive(input, size, now, decoded);
    if (event == Client::Event::Ignored && candidate_) {
        event = candidate_->Receive(input, size, now, decoded);
        if (event == Client::Event::Ready) {
            client_ = std::move(candidate_);
            changedPath_ = false;
            probeUntil_ = {};
            nextProbe_ = now + seconds(20);
        }
    }
    if (event != Client::Event::Data) {
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (event == Client::Event::Ignored) context = "lab253-ignored";
#endif
        if (event == Client::Event::Alive) probeUntil_ = {};
        if (awaiting_ && event == *awaiting_) {
            response_ = decoded;
        }
        if (event != Client::Event::Ignored) wake_.notify_all();
        return {};
    }
    const auto state = client_->Current(now);
    if (!state || adminOnly || Suspended()) return {};
    auto* packet = decoded.data();
    const bool v6 = (packet[0] >> 4) == 6;
    const auto id = v2::Get32(packet + (v6 ? 36 : 16));
    for (const auto& [local, address] : state->addresses) {
        if (address != id) continue;
        if (v6) {
            const auto index = local - Local6;
            if (index >= local6_.size() || !v2::Translate6(packet, decoded.size(), v2::Virtual6(id), local6_[index], false))
                return {nullptr, 0, "v3_ipv6_address"};
        } else {
            if (!v2::TranslateAddress(packet, decoded.size(), id, local, false)) return {nullptr, 0, "v3_address"};
            if (v2::Get16(packet + 6) & 0x3fff) {
                context.assign(reinterpret_cast<const char*>(state->path.session.data()), 16);
                context.append(reinterpret_cast<const char*>(&state->path.generation), 8);
            }
        }
        return {packet, decoded.size()};
    }
    return {nullptr, 0, "v3_unknown_address"};
}

runtime::SessionStatus Transport::Details() const {
    if (Legacy()) return legacy_->Details();
    std::lock_guard guard(lock_);
    if (!client_) return {"unavailable", "", 0, "3.0", false};
    auto state = client_->Current(Clock::now());
    static constexpr const char* phases[] = {"idle", "challenge", "allocate", "channel_bind", "noise", "bind",
        "probe", "commit", "status", "ready", "failed", "uncertain", "closed"};
    const auto phase = (candidate_ ? candidate_ : client_)->Phase();
    return {candidate_ || recover_ ? "recovering" : state ? "ready" : client_->Error().empty() ? "connecting" : "unavailable",
        candidate_ ? candidate_->Error() : client_->Error(), 0, "3.0",
        state && (state->capabilities & Administration) && admin_.load() && !candidate_,
        state ? state->path.generation : 0, state && (state->capabilities & Ipv6), phases[size_t(phase)]};
}
std::string Transport::Status() const { return Details().state; }
bool Transport::HasNegotiatedUpgrade() const { return Legacy() && legacy_->HasNegotiatedUpgrade(); }
bool Transport::MatchesUpgrade(const ServerConfig& rules) const { return Legacy() && legacy_->MatchesUpgrade(rules); }
bool Transport::RememberUpgrade(const std::string& id) const { return Legacy() && legacy_->RememberUpgrade(id); }
std::string Transport::CompatibilityAction() const { return Legacy() ? legacy_->CompatibilityAction() : ""; }
bool Transport::RequestCompatibility() { return Legacy() && legacy_->RequestCompatibility(); }
void Transport::SetControlPortRange(uint16_t first, uint16_t last) {
    if (Legacy()) legacy_->SetControlPortRange(first, last);
    std::lock_guard guard(lock_);
    invitation_.portStart = first;
    invitation_.portEnd = last;
}
void Transport::DisableSessionAdmin() {
    admin_ = false;
    if (Legacy()) legacy_->DisableSessionAdmin();
    wake_.notify_all();
}
bool Transport::MatchesAdminIdentity(const Key& key, const Id& id) const {
    if (Legacy()) return legacy_->MatchesAdminIdentity(key, id);
    Key digest{};
    return invitation_.clientId == id && crypto_hash_sha256(digest.data(), invitation_.serverKey.data(), 32) == 0 && digest == key;
}
Bytes Transport::Exchange(Type type, Client::Event expected, const Id& operation, const Bytes& argument) {
    std::unique_lock guard(lock_);
    if (!client_ || candidate_ || awaiting_ || stop_ || (type == Type::AdminRequest && !admin_) ||
        !client_->Request(type, operation, argument, Clock::now())) return {};
    response_.clear();
    awaiting_ = expected;
    wake_.notify_all();
    wake_.wait_for(guard, seconds(4), [&] {
        return stop_ || !response_.empty() || (type == Type::AdminRequest && !admin_);
    });
    awaiting_.reset();
    if (stop_ || (type == Type::AdminRequest && !admin_)) return {};
    return std::move(response_);
}
runtime::DiagnosticAccess Transport::OpenDiagnostics() {
    if (Legacy()) return legacy_->OpenDiagnostics();
    Id id;
    v2::Random(id.data(), id.size());
    auto result = Exchange(Type::DiagnosticOpen, Client::Event::Diagnostics, id, {});
    if (result.size() != 83) return {};
    return {v2::Get16(result.data() + 17), v2::Base64(result.data() + 19, 32), v2::Base64(result.data() + 51, 32)};
}
std::string Transport::RequestSessionAdmin(const Id& operation, const Bytes& command) {
    if (Legacy()) return legacy_->RequestSessionAdmin(operation, command);
    auto result = Exchange(Type::AdminRequest, Client::Event::Admin, operation, command);
    if (result.size() < 20) return R"({"error":"session_admin_unavailable"})";
    return std::string(result.begin() + 19, result.end());
}
}
