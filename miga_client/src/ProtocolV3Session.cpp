#include "../include/ProtocolV3Session.h"
#include <algorithm>
#include <sodium.h>

namespace miga::v3 {
using namespace std::chrono;
namespace {
template<class T> void Fill(T& value) { v2::Random(value.data(), value.size()); }
template<class T> void Add(Bytes& data, const T& value) { data.insert(data.end(), value.begin(), value.end()); }

seconds RenewAfter() { return seconds(216 + randombytes_uniform(49)); }

bool PublicPeer(uint32_t ip) {
    const auto a = ip >> 24, b = (ip >> 16) & 255;
    return a && a < 224 && a != 10 && a != 127 && !(a == 100 && b >= 64 && b <= 127) &&
        !(a == 169 && b == 254) && !(a == 172 && b >= 16 && b < 32) && !(a == 192 && b == 168) &&
        !(a == 198 && (b == 18 || b == 19)) && (ip >> 8) != 0xc00000 && (ip >> 8) != 0xc00002 &&
        (ip >> 8) != 0xc63364 && (ip >> 8) != 0xcb0071 && (ip >> 8) != 0xc05863;
}
}

Client::Previous::~Previous() { sodium_memzero(resume.data(), resume.size()); }

Client::Client(const v2::Invitation& invitation) : invitation_(invitation) {}
Client::~Client() { sodium_memzero(integrity_.data(), integrity_.size()); }

uint16_t Client::EntryPort(uint64_t day) const {
    return v2::DailyPort(v2::ScheduleKey(invitation_.serverSecret), day,
                         invitation_.portStart, invitation_.portEnd);
}

void Client::Fail(const char* reason) {
    const bool unresolved = state_ == State::Commit || state_ == State::Status;
    state_ = unresolved ? State::Uncertain : State::Failed;
    error_ = reason;
    pending_.clear();
    operation_.reset();
    noise_.reset();
    renewing_ = false;
}

void Client::Cancel() {
    state_ = State::Closed;
    pending_.clear();
    operation_.reset();
    noise_.reset();
    previous_.reset();
    earlyBind_.reset();
    earlyWire_.clear();
    earlySuccess_ = false;
    commit_.clear();
    keys_ = {};
    sodium_memzero(integrity_.data(), integrity_.size());
    confirmed_ = renewing_ = false;
}

bool Client::Ready(Time now) const {
    return state_ == State::Ready && confirmed_ && now < expires_ && now < bound_ &&
        !Closing() && sent_ < UINT32_MAX;
}

void Client::Queue(Bytes wire, State state, Time now) {
    if (wire.empty()) { Fail("encode"); return; }
    pending_ = std::move(wire);
    state_ = state;
    next_ = now;
    retries_ = 0;
}

bool Client::Start(uint32_t local, uint16_t caps, Time now) {
    if (!local || caps > 7 || (state_ != State::Idle && state_ != State::Closed && state_ != State::Failed))
        return false;
    Cancel();
    local_ = local;
    requested_ = caps;
    current_ = {};
    error_.clear();
    received_ = {};
    sent_ = 0;
    current_.path.channel = uint16_t(0x4000 + randombytes_uniform(4096));
    Fill(current_.path.attempt);
    do { randombytes_buf(&peer_.ip, sizeof(peer_.ip)); } while (!PublicPeer(peer_.ip));
    peer_.port = uint16_t(1 + randombytes_uniform(65535));
    deadline_ = now + seconds(30);
    request_ = {};
    Fill(request_.transaction);
    Queue(EncodeStun(request_, nullptr), State::Challenge, now);
    return state_ == State::Challenge;
}

bool Client::Recover(const Client& old, bool same, Time now) {
    if (this == &old || !old.Ready(now) || old.current_.path.generation == UINT64_MAX ||
        invitation_.clientId != old.invitation_.clientId || invitation_.serverKey != old.invitation_.serverKey ||
        !Start(old.local_, old.requested_, now)) return false;
    previous_ = std::make_unique<Previous>();
    previous_->snapshot = old.current_;
    previous_->resume = old.keys_.resume;
    if (same) {
        current_.path.channel = old.current_.path.channel;
        current_.path.allocation = old.current_.path.allocation;
        request_ = old.request_;
        integrity_ = old.integrity_;
        peer_ = old.peer_;
        expires_ = old.expires_;
        bound_ = old.bound_;
        renewAllocation_ = old.renewAllocation_;
        renewChannel_ = old.renewChannel_;
        StartNoise(now);
    }
    return state_ != State::Failed;
}

void Client::SendRequest(Method method, Time now) {
    request_.method = method;
    Fill(request_.transaction);
    State phase = State::BindChannel;
    if (method == Method::Allocate) {
        earlyBind_.reset();
        earlySuccess_ = false;
        Identity identity;
        identity.client = invitation_.clientId;
        if (previous_) {
            identity.session = previous_->snapshot.path.session;
            identity.generation = previous_->snapshot.path.generation;
            identity.attempt = current_.path.attempt;
        }
        request_.username = Username(invitation_, request_, identity, previous_ ? &previous_->resume : nullptr);
        if (request_.username.empty()) {
            Fail("invalid_identity");
            return;
        }
        integrity_ = IntegrityKey(invitation_.clientSecret, invitation_.serverKey, request_.username, request_.realm);
        phase = State::Allocate;
    } else if (method == Method::ChannelBind) {
        request_.channel = current_.path.channel;
        request_.peer = peer_;
    }
    Queue(EncodeStun(request_, &integrity_), renewing_ ? State::Ready : phase, now);
}

Bytes Client::EarlyChannelBind() {
    if (state_ != State::Allocate || !previous_ || retries_ != 1 || earlyBind_) return {};
    auto bind = request_;
    bind.method = Method::ChannelBind;
    Fill(bind.transaction);
    bind.channel = current_.path.channel;
    bind.peer = peer_;
    auto wire = EncodeStun(bind, &integrity_);
    if (!wire.empty()) {
        earlyBind_ = std::move(bind);
        earlyWire_ = wire;
    }
    return wire;
}

Bytes Client::Control(Type type, const Id* id) const {
    Bytes data{uint8_t(type)};
    if (id) Add(data, *id);
    Add(data, current_.path.attempt);
    v2::Put64(data, current_.path.generation);
    return data;
}

Bytes Client::Protect(const Bytes& data) {
    Bytes wire;
    if (sent_ < UINT32_MAX)
        SealPacket(keys_.toServer, current_.path, Direction::ToServer, ++sent_, data.data(), data.size(), wire);
    return wire;
}

Bytes Client::Poll(Time now) {
    if (state_ == State::Closed || state_ == State::Idle || state_ == State::Failed) return {};
    if (state_ == State::Uncertain) {
        if (now >= expires_ || now >= bound_) { Fail("commit_expired"); return {}; }
        if (now < next_) return {};
        deadline_ = now + seconds(30);
        Fill(status_);
        Queue(Protect(Control(Type::Status, &status_)), State::Status, now);
    }
    if (state_ == State::Ready) {
        if (now >= expires_ || now >= bound_) { Fail(now >= expires_ ? "allocation_expired" : "channel_expired"); return {}; }
        if (operation_ && now >= operationUntil_) {
            if (Closing()) { Cancel(); return {}; }
            operation_.reset();
            pending_.clear();
        }
        if (!operation_ && !renewing_ && (now >= renewAllocation_ || now >= renewChannel_)) {
            renewing_ = true;
            deadline_ = now + seconds(30);
            SendRequest(now >= renewAllocation_ ? Method::Refresh : Method::ChannelBind, now);
        }
    }
    if ((state_ != State::Ready || renewing_) && now >= deadline_) {
        const char* error = state_ == State::Commit || state_ == State::Status ? "commit_unknown" :
            state_ == State::Probe ? "probe_timeout" : renewing_ ? "renewal_timeout" : "login_timeout";
        Fail(error);
        next_ = now + seconds(2);
        return {};
    }
    if (pending_.empty() || now < next_) return {};
    if (state_ == State::Commit && retries_ >= 3) {
        Fill(status_);
        Queue(Protect(Control(Type::Status, &status_)), State::Status, now);
    }
    const auto delay = 500u << std::min(retries_, 3u);
    next_ = now + milliseconds(delay * (90 + randombytes_uniform(21)) / 100);
    ++retries_;
    return pending_;
}

void Client::StartNoise(Time now) {
    noise_ = std::make_unique<NoiseHandshake>();
    NoisePayload body;
    body.client = invitation_.clientId;
    body.attempt = current_.path.attempt;
    body.context = current_.path.allocation;
    body.capabilities = requested_;
    Greeting hello;
    if (previous_) {
        hello.stage = Stage::Resume;
        body.session = previous_->snapshot.path.session;
        body.generation = previous_->snapshot.path.generation;
    } else body.addresses.emplace_back(local_, 0);
    hello.attempt = body.attempt;
    if (!noise_->Start(true, invitation_.serverKey) ||
        !noise_->Write(EncodeNoisePayload(hello.stage, body), hello.noise)) {
        Fail("noise_start");
        return;
    }
    Id salt;
    Fill(salt);
    Path context = current_.path;
    context.session = body.session;
    context.generation = body.generation;
    Queue(SealGreeting(invitation_, context, hello, salt, previous_ ? &previous_->resume : nullptr), State::Noise, now);
}

void Client::ChannelBound(Time now) {
    bound_ = now + seconds(600);
    renewChannel_ = now + RenewAfter();
}

Client::Event Client::StunReply(const Bytes& wire, Time now) {
    Stun response;
    if (state_ != State::Challenge && state_ != State::Allocate && state_ != State::BindChannel && !renewing_)
        return Event::Ignored;
    if (!ReadResponse(wire, request_, state_ == State::Challenge ? nullptr : &integrity_, response)) {
        if (state_ == State::Allocate && earlyBind_ && !earlySuccess_ &&
            ReadResponse(wire, *earlyBind_, &integrity_, response) && response.result == Result::Success)
            earlySuccess_ = true;
        return Event::Ignored;
    }
    if (response.error == 401 || response.error == 438) {
        if (response.error == 438 && request_.realm != response.realm) return Event::Ignored;
        request_.realm = response.realm;
        request_.nonce = response.nonce;
        SendRequest(request_.method, now);
    } else if (response.error) {
        Fail(response.error == 486 ? "invitation_limit" : response.error == 508 ? "server_limit" :
             request_.method == Method::Allocate ? "allocate_denied" : "binding_denied");
    } else if (state_ == State::Allocate) {
        if (!AllocationContext(wire, request_, integrity_, invitation_.serverKey, invitation_.clientId,
                               current_.path.allocation)) return Event::Ignored;
        expires_ = now + seconds(600);
        renewAllocation_ = now + RenewAfter();
        if (!earlyBind_) {
            SendRequest(Method::ChannelBind, now);
        } else {
            request_ = std::move(*earlyBind_);
            earlyBind_.reset();
            if (earlySuccess_) {
                ChannelBound(now);
                StartNoise(now);
            } else {
                Queue(std::move(earlyWire_), State::BindChannel, now);
                next_ = now + milliseconds(100);
            }
        }
    } else {
        if (request_.method == Method::Refresh) {
            expires_ = now + seconds(600);
            renewAllocation_ = now + RenewAfter();
        } else {
            ChannelBound(now);
        }
        if (renewing_) {
            renewing_ = false;
            pending_.clear();
        } else StartNoise(now);
    }
    return Event::Control;
}

Client::Event Client::NoiseReply(const Bytes& wire, Time now) {
    Greeting greeting;
    if (!ReadGreeting(invitation_, current_.path, Direction::ToClient, wire, nullptr, greeting) ||
        greeting.stage != (previous_ ? Stage::OpenReply : Stage::HelloReply) ||
        greeting.attempt != current_.path.attempt) return Event::Ignored;
    NoisePayload reply;
    Bytes payload;
    Key hash{};
    const bool ok = noise_->Read(greeting.noise, payload) && noise_->Hash(hash) &&
                    ReadNoisePayload(greeting.stage, payload, reply);
    if (!payload.empty()) sodium_memzero(payload.data(), payload.size());
    noise_.reset();
    if (!ok || reply.session == Id{} || reply.attempt != current_.path.attempt ||
        (!previous_ && (reply.addresses.size() != 1 || reply.addresses.front().first != local_)) ||
        (reply.capabilities & ~requested_)) {
        Fail("noise_reply");
        return Event::Ignored;
    }
    current_.path.session = reply.session;
    current_.path.generation = reply.generation;
    current_.capabilities = reply.capabilities;
    current_.addresses.insert(reply.addresses.begin(), reply.addresses.end());
    if (previous_) {
        const auto& saved = previous_->snapshot;
        if (reply.session != saved.path.session || reply.generation != saved.path.generation + 1 ||
            current_.addresses != saved.addresses) {
            Fail("resume_mismatch");
            return Event::Ignored;
        }
        previous_.reset();
    }
    keys_ = DeriveKeys(reply.secret, hash, invitation_.clientId, current_.path);
    auto bind = Control(Type::Bind);
    Add(bind, reply.challenge);
    Queue(Protect(bind), State::Bind, now);
    return Event::Control;
}

Client::Event Client::Record(const Bytes& data, Time now) {
    const auto type = Type(data[0]);
    switch (type) {
    case Type::Prepared: {
        if (state_ != State::Bind) return Event::Ignored;
        Fill(probe_);
        auto probe = Control(Type::Probe);
        Add(probe, probe_);
        Queue(Protect(probe), State::Probe, now);
        return Event::Control;
    }
    case Type::ProbeReply: {
        if (state_ == State::Ready && operation_ == Type::Probe &&
            std::equal(operationId_.begin(), operationId_.end(), data.data() + 25)) {
            operation_.reset();
            pending_.clear();
            return Event::Alive;
        }
        if (state_ != State::Probe || !std::equal(probe_.begin(), probe_.end(), data.data() + 25))
            return Event::Ignored;
        confirmed_ = true;
        Bytes commit = data;
        commit[0] = uint8_t(Type::Commit);
        commit_ = Protect(commit);
        Queue(commit_, State::Commit, now);
        return Event::Control;
    }
    case Type::Committed: case Type::StatusReply:
        if (!confirmed_ || (state_ != State::Commit && state_ != State::Status && state_ != State::Uncertain) ||
            v2::Get16(data.data() + data.size() - 2) != current_.capabilities) return Event::Ignored;
        if (type == Type::StatusReply) {
            if ((state_ != State::Status && state_ != State::Uncertain) ||
                !std::equal(status_.begin(), status_.end(), data.data() + 1)) return Event::Ignored;
            if (data[41] == 1 && now < deadline_) {
                Queue(commit_, State::Commit, now);
                return Event::Control;
            }
            if (data[41] != 2) return Event::Ignored;
        }
        if (now >= bound_ || now >= expires_) return Event::Ignored;
        state_ = State::Ready;
        pending_.clear();
        commit_.clear();
        error_.clear();
        return Event::Ready;
    default: break;
    }
    if (state_ != State::Ready || !operation_ || data.size() < 17 ||
        !std::equal(operationId_.begin(), operationId_.end(), data.data() + 1)) return Event::Ignored;
    Event result = Event::Ignored;
    if (type == Type::AddressReply && operation_ == Type::AddAddress &&
        v2::Get32(data.data() + 17) == requestedAddress_) {
        const auto assigned = v2::Get32(data.data() + 21);
        if (!assigned || current_.addresses.size() >= 16) return Event::Ignored;
        for (const auto& entry : current_.addresses) if (entry.second == assigned) return Event::Ignored;
        current_.addresses.emplace(requestedAddress_, assigned);
        result = Event::Address;
    } else if (type == Type::AdminReply && operation_ == Type::AdminRequest) result = Event::Admin;
    else if (type == Type::DiagnosticReply && operation_ == Type::DiagnosticOpen) result = Event::Diagnostics;
    else if (type == Type::Closed && Closing()) { Cancel(); return Event::Closed; }
    else if (type == Type::Error) result = Event::Control;
    if (result != Event::Ignored) {
        operation_.reset();
        pending_.clear();
    }
    return result;
}

Client::Event Client::Receive(const uint8_t* input, size_t size, Time now, Bytes& plain) {
    plain.clear();
    if (!input || size < 4 || size > MaxDatagram || state_ == State::Closed ||
        state_ == State::Failed || state_ == State::Idle) return Event::Ignored;
    if (state_ != State::Ready && state_ != State::Uncertain && now >= deadline_) return Event::Ignored;
    if (state_ == State::Ready && (now >= bound_ || now >= expires_)) return Event::Ignored;
    if (size <= MaxControl && !(input[0] & 0xc0))
        return StunReply(Bytes(input, input + size), now);
    if (state_ == State::Noise && size <= MaxControl)
        return NoiseReply(Bytes(input, input + size), now);
    if (!current_.path.generation ||
        !OpenPacket(keys_.toClient, current_.path, Direction::ToClient, input, size, received_, plain))
        return Event::Ignored;
    const auto family = plain[0] >> 4;
    if (family == 4 || family == 6) {
        if (Ready(now) && (family == 4 || (current_.capabilities & Ipv6))) return Event::Data;
        plain.clear();
        return Event::Ignored;
    }
    const auto event = Record(plain, now);
    if (event == Event::Ignored) plain.clear();
    return event;
}

bool Client::Encode(const uint8_t* ip, size_t length, Time now, Bytes& wire) {
    wire.clear();
    if (!Ready(now) || !ip || !length || sent_ >= RotateAt) return false;
    const auto family = ip[0] >> 4;
    if (family != 4 && (family != 6 || !(current_.capabilities & Ipv6))) return false;
    return SealPacket(keys_.toServer, current_.path, Direction::ToServer, ++sent_, ip, length, wire);
}

bool Client::Request(Type type, const Id& id, const Bytes& argument, Time now) {
    if (!Ready(now) || renewing_ || operation_) return false;
    Bytes data{uint8_t(type)};
    Add(data, id);
    switch (type) {
    case Type::AdminRequest:
        if (!(current_.capabilities & Administration) || argument.empty() || argument.size() > MaxControl - 45)
            return false;
        v2::Put16(data, uint16_t(MaxControl));
        v2::Put16(data, uint16_t(argument.size()));
        Add(data, argument);
        break;
    case Type::AddAddress:
        if (argument.size() != 4 || current_.addresses.size() >= 16) return false;
        requestedAddress_ = v2::Get32(argument.data());
        if (!requestedAddress_ || current_.addresses.count(requestedAddress_)) return false;
        Add(data, argument);
        break;
    case Type::Probe:
        data = Control(Type::Probe);
        Add(data, id);
        break;
    case Type::DiagnosticOpen:
        if (!(current_.capabilities & Diagnostics)) return false;
        break;
    case Type::Close: break;
    default: return false;
    }
    operation_ = type;
    operationId_ = id;
    operationUntil_ = now + seconds(4);
    Queue(Protect(data), State::Ready, now);
    return state_ == State::Ready;
}
}
