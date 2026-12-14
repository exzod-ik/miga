#pragma once

#include "../../Shared/ProtocolV3.h"
#include <chrono>
#include <map>

namespace miga::v3 {
class Client {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    enum class State { Idle, Challenge, Allocate, BindChannel, Noise, Bind, Probe, Commit, Status,
                       Ready, Failed, Uncertain, Closed };
    enum class Event { Ignored, Control, Ready, Data, Address, Diagnostics, Admin, Closed, Alive };
    struct Snapshot {
        Path path;
        std::map<uint32_t, uint32_t> addresses;
        uint16_t capabilities = 0;
    };

    explicit Client(const v2::Invitation& invitation);
    ~Client();
    bool Start(uint32_t local, uint16_t capabilities, Time now);
    bool Recover(const Client& previous, bool samePath, Time now);
    void Cancel();
    State Phase() const { return state_; }
    const std::string& Error() const { return error_; }
    bool Ready(Time now) const;
    const Snapshot* Current(Time now) const { return Ready(now) ? &current_ : nullptr; }
    Bytes Poll(Time now);
    Bytes EarlyChannelBind();
    Event Receive(const uint8_t* input, size_t size, Time now, Bytes& plaintext);
    bool Encode(const uint8_t* ip, size_t length, Time now, Bytes& wire);
    bool Request(Type type, const Id& id, const Bytes& argument, Time now);
    bool Closing() const { return operation_ == Type::Close; }
    uint16_t EntryPort(uint64_t day) const;

private:
    v2::Invitation invitation_;
    uint32_t local_ = 0;
    uint16_t requested_ = 0;
    State state_ = State::Idle;
    std::string error_;
    Snapshot current_;
    std::unique_ptr<NoiseHandshake> noise_;
    Keys keys_;
    Key integrity_{};
    struct Previous {
        Snapshot snapshot;
        Key resume{};
        ~Previous();
    };
    std::unique_ptr<Previous> previous_;
    Stun request_;
    std::optional<Stun> earlyBind_;
    bool earlySuccess_ = false;
    Address peer_;
    uint32_t sent_ = 0;
    ReplayWindow received_;
    Id probe_{}, status_{}, operationId_{};
    std::optional<Type> operation_;
    uint32_t requestedAddress_ = 0;
    Bytes pending_, commit_, earlyWire_;
    Time deadline_{}, next_{}, expires_{}, bound_{}, renewAllocation_{}, renewChannel_{}, operationUntil_{};
    unsigned retries_ = 0;
    bool confirmed_ = false, renewing_ = false;
    void Fail(const char* reason);
    void Queue(Bytes wire, State state, Time now);
    void SendRequest(Method method, Time now);
    void StartNoise(Time now);
    void ChannelBound(Time now);
    Event StunReply(const Bytes& wire, Time now);
    Event NoiseReply(const Bytes& wire, Time now);
    Event Record(const Bytes& data, Time now);
    Bytes Control(Type type, const Id* id = nullptr) const;
    Bytes Protect(const Bytes& plain);
};
}
