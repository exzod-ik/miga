#pragma once

#include <winsock2.h>
#include "../PacketTypes.h"
#include "../PacketStages.h"
#include "../ProcessIdentityCache.h"
#include "../DeadlineIndex.h"
#include <algorithm>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <atomic>
#include <deque>
#include <optional>

namespace miga::runtime {
using Clock = std::chrono::steady_clock;
int64_t Millis(Clock::time_point now);
uint32_t PortKey(const SocketTuple& tuple);
bool Exact(const SocketTuple& a, const SocketTuple& b);
bool Matches(const SocketTuple& owner, const SocketTuple& packet);
struct PacketView {
    SocketTuple tuple;
    TcpPacketState tcp;
    bool syn = false;
    size_t header = 0;
    size_t length = 0;
    bool Read(const uint8_t* data, size_t size);
    SocketTuple IncomingTuple() const;
};
struct PacketContext {
    int64_t Timestamp = 0;
    struct Interface {
        uint32_t IfIdx = 0;
        uint32_t SubIfIdx = 0;
    } Network;
    bool Outbound = false, Loopback = false, IPv6 = false;
    bool IPChecksum = false, TCPChecksum = false, UDPChecksum = false;
    bool Impostor = false, Sniffed = false;
    struct Ethernet {
        uint8_t header[14]{};
        uint32_t vlan = 0;
        bool outbound = false;
    } ethernet{};
};
struct Packet {
    std::shared_ptr<std::vector<uint8_t>> bytes;
    PacketContext address{};
    PacketView view;
    Clock::time_point received;
    Clock::time_point captured{};
    bool waitedForRoute = false;
    bool fromTunnel = false;
    const char* failure = nullptr;
    PacketStages stages{};
#ifndef MIGA_LAB_NO_PASS
    struct {
        uint64_t generation = 0;
        int64_t ownerSince = 0;
        const char* reason = nullptr;
        bool udpPolicyPending = false;
    } conflict;
#endif
};
struct SocketActivity {
#ifndef MIGA_LAB_NO_PASS
    Clock::time_point tcpCloseTime = (Clock::time_point::max)();
#endif
    std::atomic<int64_t> lastSeen{0};
    std::atomic<int64_t> closed{0};
    std::atomic<int64_t> retired{0};
    std::atomic<int64_t> cutoff{0};
    std::atomic<bool> present{true};
    std::atomic<uint64_t> probeVersion{0};
    void Touch(int64_t now);
};
struct SocketRecord {
    uint64_t id = 0;
    SocketTuple tuple;
    std::shared_ptr<const SocketOwner> owner;
    std::shared_ptr<SocketActivity> activity;
    int64_t lastEvent = 0;
    bool Eligible(const SocketTuple& packet, int64_t timestamp, bool syn, int64_t now) const;
};
using OwnerRecord = std::shared_ptr<const SocketRecord>;
struct RouteDecision {
    FlowRoute route;
    OwnerRecord owner;
    uint64_t configVersion = 0;
    uint64_t request = 0;
    const char* reason = "no_matching_rule";
    bool resolutionPending = false;
    bool ownerIndependent = false;
    bool rejectConnection = false;
};
}
