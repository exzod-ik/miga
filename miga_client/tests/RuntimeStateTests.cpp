#include "runtime/FlowTable.h"
#include "runtime/RuntimeMailbox.h"
#include <cassert>
#include <iostream>
#include <future>

using namespace miga::runtime;
static void TestDelayedConnect(uint64_t parent, bool sameProcess, bool ambiguous) {
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    const auto now = Clock::now();
    auto process = std::make_shared<const ProcessIdentity>(3476, [] {return true;}, [] {return "app.exe";});
    auto differentInstance = std::make_shared<const ProcessIdentity>(3476, [] {return true;}, [] {return "other.exe";});
    PacketView syn;
    syn.tuple = {6, 1, 57759, 2, 443};
    syn.syn = true;
    syn.tcp = {2721291674u, 0, 2};
    SocketTuple wildcard{6, 0, 57759, 0, 0};
    auto bind = directory->Observe(wildcard, std::make_shared<const SocketOwner>(
        SocketOwner{process, 145541, 100, false, SocketOrigin::Bind}), now);
    assert(flows.Commit(syn, 120, {{FlowRoute::Kind::Tunnel, 1, 0}, bind}, now));
    const auto generation = flows.Lookup(syn, 120, now).generation;
    if (ambiguous) directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(
        SocketOwner{process, 145556, 109, false, SocketOrigin::Connect}), now);
    auto connected = directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(
        SocketOwner{sameProcess ? process : differentInstance, 145557, 110, false, SocketOrigin::Connect, parent}), now);
    PacketView ack = syn;
    ack.syn = false;
    ack.tcp = {2721291675u, 386768894, 16};
    auto result = flows.Lookup(ack, 130, now);
    if (ambiguous || !sameProcess || (parent && parent != 145541)) {
        assert(result.action == FlowTable::Action::Wait);
        return;
    }
    assert(result.action == FlowTable::Action::Send && result.owner == connected);
    assert(result.generation == generation && result.route.serverId == 1);
    auto reused = directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(
        SocketOwner{differentInstance, 145558, 150, false, SocketOrigin::Connect}), now);
    assert(flows.Lookup(ack, 160, now).action == FlowTable::Action::Wait);
    assert(flows.Lookup(syn, 160, now).action == FlowTable::Action::Classify);
    assert(flows.Commit(syn, 160, {{}, reused}, now));
    result = flows.Lookup(ack, 161, now);
    assert(result.action == FlowTable::Action::Send && result.generation != generation);
    assert(result.route.kind == FlowRoute::Kind::Direct && result.owner == reused);
}

#ifndef MIGA_LAB_NO_PASS
static void TestDirectCloseCapacity() {
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    auto process = std::make_shared<const ProcessIdentity>(100, [] {return true;}, [] {return "direct.exe";});
    const auto start = Clock::now();
    for (uint32_t i = 0; i <= 65536; ++i) {
        const auto now = start + std::chrono::milliseconds(i * 10);
        if (i % 100 == 0) {
            directory->Cleanup(now);
            flows.Cleanup(now);
        }
        PacketView packet;
        packet.tuple = {6, 1, static_cast<uint16_t>(49000 + i % 16000), 2 + i / 16000, 443};
        packet.syn = true;
        packet.tcp = {100 + i, 0, 2};
        const int64_t ts = 100 + 10 * i;
        auto owner = directory->Observe(packet.tuple, std::make_shared<const SocketOwner>(
            SocketOwner{process, i + 1, ts, false, SocketOrigin::Connect}), now);
        assert(owner);
        assert(flows.Commit(packet, ts + 1, {{}, owner}, now));
        packet.syn = false;
        packet.tcp.flags = 17;
        assert(flows.Lookup(packet, ts + 2, now).action == FlowTable::Action::Send);
        directory->Close(packet.tuple, i + 1, 100, ts + 3, now);
    }
    assert(flows.Size() == 24036);
    PacketView extra;
    extra.tuple = {6, 1, 50000, 20, 443};
    extra.syn = true;
    const auto end = start + std::chrono::seconds(656);
    assert(flows.Commit(extra, 700000, {{FlowRoute::Kind::Tunnel, 1}, {}}, end));
    ++extra.tuple.remoteIp;
    assert(flows.Commit(extra, 700001, {{FlowRoute::Kind::Direct, 0, 22}, {}}, end));
}

static void TestCloseBacklog() {
    using namespace std::chrono_literals;
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    const auto now = Clock::now();
    auto process = std::make_shared<const ProcessIdentity>(100, [] {return true;}, [] {return "app.exe";});
    PacketView syn;
    syn.syn = true;
    syn.tcp = {42, 0, 2};
    for (uint32_t i = 0; i <= SocketDirectory::Capacity; ++i) {
        syn.tuple = {6, 1, 50000, 2 + i, 443};
        auto owner = directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(
            SocketOwner{process, i + 1, 100}), now);
        assert(owner);
        if (i == 0 || i == SocketDirectory::Capacity)
            assert(flows.Commit(syn, 110, {{}, owner}, now));
        directory->Close(syn.tuple, i + 1, 100, 120, now);
    }
    assert(flows.Size() == 2);
    flows.Cleanup(now + 4min, 1);
    assert(flows.Size() == 1);
    flows.Cleanup(now + 4min, 1);
    assert(flows.Size() == 0);
    ++syn.tuple.remoteIp;
    auto owner = directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(
        SocketOwner{process, 20000, 200}), now + 5min);
    directory->Close(syn.tuple, 20000, 100, 220, now + 5min);
    flows.Cleanup(now + 5min);
    assert(owner && flows.Commit(syn, 210, {{}, owner}, now + 5min + 1s));
    flows.Cleanup(now + 9min);
    assert(flows.Size() == 0);
}

static void TestDirectCloseGeneration() {
    using namespace std::chrono_literals;
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    const auto start = Clock::now();
    const auto close = start + 10s;
    const auto due = close + 4min;
    PacketView syn;
    syn.tuple = {6, 1, 50000, 2, 443};
    syn.syn = true;
    syn.tcp = {321, 0, 2};
    const auto observe = [&](uint32_t pid, int64_t timestamp) {
        auto process = std::make_shared<const ProcessIdentity>(pid, [] {return true;}, [] {return "app.exe";});
        return directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(
            SocketOwner{process, pid, timestamp, false, SocketOrigin::Connect}), start);
    };
    auto old = observe(100, 100);
    assert(flows.Commit(syn, 110, {{}, old}, start));
    const auto id = flows.Lookup(syn, 111, start).generation;
    auto release = syn.tuple;
    release.remoteIp = release.remotePort = 0;
    directory->Close(release, 100, 100, 120, close);
    directory->Close(syn.tuple, 100, 100, 125, close + 1s);
    flows.Cleanup(close + 2s);
    Packet ack;
    ack.view = syn;
    ack.view.syn = false;
    ack.view.tcp.flags = 16;
    ack.address.Timestamp = 130;
    assert(flows.LookupQueued(ack, close + 3s).generation == id);
    auto next = observe(200, 140);
    ack.address.Timestamp = 150;
    assert(flows.LookupQueued(ack, close + 4s).action == FlowTable::Action::Wait);
    flows.Cleanup(due - 1ms);
    assert(flows.Size() == 1);
    flows.Cleanup(due, 0);
    assert(flows.Size() == 1);
    flows.Cleanup(due, 1);
    assert(flows.Size() == 0);
    assert(!flows.CommitQueued(ack, {{}, next}, due, nullptr));
    assert(flows.ExpireQueued(ack, due).action == FlowTable::Action::Drop);
    ++syn.tcp.sequence;
    assert(flows.Commit(syn, 160, {{}, next}, due));
    directory->Close(syn.tuple, 200, 200, 170, due + 1s);
    auto newer = observe(300, 180);
    ++syn.tcp.sequence;
    assert(flows.Commit(syn, 190, {{}, newer}, due + 2s));
    directory->Close(syn.tuple, 200, 200, 200, due + 3s);
    directory->Close(syn.tuple, 300, 300, 175, due + 4s);
    flows.Cleanup(due + 5min);
    assert(flows.Size() == 1 && flows.Lookup(syn, 201, due + 5min).owner == newer);
}

static void TestDirectIdle() {
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    const auto now = Clock::now();
    const auto idle = now + std::chrono::minutes(124);
    PacketView syn;
    syn.tuple = {6, 1, 51111, 2, 443};
    syn.syn = true;
    syn.tcp = {42, 0, 2};
    auto process = std::make_shared<const ProcessIdentity>(101, [] {return true;}, [] {return "direct.exe";});
    auto owner = directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(SocketOwner{process, 11, 100}), now);
    std::vector<FlowTable::Probe> probes;
    flows.SetProbeHandler([&](auto batch) {probes = std::move(batch); return true;});
    assert(flows.Commit(syn, 110, {{}, owner}, now));
    const auto generation = flows.Lookup(syn, 111, now).generation;
    auto inbound = syn;
    inbound.tuple = syn.IncomingTuple();
    inbound.syn = false;
    inbound.tcp.flags = 4;
    flows.Inbound(inbound, 112, 0, now + std::chrono::minutes(1));
    flows.Cleanup(idle - std::chrono::seconds(1));
    assert(probes.empty() && flows.Size() == 1);
    flows.Cleanup(idle);
    assert(probes.size() == 1 && probes.front().id == generation);
    flows.Probed(probes.front(), std::nullopt, idle);
    auto ack = syn;
    ack.syn = false;
    ack.tcp.flags = 16;
    const auto pinned = flows.Lookup(ack, 120, idle + std::chrono::seconds(1));
    assert(pinned.action == FlowTable::Action::Send && pinned.generation == generation);
    flows.Probed(probes.front(), false, idle + std::chrono::seconds(2));
    assert(flows.Size() == 1);
    const auto next = idle + std::chrono::minutes(125);
    flows.Cleanup(next);
    flows.Probed(probes.front(), true, next);
    assert(flows.Size() == 1);
    probes.clear();
    flows.Cleanup(next + std::chrono::seconds(59));
    assert(probes.empty());
    flows.Cleanup(next + std::chrono::minutes(1));
    assert(probes.size() == 1);
    flows.Probed(probes.front(), false, next + std::chrono::minutes(1));
    assert(flows.Size() == 0);
}

#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
static void TestUdpCoverage() {
    using namespace std::chrono_literals;
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    const auto now = Clock::time_point(1h);
    auto process = std::make_shared<const ProcessIdentity>(42, [] {return true;}, [] {return "client.exe";});
    PacketView wire;
    wire.tuple = {17, 1, 52100, 0xcb007101, 443};
    auto logical = wire;
    logical.tuple.remoteIp = 0xc6120001;
    auto owner = directory->Observe(wire.tuple, std::make_shared<const SocketOwner>(SocketOwner{process, 11, 100}), now);
    RouteDecision translated{{FlowRoute::Kind::Direct, 0, wire.tuple.remoteIp}, owner};
    RouteDecision direct{{}, owner};
    RouteDecision tunnel{{FlowRoute::Kind::Tunnel, 7, wire.tuple.remoteIp}, owner};
    auto other = wire;
    ++other.tuple.remoteIp;
    std::unordered_map<uint32_t, int> refs;
    bool reject = true;
    int attempts = 0;
    flows.SetUdpCoverage([&](uint32_t ip) {
        ++attempts;
        if (attempts <= 2) assert(!flows.Reverse(wire.tuple, 0, 150, now));
        if (reject) return false;
        ++refs[ip];
        return true;
    }, [&](uint32_t ip) {assert(--refs[ip] >= 0);});
    FlowTable::CommitFailure failure;
    assert(!flows.Commit(logical, 110, translated, now, &failure));
    assert(failure.action == FlowTable::FailureAction::Drop);
    assert(std::string_view(failure.detail) == "udp_capture_unconfirmed" && !flows.Size());
    reject = false;
    assert(flows.Commit(logical, 110, translated, now));
    assert(!flows.Commit(wire, 111, direct, now));
    auto collision = logical;
    ++collision.tuple.remoteIp;
    assert(!flows.Commit(collision, 112, translated, now));
    assert(flows.Commit(logical, 113, translated, now));
    assert(attempts == 2 && refs[wire.tuple.remoteIp] == 1);
    auto peer = logical;
    ++peer.tuple.remotePort;
    assert(flows.Commit(peer, 114, translated, now));
    assert(refs[wire.tuple.remoteIp] == 2);
    auto reply = wire;
    reply.tuple = wire.IncomingTuple();
    assert(!flows.Inbound(reply, 111, 0, now, true));
    assert(!flows.Inbound(reply, 120, 7, now, true));
    assert(flows.Inbound(reply, 120, 0, now, true) == logical.tuple.remoteIp);
    ++reply.tuple.localPort;
    assert(flows.Inbound(reply, 120, 0, now, true) == peer.tuple.remoteIp);
    ++reply.tuple.localPort;
    assert(!flows.Inbound(reply, 120, 0, now, true));
    translated.route.translatedIp = other.tuple.remoteIp;
    reject = true;
    assert(!flows.Commit(logical, 125, translated, now));
    assert(flows.Reverse(wire.tuple, 0, 130, now) == logical.tuple.remoteIp);
    assert(!flows.Reverse(other.tuple, 0, 130, now) && refs[wire.tuple.remoteIp] == 2);
    reject = false;
    assert(flows.Commit(logical, 125, translated, now));
    assert(!flows.Reverse(wire.tuple, 0, 130, now));
    assert(refs[wire.tuple.remoteIp] == 1 && refs[other.tuple.remoteIp] == 1);
    assert(flows.Commit(peer, 130, tunnel, now));
    assert(!refs[wire.tuple.remoteIp]);
    assert(flows.Commit(wire, 135, direct, now));
    assert(!refs[wire.tuple.remoteIp]);
    flows.ApplyPolicy(true);
    assert(flows.Lookup(wire, 140, now).action == FlowTable::Action::Classify);
    assert(flows.Reverse(other.tuple, 0, 140, now) == logical.tuple.remoteIp);
    directory->Close(wire.tuple, 11, 42, 150, now);
    assert(flows.Lookup(logical, 160, now).action != FlowTable::Action::Send);
    assert(flows.Reverse(other.tuple, 0, 160, now + 20min - 1ms));
    assert(!flows.Reverse(other.tuple, 0, 160, now + 20min));
    flows.Cleanup(now + 20min);
    assert(!refs[other.tuple.remoteIp] && !flows.Size());

    reject = true;
    const auto denied = flows.Expire(wire, 180, now + 21min);
    assert(denied.action == FlowTable::Action::Drop && std::string_view(denied.reason) == "udp_capture_unconfirmed");
    assert(!flows.Size());
    reject = false;
    assert(flows.Expire(wire, 180, now + 21min).action == FlowTable::Action::Send);
    assert(refs[wire.tuple.remoteIp] == 1);
    reply.tuple = wire.IncomingTuple();
    flows.Inbound(reply, 190, 0, now + 40min);
    flows.Cleanup(now + 41min);
    assert(flows.Lookup(wire, 200, now + 41min).action == FlowTable::Action::Send);
    flows.ApplyPolicy(false);
    flows.ApplyPolicy(true);
    assert(refs[wire.tuple.remoteIp] == 1);
    flows.Clear();
    assert(!refs[wire.tuple.remoteIp] && !flows.Size());
}
#endif

static void TestDirectCacheBoundaries() {
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    auto now = Clock::now();
    auto process = std::make_shared<const ProcessIdentity>(42, [] {return true;}, [] {return "client.exe";});
    PacketView native;
    native.tuple = {17, 1, 52100, 2, 443};
    const auto owner = directory->Observe(native.tuple,
        std::make_shared<const SocketOwner>(SocketOwner{process, 11, 100}), now);
    auto logical = native;
    logical.tuple.remoteIp = 0xc6120001;
    const RouteDecision translated{{FlowRoute::Kind::Direct, 0, native.tuple.remoteIp}, owner};
    const RouteDecision tunnel{{FlowRoute::Kind::Tunnel, 7, 0}, owner};
    const RouteDecision direct{{}, owner};
    assert(flows.Commit(native, 110, direct, now));
    assert(!flows.Commit(logical, 120, translated, now));
    auto peer = native;
    ++peer.tuple.remotePort;
    assert(flows.Commit(peer, 130, direct, now));
    auto reply = native;
    reply.tuple = native.IncomingTuple();
    flows.Inbound(reply, 140, 0, now + std::chrono::minutes(19));
    owner->activity->Touch(Millis(now + std::chrono::minutes(19)));
    now += std::chrono::minutes(20);
    flows.Cleanup(now);
    assert(flows.Size() == 0);
    assert(flows.Commit(logical, 150, translated, now));
    assert(!flows.Commit(native, 150, direct, now));
    assert(flows.Commit(native, 160, tunnel, now));
    assert(flows.Commit(peer, 160, direct, now));
    flows.ApplyPolicy(true);
    assert(flows.Inbound(reply, 170, 0, now, true) == logical.tuple.remoteIp);
    assert(flows.Lookup(logical, 170, now).route.translatedIp == native.tuple.remoteIp);
    assert(flows.Lookup(native, 170, now).route.serverId == 7);
    assert(flows.Lookup(peer, 170, now).action == FlowTable::Action::Classify);
    assert(flows.Expire(peer, 170, now).action == FlowTable::Action::Drop);
    assert(flows.Commit(peer, 180, tunnel, now));
    assert(flows.Lookup(peer, 190, now).route.serverId == 7 && flows.Size() == 3);
    assert(flows.Commit(peer, 200, direct, now));
    assert(flows.Lookup(peer, 201, now).route.kind == FlowRoute::Kind::Direct && flows.Size() == 3);
    directory->Close(peer.tuple, 11, 42, 210, now);
    assert(flows.Lookup(peer, 220, now).action == FlowTable::Action::Classify);
    flows.Clear();
    assert(!flows.Size() && !flows.Reverse(native.tuple, 0, 230, now));
}

static void TestQueuedUdpPolicy() {
    using namespace std::chrono_literals;
    auto sockets = std::make_unique<SocketDirectory>();
    FlowTable flows(*sockets);
    const auto now = Clock::now();
    Packet first;
    first.view.tuple = {17, 1, 57759, 0x08080808, 443};
    first.address.Timestamp = 200;
    auto process = std::make_shared<const ProcessIdentity>(42, [] {return true;}, [] {return "app.exe";});
    auto owner = sockets->Observe(first.view.tuple, std::make_shared<const SocketOwner>(
        SocketOwner{process, 11, 100, false, SocketOrigin::Connect}), now);
    assert(owner && flows.Commit(first.view, 120, {{}, owner}, now));
    flows.ApplyPolicy(true);
    const auto arrival = now + 20min - 1s;
    assert(std::string_view(flows.Lookup(first.view, 200, arrival).reason) == "udp_policy_changed");
    Packet second = first;
    second.address.Timestamp = 201;
    flows.RememberConflict(first, arrival);
    flows.RememberConflict(second, arrival + 1ms);
    const auto deadline = arrival + 5s;
    auto unresolved = [&](Packet packet) {
        auto result = flows.ExpireQueued(packet, deadline);
        assert(result.action == FlowTable::Action::Drop && std::string_view(result.reason) == "udp_policy_unresolved");
    };
    unresolved(first);
    flows.Cleanup(now + 20min + 1s);
    assert(!flows.Size());
    unresolved(first);
    flows.ApplyPolicy(true);
    unresolved(second);
    assert(!flows.Size());
    Packet other;
    other.view = first.view;
    ++other.view.tuple.remotePort;
    assert(std::string_view(flows.ExpireQueued(other, deadline).reason) == "owner_deadline_direct");
    RouteDecision decision;
    decision.ownerIndependent = true;
    assert(flows.CommitQueued(first, decision, deadline - 2s, nullptr));
    auto direct = flows.ExpireQueued(second, deadline);
    assert(direct.action == FlowTable::Action::Send && direct.route.kind == FlowRoute::Kind::Direct);
    flows.ApplyPolicy(true);
    unresolved(second);
    decision.route = {FlowRoute::Kind::Tunnel, 7};
    assert(flows.CommitQueued(first, decision, deadline - 1s, nullptr));
    auto tunnel = flows.ExpireQueued(second, deadline);
    assert(tunnel.action == FlowTable::Action::Send && tunnel.route.serverId == 7);
}

static void TestQueuedGeneration() {
    auto sockets = std::make_unique<SocketDirectory>();
    FlowTable flows(*sockets);
    const auto now = Clock::now();
    Packet packet;
    packet.view.tuple = {6, 1, 57759, 2, 443};
    packet.address.Timestamp = 200;
    const auto owner = [&](uint32_t pid, int64_t timestamp, const SocketTuple& tuple) {
        auto process = std::make_shared<const ProcessIdentity>(pid, [] {return true;}, [] {return "app.exe";});
        return sockets->Observe(tuple, std::make_shared<const SocketOwner>(
            SocketOwner{process, static_cast<uint64_t>(timestamp), timestamp, false, SocketOrigin::Connect}), now);
    };
    const auto& tuple = packet.view.tuple;
    auto old = owner(100, 100, tuple);
    auto syn = packet.view;
    syn.syn = true;
    syn.tcp = {321, 0, 2};
    assert(flows.Commit(syn, 110, {{FlowRoute::Kind::Tunnel, 1, 0}, old}, now));
    flows.RememberConflict(packet, now);
    assert(!packet.conflict.generation);
    const auto first = flows.Lookup(packet.view, 120, now).generation;
    auto other = tuple;
    ++other.remotePort;
    auto unrelated = owner(4, 130, other);
    assert(unrelated && sockets->Find(other, 140, true, now) == unrelated);
    assert(!owner(4, 140, tuple));
    sockets->Close(tuple, 100, 100, 150, now);
    auto late = owner(4, 160, tuple);
    assert(late);
    const auto preserved = flows.Lookup(packet.view, 170, now);
    assert(preserved.action == FlowTable::Action::Send && preserved.generation == first && preserved.route.serverId == 1);
    assert(!flows.Commit(packet.view, 170, {{}, late}, now));
    assert(!flows.Commit(syn, 170, {{}, late}, now));
    auto next = owner(200, 180, tuple);
    assert(next);
    auto delayed = packet;
    assert(!flows.CommitQueued(delayed, {{}, next}, now, nullptr));
    assert(delayed.conflict.generation == first);
    assert(flows.LookupQueued(packet, now).action == FlowTable::Action::Wait);
    assert(packet.conflict.generation == first);
    const auto later = now + std::chrono::minutes(125);
    flows.Cleanup(later);
    assert(flows.Size() == 0);
    assert(!flows.CommitQueued(packet, {{}, next}, later, nullptr));
    assert(flows.ExpireQueued(packet, later).action == FlowTable::Action::Drop);
    assert(flows.ExpireQueued(delayed, later).action == FlowTable::Action::Drop);
    assert(flows.Size() == 0);
    assert(flows.Commit(packet.view, 190, {}, later));
    assert(flows.LookupQueued(packet, later).action == FlowTable::Action::Wait);
    assert(flows.ExpireQueued(packet, later).action == FlowTable::Action::Drop);
    Packet fresh;
    fresh.view = syn;
    fresh.view.tuple = other;
    fresh.address.Timestamp = 220;
    assert(flows.CommitQueued(fresh, {{}, unrelated}, now, nullptr));
    assert(flows.LookupQueued(fresh, now).owner == unrelated);
    ++fresh.view.tuple.localPort;
    auto direct = flows.ExpireQueued(fresh, now);
    assert(direct.action == FlowTable::Action::Send && std::string_view(direct.reason) == "owner_deadline_direct");
    ++fresh.view.tcp.sequence;
    ++fresh.address.Timestamp;
    flows.RememberConflict(fresh, now);
    assert(fresh.conflict.generation == direct.generation);
    flows.Cleanup(later);
    assert(flows.ExpireQueued(fresh, later).action == FlowTable::Action::Drop);
    fresh.conflict = {};
    ++fresh.view.tuple.localPort;
    fresh.view.syn = false;
    direct = flows.ExpireQueued(fresh, now);
    assert(direct.action == FlowTable::Action::Send && std::string_view(direct.reason) == "owner_deadline_direct");
}
#endif

static void TestCloseScope() {
    using namespace std::chrono_literals;
    const auto now = Clock::now();
    const auto process = std::make_shared<const ProcessIdentity>(100, [] {return true;}, [] {return "direct.exe";});
    auto directory = std::make_unique<SocketDirectory>();
    FlowTable flows(*directory);
    const auto add = [&](uint16_t port, FlowRoute route, bool reset, bool snapshot) {
        PacketView syn;
        syn.tuple = {6, 1, port, 2, 443};
        syn.syn = true;
        syn.tcp = {10, 0, 2};
        auto owner = directory->Observe(syn.tuple, std::make_shared<const SocketOwner>(
            SocketOwner{process, port, 100, snapshot}), now);
        assert(owner && flows.Commit(syn, 110, {route, owner}, now));
        if (reset) {
            syn.syn = false;
            syn.tcp.flags = 4;
            assert(flows.Lookup(syn, 115, now).action == FlowTable::Action::Send);
        }
        directory->Close(syn.tuple, snapshot ? 123 : port, 100, 120, now + 1s);
    };
    add(50001, {}, false, false);
    add(50002, {}, true, false);
    add(50003, {FlowRoute::Kind::Tunnel, 1}, false, false);
    add(50004, {FlowRoute::Kind::Direct, 0, 3}, false, false);
    add(50005, {FlowRoute::Kind::Direct, 0, 0, true}, false, false);
    add(50006, {}, false, true);
    PacketView udp;
    udp.tuple = {17, 1, 50007, 2, 443};
    auto owner = directory->Observe(udp.tuple, std::make_shared<const SocketOwner>(
        SocketOwner{process, 50007, 100}), now);
    assert(owner && flows.Commit(udp, 110, {{}, owner}, now));
    directory->Close(udp.tuple, 50007, 100, 120, now + 1s);
    flows.Cleanup(now + 4min);
    assert(flows.Size() == 6);
    flows.Cleanup(now + 4min + 1s);
#ifndef MIGA_LAB_NO_PASS
    assert(flows.Size() == 5);
#else
    assert(flows.Size() == 6);
#endif
    const auto before = flows.Size();
    flows.Cleanup(now + 20min);
    assert(flows.Size() == before - 1);
}

int main() {
    TestCloseScope();
#ifndef MIGA_LAB_NO_PASS
    TestDirectCloseCapacity();
    TestCloseBacklog();
    TestDirectCloseGeneration();
    TestDirectIdle();
    TestDirectCacheBoundaries();
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    TestUdpCoverage();
#endif
    TestQueuedUdpPolicy();
    TestQueuedGeneration();
#endif
    TestDelayedConnect(0, true, false);
    TestDelayedConnect(145541, true, false);
    TestDelayedConnect(123, true, false);
    TestDelayedConnect(0, false, false);
    TestDelayedConnect(0, true, true);
    auto sockets = std::make_unique<SocketDirectory>();
    FlowTable flows(*sockets);
    auto now = Clock::now();
    const auto process = std::make_shared<const ProcessIdentity>(100, [] {return true;}, [] {return "app.exe";});
    const auto system = std::make_shared<const ProcessIdentity>(4, [] {return true;}, [] {return "System";});
    PacketView packet;
    packet.tuple = {6, 0xc0000201, 5000, 0xcb007101, 443};
    packet.syn = true;
    packet.tcp = {123, 0, 2};
    auto owner = sockets->Observe(packet.tuple, std::make_shared<const SocketOwner>(SocketOwner{process, 1, 100}), now);
    assert(owner);
    assert(!sockets->Observe(packet.tuple, std::make_shared<const SocketOwner>(SocketOwner{system, 2, 110}), now));
    assert(flows.Commit(packet, 120, {{FlowRoute::Kind::Tunnel, 1, 0}, owner}, now));
    sockets->Close(packet.tuple, 1, 100, 200, now);
    assert(flows.Lookup(packet, 210, now).action == FlowTable::Action::Send);
    sockets->Cleanup(now + std::chrono::seconds(31));
    assert(!owner->activity->present);
    assert(flows.Lookup(packet, 220, now + std::chrono::seconds(31)).action == FlowTable::Action::Send);
    ++packet.tcp.sequence;
    assert(flows.Lookup(packet, 230, now + std::chrono::seconds(31)).action == FlowTable::Action::Wait);
    packet.syn = false; packet.tcp.flags = 16;
    for (int i = 1; i <= 10; ++i)
        assert(flows.Lookup(packet, 230 + i, now + std::chrono::seconds(45 * i)).action == FlowTable::Action::Send);
    auto wildcard = packet.tuple; wildcard.localIp = 0;
    auto next = sockets->Observe(wildcard, std::make_shared<const SocketOwner>(SocketOwner{process, 3, 500}), now);
    assert(flows.Lookup(packet, 510, now).action == FlowTable::Action::Wait);
    packet.syn = true; packet.tcp.flags = 2; packet.tcp.sequence = 123;
    assert(flows.Lookup(packet, 510, now).action == FlowTable::Action::Classify);
    assert(flows.Commit(packet, 510, {{FlowRoute::Kind::Direct, 0, 0}, next}, now));
    sockets->Close(wildcard, 1, 100, 600, now);
    assert(sockets->Find(packet.tuple, 610, true, now)->id == next->id);
    assert(flows.Lookup(packet, 610, now).route.kind == FlowRoute::Kind::Direct);
    packet.syn = false; packet.tcp.flags = 4;
    assert(flows.Lookup(packet, 620, now).action == FlowTable::Action::Send);
    flows.Cleanup(now + std::chrono::minutes(4));
    assert(flows.Size() == 0);
    auto probingSockets = std::make_unique<SocketDirectory>();
    FlowTable probingFlows(*probingSockets);
    std::vector<SocketDirectory::Probe> ownerProbes;
    std::vector<FlowTable::Probe> routeProbes;
    probingSockets->SetProbeHandler([&](auto probes) {ownerProbes = std::move(probes); return true;});
    probingFlows.SetProbeHandler([&](auto probes) {routeProbes = std::move(probes); return true;});
    packet.syn = true; packet.tcp = {1000, 0, 2};
    auto probeOwner = probingSockets->Observe(packet.tuple,
        std::make_shared<const SocketOwner>(SocketOwner{process, 50, 1000}), now);
    assert(probingFlows.Commit(packet, 1001, {{FlowRoute::Kind::Tunnel, 1, 0}, probeOwner}, now));
    const auto idle = now + std::chrono::minutes(125);
    probingSockets->Cleanup(idle); probingFlows.Cleanup(idle);
    assert(ownerProbes.size() == 1 && routeProbes.size() == 1);
    probingSockets->Probed(ownerProbes[0], std::nullopt, idle);
    probingFlows.Probed(routeProbes[0], std::nullopt, idle);
    assert(probingFlows.Size() == 1 && probeOwner->activity->present);
    packet.syn = false; packet.tcp.flags = 16;
    assert(probingFlows.Lookup(packet, 1002, idle).action == FlowTable::Action::Send);
    probingSockets->Probed(ownerProbes[0], false, idle);
    probingFlows.Probed(routeProbes[0], false, idle);
    assert(probingFlows.Size() == 1 && probeOwner->activity->present);
    const auto idleAgain = idle + std::chrono::minutes(125);
    probingSockets->Cleanup(idleAgain); probingFlows.Cleanup(idleAgain);
    probingSockets->Probed(ownerProbes[0], false, idleAgain);
    probingFlows.Probed(routeProbes[0], false, idleAgain);
    assert(!probeOwner->activity->present && probingFlows.Size() == 0);
    auto seedSockets = std::make_unique<SocketDirectory>(); FlowTable seeded(*seedSockets);
    auto seedOwner = seedSockets->Observe(packet.tuple,
        std::make_shared<const SocketOwner>(SocketOwner{process, 60, 1100}), now);
    seeded.Seed(packet.tuple, 1200, now);
    packet.syn = true; packet.tcp = {333, 0, 2};
    assert(seeded.Lookup(packet, 1300, now).action == FlowTable::Action::Send);
    assert(seeded.Lookup(packet, 1300, now).route.kind == FlowRoute::Kind::Direct);
    auto seededNext = seedSockets->Observe(packet.tuple,
        std::make_shared<const SocketOwner>(SocketOwner{process, 61, 1400}), now);
    assert(seeded.Lookup(packet, 1500, now).action == FlowTable::Action::Classify);
    std::vector<uint8_t> truncated(80, 0);
    PacketView parsed;
    for (size_t length = 0; length < truncated.size(); ++length) assert(!parsed.Read(truncated.data(), length));
    truncated[0] = 0x45; truncated[3] = 40; truncated[9] = 6; truncated[32] = 0x50;
    assert(parsed.Read(truncated.data(), 40)); truncated[6] = 0x20;
    assert(!parsed.Read(truncated.data(), 40));
    {
        auto owners = std::make_unique<SocketDirectory>(); FlowTable routes(*owners);
        PacketView tcpPacket; tcpPacket.tuple = {6, 0xc0000201, 6000, 0xcb007101, 443};
        tcpPacket.syn = true; tcpPacket.tcp = {123, 0, 2};
        auto tcpOwner = owners->Observe(tcpPacket.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{process, 70, 100}), now);
        assert(routes.Commit(tcpPacket, 110, {{FlowRoute::Kind::Tunnel, 7, 0}, tcpOwner}, now));
        tcpPacket.syn = false; tcpPacket.tcp.flags = 17;
        assert(routes.Lookup(tcpPacket, 120, now).action == FlowTable::Action::Send);
        routes.Cleanup(now + std::chrono::minutes(4)); assert(routes.Size() == 1);
        auto reply = tcpPacket; reply.tuple = tcpPacket.IncomingTuple();
        routes.Inbound(reply, 130, 7, now + std::chrono::minutes(5));
        routes.Cleanup(now + std::chrono::minutes(9)); assert(routes.Size() == 0);
        tcpPacket.syn = true; tcpPacket.tcp.flags = 2;
        assert(routes.Commit(tcpPacket, 140, {{FlowRoute::Kind::Tunnel, 7, 0}, tcpOwner}, now));
        routes.Inbound(reply, 150, 8, now + std::chrono::minutes(123));
        routes.Cleanup(now + std::chrono::minutes(124)); assert(routes.Size() == 0);
        PacketView udp; udp.tuple = {17, 0xc0000201, 7000, 0xcb007101, 443};
        auto udpOwner = owners->Observe(udp.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{process, 80, 200}), now);
        auto peer = udp; ++peer.tuple.remoteIp;
        assert(owners->Find(peer.tuple, 210, false, now) == udpOwner);
        assert(routes.Commit(udp, 210, {{FlowRoute::Kind::Tunnel, 7, 0}, udpOwner}, now));
        assert(routes.Commit(peer, 210, {{}, udpOwner}, now));
        owners->Close(udp.tuple, 80, 100, 220, now);
        assert(routes.Expire(udp, 230, now).action == FlowTable::Action::Drop);
        owners->Cleanup(now + std::chrono::seconds(31));
        auto replacement = owners->Observe(udp.tuple,
            std::make_shared<const SocketOwner>(SocketOwner{process, 81, 240}), now + std::chrono::seconds(31));
        assert(routes.Commit(udp, 250, {{FlowRoute::Kind::Tunnel, 7, 0}, replacement}, now + std::chrono::seconds(31)));
        routes.Servers({});
        assert(routes.Lookup(udp, 260, now + std::chrono::seconds(32)).route.kind == FlowRoute::Kind::Unavailable);
        routes.Cleanup(now + std::chrono::minutes(21)); assert(routes.Size() == 0);
    }
    {
        auto owners = std::make_unique<SocketDirectory>();
        FlowTable routes(*owners);
#ifndef MIGA_LAB_NO_PASS
        {
            PacketView request;
            request.tuple = {6, 0xc0000201, 7480, 0xc6120001, 443};
            request.syn = true;
            auto reply = request;
            reply.syn = false;
            reply.tuple.remoteIp = 0xcb007101;
            const auto real = reply.tuple.remoteIp;
            const RouteDecision translated{{FlowRoute::Kind::Direct, 0, real}, {}};
            const RouteDecision replacement{{FlowRoute::Kind::Tunnel, 7, real + 1}, {}};
            bool allow = false;
            unsigned attempts = 0;
            std::vector<uint32_t> held;
            routes.SetTcpCoverage([&](uint32_t ip) {
                ++attempts;
                assert(!routes.Reverse(reply.tuple, 0, 100, now) == (ip == real));
                if (allow) held.push_back(ip);
                return allow;
            }, [&](uint32_t ip) {
                assert(!held.empty() && held.front() == ip);
                held.erase(held.begin());
            });
            assert(!routes.Commit(request, 100, translated, now) && !routes.Size());
            allow = true;
            assert(routes.Commit(request, 100, translated, now));
            auto incoming = reply;
            incoming.tuple = reply.IncomingTuple();
            assert(routes.Inbound(incoming, 100, 0, now, true) == request.tuple.remoteIp);
            assert(routes.Commit(request, 100, translated, now) && attempts == 2);
            allow = false;
            assert(!routes.Commit(request, 101, replacement, now));
            assert(routes.Reverse(reply.tuple, 0, 101, now) == request.tuple.remoteIp);
            allow = true;
            assert(routes.Commit(request, 101, replacement, now));
            assert(held.size() == 1 && held.front() == real + 1);
            routes.Clear();
            assert(held.empty());
            routes.SetTcpCoverage({}, {});
        }
#endif
        PacketView logical; logical.tuple = {17, 0xc0000201, 7400, 0xc6120001, 443};
        PacketView native = logical; native.tuple.remoteIp = 0xcb007101;
        auto alternate = logical; ++alternate.tuple.remoteIp;
        const RouteDecision direct{{FlowRoute::Kind::Direct, 0, native.tuple.remoteIp}, {}};
        const RouteDecision tunnel{{FlowRoute::Kind::Tunnel, 7, native.tuple.remoteIp}, {}};
        const RouteDecision otherTunnel{{FlowRoute::Kind::Tunnel, 8, native.tuple.remoteIp}, {}};
        assert(routes.Commit(native, 100, {}, now));
        assert(!routes.Commit(logical, 100, direct, now));
        assert(routes.Commit(logical, 100, tunnel, now));
        assert(!routes.Commit(alternate, 100, tunnel, now));
        assert(!routes.Commit(native, 100, {{FlowRoute::Kind::Tunnel, 7, 0}, {}}, now));
        assert(routes.Commit(alternate, 100, otherTunnel, now));
        assert(!routes.Reverse(native.tuple, 0, 100, now));
        assert(!routes.Reverse(native.tuple, 7, 99, now));
        assert(routes.Reverse(native.tuple, 7, 100, now) == logical.tuple.remoteIp);
        assert(routes.Reverse(native.tuple, 8, 100, now) == alternate.tuple.remoteIp);
        PacketView translatedReply; translatedReply.tuple = native.IncomingTuple();
        assert(routes.Inbound(translatedReply, 100, 7, now, true) == logical.tuple.remoteIp);
        assert(routes.Inbound(translatedReply, 100, 8, now, true) == alternate.tuple.remoteIp);
        assert(!routes.Inbound(translatedReply, 100, 9, now, true));
        routes.Servers({8});
        assert(!routes.Reverse(native.tuple, 7, 100, now));
        assert(routes.Reverse(native.tuple, 8, 100, now) == alternate.tuple.remoteIp);
        routes.Clear();

        assert(routes.Commit(logical, 100, direct, now));
        assert(routes.Reverse(native.tuple, 0, 100, now) == logical.tuple.remoteIp);
        assert(routes.Inbound(translatedReply, 100, 0, now, true) == logical.tuple.remoteIp);
        assert(!routes.Commit(alternate, 100, direct, now));
        assert(!routes.Commit(native, 100, {}, now));
        assert(routes.Expire(native, 100, now).action == FlowTable::Action::Drop);
        auto anotherPort = native; ++anotherPort.tuple.localPort;
        assert(routes.Commit(anotherPort, 100, {}, now));
        auto anotherAddress = native; ++anotherAddress.tuple.remoteIp;
        assert(routes.Commit(logical, 101, {{FlowRoute::Kind::Direct, 0, anotherAddress.tuple.remoteIp}, {}}, now));
        assert(!routes.Reverse(native.tuple, 0, 101, now));
        assert(routes.Commit(native, 101, {}, now));
        assert(routes.Reverse(anotherAddress.tuple, 0, 101, now) == logical.tuple.remoteIp);
        const auto expired = now + std::chrono::minutes(20);
        assert(!routes.Reverse(anotherAddress.tuple, 0, 101, expired));
        assert(routes.Expire(logical, 101, expired).action == FlowTable::Action::Drop);
        routes.Cleanup(expired);
        assert(routes.Commit(anotherAddress, 102, {}, expired));
        RouteDecision full = tunnel;
        full.ownerIndependent = true;
        assert(routes.Commit(logical, 103, full, expired));
        assert(routes.Lookup(logical, 104, expired).action == FlowTable::Action::Send);
        owners->Observe(logical.tuple, std::make_shared<const SocketOwner>(SocketOwner{process, 95, 105}), expired);
        const auto cached = routes.Lookup(logical, 106, expired);
        assert(cached.action == FlowTable::Action::Send && cached.route.serverId == 7 && !cached.owner);
        assert(routes.Inbound(translatedReply, 106, 7, expired, true) == logical.tuple.remoteIp);
    }
    Mailbox<int, 2> queue;
    assert(queue.TryPush(1) && queue.TryPush(2) && !queue.TryPush(3));
    int value = 0;
    assert(queue.Pop(value) && value == 1);
    assert(queue.Pop(value) && value == 2);
    assert(WaitForSingleObject(queue.Event(), 0) == WAIT_TIMEOUT);
    queue.Close(); assert(!queue.TryPush(3));
    queue.Reset(); assert(queue.TryPush(3) && queue.Pop(value) && value == 3);
    assert(queue.TryPush(1) && queue.TryPush(2));
    auto blocked = std::async(std::launch::async, [&] {return queue.Push(3);});
    assert(blocked.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout);
    queue.Close(); assert(!blocked.get());
    std::cout << "Runtime state tests passed\n";
}
