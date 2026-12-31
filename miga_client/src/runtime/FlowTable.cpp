#include "runtime/FlowTable.h"
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
#include "../../../tests/performance/UdpEvents.h"
#endif

namespace miga::runtime {
FlowTable::FlowTable(SocketDirectory& sockets) : sockets_(sockets) { flows_.reserve(65536); }

#ifndef MIGA_LAB_NO_PASS
void FlowTable::SetTcpCoverage(std::function<bool(uint32_t)> acquire, std::function<void(uint32_t)> release) {
    acquireTcp_ = std::move(acquire);
    releaseTcp_ = std::move(release);
}

#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
void FlowTable::SetUdpCoverage(std::function<bool(uint32_t)> acquire, std::function<void(uint32_t)> release) {
    acquireUdp_ = std::move(acquire);
    releaseUdp_ = std::move(release);
}
#endif

void FlowTable::ReleaseCoverage(const FlowKey& key, uint32_t ip) {
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    if (key.proto == 17) {
        if (releaseUdp_) releaseUdp_(ip);
        return;
    }
#else
    (void)key;
#endif
    if (releaseTcp_) releaseTcp_(ip);
}

uint32_t FlowTable::RequiredTcp(const FlowKey& key, const Flow& flow) {
    if (key.ipv6 || key.proto != 6) return 0;
    if (flow.route.translatedIp) return flow.route.translatedIp;
    if (flow.route.diagnostic || !flow.owner ||
        (flow.route.kind == FlowRoute::Kind::Direct && !flow.syn && !flow.seeded)) return key.dstIp;
    return 0;
}

bool FlowTable::RouteCache::Accepts(const PacketView& packet, const Flow& flow) const {
    const auto& tuple = packet.tuple;
    if (!split || tuple.ipv6 || !flow.owner || flow.route.kind != FlowRoute::Kind::Direct ||
        flow.route.serverId || flow.route.translatedIp || flow.route.diagnostic) return false;
    return tuple.protocol == 6 ? packet.syn || flow.seeded : tuple.protocol == 17 && tuple.remotePort != 53;
}

bool FlowTable::RouteCache::Stale(const FlowKey& key, const Flow& flow) const {
    return split && !key.ipv6 && key.proto == 17 && key.dstPort != 53 && flow.id <= invalidUdpThrough &&
        flow.route.kind == FlowRoute::Kind::Direct && !flow.route.translatedIp && !flow.route.diagnostic;
}

bool FlowTable::PinnedDirectTcp(const FlowKey& key, uint64_t generation) const {
    if (key.proto != 6 || !generation) return false;
    const auto found = direct_.entries.find(key);
    return found != direct_.entries.end() && found->second.id == generation;
}

void FlowTable::ApplyPolicy(bool split) {
    direct_.split = split;
    direct_.invalidUdpThrough = nextId_;
}

void FlowTable::ScheduleClosedTcp(const FlowKey& key, Flow& flow) {
    if (key.proto != 6 || !flow.owner || flow.closeDue != (Clock::time_point::max)()) return;
    const auto& activity = *flow.owner->activity;
    const auto closed = activity.closed.load();
    if (!closed || closed < flow.first || activity.tcpCloseTime == (Clock::time_point::max)()) return;
    flow.closeDue = (std::min)(Due(flow, 6), activity.tcpCloseTime + std::chrono::minutes(4));
    deadlines_.Set(key, flow.closeDue);
}
#endif

FlowTable::Flow* FlowTable::Find(const FlowKey& key) {
#ifndef MIGA_LAB_NO_PASS
    if (!key.ipv6 && !direct_.entries.empty()) {
        const auto cached = direct_.entries.find(key);
        if (cached != direct_.entries.end()) return &cached->second;
    }
#endif
    const auto found = flows_.find(key);
    return found == flows_.end() ? nullptr : &found->second;
}

void FlowTable::Erase(const FlowKey& key, const Flow& flow) {
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    if (!key.ipv6 && key.proto == 17) lab253::Event("erase", key.dstIp, key.srcPort);
#endif
    RemoveReverse(key, flow);
#ifndef MIGA_LAB_NO_PASS
    if (flow.protectedIp) ReleaseCoverage(key, flow.protectedIp);
    if (direct_.entries.erase(key)) return;
#endif
    flows_.erase(key);
}

void FlowTable::SetProbeHandler(ProbeHandler handler) { probe_ = std::move(handler); }

void FlowTable::Seed(const SocketTuple& tuple, int64_t timestamp, Clock::time_point now) {
    PacketView packet; packet.tuple = tuple;
    RouteDecision decision; decision.owner = sockets_.Find(tuple, timestamp, false, now);
    Commit(packet, timestamp, decision, now, nullptr, true);
}

FlowTable::Decision FlowTable::Lookup(const PacketView& packet, int64_t timestamp, Clock::time_point now) {
    const auto key = FlowKey::From(packet.tuple);
    auto* found = Find(key);
    if (!found) return {};
    auto& flow = *found;
    if (timestamp < flow.first) return {Action::Drop, {}, flow.id, {}, "older_flow_generation"};
#ifndef MIGA_LAB_NO_PASS
    if (direct_.Stale(key, flow)) return {Action::Classify, {}, flow.id, {}, "udp_policy_changed"};
#endif
    if (!flow.ownerIndependent) {
        const auto revision = sockets_.Version(packet.tuple);
        if (revision != flow.socketVersion) {
            RefreshSuccessor(flow, packet.tuple, now);
            flow.socketVersion = revision;
        }
    }
    const bool replaced = flow.successor && flow.successor->owner->timestamp <= timestamp &&
        (!flow.owner || flow.successor->owner != flow.owner->owner);
    if (packet.tuple.protocol == 6 && !replaced && Usable(flow, 6, now) &&
        (!packet.syn || (flow.seeded && !flow.syn) || (flow.syn && *flow.syn == packet.tcp.sequence))) {
        if (packet.syn && !flow.syn) flow.syn = packet.tcp.sequence;
        Touch(flow, packet.tuple, timestamp, now, &packet.tcp, false);
        return {Action::Send, flow.route, flow.id, flow.owner, "saved_tcp_route"};
    }
    if (packet.tuple.protocol == 17 && !replaced && now < Due(flow, 17) &&
        (flow.ownerIndependent || (flow.owner && flow.owner->Eligible(packet.tuple, timestamp, false, Millis(now))) ||
            (!flow.owner && flow.route.kind == FlowRoute::Kind::Direct))) {
        Touch(flow, packet.tuple, timestamp, now, nullptr, false);
        return {Action::Send, flow.route, flow.id, flow.owner, "saved_udp_route"};
    }
    if (packet.tuple.protocol == 6 && packet.syn && flow.owner && !replaced && flow.syn &&
        *flow.syn != packet.tcp.sequence)
        return {Action::Wait, {}, flow.id, {}, "syn_generation_unresolved"};
    if (packet.tuple.protocol == 6 && !packet.syn && replaced)
        return {Action::Wait, {}, flow.id, {}, "tcp_generation_awaiting_syn"};
    return {Action::Classify, {}, flow.id, {}, "route_needs_owner"};
}

bool FlowTable::Commit(const PacketView& packet, int64_t timestamp, const RouteDecision& decision, Clock::time_point now, CommitFailure* failure, bool seeded) {
    const auto reject = [failure](const char* detail, FailureAction action = FailureAction::Retry) {
        if (failure) *failure = {detail, action};
        return false;
    };
    const auto key = FlowKey::From(packet.tuple);
    auto* existing = Find(key);
    if (!existing && Size() >= 65536) return reject("capacity");
    const auto revision = decision.ownerIndependent ? 0 : sockets_.Version(packet.tuple);
    if (!decision.ownerIndependent && decision.owner) {
        if (!decision.owner->Eligible(packet.tuple, timestamp, packet.syn, Millis(now))) return reject("owner_ineligible");
        auto latest = sockets_.Find(packet.tuple, timestamp, packet.syn, now);
        if (!latest || latest->owner != decision.owner->owner) return reject("owner_changed");
    }
    if (existing) {
        auto& old = *existing;
        if (timestamp < old.first) return reject("older_timestamp");
#ifndef MIGA_LAB_NO_PASS
        if (packet.tuple.protocol == 6 && decision.owner && decision.owner->owner->origin == SocketOrigin::Connect &&
            decision.owner->owner->process->pid == 4 && (!old.owner || old.owner->owner->process->pid != 4) &&
            (!packet.syn || (old.syn && packet.tcp.sequence == *old.syn) || decision.owner->owner->timestamp <= old.first))
            return reject("late_system_connect");
#endif
        if (!decision.ownerIndependent && packet.tuple.protocol == 6 && old.owner && decision.owner &&
            old.owner->owner != decision.owner->owner && !packet.syn) return reject("new_owner_without_syn");
        if (!decision.ownerIndependent && packet.tuple.protocol == 6 && old.owner && decision.owner &&
            old.owner->owner == decision.owner->owner && packet.syn && old.syn &&
            *old.syn != packet.tcp.sequence) return reject("syn_sequence_changed");
    }
    const auto& route = decision.route;
    auto wire = key;
    if (route.translatedIp) wire.dstIp = route.translatedIp;
    auto reverse = reverse_.find({wire, route.serverId});
    if (reverse != reverse_.end() && !(reverse->second == key)) return reject("reverse_collision");
    if (!(wire == key)) {
        auto* native = Find(wire);
        if (native && native->route.serverId == route.serverId && !native->route.translatedIp) return reject("native_collision");
    }
    Flow flow;
    flow.seeded = seeded;
    flow.first = timestamp;
    if (!decision.ownerIndependent) flow.owner = decision.owner;
    flow.ownerIndependent = decision.ownerIndependent;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    const bool timerProbe = key.srcPort >= 31046 && key.srcPort <= 31048 && key.dstPort == 42522 &&
        key.dstIp == 0xc6336400u + unsigned(key.srcPort - 31000);
    if (!key.ipv6 && key.proto == 17 && (timerProbe ||
        (key.srcPort == 31020 && key.dstIp == 0xc058630a && key.dstPort == 42519))) {
        flow.owner.reset();
        lab253::Event("owner-detached", key.dstIp, key.srcPort);
    }
#endif
    flow.route = decision.route;
    flow.lastSeen = now;
    flow.socketVersion = revision;
    if (packet.tuple.protocol == 6 && packet.syn) flow.syn = packet.tcp.sequence;
#ifndef MIGA_LAB_NO_PASS
    const auto prior = existing ? existing->protectedIp : 0;
    const bool cached = direct_.Accepts(packet, flow);
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    if (!key.ipv6 && key.proto == 17 && !cached && route.kind == FlowRoute::Kind::Direct) {
        flow.protectedIp = wire.dstIp;
        if (flow.protectedIp && flow.protectedIp != prior && acquireUdp_ && !acquireUdp_(flow.protectedIp))
            return reject("udp_capture_unconfirmed", FailureAction::Drop);
    } else
#endif
    {
        flow.protectedIp = direct_.split ? RequiredTcp(key, flow) : 0;
        if (flow.protectedIp && flow.protectedIp != prior && acquireTcp_ && !acquireTcp_(flow.protectedIp))
            return reject("tcp_capture_unconfirmed");
    }
    const auto required = flow.protectedIp;
#endif
    if (existing) RemoveReverse(key, *existing);
    flow.id = ++nextId_;
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    if (!key.ipv6 && key.srcPort >= 31001 && key.srcPort <= 31966) {
        lab253::Event("generation", key.srcPort, unsigned(flow.id));
        lab253::Event("owner", key.srcPort, flow.owner ? flow.owner->owner->process->pid : 0);
        lab253::Event("translated", key.srcPort, route.translatedIp);
    }
#endif
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    if (!key.ipv6 && key.proto == 17) lab253::Event("commit", key.dstIp, key.srcPort);
#endif
    Touch(flow, packet.tuple, timestamp, now, packet.tuple.protocol == 6 ? &packet.tcp : nullptr, false);
    deadlines_.Set(key, Due(flow, packet.tuple.protocol));
#ifndef MIGA_LAB_NO_PASS
    if (cached) {
        if (existing) flows_.erase(key);
        auto inserted = direct_.entries.insert_or_assign(key, std::move(flow)).first;
        ScheduleClosedTcp(key, inserted->second);
    } else {
        if (existing) direct_.entries.erase(key);
#endif
        flows_.insert_or_assign(key, std::move(flow));
        if (route.translatedIp) reverse_.insert_or_assign({wire, route.serverId}, key);
#ifndef MIGA_LAB_NO_PASS
    }
    if (prior && prior != required) ReleaseCoverage(key, prior);
#endif
    return true;
}

#ifndef MIGA_LAB_NO_PASS
void FlowTable::RememberConflict(Packet& packet, Clock::time_point now) {
    if (packet.view.tuple.protocol == 17) {
        if (packet.conflict.udpPolicyPending || !direct_.split) return;
        const auto key = FlowKey::From(packet.view.tuple);
        auto* flow = Find(key);
        packet.conflict.udpPolicyPending = flow && direct_.Stale(key, *flow);
        return;
    }
    if (packet.view.tuple.protocol != 6 || packet.conflict.generation) return;
    auto* found = Find(FlowKey::From(packet.view.tuple));
    if (!found) return;
    auto& flow = *found;
    if (!flow.ownerIndependent) {
        const auto revision = sockets_.Version(packet.view.tuple);
        if (revision != flow.socketVersion) {
            RefreshSuccessor(flow, packet.view.tuple, now);
            flow.socketVersion = revision;
        }
    }
    const bool replaced = flow.successor && flow.successor->owner->timestamp <= packet.address.Timestamp &&
        (!flow.owner || flow.successor->owner != flow.owner->owner);
    const bool changedSyn = packet.view.syn && !flow.ownerIndependent && flow.syn && *flow.syn != packet.view.tcp.sequence;
    if (!replaced && !changedSyn) return;
    packet.conflict.generation = flow.id;
    packet.conflict.ownerSince = flow.owner && !flow.seeded && !flow.owner->owner->snapshot ?
        flow.owner->owner->timestamp : flow.first;
    packet.conflict.reason = packet.view.syn ? "syn_generation_unresolved" : "tcp_generation_awaiting_syn";
}
#endif

FlowTable::Decision FlowTable::LookupQueued(Packet& packet, Clock::time_point now) {
#ifndef MIGA_LAB_NO_PASS
    RememberConflict(packet, now);
    if (packet.conflict.generation) {
        auto* found = Find(FlowKey::From(packet.view.tuple));
        if (!found || found->id <= packet.conflict.generation ||
            !found->syn || !found->owner ||
            found->owner->owner->timestamp <= packet.conflict.ownerSince)
            return {Action::Wait, {}, packet.conflict.generation, {}, packet.conflict.reason};
    }
#endif
    return Lookup(packet.view, packet.address.Timestamp, now);
}

bool FlowTable::CommitQueued(Packet& packet, const RouteDecision& decision, Clock::time_point now, CommitFailure* failure) {
#ifndef MIGA_LAB_NO_PASS
    RememberConflict(packet, now);
    if (packet.conflict.generation && (!packet.view.syn || !decision.owner ||
        decision.owner->owner->timestamp <= packet.conflict.ownerSince)) {
        if (failure) *failure = {packet.view.syn ? "syn_sequence_changed" : "new_owner_without_syn"};
        return false;
    }
#endif
    const bool committed = Commit(packet.view, packet.address.Timestamp, decision, now, failure);
#ifndef MIGA_LAB_NO_PASS
    if (!committed) RememberConflict(packet, now);
#endif
    return committed;
}

FlowTable::Decision FlowTable::ExpireQueued(Packet& packet, Clock::time_point now) {
#ifndef MIGA_LAB_NO_PASS
    RememberConflict(packet, now);
    if (packet.conflict.udpPolicyPending) {
        auto decision = Lookup(packet.view, packet.address.Timestamp, now);
        if (decision.action == Action::Send || decision.action == Action::Drop) return decision;
        return {Action::Drop, {}, decision.generation, {}, "udp_policy_unresolved"};
    }
    if (packet.conflict.generation) {
        auto decision = LookupQueued(packet, now);
        if (decision.action == Action::Send || decision.action == Action::Drop) return decision;
        return {Action::Drop, {}, packet.conflict.generation, {}, "tcp_generation_unresolved", packet.conflict.reason};
    }
#endif
    return Expire(packet.view, packet.address.Timestamp, now);
}

FlowTable::Decision FlowTable::Expire(const PacketView& packet, int64_t timestamp, Clock::time_point now) {
    auto decision = Lookup(packet, timestamp, now);
    if (decision.action == Action::Send || decision.action == Action::Drop) return decision;
    const auto key = FlowKey::From(packet.tuple);
    auto* found = Find(key);
#ifndef MIGA_LAB_NO_PASS
    if (found && direct_.Stale(key, *found)) return {Action::Drop, {}, found->id, {}, "udp_policy_unresolved"};
#endif
    if (found && (found->route.kind != FlowRoute::Kind::Direct ||
        found->route.translatedIp || (packet.tuple.protocol == 6 && (packet.syn || found->successor)))) {
        const char* reason = "tcp_generation_unresolved";
        if (packet.tuple.protocol != 6) reason = found->route.kind == FlowRoute::Kind::Direct ?
            "known_translated_owner_unresolved" : "known_tunnel_owner_unresolved";
        return {Action::Drop, {}, found->id, {}, reason, decision.reason};
    }
    CommitFailure failure;
    if (!found && !Commit(packet, timestamp, {}, now, &failure)) {
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
        if (failure.action == FailureAction::Drop)
            return {Action::Drop, {}, 0, {}, failure.detail};
#endif
        return {Action::Drop, {}, 0, {}, Size() >= 65536 ? "flow_capacity" : "flow_wire_collision"};
    }
    return {Action::Send, {}, found ? found->id : nextId_, {}, "owner_deadline_direct"};
}

std::optional<uint32_t> FlowTable::Inbound(const PacketView& packet, int64_t timestamp, size_t server,
    Clock::time_point now, bool reverse) {
    auto tuple = packet.IncomingTuple();
    auto key = FlowKey::From(tuple);
    bool translated = false;
    if (reverse) {
        const auto mapping = reverse_.find({key, server});
        if (mapping != reverse_.end()) {
            key = mapping->second;
            tuple.remoteIp = key.dstIp;
            translated = true;
        }
    }
    auto found = flows_.find(key);
    if (found == flows_.end()) return {};
    auto& flow = found->second;
    if (timestamp < flow.first || !Usable(flow, tuple.protocol, now)) return {};
    if (flow.route.kind == FlowRoute::Kind::Unavailable ||
        (flow.route.kind == FlowRoute::Kind::Tunnel ? flow.route.serverId != server : server != 0) ||
        (reverse && !translated && flow.route.translatedIp)) return {};
    if (!flow.ownerIndependent) {
        const auto revision = sockets_.Version(tuple);
        if (revision != flow.socketVersion) {
            RefreshSuccessor(flow, tuple, now);
            flow.socketVersion = revision;
        }
    }
    if (flow.successor && timestamp >= flow.successor->owner->timestamp &&
        (!flow.owner || flow.successor->owner != flow.owner->owner)) return {};
    Touch(flow, tuple, timestamp, now, tuple.protocol == 6 ? &packet.tcp : nullptr, true);
    if (translated) return key.dstIp;
    return {};
}

void FlowTable::Servers(const std::unordered_set<size_t>& live) {
    for (auto& item : flows_) if (item.second.route.kind == FlowRoute::Kind::Tunnel &&
        !live.count(item.second.route.serverId)) item.second.route.kind = FlowRoute::Kind::Unavailable;
}

void FlowTable::Cleanup(Clock::time_point now, size_t budget) {
#ifndef MIGA_LAB_NO_PASS
    const auto closed = sockets_.TakeTcpClosures();
    if (closed.overflow) {
        for (auto& [key, flow] : direct_.entries) ScheduleClosedTcp(key, flow);
    } else {
        for (const auto& candidate : closed.keys) {
            auto found = direct_.entries.find(candidate);
            if (found != direct_.entries.end()) ScheduleClosedTcp(candidate, found->second);
        }
    }
#endif
    FlowKey key{};
    std::vector<Probe> probes;
    while (budget-- && deadlines_.PopDue(now, key)) {
        auto* flow = Find(key);
        if (!flow) continue;
        const auto due = Due(*flow, key.proto);
        if (due > now) deadlines_.Set(key, due);
        else if (CanProbe(*flow, key.proto)) {
            probes.push_back({key, flow->id, flow->lastSeen, flow->owner, ++flow->probeVersion});
            deadlines_.Set(key, now + std::chrono::seconds(30));
        } else Erase(key, *flow);
    }
    if (!probes.empty()) probe_(std::move(probes));
}

void FlowTable::Probed(const Probe& probe, std::optional<bool> present, Clock::time_point now) {
    auto* flow = Find(probe.key);
    if (!flow || flow->id != probe.id || flow->lastSeen != probe.activity ||
        !CanProbe(*flow, probe.key.proto) || flow->probeVersion != probe.version) return;
    if (present && !*present) Erase(probe.key, *flow);
    else deadlines_.Set(probe.key, now + std::chrono::seconds(present ? 60 : 30));
}

std::optional<uint32_t> FlowTable::Reverse(const SocketTuple& wire, size_t server, int64_t timestamp, Clock::time_point now) const {
    auto mapping = reverse_.find({FlowKey::From(wire), server});
    if (mapping == reverse_.end()) return {};
    auto found = flows_.find(mapping->second);
    if (found == flows_.end() || found->second.first > timestamp || !Usable(found->second, wire.protocol, now) ||
        found->second.route.kind == FlowRoute::Kind::Unavailable) return {};
    return mapping->second.dstIp;
}

size_t FlowTable::Size() const {
#ifndef MIGA_LAB_NO_PASS
    return flows_.size() + direct_.entries.size();
#else
    return flows_.size();
#endif
}

void FlowTable::Clear() {
#ifndef MIGA_LAB_NO_PASS
    for (const auto& [key, flow] : flows_)
        if (flow.protectedIp) ReleaseCoverage(key, flow.protectedIp);
    direct_.entries.clear();
#endif
    flows_.clear();
    deadlines_.Clear();
    reverse_.clear();
}

Clock::time_point FlowTable::Due(const Flow& flow, uint8_t protocol) {
    const auto due = flow.lastSeen + std::chrono::minutes(protocol == 17 ? 20 :
        (flow.reset || (flow.finIn && flow.finOut) ? 4 : 124));
#ifndef MIGA_LAB_NO_PASS
    return (std::min)(due, flow.closeDue);
#else
    return due;
#endif
}

bool FlowTable::CanProbe(const Flow& flow, uint8_t protocol) const {
    return probe_ && protocol == 6 && flow.owner && !flow.reset && !(flow.finIn && flow.finOut) &&
        !flow.owner->activity->closed.load() && !flow.owner->activity->cutoff.load();
}

void FlowTable::RefreshSuccessor(Flow& flow, const SocketTuple& tuple, Clock::time_point now) {
    const auto baseline = flow.owner && !flow.seeded && !flow.owner->owner->snapshot ? flow.owner->owner->timestamp : flow.first;
    const bool provisional = tuple.protocol == 6 && flow.syn && flow.owner &&
        flow.owner->owner->origin == SocketOrigin::Bind && !flow.owner->tuple.remotePort &&
        flow.owner->Eligible(tuple, flow.first, true, Millis(now));
    OwnerRecord refinement;
    auto next = sockets_.Successor(tuple, baseline, now, provisional ? flow.owner : nullptr, flow.first, refinement);
#ifndef MIGA_LAB_NO_PASS
    if (next && tuple.protocol == 6 && next->owner->origin == SocketOrigin::Connect &&
        next->owner->process->pid == 4 && (!flow.owner || flow.owner->owner->process->pid != 4)) return;
#endif
    if (refinement && (!flow.successor || flow.successor->id == refinement->id)) {
        flow.owner = refinement;
#ifndef MIGA_LAB_NO_PASS
        if (refinement->activity->closed.load() && PinnedDirectTcp(FlowKey::From(tuple), flow.id))
            ScheduleClosedTcp(FlowKey::From(tuple), flow);
#endif
        flow.successor.reset();
        if (next && next->id == refinement->id) return;
    }
    if (next && (!flow.successor || next->owner->timestamp > flow.successor->owner->timestamp)) flow.successor = std::move(next);
}

bool FlowTable::Usable(const Flow& flow, uint8_t protocol, Clock::time_point now) const {
    return now < Due(flow, protocol) || CanProbe(flow, protocol);
}

bool FlowTable::ReverseKey::operator==(const ReverseKey& other) const {return server == other.server && flow == other.flow;}

size_t FlowTable::ReverseHash::operator()(const ReverseKey& key) const {return FlowKeyHash{}(key.flow) ^ (key.server * 0x9e3779b9);}

void FlowTable::RemoveReverse(const FlowKey& key, const Flow& flow) {
    if (!flow.route.translatedIp) return;
    auto wire = key; wire.dstIp = flow.route.translatedIp;
    auto found = reverse_.find({wire, flow.route.serverId});
    if (found != reverse_.end() && found->second == key) reverse_.erase(found);
}

void FlowTable::Touch(Flow& flow, const SocketTuple& tuple, int64_t timestamp, Clock::time_point now,
    const TcpPacketState* tcp, bool incoming) {
    const bool previouslyShort = flow.reset || (flow.finOut && flow.finIn);
    flow.lastSeen = now;
    if (tcp) {
        flow.reset |= (tcp->flags & 4) != 0;
        if (tcp->flags & 1) (incoming ? flow.finIn : flow.finOut) = true;
    }
    if (!previouslyShort && (flow.reset || (flow.finOut && flow.finIn)))
        deadlines_.Set(FlowKey::From(tuple), Due(flow, tuple.protocol));
    if (flow.owner && flow.owner->Eligible(tuple, timestamp, false, Millis(now)))
        flow.owner->activity->Touch(Millis(now));
}

}
