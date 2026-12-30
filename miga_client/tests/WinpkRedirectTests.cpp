#include "../src/WinpkRedirects.h"
#include <cassert>
#include <iostream>
#include <optional>

using miga::runtime::WinpkRedirects;
using Result = WinpkRedirects::Result;
using Lease = WinpkRedirects::Lease;
using namespace std::chrono_literals;

static const auto driver = reinterpret_cast<HANDLE>(uintptr_t{1});
static const auto first = reinterpret_cast<HANDLE>(uintptr_t{2});
static const auto second = reinterpret_cast<HANDLE>(uintptr_t{3});
static const auto start = WinpkRedirects::Clock::time_point{};
static constexpr uint32_t source = 0x010200c0;
static std::vector<STATIC_FILTER> rules;
static std::vector<DWORD> removed;
static unsigned calls, adds, sets, reads;
static bool refuse, corrupt, failRead, failSize, changeCount;

BOOL __stdcall GetPacketFilterTableSize(HANDLE session, PDWORD count) {
    assert(session == driver);
    ++calls;
    *count = static_cast<DWORD>(rules.size());
    return !failSize;
}

BOOL __stdcall GetPacketFilterTable(HANDLE session, PSTATIC_FILTER_TABLE data) {
    assert(session == driver && data->m_TableSize == rules.size());
    ++calls;
    ++reads;
    std::copy(rules.begin(), rules.end(), data->m_StaticFilters);
    data->m_StaticFilters[0].m_LastReset = reads;
    data->m_StaticFilters[0].m_BytesIn.QuadPart = reads;
    if (changeCount) --data->m_TableSize;
    return !failRead;
}

BOOL __stdcall AddStaticFilterFront(HANDLE session, PSTATIC_FILTER rule) {
    assert(session == driver);
    ++calls;
    ++adds;
    if (refuse) return FALSE;
    rules.insert(rules.begin(), *rule);
    if (corrupt) rules.front().m_FilterAction = FILTER_PACKET_PASS;
    return TRUE;
}

BOOL __stdcall RemoveStaticFilter(HANDLE session, DWORD index) {
    assert(session == driver && index < rules.size());
    ++calls;
    removed.push_back(index);
    if (refuse) return FALSE;
    rules.erase(rules.begin() + index);
    if (corrupt) rules.front().m_FilterAction = FILTER_PACKET_DROP;
    return TRUE;
}

BOOL __stdcall SetPacketFilterTable(HANDLE session, PSTATIC_FILTER_TABLE data) {
    assert(session == driver && data->m_TableSize);
    ++calls;
    ++sets;
    if (refuse) return FALSE;
    rules.assign(data->m_StaticFilters, data->m_StaticFilters + data->m_TableSize);
    if (corrupt) rules.pop_back();
    return TRUE;
}

static void Start() {
    rules.clear();
    removed.clear();
    calls = adds = sets = reads = 0;
    refuse = corrupt = failRead = failSize = changeCount = false;
    for (const auto adapter : {first, second}) {
        STATIC_FILTER tail{};
        tail.m_Adapter.QuadPart = reinterpret_cast<uintptr_t>(adapter);
        tail.m_dwDirectionFlags = PACKET_FLAG_ON_RECEIVE;
        tail.m_FilterAction = FILTER_PACKET_PASS;
        rules.push_back(tail);
    }
}

static void References() {
    Start();
    WinpkRedirects manager(driver, rules);
    assert(manager.Healthy());
    Lease a, b, c;
    assert(manager.Acquire(first, source, a));
    assert(!manager.Acquire(first, source, a));
    auto& rule = rules.front();
    assert(rule.m_Adapter.QuadPart == 2 && rule.m_FilterAction == FILTER_PACKET_REDIRECT);
    assert(rule.m_dwDirectionFlags == PACKET_FLAG_ON_RECEIVE);
    assert(rule.m_ValidFields == NETWORK_LAYER_VALID && rule.m_NetworkFilter.m_dwUnionSelector == IPV4);
    auto& ip = rule.m_NetworkFilter.m_IPv4;
    assert(ip.m_Protocol == IPPROTO_TCP && ip.m_ValidFields == (IP_V4_FILTER_SRC_ADDRESS | IP_V4_FILTER_PROTOCOL));
    assert(ip.m_SrcAddress.m_AddressType == IP_SUBNET_V4_TYPE);
    assert(ip.m_SrcAddress.m_IpSubnet.m_Ip == source && ip.m_SrcAddress.m_IpSubnet.m_IpMask == MAXDWORD);
    const auto before = calls;
    assert(manager.Acquire(first, source, b));
    assert(manager.Release(a) && !manager.Release(a));
    assert(manager.Maintenance(start) == Result::Ready && calls == before);
    Lease moved(std::move(b));
    assert(!manager.Release(b) && manager.Release(moved));
    assert(manager.Acquire(first, source, a));
    assert(calls == before + 2);
    assert(manager.Maintenance(start + 1s) == Result::Ready && calls == before + 2);
    assert(manager.Acquire(second, source, c));
    assert(adds == 2 && rules.size() == 4 && rules.front().m_Adapter.QuadPart == 3);
    assert(manager.Release(a));
    assert(manager.Maintenance(start + 2s, true) == Result::RetryCleanup);
    assert(manager.Acquire(first, source + 1, a));
    assert(manager.Maintenance(start + 2s) == Result::Ready);
    assert(removed == std::vector<DWORD>{2});
    assert(manager.Release(a) && manager.Release(c));
    const auto last = calls;
    assert(manager.Maintenance(start + 2999ms) == Result::Ready && calls == last);
    assert(manager.Maintenance(start + 3s) == Result::Ready);
    assert((removed == std::vector<DWORD>{2, 1, 0}));
    assert(rules.size() == 2 && !sets);
}

static void Batch(unsigned count, bool retry, bool mismatch) {
    Start();
    WinpkRedirects manager(driver, rules);
    Lease keep, next;
    assert(manager.Acquire(first, source, keep));
    for (unsigned i = 0; i < count; ++i) {
        Lease dead;
        assert(manager.Acquire(first, source + i + 1, dead));
        assert(manager.Release(dead));
        if (!i) assert(manager.Acquire(second, source, next));
    }
    const auto before = calls;
    refuse = retry;
    corrupt = mismatch;
    const auto result = manager.Maintenance(start);
    if (mismatch) {
        assert(result == Result::RestoreCapture && !manager.Healthy());
        return;
    }
    if (retry) {
        assert(result == Result::RetryCleanup && manager.Healthy());
        assert(rules.size() == count + 4);
        refuse = false;
        assert(manager.Maintenance(start + 1s) == Result::Ready);
    } else {
        assert(result == Result::Ready);
        assert(calls - before == (count < 4 ? 2 + 3 * count : 5));
    }
    if (count < 4) {
        assert(sets == 0 && removed.size() == count + retry);
        if (count == 3 && !retry) assert((removed == std::vector<DWORD>{3, 1, 0}));
    } else assert(sets == 1u + retry && removed.empty());
    assert(rules.size() == 4 && rules[0].m_Adapter.QuadPart == 3 && rules[1].m_Adapter.QuadPart == 2);
    assert(rules[2].m_FilterAction == FILTER_PACKET_PASS && rules[3].m_FilterAction == FILTER_PACKET_PASS);
    assert(manager.Release(keep) && manager.Release(next));
}

static void Failures() {
    for (int i = 0; i < 5; ++i) {
        Start();
        WinpkRedirects manager(driver, rules);
        Lease ticket;
        failRead = i == 0;
        failSize = i == 1;
        changeCount = i == 2;
        refuse = i == 3;
        corrupt = i == 4;
        assert(!manager.Acquire(first, source, ticket));
        assert(!manager.Healthy() && !manager.Release(ticket));
        assert(!manager.Acquire(second, source, ticket));
        assert(manager.Maintenance(start) == Result::RestoreCapture);
    }
    Start();
    WinpkRedirects manager(driver, rules);
    Lease a;
    assert(manager.Acquire(first, source, a) && manager.Release(a));
    rules[0].m_NetworkFilter.m_IPv4.m_Protocol = IPPROTO_UDP;
    assert(manager.Maintenance(start) == Result::RestoreCapture && removed.empty());
    Start();
    WinpkRedirects guarded(driver, rules);
    const auto before = calls;
    std::thread other([&] {
        assert(!guarded.Acquire(first, source, a));
        assert(guarded.Maintenance(start) == Result::WrongThread);
    });
    other.join();
    assert(calls == before && guarded.Healthy());
}

static bool MissingCandidate() {
    Start();
    WinpkRedirects manager(driver, rules);
    Lease lease;
    assert(manager.Acquire(first, source, lease));
    assert(manager.Release(lease));
    rules.erase(rules.begin());
    return !manager.Acquire(first, source, lease) && !manager.Healthy();
}

static bool Restart() {
    Start();
    std::optional<WinpkRedirects> manager;
    manager.emplace(driver, rules);
    Lease old, current;
    assert(manager->Acquire(first, source, old));
    manager.reset();
    Start();
    manager.emplace(driver, rules);
    assert(manager->Acquire(first, source, current));
    if (manager->Release(old)) return false;
    const auto before = calls;
    assert(manager->Maintenance(start) == Result::Ready && calls == before);
    return manager->Release(current);
}

int main() {
    if (!MissingCandidate()) {
        std::cerr << "Missing redirect reused from pending cleanup\n";
        return 1;
    }
    if (!Restart()) {
        std::cerr << "Stale lease released a new dependency after restart\n";
        return 1;
    }
    References();
    for (const auto count : {1u, 3u, 4u, 50u}) {
        Batch(count, false, false);
        Batch(count, true, false);
        Batch(count, false, true);
    }
    Failures();
    std::cout << "WinpkRedirectTests passed\n";
}
