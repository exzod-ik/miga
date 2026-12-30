#include "../src/UdpDnsCoverage.h"
#include <cassert>
#include <cstring>
#include <map>

namespace {
constexpr uint32_t first = 0xc0000201;
constexpr uint32_t second = 0xc0000202;
constexpr uint32_t third = 0xc0000203;
constexpr uint32_t local = 0x0a000001;

ULONG WINAPI ReadDns(PFIXED_INFO info, PULONG length) {
    static const char* addresses[]{"192.0.2.1", "192.0.2.2", "0.0.0.0", "192.0.2.1",
        "198.18.0.8", "invalid", "224.0.0.1", "192.0.2.3", "10.0.0.1"};
    static IP_ADDR_STRING nodes[9]{};
    *length = sizeof(FIXED_INFO);
    if (!info) return ERROR_BUFFER_OVERFLOW;
    for (size_t i = 0; i < 9; ++i) {
        strcpy_s(nodes[i].IpAddress.String, addresses[i]);
        nodes[i].Next = i == 8 ? nullptr : &nodes[i + 1];
    }
    info->DnsServerList = nodes[0];
    return NO_ERROR;
}

ULONG WINAPI FailedRead(PFIXED_INFO info, PULONG length) {
    *length = sizeof(FIXED_INFO);
    return info ? ERROR_NO_DATA : ERROR_BUFFER_OVERFLOW;
}

#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
using namespace std::chrono_literals;
using Time = UdpDnsCoverage::Clock::time_point;

struct Owner {
    std::map<uint32_t, int> references;
    std::vector<uint32_t> events;
    uint32_t fail = 0;

    bool RequireUdp(uint32_t ip) {
        events.push_back(ip);
        if (ip == fail) return false;
        ++references[ip];
        return true;
    }

    void ReleaseUdp(uint32_t ip) {
        events.push_back(~ip);
        assert(references.at(ip) > 0);
        if (!--references[ip]) references.erase(ip);
    }
};

void RefreshTests() {
    Owner owner;
    UdpDnsCoverage dns;
    assert(dns.Refresh({first, first}, owner));
    assert(dns.Refresh({first}, owner) && owner.events.size() == 1);
    owner.fail = third;
    assert(!dns.Refresh({second, third}, owner));
    assert(owner.references.size() == 1 && owner.references.at(first) == 1);
    owner.fail = 0;
    owner.events.clear();
    assert(dns.Refresh({second, local}, owner));
    assert((owner.events == std::vector<uint32_t>{second, local, ~first}));
    assert(dns.Refresh({}, owner) && owner.references.empty());
}

void RenewTests() {
    Owner owner;
    UdpDnsCoverage dns;
    assert(owner.RequireUdp(first));
    assert(dns.Refresh({first, second}, owner));
    assert(dns.Require(first, Time{}, owner) && dns.Require(second, Time{}, owner));
    assert(dns.Require(first, Time{} + 299s, owner));
    assert(owner.events.size() == 5 && owner.references.at(first) == 3);
    assert(dns.Refresh({second}, owner));
    dns.Cleanup(Time{} + 300s, owner);
    assert(owner.references.at(first) == 2 && owner.references.at(second) == 1);
    assert(dns.NextDeadline() == Time{} + 599s);
    dns.Cleanup(Time{} + 599s - 1ms, owner);
    assert(owner.references.at(first) == 2);
    dns.Cleanup(Time{} + 599s, owner);
    assert(owner.references.at(first) == 1);
    assert(dns.NextDeadline() == (Time::max)());
    assert(dns.Require(second, Time{} + 600s, owner));
    dns.Clear(owner);
    dns.Clear(owner);
    assert(owner.references.size() == 1 && owner.references.at(first) == 1);
    assert(dns.NextDeadline() == (Time::max)());
}

void PacketTests() {
    Owner owner;
    UdpDnsCoverage dns;
    uint8_t bytes[32]{};
    bytes[0] = 0x45;
    bytes[9] = IPPROTO_UDP;
    bytes[16] = 192;
    bytes[18] = 2;
    bytes[19] = 1;
    bytes[23] = 53;
    owner.fail = first;
    assert(!dns.RequirePacket(bytes, 28, Time{}, owner));
    assert(owner.references.empty() && dns.NextDeadline() == (Time::max)());
    owner.fail = 0;
    assert(dns.RequirePacket(bytes, 28, Time{}, owner));
    assert(dns.RequirePacket(bytes, 28, Time{} + 1s, owner));
    assert(owner.events.size() == 2 && owner.references.at(first) == 1);
    bytes[19] = 2;
    bytes[23] = 54;
    assert(dns.RequirePacket(bytes, 28, Time{}, owner));
    bytes[0] = 0x46;
    bytes[27] = 53;
    assert(dns.RequirePacket(bytes, 28, Time{}, owner));
    bytes[7] = 1;
    assert(dns.RequirePacket(bytes, 32, Time{}, owner));
    bytes[7] = 0;
    bytes[9] = IPPROTO_TCP;
    assert(dns.RequirePacket(bytes, 32, Time{}, owner));
    bytes[9] = IPPROTO_UDP;
    bytes[0] = 0x66;
    assert(dns.RequirePacket(bytes, 32, Time{}, owner));
    assert(!owner.references.contains(second));
    bytes[0] = 0x46;
    assert(dns.RequirePacket(bytes, 32, Time{}, owner));
    assert(owner.references.at(second) == 1);
    dns.Cleanup(Time{} + 300s, owner);
    assert(!owner.references.contains(second) && owner.references.at(first) == 1);
}

void CleanupTests() {
    Owner owner;
    UdpDnsCoverage dns;
    for (uint32_t i = 0; i < 129; ++i) assert(dns.Require(first + i, Time{}, owner));
    dns.Cleanup(Time{} + 300s, owner);
    assert(owner.references.size() == 1 && dns.NextDeadline() == Time{} + 300s);
    dns.Cleanup(Time{} + 300s, owner);
    assert(owner.references.empty());
}
#endif
}

int main() {
    const auto servers = UdpDnsCoverage::System(&ReadDns);
    assert(servers && (*servers == std::vector<uint32_t>{first, second, third, local}));
    assert(!UdpDnsCoverage::System(&FailedRead));
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    RefreshTests();
    RenewTests();
    PacketTests();
    CleanupTests();
#endif
}
