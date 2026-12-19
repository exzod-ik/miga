#include "runtime/RuntimeConfig.h"
#include <algorithm>

namespace miga::runtime {
Transport::~Transport() { if (session) session->Stop(); if (reservation != INVALID_SOCKET) closesocket(reservation); }

void Configuration::Index() {
    childProcesses.clear(); processes.clear(); transports.clear(); inboundPorts.clear();
    controlPeers.clear();
    hasDomainRules = false;
    for (size_t i = 0; i < servers.size(); ++i) {
        hasDomainRules |= !servers[i].rules.domainRules.empty() || !servers[i].rules.wildcardDomainSuffixes.empty();
        transports.emplace(servers[i].transport->id, i);
        controlPeers.emplace(ntohl(servers[i].transport->destination), i);
        inboundPorts.emplace(servers[i].transport->localPort, i);
        for (const auto& process : servers[i].rules.processRules) processes.emplace(Lower(process), i);
        for (const auto& process : servers[i].rules.childProcesses) {
            auto name = Lower(process);
            auto rule = processes.find(name);
            if (rule != processes.end() && rule->second == i) childProcesses.insert(std::move(name));
        }
    }
}

std::string Configuration::Lower(std::string value) {
    if (std::all_of(value.begin(), value.end(), [](unsigned char c) { return c < 0x80; })) {
        for (auto& c : value) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        return value;
    }
    const int bytes = static_cast<int>(value.size());
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), bytes, nullptr, 0);
    if (length == 0) return value;
    std::wstring wide(length, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), bytes, wide.data(), length)) return value;

    const int lowerLength = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, wide.data(), length,
        nullptr, 0, nullptr, nullptr, 0);
    if (lowerLength == 0) return value;
    std::wstring lower(lowerLength, L'\0');
    if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, wide.data(), length,
        lower.data(), lowerLength, nullptr, nullptr, 0)) return value;

    const int resultLength = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower.data(), lowerLength,
        nullptr, 0, nullptr, nullptr);
    if (resultLength == 0) return value;
    std::string result(resultLength, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower.data(), lowerLength,
        result.data(), resultLength, nullptr, nullptr)) return value;
    return result;
}

const Server* Configuration::Process(const std::string& name) const {
    auto found = processes.find(Lower(name));
    return found == processes.end() ? nullptr : &servers[found->second];
}

const Server* Configuration::Domain(const std::string& name) const {
    const auto domain = Lower(name);
    const Server* match = nullptr;
    size_t best = 0;
    for (const auto& server : servers) {
        size_t rank = 0;
        const auto& rules = server.rules;
        if (std::find(rules.domainRules.begin(), rules.domainRules.end(), domain) != rules.domainRules.end())
            rank = domain.size() + 1;
        else for (const auto& suffix : rules.wildcardDomainSuffixes) {
            if (suffix.size() <= rank || !domain.ends_with(suffix)) continue;
            if (domain.size() == suffix.size() || domain[domain.size() - suffix.size() - 1] == '.')
                rank = suffix.size();
        }
        if (rank > best) { best = rank; match = &server; }
        else if (rank == best) match = nullptr;
    }
    return match;
}

const Server* Configuration::ById(size_t id) const {
    auto found = transports.find(id);
    return found == transports.end() ? nullptr : &servers[found->second];
}

bool PrivateIpv4(uint32_t ip) {
    return (ip >> 24) == 10 || (ip & 0xfff00000) == 0xac100000 || (ip >> 16) == 0xc0a8;
}

bool Local(uint32_t ip) {
    return PrivateIpv4(ip) || (ip >> 24) == 127 || (ip >> 16) == 0xa9fe || (ip >> 28) == 14 || ip == 0xffffffff;
}

uint16_t Read16(const uint8_t* data) { return static_cast<uint16_t>((uint16_t(data[0]) << 8) | data[1]); }

uint32_t Read32(const uint8_t* data) {
    return (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) | (uint32_t(data[2]) << 8) | data[3];
}

void Write16(uint8_t* data, uint16_t value) { data[0] = uint8_t(value >> 8); data[1] = uint8_t(value); }

void Write32(uint8_t* data, uint32_t value) {
    data[0] = uint8_t(value >> 24); data[1] = uint8_t(value >> 16); data[2] = uint8_t(value >> 8); data[3] = uint8_t(value);
}

bool ClampMss(uint8_t* data, const PacketView& view, uint16_t maximum) {
    if (view.tuple.protocol != 6 || !view.syn) return false;
    const auto end = view.header + (size_t(data[view.header + 12] >> 4) * 4);
    for (size_t offset = view.header + 20; offset < end;) {
        const auto type = data[offset];
        if (!type) break;
        if (type == 1) { ++offset; continue; }
        if (offset + 2 > end) break;
        const auto size = data[offset + 1];
        if (size < 2 || offset + size > end) break;
        if (type == 2 && size == 4) {
            if (Read16(data + offset + 2) <= maximum) return false;
            Write16(data + offset + 2, maximum);
            return true;
        }
        offset += size;
    }
    return false;
}

}
