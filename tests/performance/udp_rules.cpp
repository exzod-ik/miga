#include "precomp.h"
#include <cstddef>
#include <cstdio>
#include <vector>

static bool Full(HANDLE driver, const STATIC_FILTER_TABLE* table) {
    if (table->m_TableSize % 4) return false;
    for (DWORD i = 0; i < table->m_TableSize; ++i) {
        const auto& rule = table->m_StaticFilters[i];
        if (rule.m_Adapter.QuadPart != table->m_StaticFilters[i - i % 4].m_Adapter.QuadPart ||
            rule.m_dwDirectionFlags != (PACKET_FLAG_ON_RECEIVE | PACKET_FLAG_ON_SEND)) return false;
        if (i % 4 == 0 || i % 4 == 2) {
            const auto& link = rule.m_DataLinkFilter;
            if (rule.m_FilterAction != FILTER_PACKET_REDIRECT || rule.m_ValidFields != DATA_LINK_LAYER_VALID ||
                link.m_dwUnionSelector != ETH_802_3 || link.m_Eth8023Filter.m_ValidFields != ETH_802_3_PROTOCOL ||
                link.m_Eth8023Filter.m_Protocol != (i % 4 == 0 ? 0x0800 : 0x86dd)) return false;
        } else if (rule.m_FilterAction != FILTER_PACKET_PASS) return false;
        else if (i % 4 == 1) {
            const auto& net = rule.m_NetworkFilter;
            if (rule.m_ValidFields != NETWORK_LAYER_VALID || net.m_dwUnionSelector != IPV6 ||
                net.m_IPv6.m_ValidFields != IP_V6_FILTER_PROTOCOL || net.m_IPv6.m_Protocol != 58) return false;
        } else if (rule.m_ValidFields) return false;
        if (i % 4 == 0) {
            ADAPTER_MODE mode{reinterpret_cast<HANDLE>(rule.m_Adapter.QuadPart), 0};
            if (!GetAdapterMode(driver, &mode) ||
                mode.dwFlags != (MSTCP_FLAG_SENT_TUNNEL | MSTCP_FLAG_RECV_TUNNEL)) return false;
        }
    }
    return true;
}

static int Snapshot(HANDLE driver) {
    DWORD count = 0;
    if (!IsDriverLoaded(driver) || !GetPacketFilterTableSize(driver, &count) || !count || count > 65536) return 2;
    std::vector<unsigned char> storage(sizeof(STATIC_FILTER_TABLE) + sizeof(STATIC_FILTER) * (count - 1));
    auto* table = reinterpret_cast<STATIC_FILTER_TABLE*>(storage.data());
    table->m_TableSize = count;
    if (!GetPacketFilterTable(driver, table) || table->m_TableSize != count) return 3;
    const auto full = Full(driver, table);
    printf("[");
    for (DWORD i = 0; i < count; ++i) {
        const auto& r = table->m_StaticFilters[i];
        const auto* bytes = reinterpret_cast<const unsigned char*>(&r);
        printf("%s{\"full\":%s,\"key\":\"", i ? "," : "", full ? "true" : "false");
        for (size_t j = 0; j < sizeof(r); ++j)
            if (j < offsetof(STATIC_FILTER, m_LastReset) || j >= offsetof(STATIC_FILTER, m_DataLinkFilter))
                printf("%02x", unsigned(bytes[j]));
        printf("\",\"adapter\":\"%llu\",\"action\":%lu,\"reset\":%lu,\"rx\":%llu,\"tx\":%llu}",
            r.m_Adapter.QuadPart, r.m_FilterAction, r.m_LastReset, r.m_PacketsIn.QuadPart, r.m_PacketsOut.QuadPart);
    }
    puts("]");
    return 0;
}

int main() {
    HANDLE driver = OpenFilterDriver();
    if (!driver || driver == INVALID_HANDLE_VALUE) return 1;
    const int result = Snapshot(driver);
    CloseFilterDriver(driver);
    return result;
}
