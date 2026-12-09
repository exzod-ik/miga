#pragma once

#include "ProtocolV2.h"
#include <atomic>
#include <chrono>

namespace miga::v2
{
inline bool HandleClientDataRecord(const SessionKeys &keys, const Bytes &record, Bytes &reply,
                                   std::atomic<int64_t> &received, std::atomic<uint64_t> &accepted)
{
    if (record.empty())
        return false;
    const auto kind = ClassifyDataRecord(record.front());
    if (kind == DataRecordKind::Keepalive)
    {
        if (record.size() > MaxKeepalivePlaintext)
            return false;
        received.store(std::chrono::steady_clock::now().time_since_epoch().count(), std::memory_order_relaxed);
        accepted.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    Id token{};
    if (kind != DataRecordKind::ProbeRequest || !ReadDataProbe(keys.dataC2S, record, false, token))
        return false;
    received.store(std::chrono::steady_clock::now().time_since_epoch().count(), std::memory_order_relaxed);
    return EncryptDataProbe(keys.dataS2C, keys.prefixS2C, token, true, reply);
}
}
