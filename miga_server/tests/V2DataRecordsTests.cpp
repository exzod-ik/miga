#include "V2DataRecords.h"
#include <cassert>
#include <cstdio>

using namespace miga::v2;

static void KeepaliveBounds(const SessionKeys &keys)
{
    std::atomic<int64_t> received{-1};
    std::atomic<uint64_t> accepted{7};
    Bytes wire, record, reply;
    assert(!EncryptKeepalive(keys.dataC2S, keys.prefixC2S, wire, 8));
    assert(EncryptKeepalive(keys.dataC2S, keys.prefixC2S, wire, 9) && wire.size() == 9);
    assert(DecryptData(keys.dataC2S, keys.prefixC2S, wire.data(), wire.size(), record));
    assert(record.size() == 1);

    for (const size_t length : {size_t{1}, size_t{247}, size_t{248}})
    {
        record.resize(length);
        size_t actual = 0;
        bool serviceRecord = false;
        assert(ValidateInner(record.data(), record.size(), actual, serviceRecord));
        assert(serviceRecord && actual == length);
        received.store(-1);
        const auto previous = accepted.load();
        assert(!HandleClientDataRecord(keys, record, reply, received, accepted));
        assert(received.load() != -1 && accepted.load() == previous + 1);
    }

    for (const size_t length : {size_t{249}, size_t{0}})
    {
        record.resize(length);
        size_t actual = 0;
        bool serviceRecord = false;
        assert(!ValidateInner(record.data(), record.size(), actual, serviceRecord));
        assert(actual == 0 && !serviceRecord);
        received.store(-1);
        const auto previous = accepted.load();
        assert(!HandleClientDataRecord(keys, record, reply, received, accepted));
        assert(received.load() == -1 && accepted.load() == previous);
    }
}

int main()
{
    assert(Initialize());
    const auto keys = DeriveSession(Key{1}, Key{2}, Id{3}, Id{4});
    KeepaliveBounds(keys);
    const Id expected{5};
    std::atomic<int64_t> received{-1};
    std::atomic<uint64_t> accepted{7};
    Bytes wire, record, reply;

    assert(EncryptKeepalive(keys.dataC2S, keys.prefixC2S, wire));
    assert(DecryptData(keys.dataC2S, keys.prefixC2S, wire.data(), wire.size(), record));
    assert(!HandleClientDataRecord(keys, record, reply, received, accepted));
    assert(received.load() != -1 && accepted.load() == 8);

    received.store(-1);
    assert(EncryptDataProbe(keys.dataC2S, keys.prefixC2S, expected, false, wire));
    assert(DecryptData(keys.dataC2S, keys.prefixC2S, wire.data(), wire.size(), record));
    assert(HandleClientDataRecord(keys, record, reply, received, accepted));
    assert(received.load() != -1 && accepted.load() == 8);

    const auto lastActivity = received.load();
    record.pop_back();
    assert(!HandleClientDataRecord(keys, record, wire, received, accepted));
    assert(received.load() == lastActivity && accepted.load() == 8);

    const auto wrongKeys = DeriveSession(Key{9}, Key{2}, Id{3}, Id{4});
    assert(EncryptDataProbe(wrongKeys.dataC2S, wrongKeys.prefixC2S, expected, false, wire));
    Bytes foreignRecord;
    assert(DecryptData(wrongKeys.dataC2S, wrongKeys.prefixC2S, wire.data(), wire.size(), foreignRecord));
    assert(!HandleClientDataRecord(keys, foreignRecord, wire, received, accepted));
    assert(received.load() == lastActivity && accepted.load() == 8);

    const Bytes unsupported{0x50};
    size_t actual = 0;
    bool serviceRecord = false;
    assert(!ValidateInner(unsupported.data(), unsupported.size(), actual, serviceRecord));

    Id token{};
    assert(DecryptData(keys.dataS2C, keys.prefixS2C, reply.data(), reply.size(), record));
    assert(ReadDataProbe(keys.dataS2C, record, true, token) && token == expected);
    assert(!HandleClientDataRecord(keys, record, wire, received, accepted));
    assert(received.load() == lastActivity && accepted.load() == 8);
    std::puts("V2 data records: keepalive bounds, authenticated probe and rejected records passed");
}
