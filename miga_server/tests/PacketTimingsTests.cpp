#include "PacketTimings.h"
#include "DatagramBatchSend.h"
#include <cassert>
#include <iostream>

using namespace miga::server;
using namespace std::chrono_literals;

void VerifyBatchResults() {
    std::array<int, 6> outcomes{};
    unsigned attempt = 0;
    miga::server::SendDatagramBatch(6, [] { return true; }, [&](unsigned first, unsigned remaining) {
        assert(first + remaining == 6);
        switch (++attempt) {
            case 1: errno = EINTR; return -1;
            case 2: return 2;
            case 3: errno = EMSGSIZE; return -1;
            case 4: return 1;
            default: errno = EAGAIN; return -1;
        }
    }, [&](unsigned first, unsigned count, int error, auto) {
        for (unsigned i = first; i < first + count; ++i) {
            assert(!outcomes[i]);
            outcomes[i] = error ? error : -1;
        }
    });
    assert((outcomes == std::array<int, 6>{-1, -1, EMSGSIZE, -1, EAGAIN, EAGAIN}));
    miga::server::SendDatagramBatch(1, [] { return false; }, [](unsigned, unsigned) { return 1; },
        [](unsigned first, unsigned count, int error, auto) { assert(!first && count == 1 && error == ECANCELED); });
}

int main() {
    VerifyBatchResults();
    PacketTimings counters;
    const auto start = Submission::Clock::time_point{};
    std::array<uint8_t, 60> packet{};
    for (bool toClient : {false, true}) {
        for (int version : {4, 6}) {
            for (int protocol : {6, 17}) {
                packet[0] = uint8_t(version << 4);
                packet[version == 6 ? 6 : 9] = uint8_t(protocol);
                auto* path = counters.Begin(toClient, packet.data(), packet.size());
                assert(path && path->pending == 1);
                auto clock = start + 50ms;
                auto submit = Submission::Attempt([&] { clock += 100ms; return true; }, [&] { return clock; });
                path->Finish(start, submit);
                assert(path->maximumNs == 50000000 && path->over50ms == 0);
                auto* next = counters.Begin(toClient, packet.data(), packet.size());
                Submission fragments{Submission::Sent, {}};
                clock = start + 1ms;
                SendDatagramBatch(2, [] { return true; }, [&](unsigned, unsigned) {
                    clock += 49ms + 1ns;
                    return 1;
                }, [&](unsigned, unsigned count, int error, auto at) {
                    assert(count == 1 && !error);
                    fragments.Append({Submission::Sent, at});
                }, [&] { return clock; });
                next->Finish(start, fragments);
                assert(path->sent == 2 && path->maximumNs == 50000001 && path->over50ms == 1);
                fragments.Append({Submission::Error, clock});
                fragments.Append({Submission::Sent, clock});
                counters.Begin(toClient, packet.data(), packet.size())->Finish(start, fragments);
                counters.Begin(toClient, packet.data(), packet.size())->Finish(start, {});
                assert(path->pending == 0 && path->dropped == 1 && path->errors == 1 && path->sent == 2);
            }
        }
    }
    const auto paths = counters.Snapshot();
    assert(paths.size() == 8 && paths.at("to_client/ipv6/tcp").at("max_ns") == 50000001);
    for (const auto& item : paths) assert(item.at("over_50ms") == 1 && item.at("pending") == 0);
    assert(!counters.Begin(true, packet.data(), 3));
    std::cout << "Packet timing tests passed" << std::endl;
}
