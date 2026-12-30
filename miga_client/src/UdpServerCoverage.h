#pragma once

#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
#include "runtime/RuntimeConfig.h"
#include <algorithm>
#include <memory>
#include <vector>

namespace miga::runtime {
class UdpServerCoverage {
    struct Entry {
        uint32_t ip;
        std::weak_ptr<ClientSession> session;
    };
    std::vector<Entry> active;

public:
    template<class Owner>
    [[nodiscard]] bool Acquire(const std::vector<std::shared_ptr<Transport>>& transports, Owner& owner) {
        const auto original = active.size();
        active.reserve(original + transports.size());
        for (const auto& transport : transports) {
            const auto ip = ntohl(transport->destination);
            if (!transport->session || !owner.RequireUdp(ip)) {
                while (active.size() > original) {
                    owner.ReleaseUdp(active.back().ip);
                    active.pop_back();
                }
                return false;
            }
            active.push_back({ip, transport->session});
        }
        return true;
    }

    template<class Owner>
    void Cleanup(Owner& owner) {
        std::erase_if(active, [&](const Entry& entry) {
            if (!entry.session.expired()) return false;
            owner.ReleaseUdp(entry.ip);
            return true;
        });
    }

    template<class Owner>
    void Clear(Owner& owner) {
        for (const auto& entry : active) owner.ReleaseUdp(entry.ip);
        active.clear();
    }
};
}
#endif
