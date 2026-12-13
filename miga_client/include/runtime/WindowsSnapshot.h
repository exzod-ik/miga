#pragma once

#include "RuntimeTypes.h"
#include <ws2tcpip.h>
#include <iphlpapi.h>

namespace miga::runtime {
struct WindowsSnapshot {
    struct Entry { SocketTuple tuple; DWORD pid; };
    std::vector<Entry> entries;
    DWORD ipv4Error = NO_ERROR;
    DWORD ipv6Error = NO_ERROR;
    DWORD Read(bool udp, ULONG family = AF_UNSPEC);
    using Index = std::unordered_multimap<FlowKey, DWORD, FlowKeyHash>;
    Index MakeIndex() const;
    std::optional<bool> Contains(const Index& index, const SocketTuple& tuple, const ProcessOwner& process) const;
private:
    DWORD ReadFamily(bool udp, ULONG family);
};
}
