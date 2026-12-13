#pragma once
#include "TunDevice.h"
#include <algorithm>
#include <array>
#include <memory>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

namespace miga::server {
template<class Snapshot, class OnTun, class OnDatagram, class OnError>
void RunDatagramLoop(const std::atomic<bool>& dataRunning, const std::shared_ptr<const Snapshot>& dataSnapshot,
                     TunDevice& tun, OnTun onTun, OnDatagram onDatagram, OnError onError)
{
    std::array<uint8_t, 65536> buffer{};
    std::array<std::array<uint8_t, 65536>, 16> receiveBuffers{};
    std::array<mmsghdr, 16> messages{};
    std::array<iovec, 16> parts{};
    std::array<sockaddr_in, 16> peers{};
    std::shared_ptr<const Snapshot> snapshot;
    std::vector<pollfd> descriptors;
    while (dataRunning.load(std::memory_order_relaxed))
    {
        const auto current = std::atomic_load(&dataSnapshot);
        if (snapshot != current)
        {
            snapshot = current;
            descriptors.clear();
            descriptors.push_back({tun.Descriptor(), POLLIN, 0});
            for (const auto &socket : snapshot->sockets)
                descriptors.push_back({socket->fd, POLLIN, 0});
        }
        const int ready = poll(descriptors.data(), descriptors.size(), 50);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready <= 0)
            continue;
        for (size_t index = 0; index < descriptors.size(); ++index)
        {
            if (!(descriptors[index].revents & POLLIN))
                continue;
            size_t received = 16;
            std::shared_ptr<const Snapshot> routes;
            size_t socketIndex = 0;
            if (index != 0)
            {
                for (size_t i = 0; i < messages.size(); ++i)
                {
                    parts[i] = {receiveBuffers[i].data(), receiveBuffers[i].size()};
                    messages[i] = {};
                    messages[i].msg_hdr.msg_name = &peers[i];
                    messages[i].msg_hdr.msg_namelen = sizeof(peers[i]);
                    messages[i].msg_hdr.msg_iov = &parts[i];
                    messages[i].msg_hdr.msg_iovlen = 1;
                }
                const int count = recvmmsg(descriptors[index].fd, messages.data(),
                                           static_cast<unsigned>(messages.size()), MSG_DONTWAIT, nullptr);
                if (count <= 0)
                {
                    if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    {
                        onError(errno);
                    }
                    continue;
                }
                received = static_cast<size_t>(count);
                routes = std::atomic_load(&dataSnapshot);
                socketIndex = index - 1;
                if (routes != snapshot)
                {
                    const auto &sockets = routes->sockets;
                    const auto found = std::find(sockets.begin(), sockets.end(), snapshot->sockets[socketIndex]);
                    if (found == sockets.end())
                        continue;
                    socketIndex = static_cast<size_t>(found - sockets.begin());
                }
            }
            for (size_t batch = 0; batch < received; ++batch)
            {
                if (index == 0)
                {
                    const auto length = tun.Read(buffer.data(), buffer.size());
                    if (length <= 0) break;
                    onTun(*snapshot, buffer, static_cast<size_t>(length));
                }
                else if (!(messages[batch].msg_hdr.msg_flags & MSG_TRUNC))
                    onDatagram(*routes, socketIndex, peers[batch], receiveBuffers[batch].data(), messages[batch].msg_len);
            }
        }
    }
}
}
