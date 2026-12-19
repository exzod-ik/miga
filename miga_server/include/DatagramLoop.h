#pragma once
#include "TunDevice.h"
#include "PollStatus.h"
#include "DatagramBatchSend.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

namespace miga::server {
class DatagramBatch
{
    using Buffer = std::array<uint8_t, 65536>;
    std::unique_ptr<Buffer[]> buffers{new Buffer[16]};
    std::array<mmsghdr, 16> messages{};
    std::array<iovec, 16> parts{};
    std::array<sockaddr_in, 16> peers{};
    struct alignas(cmsghdr) Ancillary { unsigned char bytes[CMSG_SPACE(sizeof(uint32_t))]; };
    std::array<Ancillary, 16> ancillary{};
    bool collectDrops;
public:
    explicit DatagramBatch(bool collect = false) : collectDrops(collect)
    {
        for (size_t i = 0; i < messages.size(); ++i)
        {
            parts[i] = {buffers[i].data(), buffers[i].size()};
            auto &header = messages[i].msg_hdr;
            if (collectDrops) header.msg_control = ancillary[i].bytes;
            header.msg_name = &peers[i];
            header.msg_iov = &parts[i];
            header.msg_iovlen = 1;
        }
    }
    int Read(int fd)
    {
        for (auto &message : messages)
        {
            message.msg_hdr.msg_namelen = sizeof(sockaddr_in);
            if (collectDrops) message.msg_hdr.msg_controllen = sizeof(Ancillary);
        }
        return recvmmsg(fd, messages.data(), messages.size(), MSG_DONTWAIT, nullptr);
    }
    uint32_t Drops(size_t i, uint32_t &previous)
    {
        auto *header = &messages[i].msg_hdr;
        for (auto *c = CMSG_FIRSTHDR(header); c; c = CMSG_NXTHDR(header, c))
        {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SO_RXQ_OVFL || c->cmsg_len < CMSG_LEN(sizeof(uint32_t))) continue;
            uint32_t count;
            std::memcpy(&count, CMSG_DATA(c), sizeof(count));
            const auto delta = count - previous;
            previous = count;
            return delta;
        }
        return 0;
    }
    bool Complete(size_t i) const { return !(messages[i].msg_hdr.msg_flags & MSG_TRUNC); }
    const sockaddr_in &Peer(size_t i) const { return peers[i]; }
    uint8_t *Data(size_t i) { return buffers[i].data(); }
    size_t Size(size_t i) const { return messages[i].msg_len; }
};

struct NoFlush { void operator()() const {} };

template<class Snapshot, class OnTun, class OnDatagram, class OnError, class Flush = NoFlush, class OnRead = NoFlush>
int RunDatagramLoop(const std::atomic<bool>& dataRunning, const std::shared_ptr<const Snapshot>& dataSnapshot,
                     TunDevice& tun, OnTun onTun, OnDatagram onDatagram, OnError onError, Flush flush = {}, OnRead onRead = {})
{
    std::array<uint8_t, 65536> buffer{};
    DatagramBatch incoming;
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
        auto status = PollStatus::WaitForInput([&] { return poll(descriptors.data(), descriptors.size(), 50); });
        if (status.error) return status.error;
        if (!status.ready) continue;
        for (size_t index = 0; index < descriptors.size(); ++index)
        {
            status.Inspect(descriptors[index], index != 0, onError);
            if (!(descriptors[index].revents & POLLIN))
                continue;
            size_t received = 16;
            std::shared_ptr<const Snapshot> routes;
            size_t socketIndex = 0;
            if (index != 0)
            {
                const int count = incoming.Read(descriptors[index].fd);
                if (count <= 0)
                {
                    if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    {
                        onError(errno);
                    }
                    continue;
                }
                onRead();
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
                    onRead();
                    const auto currentRoutes = std::atomic_load(&dataSnapshot);
                    onTun(*currentRoutes, buffer, static_cast<size_t>(length));
                }
                else if (incoming.Complete(batch))
                    onDatagram(*routes, socketIndex, incoming.Peer(batch), incoming.Data(batch), incoming.Size(batch));
            }
            if (index == 0) flush();
        }
        if (status.error) return status.error;
    }
    return 0;
}
}
