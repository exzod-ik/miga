#include "V2ServerInternal.h"

namespace miga::v2
{
void V2Server::Impl::DataLoop()
{
    std::array<uint8_t, 65536> buffer{};
    std::array<std::array<uint8_t, 65536>, 16> receiveBuffers{};
    std::array<mmsghdr, 16> messages{};
    std::array<iovec, 16> parts{};
    std::array<sockaddr_in, 16> peers{};
    struct InFlight
    {
        Socket &socket;
        bool active;
        explicit InFlight(Socket &value) : socket(value), active(false)
        {
            socket.inFlight.fetch_add(1);
            active = socket.enabled.load();
        }
        ~InFlight()
        {
            socket.inFlight.fetch_sub(1);
        }
    };
    Bytes plaintext, encrypted;
    std::vector<Bytes> fragments;
    Bytes icmp;
    plaintext.reserve(65536);
    encrypted.reserve(65536);
    std::shared_ptr<const DataSnapshot> snapshot;
    std::vector<pollfd> descriptors;
    while (dataRunning.load(std::memory_order_relaxed))
    {
        const auto current = std::atomic_load(&dataSnapshot);
        if (snapshot != current)
        {
            snapshot = current;
            descriptors.clear();
            descriptors.push_back({tun, POLLIN, 0});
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
                        lastUdpReceiveError.store(errno, std::memory_order_relaxed);
                        udpReceiveErrors.fetch_add(1, std::memory_order_relaxed);
                    }
                    continue;
                }
                received = static_cast<size_t>(count);
            }
            for (size_t batch = 0; batch < received; ++batch)
            {
                if (index == 0)
                {
                    const auto length = read(tun, buffer.data(), buffer.size());
                    if (length <= 0)
                    {
                        if (length < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                        {
                            lastTunReadError.store(errno, std::memory_order_relaxed);
                            tunReadErrors.fetch_add(1, std::memory_order_relaxed);
                        }
                        break;
                    }
                    if (static_cast<size_t>(length) > MaxInner)
                    {
                        if (!FragmentInner(buffer.data(), static_cast<size_t>(length), fragments, icmp))
                            continue;
                        if (!icmp.empty())
                        {
                            WriteTun(icmp.data(), icmp.size());
                            continue;
                        }
                        for (const auto &fragment : fragments)
                        {
                            const auto route = snapshot->routes.find(Get32(fragment.data() + 16));
                            if (route == snapshot->routes.end())
                                continue;
                            auto &socket = *route->second.socket;
                            InFlight operation(socket);
                            if (!operation.active)
                                continue;
                            if (EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, fragment.data(),
                                            fragment.size(), encrypted))
                                SendDataToClient(socket, encrypted);
                        }
                        continue;
                    }
                    size_t actual = 0;
                    bool keepalive = false;
                    if (!ValidateInner(buffer.data(), static_cast<size_t>(length), actual, keepalive) || keepalive ||
                        actual != static_cast<size_t>(length))
                        continue;
                    const auto route = snapshot->routes.find(Get32(buffer.data() + 16));
                    if (route == snapshot->routes.end())
                        continue;
                    diagnostics.Inbound(buffer.data(), actual);
                    auto &socket = *route->second.socket;
                    InFlight operation(socket);
                    if (!operation.active)
                        continue;
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::TunRead, buffer.data(), actual, socket.diagnosticIdentity);
                    const bool sent = EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, buffer.data(), actual, encrypted) && SendDataToClient(socket, encrypted);
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::WireSent, buffer.data(), actual, socket.diagnosticIdentity, sent);
                }
                else
                {
                    auto &socket = *snapshot->sockets[index - 1];
                    InFlight operation(socket);
                    if (!operation.active || (messages[batch].msg_hdr.msg_flags & MSG_TRUNC))
                        continue;
                    const auto &peer = peers[batch];
                    const auto length = messages[batch].msg_len;
                    if (!SamePeer(socket.peer, peer) || !DecryptData(socket.keys.dataC2S, socket.keys.prefixC2S,
                                                                     receiveBuffers[batch].data(), length, plaintext))
                        continue;
                    const auto kind = ClassifyDataRecord(plaintext.front());
                    if (kind == DataRecordKind::AdminRequest || kind == DataRecordKind::AdminReply)
                    {
                        if (kind == DataRecordKind::AdminRequest)
                            QueueSessionAdmin(snapshot->sockets[index - 1], plaintext);
                        continue;
                    }
                    size_t actual = 0;
                    bool keepalive = false;
                    if (!ValidateInner(plaintext.data(), plaintext.size(), actual, keepalive))
                        continue;
                    if (keepalive)
                    {
                        if (HandleClientDataRecord(socket.keys, plaintext, encrypted, socket.received, socket.accepted))
                            SendDataToClient(socket, encrypted);
                        continue;
                    }
                    const auto address = snapshot->routes.find(Get32(plaintext.data() + 12));
                    if (address == snapshot->routes.end() || address->second.socket.get() != &socket)
                        continue;
                    socket.received.store(Clock::now().time_since_epoch().count(), std::memory_order_relaxed);
                    socket.accepted.fetch_add(1, std::memory_order_relaxed);
                    if (diagnostics.Echo(plaintext.data(), actual, socket.diagnosticIdentity,
                                         [&](uint8_t *packet, size_t size) {
                                             return EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, packet,
                                                               size, encrypted) &&
                                                    SendDataToClient(socket, encrypted);
                                         }))
                        continue;
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::ServerReceived, plaintext.data(), actual, socket.diagnosticIdentity);
                    const auto watch = diagnostics.Outbound(plaintext.data(), actual, socket.diagnosticIdentity);
                    const auto header = size_t(plaintext[0] & 15) * 4;
                    if (watch && !(Get16(plaintext.data() + 6) & 0x1fff))
                        diagnostics.TunMapped(watch, Get16(plaintext.data() + header));
                    const bool written = WriteTun(plaintext.data(), actual);
                    diagnostics.TunWritten(watch, written, plaintext.data(), actual);
                    diagnostics.LoadPacket(miga::diagnostics::LoadCounters::TunWritten, plaintext.data(), actual, socket.diagnosticIdentity, written);
                }
            }
        }
    }
}
}
