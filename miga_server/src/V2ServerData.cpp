#include "V2ServerInternal.h"
#include "DatagramLoop.h"

namespace miga::v2
{
void V2Server::Impl::DataLoop()
{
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
    std::optional<InFlight> sending;
    std::array<Bytes, 16> wires;
    std::array<mmsghdr, 16> messages{};
    std::array<iovec, 16> parts{};
    std::array<bool, 16> remember{};
    unsigned queued = 0;
    for (size_t i = 0; i < messages.size(); ++i)
    {
        wires[i].reserve(1500);
        messages[i].msg_hdr.msg_iov = &parts[i];
        messages[i].msg_hdr.msg_iovlen = 1;
        messages[i].msg_hdr.msg_namelen = sizeof(sockaddr_in);
    }
    const auto flush = [&] {
        if (!sending) return;
        auto &socket = sending->socket;
        auto &channel = *socket.channel3;
        unsigned first = 0;
        while (first < queued && socket.enabled.load() &&
               Clock::now().time_since_epoch().count() < channel.until.load())
        {
            const auto n = sendmmsg(socket.fd, messages.data() + first, queued - first, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0)
            {
                const int error = n < 0 ? errno : EIO;
                lastUdpSendError.store(error, std::memory_order_relaxed);
                const unsigned skipped = error == EAGAIN || error == EWOULDBLOCK ? queued - first : 1;
                udpSendErrors.fetch_add(skipped, std::memory_order_relaxed);
                first += skipped;
                continue;
            }
            const auto now = Clock::now();
            const auto end = first + unsigned(n);
            for (; first < end; ++first)
                if (remember[first]) channel.tcp.Remember(wires[first], now);
        }
        queued = 0;
        sending.reset();
    };
    const auto enqueue = [&](Socket &socket, const uint8_t *data, size_t size) {
        if (sending && &sending->socket != &socket) flush();
        if (!sending) sending.emplace(socket);
        if (!sending->active || !Seal3(socket, data, size, wires[queued])) return;
        if ((data[0] >> 4) == 4 && diagnostics.active.load(std::memory_order_relaxed)) diagnostics.Inbound(data, size);
        remember[queued] = TcpHandover::Tracks(data, size);
        messages[queued].msg_hdr.msg_name = &socket.peer;
        parts[queued] = {wires[queued].data(), wires[queued].size()};
        if (++queued == messages.size()) flush();
    };
    const auto fromTun = [&](const DataSnapshot& snapshot, auto& buffer, size_t length) {
        if (!length) return;
        if ((buffer[0] >> 4) == 6)
        {
            size_t actual = 0;
            if (!ipv6 || length < 40) return;
            const auto id = Get32(buffer.data() + 36);
            const auto destination = Virtual6(id);
            if (!std::equal(destination.begin(), destination.end(), buffer.data() + 24)) return;
            const auto route = snapshot.routes.find(id);
            if (route == snapshot.routes.end()) return;
            auto &socket = *route->second.socket;
            if (socket.channel3)
            {
                if (socket.channel3->capabilities & v3::Ipv6) enqueue(socket, buffer.data(), length);
                return;
            }
            if (!ValidateIpv6(buffer.data(), length, actual) || actual != length) return;
            InFlight operation(socket);
            buffer[0] = uint8_t(0x80 | (buffer[0] & 15));
            if (operation.active && EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, buffer.data(), length, encrypted))
                SendDataToClient(socket, encrypted);
            return;
        }
        if ((buffer[0] >> 4) != 4 || length < 20) return;
        const auto route = snapshot.routes.find(Get32(buffer.data() + 16));
        if (route == snapshot.routes.end()) return;
        auto &socket = *route->second.socket;
        const size_t limit = socket.channel3 ? v3::MaxInner : MaxInner;
        if (length > limit)
        {
            if (!FragmentInner(buffer.data(), length, fragments, icmp, limit))
                return;
            if (!icmp.empty())
            {
                tun.Write(icmp.data(), icmp.size());
                return;
            }
            for (const auto &fragment : fragments)
            {
                if (socket.channel3)
                {
                    enqueue(socket, fragment.data(), fragment.size());
                    continue;
                }
                InFlight operation(socket);
                if (!operation.active)
                    continue;
                if (EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, fragment.data(),
                                fragment.size(), encrypted))
                    SendDataToClient(socket, encrypted);
            }
            return;
        }
        if (socket.channel3 && !diagnostics.load.enabled.load(std::memory_order_relaxed))
        {
            enqueue(socket, buffer.data(), length);
            return;
        }
        if (sending) flush();
        size_t actual = 0;
        bool keepalive = false;
        if (!ValidateInner(buffer.data(), length, actual, keepalive) || keepalive ||
            actual != length)
            return;
        diagnostics.Inbound(buffer.data(), actual);
        InFlight operation(socket);
        if (!operation.active)
            return;
        diagnostics.LoadPacket(miga::diagnostics::LoadCounters::TunRead, buffer.data(), actual, socket.diagnosticIdentity);
        const bool sent = socket.channel3 ? Output3(socket, buffer.data(), actual, encrypted) :
            EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, buffer.data(), actual, encrypted) &&
            SendDataToClient(socket, encrypted);
        if (sent && socket.channel3 && TcpHandover::Tracks(buffer.data(), actual))
            socket.channel3->tcp.Remember(encrypted, Clock::now());
        diagnostics.LoadPacket(miga::diagnostics::LoadCounters::WireSent, buffer.data(), actual, socket.diagnosticIdentity, sent);
    };
    const auto fromClient = [&](const DataSnapshot& snapshot, size_t index, const sockaddr_in& peer,
                                const uint8_t* bytes, size_t length) {
        auto &socket = *snapshot.sockets[index];
        InFlight operation(socket);
        if (!operation.active)
            return;
        if (!SamePeer(socket.peer, peer) || !DecryptData(socket.keys.dataC2S, socket.keys.prefixC2S,
                                                         bytes, length, plaintext))
            return;
        const auto kind = ClassifyDataRecord(plaintext.front());
        if (kind == DataRecordKind::AdminRequest || kind == DataRecordKind::AdminReply)
        {
            if (kind == DataRecordKind::AdminRequest)
                QueueSessionAdmin(snapshot.sockets[index], plaintext);
            return;
        }
        size_t actual = 0;
        bool keepalive = false;
        if (!ValidateInner(plaintext.data(), plaintext.size(), actual, keepalive))
            return;
        if (keepalive)
        {
            if (HandleClientDataRecord(socket.keys, plaintext, encrypted, socket.received, socket.accepted))
                SendDataToClient(socket, encrypted);
            return;
        }
        const bool v6 = kind == DataRecordKind::IPv6;
        const auto id = Get32(plaintext.data() + (v6 ? 20 : 12));
        if (v6)
        {
            const auto source = Virtual6(id);
            if (!ipv6 || (plaintext[24] & 0xe0) != 0x20 ||
                !std::equal(source.begin(), source.end(), plaintext.data() + 8)) return;
        }
        const auto address = snapshot.routes.find(id);
        if (address == snapshot.routes.end() || address->second.socket.get() != &socket)
            return;
        socket.received.store(Clock::now().time_since_epoch().count(), std::memory_order_relaxed);
        socket.accepted.fetch_add(1, std::memory_order_relaxed);
        if (v6)
        {
            plaintext[0] = uint8_t(0x60 | (plaintext[0] & 15));
            tun.Write(plaintext.data(), actual);
            return;
        }
        if (diagnostics.Echo(plaintext.data(), actual, socket.diagnosticIdentity,
                             [&](uint8_t *packet, size_t size) {
                                 return EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, packet,
                                                   size, encrypted) &&
                                        SendDataToClient(socket, encrypted);
                             }))
            return;
        diagnostics.LoadPacket(miga::diagnostics::LoadCounters::ServerReceived, plaintext.data(), actual, socket.diagnosticIdentity);
        const auto watch = diagnostics.Outbound(plaintext.data(), actual, socket.diagnosticIdentity);
        const auto header = size_t(plaintext[0] & 15) * 4;
        if (watch && !(Get16(plaintext.data() + 6) & 0x1fff))
            diagnostics.TunMapped(watch, Get16(plaintext.data() + header));
        const bool written = tun.Write(plaintext.data(), actual);
        diagnostics.TunWritten(watch, written, plaintext.data(), actual);
        diagnostics.LoadPacket(miga::diagnostics::LoadCounters::TunWritten, plaintext.data(), actual, socket.diagnosticIdentity, written);
    };
    server::RunDatagramLoop(dataRunning, dataSnapshot, tun, fromTun, fromClient, [&](int error) {
        lastUdpReceiveError.store(error, std::memory_order_relaxed);
        udpReceiveErrors.fetch_add(1, std::memory_order_relaxed);
    }, flush);
}
}
