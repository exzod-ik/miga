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
    const auto fromTun = [&](const DataSnapshot& snapshot, auto& buffer, size_t length) {
        if (!length) return;
        if ((buffer[0] >> 4) == 6)
        {
            size_t actual = 0;
            if (!ipv6 || !ValidateIpv6(buffer.data(), length, actual) || actual != length) return;
            const auto id = Get32(buffer.data() + 36);
            const auto destination = Virtual6(id);
            if (!std::equal(destination.begin(), destination.end(), buffer.data() + 24)) return;
            const auto route = snapshot.routes.find(id);
            if (route == snapshot.routes.end()) return;
            auto &socket = *route->second.socket;
            InFlight operation(socket);
            buffer[0] = uint8_t(0x80 | (buffer[0] & 15));
            if (operation.active && EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, buffer.data(), length, encrypted))
                SendDataToClient(socket, encrypted);
            return;
        }
        if ((buffer[0] >> 4) != 4) return;
        if (length > MaxInner)
        {
            if (!FragmentInner(buffer.data(), length, fragments, icmp))
                return;
            if (!icmp.empty())
            {
                tun.Write(icmp.data(), icmp.size());
                return;
            }
            for (const auto &fragment : fragments)
            {
                const auto route = snapshot.routes.find(Get32(fragment.data() + 16));
                if (route == snapshot.routes.end())
                    continue;
                auto &socket = *route->second.socket;
                InFlight operation(socket);
                if (!operation.active)
                    continue;
                if (EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, fragment.data(),
                                fragment.size(), encrypted))
                    SendDataToClient(socket, encrypted);
            }
            return;
        }
        size_t actual = 0;
        bool keepalive = false;
        if (!ValidateInner(buffer.data(), length, actual, keepalive) || keepalive ||
            actual != length)
            return;
        const auto route = snapshot.routes.find(Get32(buffer.data() + 16));
        if (route == snapshot.routes.end())
            return;
        diagnostics.Inbound(buffer.data(), actual);
        auto &socket = *route->second.socket;
        InFlight operation(socket);
        if (!operation.active)
            return;
        diagnostics.LoadPacket(miga::diagnostics::LoadCounters::TunRead, buffer.data(), actual, socket.diagnosticIdentity);
        const bool sent = EncryptData(socket.keys.dataS2C, socket.keys.prefixS2C, buffer.data(), actual, encrypted) && SendDataToClient(socket, encrypted);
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
    });
}
}
