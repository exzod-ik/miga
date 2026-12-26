#include "../src/WinpkFilter.h"
#include "NetworkRuntime.h"
#include "runtime/RuntimeConfig.h"
#include "ConfigManager.h"
#include <iostream>
#include "ProtocolV3.h"
#include "V2Transport.h"
#include <cassert>

using namespace miga::runtime;

namespace miga::v2 {
struct ProtocolV2SessionTestAccess {
    static void Ready(ProtocolV2Session& session) {
        auto state = std::make_shared<SessionSnapshot>();
        state->port = 20002;
        state->addresses.emplace(0xc0000201, 0x0a420001);
        state->keys = DeriveSession({1}, {2}, {3}, {4});
        session.Publish(state);
    }
};
}

static void TestSessionIsolation() {
    using namespace miga;
    assert(v2::Initialize());
    const v2::Bytes ip{0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 2, 203, 0, 113, 1,
        0xff, 1, 0x10, 0, 0, 8, 0, 0};
    v2::Bytes wire, plain;
    v2::V2Transport transport(v2::Invitation{}, htonl(0xc6336402), INVALID_SOCKET);
    v2::ProtocolV2SessionTestAccess::Ready(transport.native);
    const auto state = transport.native.Snapshot();
    std::string context;
    auto response = ip;
    const auto receive = [&](uint32_t address, uint16_t port) {
        Write32(response.data() + 16, address);
        assert(v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C, response.data(), response.size(), wire));
        return transport.Decode(wire.data(), wire.size(), port, false, plain, context);
    };
    assert(!receive(0x0a420002, 20002).bytes);
    assert(!receive(0x0a420001, 20001).bytes);
    const auto delivered = receive(0x0a420001, 20002);
    assert(delivered.bytes && delivered.length == ip.size() && Read32(delivered.bytes + 16) == 0xc0000201);
    v3::Path path{{1}, {2}, {3}, 1, 0x4001};
    auto other = path;
    other.session[0] = 4;
    auto keys = v3::DeriveKeys({1}, {2}, {3}, path);
    auto unrelated = v3::DeriveKeys({1}, {2}, {3}, other);
    v3::ReplayWindow window{};
    const auto direction = v3::Direction::ToClient;
    assert(v3::SealPacket(keys.toClient, path, direction, 1, ip.data(), ip.size(), wire));
    assert(!v3::OpenPacket(unrelated.toClient, other, direction, wire.data(), wire.size(), window, plain));
    assert(v3::OpenPacket(keys.toClient, path, direction, wire.data(), wire.size(), window, plain) && plain == ip);
    std::cout << "Session isolation passed" << std::endl;
}

static void TestMtu() {
    using namespace miga;
    using Result = v2::Ipv4Reassembler::Result;
    v2::Ipv4Reassembler outer, inner;
    std::vector<v2::Bytes> parts;
    v2::Bytes icmp, result;
    for (const auto limit : {v2::MaxInner, v3::InnerLimit(1500)}) {
        const auto length = limit + 1;
        v2::Bytes bytes(length, 0);
        bytes[0] = 0x45;
        bytes[2] = uint8_t(length >> 8);
        bytes[3] = uint8_t(length);
        bytes[6] = 64;
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12] = 192;
        bytes[16] = 203;
        bytes[24] = uint8_t((length - 20) >> 8);
        bytes[25] = uint8_t(length - 20);
        bytes.back() = 42;
        assert(v2::FragmentInner(bytes.data(), length, parts, icmp, limit));
        assert(parts.empty() && icmp.size() == 56 && icmp[20] == 3 && icmp[21] == 4 && v2::Get16(icmp.data() + 26) == limit);
        bytes[6] = 0;
        PacketContext context{};
        assert(UpdateChecksums(bytes.data(), UINT(length), context));
        assert(v2::FragmentInner(bytes.data(), length, parts, icmp, limit));
        assert(parts.size() == 2 && icmp.empty());
        assert(inner.Add(parts[1].data(), parts[1].size(), result) == Result::Waiting);
        assert(inner.Add(parts[0].data(), parts[0].size(), result) == Result::Complete && bytes == result);
        const bool legacy = limit == v2::MaxInner;
        v2::Bytes syn{0x45, 0, 0, 44, 0, 1, 0, 0, 64, 6, 0, 0, 192, 0, 2, 2, 203, 0, 113, 1,
            0xff, 1, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 2, 1, 0, 0, 0, 0, 0, 2, 4, 5, 180};
        PacketView view{};
        assert(view.Read(syn.data(), syn.size()));
        assert(ClampMss(syn.data(), view, uint16_t(1500 - (legacy ? 36 : v3::PathOverhead) - syn.size())));
        assert(v2::Get16(syn.data() + 42) == (legacy ? 1420 : 1404));
        assert(UpdateChecksums(syn.data(), UINT(syn.size()), context));
        InternetChecksum tcp;
        tcp.Add(syn.data() + 12, 8);
        const uint8_t pseudo[]{0, 6, 0, 24};
        tcp.Add(pseudo, 4);
        tcp.Add(syn.data() + 20, 24);
        assert(tcp.Value() == 0);
    }
    for (auto* assembler : {&outer, &inner})
        assert(assembler->Add(parts[0].data(), parts[0].size(), result) == Result::Waiting);
    Sleep(31000);
    for (auto* assembler : {&outer, &inner})
        assert(assembler->Add(parts[1].data(), parts[1].size(), result) == Result::Waiting);
    std::cout << "MTU tests passed" << std::endl;
}

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--test-mtu") {
        TestMtu();
        return 0;
    }
    if (argc == 2 && std::string_view(argv[1]) == "--test-sessions") {
        TestSessionIsolation();
        return 0;
    }
    const bool routes = argc == 3 && std::string_view(argv[1]) == "--routes-vm";
    const bool tunnel = routes || (argc == 3 && std::string_view(argv[1]) == "--tunnel-vm");
    if (!tunnel && argc != 2) return 2;
    if (std::string_view(argv[1]) == "--deny-vm") {
        WinpkFilter capture;
        if (!capture.Open()) return 6;
        std::cout << "DENY" << std::endl;
        unsigned blocked = 0;
        const auto end = Clock::now() + std::chrono::seconds(8);
        while (Clock::now() < end) {
            if (WaitForSingleObject(capture.Event(), 100) != WAIT_OBJECT_0) continue;
            if (!capture.Read([&](uint8_t* data, size_t length, PacketContext address) {
                PacketView packet{};
                if (address.Outbound && packet.Read(data, length) && packet.tuple.protocol == 17 &&
                    packet.tuple.remotePort == 39011) ++blocked;
                else if (!address.Outbound) capture.Submit({data, length, address}, {});
            }) || !capture.Flush()) return 7;
        }
        std::cout << "blocked=" << blocked << std::endl;
        return blocked == 2 ? 0 : 8;
    }
    if (!tunnel && std::string_view(argv[1]) != "--isolated-vm") return 2;
    Logger log;
    log.enable(LOGGER_LEVEL_DEBUG);
    ConfigManager config(&log);
    if (tunnel && !config.Load(argv[2])) return 9;
    NetworkRuntime network(&config, &log);
    if (!network.Start()) return 3;
    WinpkFilter conflict;
    if (conflict.Open()) return 4;
    std::cout << "READY" << std::endl;
    if (routes) {
        std::string line;
        while (std::getline(std::cin, line)) {
            if (line != "reload" || !network.ReloadConfig(argv[2])) return 10;
            std::cout << "RELOADED" << std::endl;
        }
    } else {
        for (unsigned i = 0; i < (tunnel ? 250u : 110u) && network.IsRunning(); ++i) Sleep(100);
    }
    const bool running = network.IsRunning();
    network.Stop();
    if (!running || !conflict.Open()) return 5;
    std::cout << "PASS" << std::endl;
}
