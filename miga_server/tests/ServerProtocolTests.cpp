#include "ServerProtocol.h"
#include "DatagramLoop.h"
#include <cassert>

int main() {
    using namespace miga::server;
    const auto run = [](const std::string& path, const std::atomic<bool>& running) {
        return path == "fixture" && running.load();
    };
    const ServerProtocol providers[] = {{2, run, nullptr, nullptr}, {99, run, nullptr, nullptr}};
    const auto* selected = SelectProtocol({{"protocol", 99}}, providers);
    assert(selected == &providers[1] && selected->run("fixture", std::atomic<bool>{true}));
    assert(!selected->admin && !selected->signPorts);
    assert(SelectProtocol({{"protocol", 2}}, providers) == &providers[0]);
    assert(!SelectProtocol({{"protocol", "99"}}, providers));
    assert(!SelectProtocol({{"protocol", 2.1}}, providers));
    assert(!SelectProtocol({{"protocol", 3}}, providers));
    assert(!SelectProtocol({}, providers));

    struct Socket { int fd; };
    struct Snapshot { std::vector<std::shared_ptr<Socket>> sockets; };
    int device[2], wire[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, device) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, wire) == 0);
    TunDevice tun;
    tun.Adopt(device[0]);
    const auto snapshot = std::make_shared<const Snapshot>(Snapshot{{std::make_shared<Socket>(Socket{wire[0]})}});
    std::atomic<bool> active{true};
    assert(write(device[1], "tun", 3) == 3);
    assert(write(wire[1], "wire", 4) == 4);
    bool sent = false;
    RunDatagramLoop(active, snapshot, tun,
        [&](const Snapshot&, auto& data, size_t length) {
            assert(length == 3 && std::memcmp(data.data(), "tun", 3) == 0);
            sent = true;
        },
        [&](const Snapshot&, size_t index, const sockaddr_in&, const uint8_t* data, size_t length) {
            assert(sent && index == 0 && length == 4 && std::memcmp(data, "wire", 4) == 0);
            assert(tun.Write(data, length));
            active.store(false);
        }, [](int) { assert(false); });
    char reply[4]{};
    assert(read(device[1], reply, 4) == 4 && std::memcmp(reply, "wire", 4) == 0);
    assert(tun.writeErrors == 0 && tun.readErrors == 0);
    close(device[1]);
    close(wire[0]);
    close(wire[1]);
    const ServerProtocol duplicate[] = {providers[0], providers[0]};
    assert(!SelectProtocol({{"protocol", 2}}, duplicate));
}
