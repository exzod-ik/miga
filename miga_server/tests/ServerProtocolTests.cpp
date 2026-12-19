#include "ServerProtocol.h"
#include "DatagramLoop.h"
#include <cassert>

static void TestPollStatus() {
    using miga::server::PollStatus;
    int calls = 0;
    auto wait = [&](int failure) {
        return PollStatus::WaitForInput([&] { ++calls; errno = failure; return -1; });
    };
    assert(wait(EINTR).error == 0);
    assert(wait(ENOMEM).error == ENOMEM);
    assert(calls == 2);
    auto status = PollStatus::WaitForInput([] { return 0; });
    assert(!status.ready && !status.error);
    const auto unexpected = [](int) { assert(false); };
    for (short events : {POLLHUP, POLLNVAL, POLLERR, POLLIN | POLLHUP}) {
        status = PollStatus::WaitForInput([] { return 1; });
        pollfd descriptor{42, POLLIN, events};
        status.Inspect(descriptor, false, unexpected);
        assert(status.ready && status.error);
        assert((descriptor.revents & POLLIN) == (events & POLLIN));
    }
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sockets) == 0);
    status = {1, 0};
    status.Inspect(pollfd{sockets[0], POLLIN, POLLERR}, true, unexpected);
    assert(status.error == EIO);
    close(sockets[0]);
    close(sockets[1]);
}

int main() {
    TestPollStatus();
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
    int device[2], wire[2], retired[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, device) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, wire) == 0);
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, retired) == 0);
    TunDevice tun;
    tun.Adopt(device[0]);
    const auto source = std::make_shared<Socket>(Socket{wire[0]});
    auto snapshot = std::make_shared<const Snapshot>(Snapshot{{std::make_shared<Socket>(Socket{retired[0]}), source}});
    const auto updated = std::make_shared<const Snapshot>(Snapshot{{source}});
    std::atomic<bool> active{true};
    assert(write(device[1], "tun", 3) == 3);
    assert(write(retired[1], "retired", 7) == 7);
    assert(write(wire[1], "wire", 4) == 4);
    bool sent = false;
    const int result = RunDatagramLoop(active, snapshot, tun,
        [&](const Snapshot&, auto& data, size_t length) {
            assert(length == 3 && std::memcmp(data.data(), "tun", 3) == 0);
            std::atomic_store(&snapshot, updated);
            sent = true;
        },
        [&](const Snapshot& routes, size_t index, const sockaddr_in&, const uint8_t* data, size_t length) {
            assert(&routes == updated.get() && index == 0 && routes.sockets[index] == source);
            assert(sent && length == 4 && std::memcmp(data, "wire", 4) == 0);
            assert(tun.Write(data, length));
            active.store(false);
        }, [](int) { assert(false); });
    assert(result == 0);
    char reply[4]{};
    assert(read(device[1], reply, 4) == 4 && std::memcmp(reply, "wire", 4) == 0);
    assert(tun.writeErrors == 0 && tun.readErrors == 0);
    close(device[1]);
    close(wire[0]);
    close(wire[1]);
    close(retired[0]);
    close(retired[1]);
    active = true;
    const auto invalid = RunDatagramLoop(active, snapshot, tun,
        [](const Snapshot&, auto&, size_t) { assert(false); },
        [](const Snapshot&, size_t, const sockaddr_in&, const uint8_t*, size_t) { assert(false); },
        [](int) { assert(false); });
    assert(invalid == EBADF);
    const ServerProtocol duplicate[] = {providers[0], providers[0]};
    assert(!SelectProtocol({{"protocol", 2}}, duplicate));
}
