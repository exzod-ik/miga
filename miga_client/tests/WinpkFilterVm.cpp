#include "../src/WinpkFilter.h"
#include "NetworkRuntime.h"
#include "ConfigManager.h"
#include <iostream>

using namespace miga::runtime;

int main(int argc, char** argv) {
    if (argc != 2) return 2;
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
    if (std::string_view(argv[1]) != "--isolated-vm") return 2;
    Logger log;
    log.enable(LOGGER_LEVEL_DEBUG);
    ConfigManager config(&log);
    NetworkRuntime network(&config, &log);
    if (!network.Start()) return 3;
    WinpkFilter conflict;
    if (conflict.Open()) return 4;
    std::cout << "READY" << std::endl;
    for (unsigned i = 0; i < 110 && network.IsRunning(); ++i) Sleep(100);
    const bool running = network.IsRunning();
    network.Stop();
    if (!running || !conflict.Open()) return 5;
    std::cout << "PASS" << std::endl;
}
