#include "UdpReference.h"
#include "UdpEvents.h"
#include <fstream>
#include <filesystem>
#include <random>
#include <cassert>

int main() {
    const auto trace = std::filesystem::temp_directory_path() /
        ("miga-events-" + std::to_string(std::random_device{}()));
    if (!std::filesystem::create_directory(trace)) return 1;
    const auto path = trace / "events.tsv";
    {
        miga::runtime::lab253::EventWriter writer(path.c_str());
        const auto publishEvents = [&](unsigned id) {
            for (unsigned n = 0; n < 256; ++n) writer.Push("test", id, n);
        };
        std::thread first(publishEvents, 0), second(publishEvents, 1);
        first.join();
        second.join();
        bool visible = false;
        for (int attempt = 0; attempt < 200 && !visible; ++attempt) {
            std::ifstream reader(path);
            std::string line;
            visible = static_cast<bool>(std::getline(reader, line));
            if (!visible) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        assert(visible);
    }
    {
        std::ifstream file(path);
        unsigned next[2]{};
        unsigned id, value;
        std::string kind;
        long long at, previous = 0;
        while (file >> at >> kind >> id >> value) {
            assert(at >= previous && kind == "test" && id < 2 && next[id]++ == value);
            previous = at;
        }
        assert(file.eof() && next[0] == 256 && next[1] == 256);
    }
    std::filesystem::remove(path);
    std::filesystem::remove(trace);
    miga::runtime::lab253::Reference ref;
    const std::string key = "0123456789abcdef0123456789abcdef 1 ";
    const std::string other = "1123456789abcdef0123456789abcdef 7 ";
    int changes = 0, writes = 0;
    std::string ack;
    auto change = [&](unsigned op, bool on) {
        assert(op == 1 && on == (changes == 0));
        ++changes;
        return true;
    };
    auto publish = [&](std::string value) {
        ack = value;
        return ++writes != 1;
    };
    ref.Process(key + "ON", change, publish);
    ref.Process(key + "ON", change, publish);
    ref.Process(key + "ON", change, publish);
    assert(ack == key + "ON" && changes == 1 && writes == 2);
    ref.Process(other + "OFF", change, publish);
    assert(ack == other + "ERROR" && changes == 1);
    ref.Process(key + "OFF", change, publish);
    ref.Process(key + "OFF", change, publish);
    assert(ack == key + "OFF" && changes == 2);
    ref.Process(other + "OFF", change, publish);
    assert(ack == other + "OFF" && changes == 2);
    auto reject = [&](unsigned, bool) { ++changes; return false; };
    ref.Process(key + "ON", reject, publish);
    ref.Process(key + "ON", reject, publish);
    ref.Process(key + "OFF", reject, publish);
    assert(ack == key + "ERROR" && changes == 3);
}
