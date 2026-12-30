#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <share.h>
#include <string>
#include <thread>
#include <vector>

namespace miga::runtime::lab253 {
class EventWriter {
    struct Entry {
        long long at;
        const char* kind;
        unsigned address;
        unsigned value;
    };
    static constexpr size_t capacity = 8192;
    std::wstring path;
    std::mutex lock;
    std::condition_variable ready;
    std::vector<Entry> pending;
    bool stopping = false;
    std::thread worker;

    void Write() {
        std::vector<Entry> batch;
        batch.reserve(capacity + 1);
        FILE* file = nullptr;
        bool failed = false;
        for (;;) {
            {
                std::unique_lock guard(lock);
                ready.wait(guard, [&] { return stopping || !pending.empty(); });
                if (pending.empty()) break;
                pending.swap(batch);
            }
            if (!file) file = _wfsopen(path.c_str(), L"ab", _SH_DENYWR);
            if (file) {
                if (failed) fprintf(file, "0\tevents-incomplete\t0\t0\n");
                for (const auto& e : batch)
                    fprintf(file, "%lld\t%s\t%u\t%u\n", e.at, e.kind, e.address, e.value);
                failed = fflush(file) != 0 || ferror(file);
                if (failed) {
                    fclose(file);
                    file = nullptr;
                }
            } else failed = true;
            batch.clear();
        }
        if (file) fclose(file);
    }

public:
    explicit EventWriter(const wchar_t* destination) : path(destination) {
        pending.reserve(capacity + 1);
        worker = std::thread([this] { Write(); });
    }

    ~EventWriter() {
        {
            std::lock_guard guard(lock);
            stopping = true;
        }
        ready.notify_one();
        worker.join();
    }

    void Push(const char* kind, unsigned address, unsigned value) {
        std::lock_guard guard(lock);
        if (pending.size() > capacity) return;
        const auto now = std::chrono::steady_clock::now().time_since_epoch();
        const auto at = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
        pending.push_back({at, pending.size() == capacity ? "events-incomplete" : kind, address, value});
        if (pending.size() == 1) ready.notify_one();
    }
};

inline void Event(const char* kind, unsigned address, unsigned value) {
    static EventWriter writer(LR"(C:\Program Files\MIGA-253\events.tsv)");
    writer.Push(kind, address, value);
}
}
