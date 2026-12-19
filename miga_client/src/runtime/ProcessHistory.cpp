#include "runtime/RuntimeConfig.h"
#include "runtime/ProcessHistory.h"
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <condition_variable>
#include <thread>

namespace miga::runtime {
namespace {
template<typename T>
bool Property(EVENT_RECORD* event, const wchar_t* name, T& value) {
    PROPERTY_DATA_DESCRIPTOR field{};
    field.PropertyName = reinterpret_cast<ULONGLONG>(name);
    field.ArrayIndex = ULONG_MAX;
    return TdhGetProperty(event, 0, nullptr, 1, &field, sizeof(value), reinterpret_cast<PBYTE>(&value)) == ERROR_SUCCESS;
}

uint64_t FileTimeNow() {
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    return (uint64_t(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

std::string FileName(EVENT_RECORD* event) {
    wchar_t image[2048]{};
    if (!Property(event, L"ImageName", image)) return {};
    image[std::size(image) - 1] = 0;
    const auto slash = wcsrchr(image, L'\\');
    auto base = slash ? slash + 1 : image;
    char name[1024];
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, base, -1, name, sizeof(name), nullptr, nullptr);
    return size > 1 ? Configuration::Lower(name) : std::string{};
}
}

struct ProcessHistory::State {
    struct Entry {
        uint64_t created = 0, sequence = 0, exited = 0;
        std::shared_ptr<const std::string> name;
        std::vector<std::shared_ptr<const std::string>> ancestors;
    };
    struct Properties { EVENT_TRACE_PROPERTIES value{}; wchar_t name[256]{}; } props;
    TRACEHANDLE session = 0, trace = INVALID_PROCESSTRACE_HANDLE;
    std::thread consumer;
    std::mutex mutex;
    std::condition_variable changed;
    std::unordered_map<DWORD, Entry> records;
    struct Expired { DWORD pid; uint64_t created; Clock::time_point until; };
    std::deque<Expired> closed;
    uint64_t since = FileTimeNow();
    static constexpr size_t capacity = 16384;

    void Prune() {
        const auto now = Clock::now();
        while (!closed.empty() && (closed.front().until <= now || records.size() >= capacity || closed.size() >= capacity)) {
            const auto& item = closed.front();
            auto it = records.find(item.pid);
            if (it != records.end() && it->second.created == item.created) records.erase(it);
            closed.pop_front();
        }
    }

    void Receive(EVENT_RECORD* event) {
        const auto id = event->EventHeader.EventDescriptor.Id;
        DWORD pid = 0;
        uint64_t created = 0;
        if ((id != 1 && id != 2) || !Property(event, L"ProcessID", pid) ||
            !Property(event, L"CreateTime", created) || !created) return;
        if (id == 2) {
            uint64_t exitTime = 0;
            if (!Property(event, L"ExitTime", exitTime)) return;
            std::lock_guard guard(mutex);
            auto it = records.find(pid);
            if (it != records.end() && it->second.created == created && !it->second.exited) {
                it->second.exited = exitTime;
                closed.push_back({pid, created, Clock::now() + std::chrono::seconds(30)});
                Prune();
            }
            return;
        }
        Entry entry;
        entry.created = created;
        entry.name = std::make_shared<const std::string>(FileName(event));
        DWORD parent = 0;
        uint64_t parentSequence = 0;
        if (!Property(event, L"ParentProcessID", parent)) return;
        if (event->EventHeader.EventDescriptor.Version >= 3) {
            if (!Property(event, L"ProcessSequenceNumber", entry.sequence) ||
                !Property(event, L"ParentProcessSequenceNumber", parentSequence)) return;
        }
        std::lock_guard guard(mutex);
        Prune();
        auto old = records.find(pid);
        if (old == records.end() && records.size() >= capacity) return;
        if (old != records.end() && old->second.created >= created) return;
        if (auto it = records.find(parent); it != records.end() && pid != parent) {
            const auto& source = it->second;
            if (source.created <= created && (!source.exited || created <= source.exited) &&
                (!parentSequence || source.sequence == parentSequence)) {
                if (!source.name->empty()) entry.ancestors.push_back(source.name);
                for (const auto& name : source.ancestors) {
                    if (entry.ancestors.size() >= 32) break;
                    entry.ancestors.push_back(name);
                }
            }
        }
        records.insert_or_assign(pid, std::move(entry));
        changed.notify_all();
    }

    bool Open() {
        auto name = L"MigaProcessHistory-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(since);
        auto& p = props.value;
        p.Wnode.BufferSize = sizeof(props);
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.Wnode.ClientContext = 1;
        p.LoggerNameOffset = sizeof(p);
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p.FlushTimer = 1;
        p.BufferSize = 64;
        TRACEHANDLE handle{};
        if (StartTraceW(&handle, name.c_str(), &p) != ERROR_SUCCESS) return false;
        session = handle;
        GUID provider{0x22fb2cd6, 0x0e7b, 0x422b, {0xa0,0xc7,0x2f,0xad,0x1f,0xd0,0xe7,0x16}};
        if (EnableTraceEx2(session, &provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, 0x10,
            0, 0, nullptr) != ERROR_SUCCESS) return false;
        EVENT_TRACE_LOGFILEW log{};
        log.LoggerName = name.data();
        log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Context = this;
        log.EventRecordCallback = [](EVENT_RECORD* event) {
            try { static_cast<State*>(event->UserContext)->Receive(event); }
            catch (...) {}
        };
        trace = OpenTraceW(&log);
        if (trace == INVALID_PROCESSTRACE_HANDLE) return false;
        consumer = std::thread([this] { ProcessTrace(&trace, 1, nullptr, nullptr); });
        return true;
    }

    ~State() {
        if (session) ControlTraceW(session, nullptr, &props.value, EVENT_TRACE_CONTROL_STOP);
        if (trace != INVALID_PROCESSTRACE_HANDLE) CloseTrace(trace);
        if (consumer.joinable()) consumer.join();
    }
};

ProcessHistory::ProcessHistory() : state(std::make_unique<State>()) {}
ProcessHistory::~ProcessHistory() = default;

std::shared_ptr<ProcessHistory> ProcessHistory::Start() {
    std::shared_ptr<ProcessHistory> history(new ProcessHistory);
    return history->state->Open() ? history : nullptr;
}

std::string ProcessHistory::Match(const ProcessIdentity& process, const std::unordered_set<std::string>& rules, bool& pending) {
    pending = false;
    if (!process.created || process.created < state->since) return {};
    std::lock_guard guard(state->mutex);
    auto it = state->records.find(process.pid);
    if (it == state->records.end() || it->second.created != process.created) {
        pending = process.created + 30000000ULL >= FileTimeNow();
        return {};
    }
    for (const auto& name : it->second.ancestors)
        if (rules.contains(*name)) return *name;
    return {};
}

void ProcessHistory::Flush(const ProcessIdentity& process) {
    std::unique_lock guard(state->mutex);
    auto ready = [&] {
        auto it = state->records.find(process.pid);
        return it != state->records.end() && it->second.created == process.created;
    };
    if (ready()) return;
    guard.unlock();
    State::Properties props{};
    props.value.Wnode.BufferSize = sizeof(props);
    props.value.LoggerNameOffset = sizeof(props.value);
    for (int i = 0; i < 2; ++i)
        if (ControlTraceW(state->session, nullptr, &props.value, EVENT_TRACE_CONTROL_FLUSH) != ERROR_SUCCESS) return;
    guard.lock();
    state->changed.wait_for(guard, std::chrono::milliseconds(20), ready);
}
}
