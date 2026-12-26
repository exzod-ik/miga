#include <winsock2.h>
#include "AsyncTunnelSender.h"
#include "TunnelDatagram.h"
#include "TunnelRouteCache.h"
#include <iostream>
#include <thread>
#include <map>
#include <stdexcept>

static void Check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
struct Pending {
    const uint8_t* data;
    UINT size;
    const WINDIVERT_ADDRESS* address;
    std::vector<uint8_t> expected;
    std::vector<WINDIVERT_ADDRESS> expectedAddresses;
    bool cancelled = false;
};
static std::map<OVERLAPPED*, Pending> pending;
static int mode = 0;
static DWORD completionError = 0;
static const void* lastPayload = nullptr;
extern "C" BOOL WinDivertSendEx(HANDLE, const VOID* data, UINT size, UINT* sent, UINT64,
    const WINDIVERT_ADDRESS* address, UINT addressSize, LPOVERLAPPED operation) {
    Check(addressSize >= sizeof(WINDIVERT_ADDRESS) && addressSize <= 64 * sizeof(WINDIVERT_ADDRESS), "async address count");
    lastPayload = data;
    if (mode == 1) { *sent = size; return TRUE; }
    if (mode == 2) { SetLastError(ERROR_INVALID_DATA); return FALSE; }
    const auto* bytes = static_cast<const uint8_t*>(data);
    Check(!pending.count(operation), "overlapped reused before completion");
    pending.emplace(operation, Pending{bytes, size, address, {bytes, bytes + size},
        {address, address + addressSize / sizeof(WINDIVERT_ADDRESS)}});
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}
static BOOL WINAPI Result(HANDLE, LPOVERLAPPED operation, LPDWORD sent, BOOL wait) {
    auto it = pending.find(operation);
    Check(it != pending.end(), "known completion");
    if (WaitForSingleObject(operation->hEvent, wait ? INFINITE : 0) != WAIT_OBJECT_0) {
        SetLastError(ERROR_IO_INCOMPLETE); return FALSE;
    }
    Check(std::equal(it->second.expected.begin(), it->second.expected.end(), it->second.data), "buffer alive and unchanged");
    Check(std::memcmp(it->second.address, it->second.expectedAddresses.data(),
        it->second.expectedAddresses.size() * sizeof(WINDIVERT_ADDRESS)) == 0,
        "direction, interface, checksum flags and timestamp alive and unchanged");
    *sent = it->second.size;
    const bool cancelled = it->second.cancelled;
    pending.erase(it);
    if (cancelled || completionError) { SetLastError(cancelled ? ERROR_OPERATION_ABORTED : completionError); return FALSE; }
    return TRUE;
}
static BOOL WINAPI Cancel(HANDLE, LPOVERLAPPED operation) {
    auto& item = pending.at(operation);
    item.cancelled = true;
    SetEvent(operation->hEvent);
    return TRUE;
}
static uint16_t Read16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
static void DatagramTests() {
    TunnelDatagram builder;
    const uint32_t source = htonl(0xc0000201), destination = htonl(0xcb007101);
    for (size_t size : {size_t(1), size_t(29), size_t(1400), size_t(1472), size_t(4000), size_t(65507)}) {
        for (uint32_t mtu : {68u, 576u, 1500u, 65535u}) {
            std::vector<uint8_t> payload(size);
            for (size_t i = 0; i < size; ++i) payload[i] = static_cast<uint8_t>(i);
            std::vector<uint8_t> udp;
            size_t fragmentCount = 0;
            std::vector<uint8_t> expectedWire;
            Check(builder.Build(payload.data(), payload.size(), source, destination, 40000, 54321, 65535, mtu,
                [&](const uint8_t* batch, size_t length, size_t count, bool last) {
                    expectedWire.insert(expectedWire.end(), batch, batch + length);
                    Check(count > 0 && count <= 64, "fragment batch bounded");
                    size_t offset = 0;
                    for (size_t i = 0; i < count; ++i) {
                        Check(offset + 20 <= length, "fragment header bounds");
                        auto* ip = batch + offset;
                        const auto total = Read16(ip + 2);
                        Check(total <= mtu && total >= 20 && offset + total <= length, "fragment lengths");
                        InternetChecksum checksum; checksum.Add(ip, 20);
                        Check(checksum.Value() == 0, "fragment IP checksum");
                        Check(Read16(ip + 4) == 65535, "fragment identification");
                        Check((Read16(ip + 6) & 0x1fff) * 8 == udp.size(), "fragment offset");
                        const bool more = (Read16(ip + 6) & 0x2000) != 0;
                        Check(!more || (total - 20) % 8 == 0, "fragment alignment");
                        udp.insert(udp.end(), ip + 20, ip + total);
                        Check(more == (udp.size() < payload.size() + 8), "last fragment flag");
                        offset += total;
                        ++fragmentCount;
                    }
                    Check(offset == length, "batch trailing bytes");
                    Check(last == (udp.size() == payload.size() + 8), "only the final fragment batch is marked");
                    return true;
                }), "datagram built");
            Check(fragmentCount > 0 && udp.size() == size + 8, "reassembled length");
            Check(Read16(udp.data()) == 40000 && Read16(udp.data() + 2) == 54321, "ports and nonce byte order");
            Check(Read16(udp.data() + 4) == udp.size(), "UDP length");
            Check(std::equal(payload.begin(), payload.end(), udp.begin() + 8), "payload preserved");
            InternetChecksum checksum;
            checksum.Add(&source, 4); checksum.Add(&destination, 4);
            const uint8_t pseudo[] = {0, 17, udp[4], udp[5]};
            checksum.Add(pseudo, 4); checksum.Add(udp.data(), udp.size());
            Check(checksum.Value() == 0, "UDP pseudo-header checksum");
            std::vector<uint8_t> generatedWire;
            uint8_t* filled = nullptr;
            Check(builder.BuildGenerated(payload.size(), [&](uint8_t* output, size_t available) {
                Check(available == payload.size(), "writer capacity");
                filled = output;
                std::copy(payload.begin(), payload.end(), output);
                return payload.size();
            }, source, destination, 40000, 54321, 65535, mtu,
                [&](const uint8_t* batch, size_t length, size_t, bool) {
                    if (payload.size() + 28 <= mtu) Check(filled == batch + 28, "writer uses final datagram memory");
                    generatedWire.insert(generatedWire.end(), batch, batch + length);
                    return true;
                }), "generated datagram built");
            Check(generatedWire == expectedWire, "generated payload wire equivalence");
        }
    }
    uint8_t payload = 1;
    auto reject = [](const uint8_t*, size_t, size_t, bool) -> bool { throw std::runtime_error("invalid datagram submitted"); };
    Check(!builder.Build(&payload, 0, source, destination, 1, 2, 0, 1500, reject), "empty rejected");
    Check(!builder.Build(&payload, 65508, source, destination, 1, 2, 0, 1500, reject), "oversize rejected");
    Check(!builder.Build(nullptr, 1, source, destination, 1, 2, 0, 1500, reject), "null rejected");
    Check(!builder.Build(&payload, 1, source, destination, 1, 2, 0, 67, reject), "invalid MTU rejected");
    Check(!builder.BuildGenerated(1, [](uint8_t*, size_t) { return size_t(0); }, source, destination, 1, 2, 0, 1500, reject), "writer failure rejected");
    Check(!builder.BuildGenerated(1, [](uint8_t*, size_t) { return size_t(2); }, source, destination, 1, 2, 0, 1500, reject), "writer overflow length rejected");
    size_t calls = 0;
    Check(!builder.Build(&payload, 1, source, destination, 1, 2, 0, 1500,
        [&](const uint8_t*, size_t, size_t, bool) { ++calls; return false; }), "send failure propagated");
    Check(calls == 1, "no retry duplicates");
    std::vector<uint8_t> maximum(1472);
    Check(builder.Build(maximum.data(), maximum.size(), source, destination, 1, 2, 0, 1500,
        [](const uint8_t* ip, size_t length, size_t count, bool last) {
            Check(last, "unfragmented datagram marks its only submission as final");
            InternetChecksum checksum;
            checksum.Add(ip, 20);
            return length == 1500 && count == 1 && Read16(ip + 6) == 0x4000 && checksum.Value() == 0;
        }, true), "diagnostic DF packet at MTU");
    Check(!builder.Build(maximum.data(), maximum.size(), source, destination, 1, 2, 0, 1499, reject, true),
        "diagnostic DF drops before fragmentation");
}
static void BatchTests() {
    AsyncTunnelSender sender;
    sender.SetApi({&WinDivertSendEx, &Result, &Cancel});
    Check(sender.Reset(), "batch sender reset");
    const HANDLE handle = reinterpret_cast<HANDLE>(1);
    std::vector<uint8_t> data(100, 42);
    WINDIVERT_ADDRESS address{};
    mode = 0;
    sender.BeginBatch();
    for (int i = 0; i < 65; ++i) {
        address.Timestamp = i;
        address.Outbound = i % 2;
        Check(sender.Send(handle, data.data(), data.size(), &address, 1), "batch accepts packet");
    }
    Check(pending.size() == 1 && pending.begin()->second.size == 6400, "64 packets use one operation");
    Check(pending.begin()->second.expectedAddresses.size() == 64 &&
        pending.begin()->second.expectedAddresses[63].Timestamp == 63, "batch address order retained");
    Check(sender.EndBatch() && pending.size() == 2, "partial batch flushes at boundary");
    Check(sender.EndBatch(), "second end batch is a no-op");
    Check(sender.EndBatch(), "end batch is idempotent");
    Check(pending.size() == 2, "end batch does not resubmit a completed batch");
    data.assign(200000, 17);
    sender.BeginBatch();
    Check(sender.Send(handle, data.data(), data.size(), &address, 1), "large batched packet");
    Check(sender.Send(handle, data.data(), data.size(), &address, 1), "byte boundary flush");
    Check(pending.size() == 3, "byte limit splits batch");
    sender.EndBatch();
    Check(pending.size() == 4, "byte boundary remainder flushed");
    for (auto& item : pending) SetEvent(item.first->hEvent);
    sender.Drain();
    Check(pending.empty(), "batch buffers and address arrays survive completion");
    data.resize(100);
    sender.BeginBatch();
    address.Timestamp = 1;
    Check(sender.Send(handle, data.data(), data.size(), &address, 1), "mixed batch accepts first packet");
    address.Timestamp = 2;
    Check(sender.SendDirect(handle, data.data(), data.size(), address), "direct joins current receive batch");
    Check(pending.empty(), "direct does not split a mixed batch");
    Check(sender.EndBatch() && pending.size() == 1 && pending.begin()->second.expectedAddresses.size() == 2 &&
        pending.begin()->second.expectedAddresses[0].Timestamp == 1 &&
        pending.begin()->second.expectedAddresses[1].Timestamp == 2, "mixed batch preserves order");
    SetEvent(pending.begin()->first->hEvent);
    sender.Drain();
    Check(sender.SendDirect(handle, data.data(), data.size(), address) && pending.size() == 1,
        "direct outside a receive batch submits immediately");
    sender.BeginBatch();
    Check(sender.SendDirect(handle, data.data(), data.size(), address) && sender.EndBatch() && pending.size() == 2,
        "single direct packet submits without waiting for another receive");
    sender.BeginBatch();
    for (int i = 0; i < 64; ++i) {
        address.Timestamp = i;
        address.Outbound = i % 2;
        data[0] = static_cast<uint8_t>(i);
        Check(sender.SendDirect(handle, data.data(), data.size(), address), "direct burst accepted");
    }
    Check(sender.EndBatch() && pending.size() == 3, "64 direct packets use one operation");
    for (const auto& [operation, item] : pending) {
        if (item.expectedAddresses.size() == 64) {
            Check(item.size == 64 * data.size(), "direct burst size");
            for (size_t i = 0; i < 64; ++i)
                Check(item.data[i * data.size()] == i && item.address[i].Timestamp == static_cast<INT64>(i) &&
                    item.address[i].Outbound == i % 2, "direct payload and address order");
        }
        SetEvent(operation->hEvent);
    }
    sender.Drain();
    const auto counters = sender.TakeCounters();
    Check(counters.directSelected == 67 && counters.directSubmitted == 67 && counters.directCompleted == 67 &&
        !counters.failedPackets, "direct counter totals across receive boundaries");
    sender.BeginBatch();
    Check(sender.SendDirect(handle, data.data(), data.size(), address), "direct accepted before stop");
    sender.RequestStop();
    Check(!sender.EndBatch() && pending.empty(), "stop discards unsent batch");
    Check(sender.Reset(), "batch sender restarts");
    sender.BeginBatch();
    sender.Send(handle, data.data(), data.size(), &address, 1);
    sender.EndBatch();
    sender.RequestStop();
    sender.Drain();
    Check(pending.empty(), "stop cancels submitted batch before releasing memory");
}

static void BatchExceptionTests() {
    AsyncTunnelSender sender;
    sender.SetApi({&WinDivertSendEx, &Result, &Cancel});
    sender.SetErrorHandler([](DWORD) { throw std::runtime_error("send failure"); });
    Check(sender.Reset(), "exception sender reset");
    const HANDLE handle = reinterpret_cast<HANDLE>(1);
    const std::vector<uint8_t> data(100, 42);
    WINDIVERT_ADDRESS address{}; address.Outbound = 1;
    sender.BeginBatch();
    Check(sender.Send(handle, data.data(), data.size(), &address, 1), "batched packet accepted before failure");
    mode = 2;
    bool thrown = false;
    try { sender.EndBatch(); } catch (const std::exception&) { thrown = true; }
    Check(thrown, "end batch reports a throwing failure handler");
    Check(!sender.Batching(), "batch flag is cleared before flushing");
    sender.SetErrorHandler({});
    mode = 0;
    Check(sender.EndBatch(), "closed batch is reusable after an exception");
    Check(pending.empty(), "failed flush left no submission");
    sender.RequestStop();
    sender.Drain();
}

static void AsyncTests() {
    AsyncTunnelSender sender;
    sender.SetApi({&WinDivertSendEx, &Result, &Cancel});
    std::vector<DWORD> errors;
    sender.SetErrorHandler([&](DWORD code) { errors.push_back(code); });
    const HANDLE handle = reinterpret_cast<HANDLE>(1);
    std::vector<uint8_t> data(100, 42);
    WINDIVERT_ADDRESS address{}; address.Outbound = 1;
    std::vector<bool> completions;
    auto record = [&](bool success) { completions.push_back(success); };
    mode = 0;
    Check(sender.SendObserved(handle, data.data(), data.size(), &address, 1, record), "observed submission");
    Check(completions.empty() && pending.size() == 1, "queued send is not a completion");
    SetEvent(pending.begin()->first->hEvent);
    sender.Reap();
    Check(completions == std::vector<bool>{true}, "successful completion reported once");
    Check(sender.SendObserved(handle, data.data(), data.size(), &address, 1, record), "observed cancellation submission");
    sender.RequestStop();
    sender.Drain();
    Check(completions == std::vector<bool>({true, false}), "cancelled completion reported once");
    Check(sender.Reset(), "restart after observed cancellation");
    for (int i = 0; i < 32; ++i) {
        address.Outbound = i % 2;
        address.IPv6 = i % 3 == 0;
        address.IPChecksum = i % 2;
        address.TCPChecksum = i % 3 == 0;
        address.UDPChecksum = i % 3 == 1;
        address.Timestamp = 1000 + i;
        address.Network.IfIdx = 10 + i;
        address.Network.SubIfIdx = 20 + i;
        Check(sender.Send(handle, data.data(), data.size(), &address, 1), "pending submission");
    }
    data.assign(200, 99);
    address.Outbound = 0;
    sender.Reap();
    Check(pending.size() == 32, "pending retained");
    for (auto& item : pending) SetEvent(item.first->hEvent);
    sender.Drain();
    Check(pending.empty() && errors.empty(), "completion drains owned buffers");
    address.Outbound = 1;
    mode = 1;
    Check(sender.Send(handle, data.data(), data.size(), &address, 1), "immediate completion");
    mode = 2;
    Check(!sender.Send(handle, data.data(), data.size(), &address, 1), "immediate error");
    Check(errors.back() == ERROR_INVALID_DATA, "immediate error recorded");
    mode = 0;
    for (int i = 0; i < 32; ++i) Check(sender.Send(handle, data.data(), data.size(), &address, 1), "fill pool");
    const auto before = std::chrono::steady_clock::now();
    Check(!sender.Send(handle, data.data(), data.size(), &address, 1), "full pool refuses without waiting");
    Check(std::chrono::steady_clock::now() - before < std::chrono::seconds(1), "bounded submission latency");
    const auto overflow = sender.TakeCounters();
    Check(overflow.overflowSubmissions == 1 && overflow.overflowPackets == 1 &&
        sender.TakeCounters().overflowSubmissions == 0, "overflow aggregated once");
    SetEvent(std::next(pending.begin(), 7)->first->hEvent);
    Check(sender.Send(handle, data.data(), data.size(), &address, 1), "reuse any completed slot");
    Check(pending.size() == 32, "slot reuse remains bounded");
    sender.RequestStop();
    Check(!sender.Send(handle, data.data(), data.size(), &address, 1), "stopped sender refuses new work");
    sender.Drain();
    Check(pending.empty() && errors.size() == 1, "cancel all pending without shutdown errors");
    Check(sender.Reset(), "restart sender");
    Check(sender.Send(handle, data.data(), data.size(), &address, 1), "submit after restart");
    completionError = ERROR_NETWORK_UNREACHABLE;
    for (auto& item : pending) SetEvent(item.first->hEvent);
    sender.Reap();
    Check(errors.back() == completionError && pending.empty(), "asynchronous error recorded");
    completionError = 0;
}
static void BatchCountersAndReuse() {
    AsyncTunnelSender sender;
    sender.SetApi({&WinDivertSendEx, &Result, &Cancel});
    Check(sender.Reset(), "batch counters sender reset");
    const HANDLE handle = reinterpret_cast<HANDLE>(1);
    std::vector<uint8_t> data(100, 42);
    WINDIVERT_ADDRESS address{};
    auto packet = [&](bool direct) { return sender.Send(handle, data.data(), data.size(), &address, 1, nullptr, direct); };
    auto batch = [&] {
        sender.BeginBatch();
        Check(packet(true) && packet(false) && packet(true), "batch enqueues three packets");
        return sender.EndBatch();
    };

    mode = 1;
    std::array<const void*, 33> buffers{};
    for (auto& buffer : buffers) {
        Check(batch(), "warmed batch succeeds");
        Check(std::find(buffers.begin(), buffers.end(), lastPayload) == buffers.end(), "warmed batch uses a distinct reserved buffer");
        buffer = lastPayload;
    }
    for (auto buffer : buffers) {
        Check(batch(), "recycled batch succeeds");
        Check(lastPayload == buffer, "batch reuses its reserved buffer after a full rotation");
    }
    auto counters = sender.TakeCounters();
    Check(counters.directSelected == 132 && counters.directSubmitted == 132 && counters.directCompleted == 132 &&
        counters.failedPackets == 0, "immediate success counts only selected direct packets");

    mode = 0;
    for (int i = 0; i < 32; ++i) Check(batch(), "fill pool with batches");
    counters = sender.TakeCounters();
    Check(counters.directSelected == 64 && counters.directSubmitted == 64 && counters.directCompleted == 0,
        "pending batches do not count as completed");
    Check(!batch(), "full pool rejects a batch");
    counters = sender.TakeCounters();
    Check(counters.directSelected == 2 && counters.directSubmitted == 0 && counters.directCompleted == 0 &&
        counters.failedSubmissions == 1 && counters.failedPackets == 3 &&
        counters.overflowSubmissions == 1 && counters.overflowPackets == 3, "rejected batch counts submissions and packets separately");

    completionError = ERROR_NETWORK_UNREACHABLE;
    SetEvent(pending.begin()->first->hEvent);
    sender.Reap();
    completionError = 0;
    SetEvent(pending.begin()->first->hEvent);
    sender.Reap();
    Check(batch(), "fresh batch uses freed slot after rejection");
    sender.RequestStop();
    sender.Drain();
    counters = sender.TakeCounters();
    Check(counters.directCompleted == 2 && counters.failedSubmissions == 32 && counters.failedPackets == 96,
        "failed or cancelled batches do not count as successful reinjections");
}

int main() {
    try {
        DatagramTests();
        AsyncTests();
        BatchTests();
        BatchExceptionTests();
        BatchCountersAndReuse();
        TunnelRouteCache routes;
        Check(routes.Start() == NO_ERROR, "route notifications subscribe");
        TunnelRouteCache::Route route;
        Check(routes.Resolve(htonl(INADDR_LOOPBACK), route) == ERROR_BAD_NETPATH && !route.path.HasEthernet() && route.path.source == htonl(INADDR_LOOPBACK) &&
            route.path.interfaceLuid != 0, "loopback has a local interface but no Ethernet path");
        NET_LUID loopback{};
        loopback.Value = route.path.interfaceLuid;
        NET_IFINDEX index = 0;
        Check(ConvertInterfaceLuidToIndex(&loopback, &index) == NO_ERROR && index != 0,
            "loopback interface index from Windows");
        const auto tunnelInterface = index == 1 ? 2u : 1u;
        Check(routes.LocalInterface(htonl(INADDR_LOOPBACK), tunnelInterface) == index,
            "the local destination interface takes precedence over the tunnel interface");
        Check(routes.LocalInterface(0, tunnelInterface) == tunnelInterface,
            "an unknown local destination preserves the captured interface");
        routes.Stop();
        Check(routes.Start() == NO_ERROR, "route notification restart");
        std::cout << "Tunnel send tests passed\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
