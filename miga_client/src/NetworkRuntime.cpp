#include "NetworkRuntimeImpl.h"
#include "runtime/ProcessHistory.h"
#include <sodium/randombytes.h>
#include "runtime/SyntheticDnsWire.h"
#include <fstream>
#include <utility>

namespace {
std::string InheritedRule(const Configuration& config, const ProcessOwner& process, bool& pending) {
    if (!config.history || config.fullRoutingServerId || !process || process->pid == 4 ||
        process->pid == GetCurrentProcessId()) return {};
    const auto& name = process->Name();
    if (process->IsInstalledAgent() || config.Process(name)) return {};
    return config.history->Match(*process, config.childProcesses, pending);
}

void TranslateDirect(uint8_t* bytes, const PacketView& view, PacketContext& address,
    uint32_t translatedIp, bool source, bool dirty = false) {
    const auto original = source ? view.tuple.localIp : view.tuple.remoteIp;
    const bool transportValid = view.tuple.protocol == 6 ? address.TCPChecksum : address.UDPChecksum;
    if (!dirty && address.IPChecksum && transportValid &&
        miga::v2::TranslateAddress(bytes, view.length, original, translatedIp, source))
        return;
    Write32(bytes + (source ? 12 : 16), translatedIp);
    UpdateChecksums(bytes, static_cast<UINT>(view.length), address);
}

void RejectSyntheticConnection(const Packet& packet, const PacketOutput& output) {
    const auto& view = packet.view;
    const auto& tuple = view.tuple;
    if (!packet.address.Outbound || tuple.ipv6 || (tuple.protocol != 6 && tuple.protocol != 17)) return;

    std::array<uint8_t, 28 + 60 + 8> reply{};
    auto* data = reply.data();
    const auto* original = packet.bytes->data();
    size_t length;
    if (tuple.protocol == 6) {
        if (!view.syn || (view.tcp.flags & 0x15)) return;
        const auto tcpHeader = size_t(original[view.header + 12] >> 4) * 4;
        const auto payload = static_cast<uint32_t>(view.length - view.header - tcpHeader);
        length = 40;
        data[9] = IPPROTO_TCP;
        Write16(data + 20, tuple.remotePort);
        Write16(data + 22, tuple.localPort);
        Write32(data + 28, view.tcp.sequence + payload + 1);
        data[32] = 0x50;
        data[33] = 0x14;
    } else {
        length = 28 + view.header + 8;
        data[9] = IPPROTO_ICMP;
        data[20] = 3;
        data[21] = 1;
        std::copy_n(original, view.header + 8, data + 28);
    }
    data[0] = 0x45;
    data[8] = 64;
    Write16(data + 2, static_cast<uint16_t>(length));
    Write32(data + 12, tuple.remoteIp);
    Write32(data + 16, tuple.localIp);
    PacketContext address{};
    address.Network = packet.address.Network;
    if (UpdateChecksums(data, static_cast<UINT>(length), address))
        output({data, length, address, true}, {});
}

constexpr uint16_t BootstrapDnsPort = 53;
constexpr uint16_t BootstrapDnsPayload = 1232;
constexpr size_t MaximumHostsBytes = 1024 * 1024;

bool BootstrapAddress(uint32_t address) {
    return UdpDnsCoverage::BootstrapAddress(address);
}

std::vector<uint32_t> BootstrapDnsServers() {
    auto servers = UdpDnsCoverage::System().value_or(std::vector<uint32_t>{});
    if (servers.size() > 3) servers.resize(3);
    return servers;
}

struct BootstrapSocket {
    SOCKET handle = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ~BootstrapSocket() { if (handle != INVALID_SOCKET) closesocket(handle); }
};

struct BootstrapScope {
    std::atomic<uint64_t>& active;
    explicit BootstrapScope(std::atomic<uint64_t>& tuple, uint64_t key) : active(tuple) {
        active.store(key, std::memory_order_release);
    }
    ~BootstrapScope() { active.store(0, std::memory_order_release); }
};
}

NetworkRuntime::NetworkRuntime(ConfigManager* config, Logger* logger) : impl_(std::make_unique<Impl>(config, logger)) {}
bool NetworkRuntime::IsFullRouting() const {
    const auto configuration = impl_->published.load();
    return configuration && configuration->fullRoutingServerId != 0;
}

void NetworkRuntime::RememberNegotiatedProfiles(std::unordered_set<std::string>& remembered) const {
    if (const auto configuration = impl_->published.load())
        for (const auto& server : configuration->servers) {
            const auto& session = server.transport->session;
            const auto& id = server.rules.credentialId;
            if (session && session->HasNegotiatedUpgrade() && !remembered.count(id) && session->RememberUpgrade(id))
                remembered.insert(id);
        }
}

NetworkRuntime::~NetworkRuntime() = default;
bool NetworkRuntime::StartFromConfig() {
    impl_->restartRules.reset();
    return Start();
}
bool NetworkRuntime::Start() {
    try { if (impl_->Start()) return true; } catch (...) { impl_->Error("runtime_start_failed", ERROR_NOT_ENOUGH_MEMORY); }
    impl_->Stop(); return false;
}
void NetworkRuntime::Stop() { impl_->Stop(); }
bool NetworkRuntime::ReloadConfig(const std::string& path, std::string* revision) { return impl_->Reload(path, revision); }
bool NetworkRuntime::IsRunning() const { return impl_->running.load() && WaitForSingleObject(impl_->stop, 0) == WAIT_TIMEOUT; }

CaptureState NetworkRuntime::CheckCapture() {
    if (impl_->startupFailure != CaptureState::Healthy) return impl_->startupFailure;
    std::unique_lock guard(impl_->bindingsMutex);
    if (IsRunning()) {
        const auto status = impl_->filter.Check(GetTickCount64());
#ifndef MIGA_LAB_NO_PASS
        if (status == CaptureState::Healthy) impl_->captureUncertain.store(false);
#endif
        if (status == CaptureState::Lost) {
#ifndef MIGA_LAB_NO_PASS
            impl_->captureUncertain.store(true);
            if (impl_->filter.PassingTcp()) {
                guard.unlock();
                auto result = std::make_shared<std::promise<bool>>();
                auto future = result->get_future();
                if (impl_->networkCommands.TryPush([state = impl_.get(), result] {
                    std::lock_guard lock(state->bindingsMutex);
                    result->set_value(state->SetPassLocked(false));
                }) && future.wait_for(std::chrono::seconds(2)) == std::future_status::ready && future.get())
                    return CaptureState::Healthy;
            }
#endif
            std::vector<WinpkFilter::Binding> devices;
            if (WinpkFilter::Enumerate(devices) == CaptureState::WaitingNetwork)
                return CaptureState::WaitingNetwork;
        }
        return status;
    }
    if (!impl_->running.load()) return CaptureState::SetupFailed;
    return CaptureState::ReaderStopped;
}

bool NetworkRuntime::CanRetryCapture() {
    WinpkFilter probe;
    return probe.Open(true);
}

NetworkRuntime::Impl::Receive::Receive() { operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr); }

NetworkRuntime::Impl::Receive::~Receive() {
    if (pending && handle != INVALID_HANDLE_VALUE && api) {
        api->cancel(handle, &operation); DWORD bytes = 0; api->result(handle, &operation, &bytes, TRUE);
    }
    if (operation.hEvent) CloseHandle(operation.hEvent);
}

NetworkRuntime::Impl::Impl(ConfigManager* source, Logger* output) : initial(source), logger(output), syntheticDns(output) {}

void NetworkRuntime::Impl::PacketDelays::Record(std::span<const AsyncTunnelSender::Timing> packets,
    Clock::time_point submitted) {
    for (const auto& packet : packets) {
        const auto elapsed = submitted - packet.received;
        const auto micros = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());
        if (packet.waitedForRoute) {
            ++waited;
            if (elapsed > std::chrono::milliseconds(100)) ++waitedOver100;
            if (micros > waitedMaxMicros) {
                waitedMaxMicros = micros;
                waitedPeak = packet.stages;
                waitedPeak.Switch(PacketStages::Count, submitted);
            }
        } else {
            ++samples;
            if (elapsed > std::chrono::milliseconds(50)) ++over50;
            if (micros > maxMicros) {
                maxMicros = micros;
                knownPeak = packet.stages;
                knownPeak.Switch(PacketStages::Count, submitted);
            }
        }
    }
}

NetworkRuntime::Impl::~Impl() { Stop(); if (stop) CloseHandle(stop); }

void NetworkRuntime::Impl::Error(const char* event, DWORD code) {
    logger->log(LOGGER_LEVEL_ERROR, std::string(event) + " win32_error=" + std::to_string(code));
}

void NetworkRuntime::Impl::ReceiveError(const char* event) {
    const auto error = GetLastError();
    if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT && (error == ERROR_OPERATION_ABORTED || error == ERROR_NO_DATA)) return;
    Error(event, error);
}

std::string NetworkRuntime::Impl::Ip(uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 255) + "." +
        std::to_string((ip >> 8) & 255) + "." + std::to_string(ip & 255);
}

std::string NetworkRuntime::Impl::Describe(const SocketTuple& tuple) {
    if (tuple.ipv6) {
        char local[INET6_ADDRSTRLEN]{}, remote[INET6_ADDRSTRLEN]{};
        inet_ntop(AF_INET6, tuple.local6.data(), local, sizeof(local));
        inet_ntop(AF_INET6, tuple.remote6.data(), remote, sizeof(remote));
        return " protocol=" + std::to_string(tuple.protocol) + " local=[" + local + "]:" +
            std::to_string(tuple.localPort) + " remote=[" + remote + "]:" + std::to_string(tuple.remotePort);
    }
    return " protocol=" + std::to_string(tuple.protocol) + " local=" + Ip(tuple.localIp) + ":" +
        std::to_string(tuple.localPort) + " remote=" + Ip(tuple.remoteIp) + ":" + std::to_string(tuple.remotePort);
}

std::string NetworkRuntime::Impl::Describe(const PacketView& packet, const PacketContext& address) {
    return Describe(packet.tuple) + " outbound=" + std::to_string(address.Outbound) +
        " packet_timestamp_qpc=" + std::to_string(address.Timestamp) + " tcp_flags=" + std::to_string(packet.tcp.flags) +
        " sequence=" + std::to_string(packet.tcp.sequence) + " ack=" + std::to_string(packet.tcp.acknowledgment);
}

void NetworkRuntime::Impl::Halt() {
    SetEvent(stop);
    networkCommands.Close(); classifierCommands.Close(); windowsCommands.Close(); socketCommands.Close();
}

#ifndef MIGA_LAB_NO_PASS
bool NetworkRuntime::Impl::CaptureFailure() {
    if (!captureLost) {
        captureLost = true;
        Error("winpkfilter_capture_lost", ERROR_INVALID_STATE);
        Halt();
    }
    return false;
}

bool NetworkRuntime::Impl::SetPassLocked(bool enable) {
    if (!captureManaged) return true;
    if (captureLost) return false;
    const bool wasPassing = filter.PassingTcp();
    enable = enable && config->kernelRules;
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    const bool wasPassingUdp = filter.PassingUdp();
#endif
    const auto revision = bindingsRevision.load();
    enable = enable && splitReady && !config->fullRoutingServerId && !diagnostics.enabled.load() &&
        !captureUncertain.load() && revision == windowsRoutes.Revision();
    const auto enablePass = [&] {
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
        if (udpDnsReady) return filter.EnableSplitPass(DnsPorts());
#endif
        return filter.EnableTcpPass();
    };
    if (!(enable ? enablePass() : filter.RestoreCapture())) return CaptureFailure();
    if (enable && (revision != bindingsRevision.load() || revision != windowsRoutes.Revision())) {
        if (!filter.RestoreCapture()) return CaptureFailure();
        enable = false;
    }
    if (captureUncertain.load()) {
        if (filter.Check(GetTickCount64()) != CaptureState::Healthy) return CaptureFailure();
        captureUncertain.store(false);
    }
    if (wasPassing != filter.PassingTcp())
        logger->log(LOGGER_LEVEL_INFO, filter.PassingTcp() ? "kernel_tcp_pass_enabled" : "kernel_tcp_pass_disabled");
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    if (wasPassingUdp != filter.PassingUdp())
        logger->log(LOGGER_LEVEL_INFO, filter.PassingUdp() ? "kernel_udp_pass_enabled" : "kernel_udp_pass_disabled");
    if (enable && !filter.PassingUdp()) logger->log(LOGGER_LEVEL_WARNING, "udp_pass_fallback");
#endif
    if (enable && !filter.PassingTcp()) logger->log(LOGGER_LEVEL_WARNING, "tcp_pass_fallback");
    return true;
}

#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
bool NetworkRuntime::Impl::OpenResolverPort() {
    std::lock_guard lock(bindingsMutex);
    const bool resume = filter.PassingUdp();
    if (captureLost || (resume && !SetPassLocked(false))) return false;
    const bool opened = syntheticDns.Preflight(true).has_value();
    return (!resume || SetPassLocked(true)) && opened;
}

bool NetworkRuntime::Impl::RequireUdp(uint32_t ip) {
    std::lock_guard lock(bindingsMutex);
    if (!ip || captureLost) return false;
    if (captureUncertain.load() || bindingsRevision.load() != windowsRoutes.Revision()) {
        if (filter.PassingTcp()) SetPassLocked(false);
        return false;
    }
    const bool optimized = filter.PassingUdp();
    if (!filter.RequireUdp(ip)) return CaptureFailure();
    if (optimized && !filter.PassingUdp()) logger->log(LOGGER_LEVEL_WARNING, "udp_redirect_add_fallback");
    if (bindingsRevision.load() != windowsRoutes.Revision()) {
        if (!filter.ReleaseUdp(ip)) return CaptureFailure();
        SetPassLocked(false);
        return false;
    }
    return true;
}

void NetworkRuntime::Impl::ReleaseUdp(uint32_t ip) {
    std::lock_guard lock(bindingsMutex);
    if (!filter.ReleaseUdp(ip)) CaptureFailure();
}

bool NetworkRuntime::Impl::OnNetwork(std::function<bool()> work) {
    if (!captureManaged) return work();
    if (!running.load()) return false;
    auto completion = std::make_shared<std::promise<bool>>();
    auto future = completion->get_future();
    if (!networkCommands.TryPush([work = std::move(work), completion] {
        completion->set_value(work());
    })) return false;
    return future.wait_for(std::chrono::seconds(2)) == std::future_status::ready &&
        future.get() && WaitForSingleObject(stop, 0) == WAIT_TIMEOUT;
}
#endif

bool NetworkRuntime::Impl::RequireTcp(uint32_t ip) {
    std::lock_guard lock(bindingsMutex);
    if (captureLost) return false;
    if (captureUncertain.load() || bindingsRevision.load() != windowsRoutes.Revision()) {
        if (filter.PassingTcp()) SetPassLocked(false);
        return false;
    }
    const bool optimized = filter.PassingTcp();
    if (!filter.RequireTcp(ip)) return CaptureFailure();
    if (optimized && !filter.PassingTcp()) logger->log(LOGGER_LEVEL_WARNING, "tcp_redirect_add_fallback");
    return true;
}

void NetworkRuntime::Impl::ReleaseTcp(uint32_t ip) {
    std::lock_guard lock(bindingsMutex);
    if (!filter.ReleaseTcp(ip)) CaptureFailure();
}

void NetworkRuntime::Impl::ProtectWaiting(Waiting& group, const SocketTuple& tuple) {
    if (!captureManaged || group.protectedIp || tuple.ipv6 || tuple.protocol != 6 ||
        SyntheticAddress(tuple.remoteIp) || config->fullRoutingServerId) return;
    if (RequireTcp(tuple.remoteIp)) group.protectedIp = tuple.remoteIp;
}

void NetworkRuntime::Impl::ClearWaitingCoverage() {
    for (auto& [key, group] : waiting)
        if (group.protectedIp) ReleaseTcp(std::exchange(group.protectedIp, 0));
}

void NetworkRuntime::Impl::MaintainCapture() {
    if (!captureManaged || captureLost) return;
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    udpServers.Cleanup(*this);
    udpDns.Cleanup(Clock::now(), *this);
    if (captureLost) return;
#endif
    std::lock_guard lock(bindingsMutex);
    if (resumeAfterDiagnostics && !diagnostics.enabled.load()) {
        resumeAfterDiagnostics = false;
        SetPassLocked(!config->fullRoutingServerId);
    } else if (filter.PassingTcp()) {
        if (!filter.MaintainTcp(Clock::now())) CaptureFailure();
        else if (!filter.PassingTcp()) logger->log(LOGGER_LEVEL_WARNING, "tcp_redirect_cleanup_fallback");
    }
}
#endif

void NetworkRuntime::Impl::SeedSockets() {
    LARGE_INTEGER timestamp{}; QueryPerformanceCounter(&timestamp);
    uint64_t endpoint = 0;
    std::vector<SocketTuple> existingTcp;
    for (bool udp : {false, true}) {
        WindowsSnapshot snapshot;
        const auto error = snapshot.Read(udp);
        if (error != NO_ERROR) {
#ifndef MIGA_LAB_NO_PASS
            splitReady = false;
#endif
            Error("socket_snapshot_failed", error);
        }
        for (const auto& item : snapshot.entries) {
            auto identity = processes.Get(item.pid, LoadWindowsProcessIdentity);
            if (!identity->isAlive()) continue;
            const auto now = Clock::now();
            directory.Observe(item.tuple, std::make_shared<const SocketOwner>(SocketOwner{
                identity, ++endpoint, timestamp.QuadPart, true}), now);
            if (!udp) existingTcp.push_back(item.tuple);
        }
    }
    QueryPerformanceCounter(&timestamp);
    for (const auto& tuple : existingTcp)
        if (!SyntheticAddress(tuple.remoteIp)) flows.Seed(tuple, timestamp.QuadPart, Clock::now());
}

void NetworkRuntime::Impl::ConfigureProbes() {
    directory.SetProbeHandler([this](std::vector<SocketDirectory::Probe> batch) {
        return windowsCommands.TryPush([this, batch = std::move(batch)] {
            WindowsSnapshot snapshot; const auto error = snapshot.Read(false);
            const auto index = snapshot.MakeIndex();
            std::vector<std::optional<bool>> results; results.reserve(batch.size());
            for (const auto& probe : batch)
                results.push_back(snapshot.Contains(index, probe.record->tuple, probe.record->owner->process));
            if (error != NO_ERROR) Error("tcp_snapshot_failed", error);
            socketCommands.Push([this, batch, results] {
                for (size_t i = 0; i < batch.size(); ++i) directory.Probed(batch[i], results[i], Clock::now());
            });
        });
    });
    flows.SetProbeHandler([this](std::vector<FlowTable::Probe> batch) {
        return windowsCommands.TryPush([this, batch = std::move(batch)] {
            WindowsSnapshot snapshot; const auto error = snapshot.Read(false);
            const auto index = snapshot.MakeIndex();
            std::vector<std::optional<bool>> results; results.reserve(batch.size());
            for (const auto& probe : batch) {
                SocketTuple tuple{probe.key.proto, probe.key.srcIp, probe.key.srcPort, probe.key.dstIp, probe.key.dstPort,
                    probe.key.ipv6, probe.key.src6, probe.key.dst6};
                results.push_back(snapshot.Contains(index, tuple, probe.owner->owner->process));
            }
            if (error != NO_ERROR) Error("tcp_snapshot_failed", error);
            networkCommands.Push([this, batch, results] {
                for (size_t i = 0; i < batch.size(); ++i) flows.Probed(batch[i], results[i], Clock::now());
            });
        });
    });
}

void NetworkRuntime::Impl::Drop(const char* reason, const char* detail) {
    if (!logger->isEnabled(LOGGER_LEVEL_WARNING)) return;
    ++dropped;
    auto& sample = dropSamples[detail ? std::string(reason) + " detail=" + detail : std::string(reason)];
    if (!sample.count++) sample.first = std::chrono::system_clock::now();
    logger->recordWarning(NetworkWarning::RoutingDrop);
    logger->logLazy(LOGGER_LEVEL_DEBUG, [&] {return std::string("routing_drop reason=") + reason;});
}

uint64_t NetworkRuntime::Impl::BootstrapDnsKey(const SocketTuple& tuple) {
    return uint64_t(tuple.remoteIp) << 16 | tuple.localPort;
}

std::optional<uint32_t> NetworkRuntime::Impl::BootstrapHosts(std::string_view contents, std::string_view name) {
    if (contents.starts_with("\xef\xbb\xbf"))
        contents.remove_prefix(3);
    while (!contents.empty()) {
        const auto newline = contents.find('\n');
        auto line = contents.substr(0, newline);
        contents.remove_prefix(newline == std::string_view::npos ? contents.size() : newline + 1);
        line = line.substr(0, line.find('#'));
        const auto token = [&] {
            const auto first = line.find_first_not_of(" \t\r");
            if (first == std::string_view::npos) {
                line = {};
                return std::string_view{};
            }
            line.remove_prefix(first);
            const auto end = line.find_first_of(" \t\r");
            const auto value = line.substr(0, end);
            line.remove_prefix(value.size());
            return value;
        };
        const auto ip = token();
        if (ip.empty() || ip.size() >= INET_ADDRSTRLEN)
            continue;
        in_addr address{};
        if (inet_pton(AF_INET, std::string(ip).c_str(), &address) != 1 || !BootstrapAddress(ntohl(address.s_addr)))
            continue;
        for (auto alias = token(); !alias.empty(); alias = token()) {
            if (NormalizeSyntheticDnsName(alias) == name)
                return ntohl(address.s_addr);
        }
    }
    return std::nullopt;
}

std::vector<uint32_t> NetworkRuntime::Impl::ResolveBootstrapIpv4(std::string_view host) {
    const auto name = NormalizeSyntheticDnsName(host);
    if (!name)
        return {};
    wchar_t systemDirectory[MAX_PATH]{};
    const auto size = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (size && size < MAX_PATH) {
        const auto hostsPath = std::filesystem::path(systemDirectory) / L"drivers" / L"etc" / L"hosts";
        std::ifstream hosts(hostsPath, std::ios::binary | std::ios::ate);
        const auto length = hosts.tellg();
        if (length >= 0 && length <= static_cast<std::streamoff>(MaximumHostsBytes)) {
            std::string contents(static_cast<size_t>(length), '\0');
            hosts.seekg(0);
            if (hosts.read(contents.data(), static_cast<std::streamsize>(contents.size()))) {
                if (const auto address = BootstrapHosts(contents, *name))
                    return {*address};
            }
        }
    }

    std::lock_guard lock(bootstrapDnsMutex);
    for (const auto server : BootstrapDnsServers()) {
        if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT)
            break;
        BootstrapSocket channel;
        if (channel.handle == INVALID_SOCKET)
            continue;
        const BOOL exclusive = TRUE;
        const DWORD timeout = 1250;
        sockaddr_in local{}; local.sin_family = AF_INET;
        sockaddr_in destination{}; destination.sin_family = AF_INET;
        destination.sin_port = htons(BootstrapDnsPort);
        destination.sin_addr.s_addr = htonl(server);
        if (setsockopt(channel.handle, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive),
                sizeof(exclusive)) != 0 ||
            setsockopt(channel.handle, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
                sizeof(timeout)) != 0 ||
            bind(channel.handle, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0 ||
            connect(channel.handle, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination)) != 0)
            continue;
        int localSize = sizeof(local);
        if (getsockname(channel.handle, reinterpret_cast<sockaddr*>(&local), &localSize) != 0 || !local.sin_port)
            continue;
        const BootstrapScope direct(bootstrapDnsTuple, BootstrapDnsKey({17, ntohl(local.sin_addr.s_addr),
            ntohs(local.sin_port), server, BootstrapDnsPort}));
        uint16_t id = 0;
        randombytes_buf(&id, sizeof(id));
        const auto query = BuildSyntheticDnsQuery(*name, 1, id, BootstrapDnsPayload);
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        lab253::Event("bootstrap-request", server, id);
#endif
        if (query.empty()) continue;
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
        if (!OnNetwork([this, server] { return udpDns.Require(server, Clock::now(), *this); })) continue;
#endif
        if (send(channel.handle, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()), 0)
            != static_cast<int>(query.size()))
            continue;
        std::array<uint8_t, BootstrapDnsPayload> response{};
        const auto received = recv(channel.handle, reinterpret_cast<char*>(response.data()), static_cast<int>(response.size()), 0);
        if (received < 12 || Read16(response.data()) != id)
            continue;
        const auto parsed = ReadSyntheticDnsResponse(std::span(response).first(static_cast<size_t>(received)));
        if (!parsed || parsed->name != *name)
            continue;
        std::vector<uint32_t> addresses;
        for (const auto& [address, ttl] : parsed->addresses)
            if (BootstrapAddress(address) && std::find(addresses.begin(), addresses.end(), address) == addresses.end()) {
                addresses.push_back(address);
                if (addresses.size() == 4) break;
            }
        if (!addresses.empty())
            return addresses;
    }
    return {};
}

std::vector<uint32_t> NetworkRuntime::Impl::ControlEntryAddresses(std::string_view host, const std::string& profile) {
    if (!running.load() || host.empty())
        return {};
    if (host.back() == '.') host.remove_suffix(1);
    const auto name = NormalizeSyntheticDnsName(host);
    if (!name)
        return {};
    in_addr ipv4{};
    const auto numeric = inet_pton(AF_INET, name->c_str(), &ipv4) == 1;
    if (profile.empty()) {
        if (numeric) {
            const auto address = ntohl(ipv4.s_addr);
            return BootstrapAddress(address) ? std::vector<uint32_t>{address} : std::vector<uint32_t>{};
        }
        return ResolveBootstrapIpv4(*name);
    }
    const auto active = published.load();
    std::optional<uint32_t> address;
    if (active) for (const auto& server : active->servers) {
        if (server.rules.profileId != profile)
            continue;
        auto configuredHost = std::string_view(server.rules.serverIP);
        if (!configuredHost.empty() && configuredHost.back() == '.') configuredHost.remove_suffix(1);
        if (address || NormalizeSyntheticDnsName(configuredHost) != name ||
            !server.transport->session || server.transport->session->Status() != "ready")
            return {};
        const auto peer = ntohl(server.transport->destination);
        if (!BootstrapAddress(peer) || (numeric && peer != ntohl(ipv4.s_addr)))
            return {};
        address = peer;
    }
    return address && running.load() && published.load() == active ?
        std::vector<uint32_t>{*address} : std::vector<uint32_t>{};
}

std::shared_ptr<Configuration> NetworkRuntime::Impl::Prepare(const std::vector<ServerConfig>& servers, uint16_t mss, int level,
    const std::string& fullRoutingProfileId, bool dnsResolverEnabled, uint32_t dnsResolverReservedThrough, const std::shared_ptr<const Configuration>& previous, std::unordered_map<size_t, TunnelRouteCache::Route>& ready) {
    auto result = std::make_shared<Configuration>();
    result->version = ++nextConfiguration; result->mss = mss; result->logLevel = level;
    result->dnsResolverEnabled = dnsResolverEnabled && fullRoutingProfileId.empty();
    result->dnsResolverReserveRange = dnsResolverReservedThrough != 0;
    result->dnsResolverReservedThrough = dnsResolverReservedThrough;
    std::unordered_set<size_t> reused;
    std::vector<std::shared_ptr<Transport>> newTransports;
    auto newSessions = std::make_shared<PreparingSessions>();
    for (const auto& rules : servers) {
        std::shared_ptr<Transport> transport;
        if (previous) for (const auto& old : previous->servers) {
            if (reused.count(old.transport->id)) continue;
            const bool negotiatedVersionMatches = old.transport->session && old.transport->session->MatchesUpgrade(rules);
            if (old.rules.SameTransport(rules, negotiatedVersionMatches)) { transport = old.transport; break; }
        }
        if (!transport) {
            transport = std::make_shared<Transport>();
            transport->id = ++nextServer;
            in_addr address{};
            if (inet_pton(AF_INET, rules.serverIP.c_str(), &address) != 1) {
                if (dnsResolverReservedThrough || (previous && previous->dnsResolverReserveRange)) {
                    const auto resolved = ResolveBootstrapIpv4(rules.serverIP);
                    if (resolved.empty()) { Error("tunnel_endpoint_dns_failed", WSAHOST_NOT_FOUND); return {}; }
                    address.s_addr = htonl(resolved.front());
                } else {
                    addrinfo hint{}; hint.ai_family = AF_INET; hint.ai_socktype = SOCK_DGRAM;
                    addrinfo* resolved = nullptr;
                    if (getaddrinfo(rules.serverIP.c_str(), nullptr, &hint, &resolved) != 0) return {};
                    address = reinterpret_cast<sockaddr_in*>(resolved->ai_addr)->sin_addr;
                    freeaddrinfo(resolved);
                }
            }
            transport->destination = address.s_addr;
            transport->reservation = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (transport->reservation == INVALID_SOCKET) return {};
            BOOL exclusive = TRUE;
            if (setsockopt(transport->reservation, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0) return {};
            sockaddr_in local{}; local.sin_family = AF_INET;
            if (bind(transport->reservation, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) return {};
            int length = sizeof(local);
            if (getsockname(transport->reservation, reinterpret_cast<sockaddr*>(&local), &length) != 0) return {};
            transport->localPort = ntohs(local.sin_port);
        }
        TunnelRouteCache::Route route;
        const auto error = windowsRoutes.Resolve(transport->destination, route);
        if (error != NO_ERROR) Error("tunnel_route_failed", error);
        if (!transport->session) {
            if (!rules.provider) return {};
            transport->session = rules.provider->create(rules, transport->destination, transport->reservation);
            if (!transport->session) return {};
            transport->session->SetMaximumPayload(route.mtu > 28 ? route.mtu - 28 : 0);
            newTransports.push_back(transport);
            newSessions->emplace(ntohl(transport->destination), transport->session);
        }
        ready.emplace(transport->id, route);
        reused.insert(transport->id);
        if (!fullRoutingProfileId.empty() && rules.profileId == fullRoutingProfileId)
            result->fullRoutingServerId = transport->id;
        result->servers.push_back({rules, std::move(transport)});
    }
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    if (!newTransports.empty() && !OnNetwork([this, transports = newTransports] {
        return udpServers.Acquire(transports, *this);
    })) return {};
#endif
    if (previous && !newSessions->empty()) preparingSessions.store(newSessions);
    for (const auto& transport : newTransports)
        if (!transport->session->Start(ntohl(ready.at(transport->id).path.source))) return {};
    result->Index();
    if (!result->fullRoutingServerId && !result->childProcesses.empty()) {
        result->history = previous && previous->history ? previous->history : ProcessHistory::Start();
        if (!result->history) {
            logger->log(LOGGER_LEVEL_ERROR, "process_history_start_failed");
            return {};
        }
    }
    return result;
}

void NetworkRuntime::Impl::RefreshRoutes() {
    auto current = published.load();
    if (!current) {routeRefreshPending.store(false); return;}
    const auto revision = windowsRoutes.Revision();
    if (revision != bindingsRevision.load()) {
        std::vector<WinpkFilter::Binding> devices;
        const auto status = WinpkFilter::Enumerate(devices);
        networkCommands.Push([this, revision, status, devices = std::move(devices)
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
            , addresses = UdpDnsCoverage::System()
#endif
        ] {
            if (revision != windowsRoutes.Revision()) return;
            std::unique_lock guard(bindingsMutex);
            if (status == CaptureState::WaitingNetwork) {
#ifndef MIGA_LAB_NO_PASS
                if (filter.PassingTcp()) SetPassLocked(false);
#endif
                return;
            }
            if (status != CaptureState::Healthy || !filter.Refresh(devices)) {
                if (!filter.Open()) {
                    Error("winpkfilter_refresh_failed", DWORD(filter.Failure()));
                    Halt();
                    return;
                }
                if (revision != windowsRoutes.Revision()) return;
            }
            bindingsRevision.store(revision);
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
            guard.unlock();
            udpDnsReady = addresses && udpDns.Refresh(*addresses, *this);
            guard.lock();
            if (captureLost) return;
#endif
#ifndef MIGA_LAB_NO_PASS
            SetPassLocked(!config->fullRoutingServerId);
#endif
        });
    }
    std::unordered_map<size_t, TunnelRouteCache::Route> updates;
    for (const auto& server : current->servers) {
        auto& route = routeCache[server.transport->id];
        const auto error = windowsRoutes.Resolve(server.transport->destination, route);
        if (error != NO_ERROR) Error("tunnel_route_failed", error);
        updates.emplace(server.transport->id, route);
    }
    routeCache = updates;
    networkCommands.Push([this, revision, version = current->version, updates = std::move(updates)]() mutable {
        if (revision != windowsRoutes.Revision()) return;
        if (config && config->version == version) {
            ApplyRoutes(*config, std::move(updates));
            ResumeRoutes();
        }
    });
    routeRefreshPending.store(false);
    if (revision != windowsRoutes.Revision()) QueueRouteRefresh();
}

void NetworkRuntime::Impl::ApplyRoutes(const Configuration& current, std::unordered_map<size_t, TunnelRouteCache::Route> updates) {
    for (const auto& server : current.servers) {
        const auto next = updates.find(server.transport->id);
        if (next == updates.end() || !server.transport->session) continue;
        auto& route = next->second;
        const auto previous = routes.find(server.transport->id);
        if (previous != routes.end()) {
            const auto& old = previous->second;
            if (route.revision < old.revision || (route.revision == old.revision && route.checked < old.checked))
                route = old;
            if (!route.mtu) route.path.source = old.path.source;
            if (route.Ready(windowsRoutes.Revision(), Clock::now()) && route.RequiresResume(old)) {
                server.transport->session->SetMaximumPayload(route.mtu > 28 ? route.mtu - 28 : 0);
                server.transport->session->ResumeOnNetwork(ntohl(route.path.source), old.path.source != route.path.source);
                continue;
            }
        }
        server.transport->session->SetMaximumPayload(route.mtu > 28 ? route.mtu - 28 : 0);
    }
    routes = std::move(updates);
}

void NetworkRuntime::Impl::QueueRouteRefresh() {
    if (!routeRefreshPending.exchange(true) && !windowsCommands.TryPush([this] {RefreshRoutes();}))
        routeRefreshPending.store(false);
}

void NetworkRuntime::Impl::DnsSendFailed(const SocketTuple& tuple, size_t server, uint16_t id) {
    if (!classifierCommands.TryPush([this, current = config, tuple, server, id] {
        if (published.load() == current) DnsUnavailable(current, server, id, &tuple);
    })) Drop("dns_queue_full");
}

void NetworkRuntime::Impl::DnsUnavailable(const std::shared_ptr<const Configuration>& current, size_t server,
    std::optional<uint16_t> id, const SocketTuple* tuple) {
    SyntheticDnsResolver::Outputs output;
    std::vector<uint32_t> wake;
    const bool synthetic = tuple && !tuple->ipv6 && tuple->localPort == syntheticDns.Port();
    if (current->dnsResolverEnabled && (!tuple || synthetic))
        syntheticDns.Unavailable(*current, server, buffers, output, wake, id, tuple);
    if (!synthetic) dns.Unavailable(server, buffers, output, id, tuple);
    if (output.empty() && wake.empty()) return;
    networkCommands.Push([this, current, output = std::move(output), wake = std::move(wake), server] {
        if (prepared || config != current) return;
        for (const auto& item : output) Send(item.packet, item.route, true);
        for (auto ip : wake) RetrySynthetic(ip, server);
    });
}

DWORD NetworkRuntime::Impl::DnsWait() {
    const auto now = Clock::now();
    const auto idle = (Clock::time_point::max)();
    if (syntheticDns.NextDeadline() == idle && !dns.HasQueries()) return INFINITE;
    if (nextDnsCheck <= now) {
        nextDnsCheck = now + std::chrono::milliseconds(100);
        const auto current = published.load();
        if (current && !current->fullRoutingServerId) {
            dns.Reconfigure(*current);
            for (const auto& server : current->servers)
                if (!server.transport->ReadyForDns()) DnsUnavailable(current, server.transport->id);
        }
    }
    auto deadline = syntheticDns.NextDeadline();
    if (deadline <= now) {
        const auto current = published.load();
        if (!current) return INFINITE;
        SyntheticDnsResolver::Outputs output;
        syntheticDns.Cleanup(Clock::now(), *current, buffers, output);
        if (!output.empty()) networkCommands.Push([this, current, output = std::move(output)] {
            if (prepared || config != current) return;
            for (const auto& item : output) Send(item.packet, item.route, true);
        });
        deadline = syntheticDns.NextDeadline();
    }
    if (deadline == idle && !dns.HasQueries()) return INFINITE;
    deadline = (std::min)(deadline, nextDnsCheck);
    const auto delay = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return delay > 0 ? static_cast<DWORD>(delay) : 0;
}

void NetworkRuntime::Impl::Maintenance() {
    size_t ticks = 0;
    HANDLE events[]{stop, windowsRoutes.Changed()};
    auto deadline = Clock::now() + std::chrono::seconds(1);
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
        const auto event = WaitForMultipleObjects(2, events, FALSE, DWORD((std::max)(int64_t(0), remaining)));
        if (event == WAIT_OBJECT_0 || event == WAIT_FAILED) return;
        if (event == WAIT_OBJECT_0 + 1 && Clock::now() < deadline) {
            QueueRouteRefresh();
            continue;
        }
        deadline = Clock::now() + std::chrono::seconds(1);
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        if (DeleteFileW(LR"(C:\Program Files\MIGA-253\bootstrap.once)")) {
            const auto result = ResolveBootstrapIpv4("tag.dns-bootstrap.issue18.test");
            lab253::Event("bootstrap-result", result.empty() ? 0 : result.front(), unsigned(result.size()));
        }
#endif
        socketCommands.TryPush([this] {directory.Cleanup(Clock::now());});
        classifierCommands.TryPush([this] {
            dns.Cleanup(Clock::now());
            const auto overflow = dns.TakeOverflows();
            if (overflow) logger->log(LOGGER_LEVEL_WARNING, "dns_capacity_exceeded count=" + std::to_string(overflow));
        });
        QueueRouteRefresh();
        if (++ticks % 30 == 0) windowsCommands.TryPush([this] {processes.Cleanup();});
        networkCommands.TryPush([this] {
            flows.Cleanup(Clock::now());
#ifndef MIGA_LAB_NO_PASS
            MaintainCapture();
#endif
            Summary();
        });
    }
}

void NetworkRuntime::Impl::Summary() {
    const auto now = Clock::now();
    if (now - lastSummary < std::chrono::seconds(5)) return;
    lastSummary = now;
    const auto reads = filter.TakeReadStats();
    if (reads.empty || reads.retries || reads.failed || reads.recovered)
        logger->log(LOGGER_LEVEL_INFO, "winpkfilter_reads empty=" + std::to_string(reads.empty) +
            " retries=" + std::to_string(reads.retries) + " recovered=" + std::to_string(reads.recovered) +
            " failed=" + std::to_string(reads.failed) + " queued_after_miss_max=" + std::to_string(reads.peak) +
            " last_read_error=" + std::to_string(reads.lastError));
    if (const auto count = filter.TakeUnconfirmed())
        logger->log(LOGGER_LEVEL_WARNING, "winpkfilter_send_unconfirmed frames=" + std::to_string(count));
    const auto ownerFailures = directory.TakeCapacityFailures();
#ifndef MIGA_LAB_NO_PASS
    if (ownerFailures && captureManaged) {
        std::lock_guard lock(bindingsMutex);
        splitReady = false;
        SetPassLocked(false);
    }
#endif
    if (ownerFailures) logger->log(LOGGER_LEVEL_WARNING, "socket_owner_capacity count=" + std::to_string(ownerFailures));
    for (const auto& entry : dropSamples)
        logger->log(LOGGER_LEVEL_WARNING, "runtime_drop reason=" + std::string(entry.first) +
            " count=" + std::to_string(entry.second.count), entry.second.first);
    dropSamples.clear();
    if (dnsObservationsLost) {
        logger->log(LOGGER_LEVEL_WARNING, "dns_observation_rejected count=" + std::to_string(dnsObservationsLost));
        dnsObservationsLost = 0;
    }
    const auto queueDelay = [&](auto& queue, const char* name) {
        const auto delay = queue.TakeDelay();
        if (delay.count) logger->log(LOGGER_LEVEL_WARNING, std::string("runtime_queue_delay queue=") + name +
            " count=" + std::to_string(delay.count) + " max_wait_ms=" + std::to_string(delay.maxMs) +
            " max_queue_depth_at_pop=" + std::to_string(delay.maxDepth));
    };
    queueDelay(networkCommands, "NETWORK_COMMAND"); queueDelay(classifierCommands, "CLASSIFIER");
    queueDelay(windowsCommands, "WINDOWS"); queueDelay(socketCommands, "SOCKET_COMMAND");
    const auto logDelay = [&](const char* direction, PacketDelays& counters) {
        if (!counters.samples && !counters.waited) return;
        logger->logLazy(counters.over50 || counters.waitedOver100 ? LOGGER_LEVEL_WARNING : LOGGER_LEVEL_INFO, [&] {
            const auto breakdown = [](const char* prefix, const PacketStages& peak, uint64_t total) {
                std::string result;
                if (!total) return result;
                static constexpr const char* names[] = {"flow_queue", "owner_wait", "classifier_queue",
                    "classification", "dns_wait", "interface_route_wait", "session_wait", "send_wait"};
                static_assert(std::size(names) == PacketStages::Count);
                for (size_t i = 0; i < peak.us.size(); ++i) {
                    if (!peak.us[i]) continue;
                    result += std::string(" ") + prefix + names[i] + "_us=" + std::to_string(peak.us[i]);
                    total -= (std::min)(total, uint64_t(peak.us[i]));
                }
                return result + " " + prefix + "other_us=" + std::to_string(total);
            };
            return std::string("tunnel_packet_delay direction=") + direction +
                " submitted=" + std::to_string(counters.samples) +
                " max_us=" + std::to_string(counters.maxMicros) +
                " over_50ms=" + std::to_string(counters.over50) +
                " waited_for_classification=" + std::to_string(counters.waited) +
                " waited_max_us=" + std::to_string(counters.waitedMaxMicros) +
                " waited_over_100ms=" + std::to_string(counters.waitedOver100) +
                breakdown("peak_", counters.knownPeak, counters.maxMicros) +
                breakdown("waited_peak_", counters.waitedPeak, counters.waitedMaxMicros);
        });
        counters = {};
    };
    logDelay("outbound", outboundDelay);
    logDelay("inbound", inboundDelay);
    logger->logLazy(LOGGER_LEVEL_DEBUG, [&] {
        return "runtime_counters captured=" + std::to_string(captured.exchange(0)) +
            " tunnel=" + std::to_string(sentTunnel.exchange(0)) +
            " deferred=" + std::to_string(deferred.exchange(0)) + " dropped=" + std::to_string(dropped.exchange(0));
    });
    logger->flushWarnings();
}

void NetworkRuntime::Impl::SocketLoop() {
    Receive receive;
    receive.api = &socketApi;
    receive.handle = socket;
    if (!receive.operation.hEvent) {Halt(); return;}
    bool active = false;
    HANDLE events[]{stop, receive.operation.hEvent, socketCommands.Event()};
    while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        std::function<void()> command;
        for (size_t i = 0; i < 32 && socketCommands.Pop(command); ++i) {command(); command = {};}
        if (!active) {
            ResetEvent(receive.operation.hEvent);
            receive.addressLength = static_cast<UINT>(sizeof(receive.addresses));
            if (socketApi.receive(socket, nullptr, 0, nullptr, 0, receive.addresses.data(),
                &receive.addressLength, &receive.operation)) receive.ready = true;
            else if (GetLastError() == ERROR_IO_PENDING) active = receive.pending = true;
            else {ReceiveError("socket_receive_failed"); break;}
        }
        if (active && WaitForSingleObject(receive.operation.hEvent, 0) == WAIT_OBJECT_0) {
            DWORD bytes = 0;
            if (!socketApi.result(socket, &receive.operation, &bytes, FALSE)) {ReceiveError("socket_receive_failed"); break;}
            active = receive.pending = false; receive.ready = true;
        }
        if (receive.ready) {
            receive.ready = false;
            if (!receive.addressLength || receive.addressLength > sizeof(receive.addresses) ||
                receive.addressLength % sizeof(WINDIVERT_ADDRESS)) {Error("socket_batch_invalid", ERROR_INVALID_DATA); break;}
            std::vector<uint32_t> changed;
            for (size_t i = 0; i < receive.addressLength / sizeof(WINDIVERT_ADDRESS); ++i) {
                const auto& address = receive.addresses[i];
                if (address.Socket.Protocol != 6 && address.Socket.Protocol != 17) continue;
                SocketTuple tuple{address.Socket.Protocol, address.Socket.LocalAddr[0], address.Socket.LocalPort,
                    address.Socket.RemoteAddr[0], address.Socket.RemotePort};
                if (address.IPv6) {
                    tuple.ipv6 = true;
                    tuple.localIp = tuple.remoteIp = 0;
                    for (size_t word = 0; word < 4; ++word) {
                        Write32(tuple.local6.data() + 4 * word, address.Socket.LocalAddr[3 - word]);
                        Write32(tuple.remote6.data() + 4 * word, address.Socket.RemoteAddr[3 - word]);
                    }
                }
                const auto pid = address.Socket.ProcessId;
                const bool observesOwner = address.Event == WINDIVERT_EVENT_SOCKET_BIND ||
                    address.Event == WINDIVERT_EVENT_SOCKET_CONNECT || address.Event == WINDIVERT_EVENT_SOCKET_ACCEPT;
                auto identity = observesOwner ? processes.Get(pid, LoadWindowsProcessIdentity) : ProcessOwner{};
                logger->logLazy(LOGGER_LEVEL_DEBUG, [&] {
                    auto process = identity;
                    if (!process) {
                        const auto owner = directory.Find(tuple, address.Timestamp, false, Clock::now());
                        if (owner && owner->owner->endpointId == address.Socket.EndpointId && owner->owner->process->pid == pid)
                            process = owner->owner->process;
                    }
                    return "socket_event type=" + std::to_string(address.Event) + Describe(tuple) +
                        " pid=" + std::to_string(pid) + " process=" + LogValue(process ? process->Name() : "unknown") +
                        " endpoint_id=" + std::to_string(address.Socket.EndpointId) +
                        " parent_endpoint_id=" + std::to_string(address.Socket.ParentEndpointId) +
                        " event_timestamp_qpc=" + std::to_string(address.Timestamp);
                });
                if (address.Event == WINDIVERT_EVENT_SOCKET_CLOSE)
                    directory.Close(tuple, address.Socket.EndpointId, pid, address.Timestamp, Clock::now());
                else if (observesOwner) {
                    directory.Observe(tuple, std::make_shared<const SocketOwner>(SocketOwner{
                        std::move(identity), address.Socket.EndpointId, address.Timestamp, false,
                        address.Event == WINDIVERT_EVENT_SOCKET_BIND ? SocketOrigin::Bind :
                        address.Event == WINDIVERT_EVENT_SOCKET_CONNECT ? SocketOrigin::Connect : SocketOrigin::Other,
                        address.Socket.ParentEndpointId}), Clock::now());
                } else continue;
                changed.push_back(PortKey(tuple));
            }
            std::sort(changed.begin(), changed.end()); changed.erase(std::unique(changed.begin(), changed.end()), changed.end());
            networkCommands.Push([this, changed = std::move(changed)] {for (auto port : changed) RetryPort(port);});
            continue;
        }
        WaitForMultipleObjects(3, events, FALSE, INFINITE);
    }
    Halt();
}

void NetworkRuntime::Impl::RetryPort(uint32_t port) {
    const auto range = waitingPorts.equal_range(port);
    for (auto it = range.first; it != range.second; ++it) Request(it->second);
}

void NetworkRuntime::Impl::Request(const FlowKey& key, size_t failedServer) {
    auto found = waiting.find(key);
    if (prepared || found == waiting.end() || found->second.outstanding || found->second.retryQueued || found->second.packets.empty()) return;
    auto& group = found->second;
#ifndef MIGA_LAB_NO_PASS
    if (group.readyQueued && flows.PinnedDirectTcp(key, group.readyGeneration)) return;
#endif
    auto& head = group.packets.front();
    group.candidate = 0;
    if (key.proto == 6 && !head.view.syn && group.synCount &&
        flows.LookupQueued(head, Clock::now()).action == FlowTable::Action::Wait) {
        for (size_t i = 1; i < group.packets.size(); ++i) {
            const auto& next = group.packets[i];
            if (next.address.Timestamp < group.packets[i - 1].address.Timestamp) break;
            if (next.view.syn && next.address.Timestamp == group.packets[i - 1].address.Timestamp) break;
            if (next.view.syn) {group.candidate = i; break;}
        }
    }
    auto& candidate = group.packets[group.candidate];
#ifndef MIGA_LAB_NO_PASS
    flows.RememberConflict(candidate, Clock::now());
#endif
    if (logger->isEnabled(LOGGER_LEVEL_WARNING))
        candidate.stages.Switch(PacketStages::ClassifierQueue, Clock::now());
    const auto packet = candidate;
    auto current = config;
    const auto request = ++nextRequest;
    if (!classifierCommands.TryPush([this, packet, current, request, key, failedServer, checked = group.historyChecked] {
        auto active = published.load();
        if (!active || active->version != current->version) {
            networkCommands.Push([this, key, request, version = current->version] {
                RouteDecision stale; stale.request = request; stale.configVersion = version; Classified(key, stale, false, {}, {});
            });
            return;
        }
        const auto now = Clock::now();
        const bool synthetic = SyntheticDnsResolver::Contains(*current, packet.view.tuple.remoteIp);
        const bool directOnly = DirectIp::Other(packet.view.tuple.protocol);
        auto owner = directOnly ? OwnerRecord{} : directory.Find(packet.view.tuple, packet.address.Timestamp, packet.view.syn, now);
        RouteDecision decision;
        decision.request = request; decision.configVersion = current->version;
        decision.owner = owner;
        bool pending = false;
        const auto inherited = owner ? InheritedRule(*current, owner->owner->process, pending) : std::string{};
        if (pending && !checked && windowsCommands.TryPush([this, current, key, request, failedServer, process = owner->owner->process] {
            current->history->Flush(*process);
            networkCommands.Push([this, key, request, failedServer] {
                auto it = waiting.find(key);
                if (it == waiting.end() || it->second.request != request) return;
                it->second.outstanding = false;
                it->second.historyChecked = true;
                Request(key, failedServer);
            });
        })) return;
        std::vector<DnsClassifier::Output> dnsOutput;
        std::string processName;
        bool dnsQuery = false;
        if (directOnly) {
            decision.ownerIndependent = true;
            syntheticDns.Route(packet, *current, {}, buffers, now, decision, dnsOutput, size_t{0});
        } else if (synthetic) {
            if (owner) {
                const auto& process = owner->owner->process;
                processName = process->Name();
                std::optional<size_t> serverOverride;
                FlowRoute forcedRoute;
                if (process->pid == 4 || process->pid == ownPid || process->IsInstalledAgent())
                    serverOverride = 0;
                else if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.Route(process, forcedRoute, packet.view.tuple))
                    serverOverride = forcedRoute.serverId;
                syntheticDns.Route(packet, *current, inherited.empty() ? processName : inherited, buffers, now, decision, dnsOutput, serverOverride, failedServer);
                if (decision.route.translatedIp && serverOverride) {
                    decision.route.diagnostic = *serverOverride != 0;
                    decision.reason = *serverOverride ? "diagnostic_override" : "synthetic_direct_bypass";
                }
            } else {
                decision.route = {FlowRoute::Kind::Unavailable};
                decision.reason = "synthetic_owner_unavailable";
            }
        } else if (owner) {
            const auto pid = owner->owner->process->pid;
            if (pid != 4 && pid != ownPid) {
                processName = owner->owner->process->Name();
                const bool bypass = owner->owner->process->IsInstalledAgent();
                const bool forced = !bypass && !Local(packet.view.tuple.remoteIp) &&
                    diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.Route(owner->owner->process, decision.route, packet.view.tuple);
                if (forced) decision.reason = "diagnostic_override";
                if (bypass) decision.reason = "agent_control";
                dnsQuery = !bypass && !forced && packet.view.tuple.protocol == 17 && packet.view.tuple.remotePort == 53;
                const auto& rule = inherited.empty() ? processName : inherited;
                if (dnsQuery) dnsOutput = dns.Query(packet, *current, rule, buffers, now);
                else if (!bypass && !forced && !(packet.view.tuple.protocol == 6 && !packet.view.syn)) {
                    if (packet.view.tuple.ipv6) {
                        if (const auto* server = dns.Select6(*current, rule, packet.view.tuple.remote6, now, &decision.reason))
                            decision.route = {FlowRoute::Kind::Tunnel, server->transport->id};
                    } else if (const auto* server = dns.Select(*current, rule, packet.view.tuple.remoteIp, now, &decision.reason))
                        decision.route = {FlowRoute::Kind::Tunnel, server->transport->id,
                            dns.Translate(packet.view.tuple.remoteIp, server->transport->id, now)};
                }
            }
        }
        if (!owner && packet.view.tuple.ipv6 && current->processes.empty()) {
            decision.ownerIndependent = true;
            if (const auto* server = dns.Select6(*current, {}, packet.view.tuple.remote6, now, &decision.reason))
                decision.route = {FlowRoute::Kind::Tunnel, server->transport->id};
        }
        if (processName.empty() && owner && logger->isEnabled(LOGGER_LEVEL_DEBUG))
            processName = owner->owner->process->Name();
        networkCommands.Push([this, key, decision, dnsQuery, dnsOutput = std::move(dnsOutput),
            processName = std::move(processName), now,
            finished = logger->isEnabled(LOGGER_LEVEL_WARNING) ? Clock::now() : Clock::time_point{}]() mutable {
            Classified(key, decision, dnsQuery, std::move(dnsOutput), processName, now, finished);
        });
    })) {group.retryQueued = true; classificationRetries.push_back(key); return;}
    group.outstanding = true; group.request = request;
}

void NetworkRuntime::Impl::RemoveWaiting(const FlowKey& key) {
#ifndef MIGA_LAB_NO_PASS
    if (auto it = waiting.find(key); it != waiting.end() && it->second.protectedIp)
        ReleaseTcp(it->second.protectedIp);
#endif
    waiting.erase(key); waitingDeadlines.Erase(key);
    const auto port = (uint32_t(key.proto == 17) << 16) | key.srcPort;
    const auto range = waitingPorts.equal_range(port);
    for (auto it = range.first; it != range.second;) {
        if (it->second == key) it = waitingPorts.erase(it); else ++it;
    }
}

Packet NetworkRuntime::Impl::Take(Waiting& group) {
    Packet packet = std::move(group.packets.front()); group.packets.pop_front();
    if (packet.view.syn) --group.synCount;
    --pendingPackets; pendingBytes -= packet.bytes->size(); return packet;
}

void NetworkRuntime::Impl::Classified(const FlowKey& key, const RouteDecision& decision, bool dnsQuery,
    std::vector<DnsClassifier::Output> output, const std::string& processName,
    Clock::time_point started, Clock::time_point finished) {
    auto found = waiting.find(key);
    if (found == waiting.end() || found->second.request != decision.request) return;
    auto& group = found->second; group.outstanding = false; group.historyChecked = false;
    if (prepared) return;
    if (decision.configVersion != config->version) {Request(key); return;}
    auto& first = group.packets[group.candidate];
#ifndef MIGA_LAB_NO_PASS
    flows.RememberConflict(first, Clock::now());
#endif
    first.failure = nullptr;
    const bool measure = logger->isEnabled(LOGGER_LEVEL_WARNING);
    if (measure && finished != Clock::time_point{}) {
        first.stages.Switch(PacketStages::Classification, started);
        first.stages.Switch(PacketStages::ClassifierQueue, finished);
        first.stages.Switch(PacketStages::FlowQueue, Clock::now());
    }
    if (!decision.ownerIndependent) {
        const auto latest = directory.Find(first.view.tuple, first.address.Timestamp, first.view.syn, Clock::now());
        if (!decision.owner || !latest || latest->owner != decision.owner->owner) {
            if (measure) {
                first.failure = latest ? "owner_changed" : "owner_missing";
                first.stages.Switch(PacketStages::Owner, Clock::now());
            }
#ifndef MIGA_LAB_NO_PASS
            ProtectWaiting(group, first.view.tuple);
#endif
            if (latest) Request(key);
            return;
        }
    }
    if (decision.resolutionPending) {
        if (measure) first.stages.Switch(PacketStages::Dns, Clock::now());
        for (auto& item : output) Send(item.packet, item.route, true);
        return;
    }
    if (decision.owner && diagnostics.enabled.load(std::memory_order_relaxed) &&
        (diagnostics.Selected(decision.owner->owner->process) || diagnostics.TracksPort(first.view.tuple)))
        diagnostics.Observe(first.view.tuple, decision.owner->owner->process, decision.route, decision.reason);
    if (SyntheticAddress(first.view.tuple.remoteIp) &&
        decision.route.kind == FlowRoute::Kind::Unavailable) {
        if (decision.rejectConnection) RejectSyntheticConnection(first, packetOutput);
        while (!group.packets.empty()) {Take(group); Drop(decision.reason);}
        RemoveWaiting(key);
        return;
    }
    if (DirectIp::Other(key.proto)) {
        while (!group.packets.empty()) {
            auto packet = Take(group);
            if (decision.route.kind != FlowRoute::Kind::Direct || !decision.route.translatedIp ||
                !directIp.Translate(packet, decision.route.translatedIp, Clock::now())) {
                Drop("synthetic_direct_unavailable");
                continue;
            }
            packetOutput({packet.bytes->data(), packet.view.length, packet.address, true}, {});
        }
        RemoveWaiting(key);
        return;
    }
    if (dnsQuery) {
        decision.owner->activity->Touch(Millis(Clock::now()));
        auto query = Take(group);
        for (auto& item : output) {
            if (measure) {
                item.packet.stages = query.stages;
                item.packet.stages.Switch(PacketStages::Count, Clock::now());
            }
            Send(item.packet, item.route, true);
        }
    } else {
        FlowTable::CommitFailure failure;
        if (!flows.CommitQueued(first, decision, Clock::now(), &failure)) {
            if (failure.action == FlowTable::FailureAction::Drop) {
                while (!group.packets.empty()) {
                    Take(group);
                    Drop(failure.detail);
                }
                RemoveWaiting(key);
                return;
            }
            if (measure) first.failure = failure.detail;
            if (measure) first.stages.Switch(PacketStages::FlowQueue, Clock::now());
            return;
        }
        while (group.candidate) {
            Take(group);
            --group.candidate;
            Drop("older_flow_generation", "superseded_by_syn");
        }
        group.readyGeneration = flows.LookupQueued(first, Clock::now()).generation;
        logger->logLazy(LOGGER_LEVEL_DEBUG, [&] {
            auto description = "route_created" + Describe(first.view, first.address) +
                " generation=" + std::to_string(group.readyGeneration) + " server_id=" + std::to_string(decision.route.serverId);
            if (decision.owner) description += " pid=" + std::to_string(decision.owner->owner->process->pid) +
                " process=" + LogValue(processName.empty() ? "unknown" : processName) +
                " endpoint_id=" + std::to_string(decision.owner->owner->endpointId) +
                " owner_timestamp_qpc=" + std::to_string(decision.owner->owner->timestamp);
            return description;
        });
        ScheduleReady(key, group);
        return;
    }
    if (group.packets.empty()) RemoveWaiting(key);
    else {waitingDeadlines.Set(key, group.packets.front().received + std::chrono::seconds(5)); Request(key);}
}

void NetworkRuntime::Impl::ScheduleReady(const FlowKey& key, Waiting& group) {
    if (!group.readyQueued) {group.readyQueued = true; readyWaiting.push_back(key);}
}

void NetworkRuntime::Impl::DrainReady() {
    size_t budget = 128;
    while (budget && !readyWaiting.empty()) {
        const auto key = readyWaiting.front(); readyWaiting.pop_front();
        auto found = waiting.find(key);
        if (found == waiting.end()) {--budget; continue;}
        auto& group = found->second; group.readyQueued = false;
        while (budget && !group.packets.empty()) {
            --budget;
            auto& packet = group.packets.front();
            auto result = flows.LookupQueued(packet, Clock::now());
            if (result.action != FlowTable::Action::Send) {group.readyGeneration = 0; Request(key); break;}
            auto ready = Take(group);
            if (logger->isEnabled(LOGGER_LEVEL_WARNING)) ready.stages.Switch(PacketStages::Count, Clock::now());
            Send(ready, result.route, false);
        }
        if (group.packets.empty()) RemoveWaiting(key);
        else {
            waitingDeadlines.Set(key, group.packets.front().received + std::chrono::seconds(5));
            if (group.readyGeneration) ScheduleReady(key, group);
        }
    }
}

void NetworkRuntime::Impl::Defer(const uint8_t* bytes, size_t size, const PacketContext& address,
    const PacketView& view, AsyncTunnelSender::Timing timing) {
    if (pendingPackets >= 1024 || size > 4 * 1024 * 1024 - pendingBytes) {Drop("owner_queue_full"); return;}
    const auto key = FlowKey::From(view.tuple);
    auto [position, created] = waiting.try_emplace(key);
    auto& group = position->second;
    group.packets.push_back({buffers.Copy(bytes, size), address, view, Clock::now(), timing.received, timing.waitedForRoute});
#ifndef MIGA_LAB_NO_PASS
    if (!created && key.proto == 17)
        group.packets.back().conflict.udpPolicyPending = group.packets.front().conflict.udpPolicyPending;
    flows.RememberConflict(group.packets.back(), group.packets.back().received);
    if (group.packets.back().conflict.generation) ProtectWaiting(group, view.tuple);
#endif
    if (logger->isEnabled(LOGGER_LEVEL_WARNING))
        group.packets.back().stages.Switch(PacketStages::FlowQueue, group.packets.back().received);
    if (view.syn) ++group.synCount;
    ++pendingPackets; pendingBytes += size; ++deferred;
    if (created) {
        waitingPorts.emplace(PortKey(view.tuple), key);
        waitingDeadlines.Set(key, group.packets.front().received + std::chrono::seconds(5));
    }
    auto& head = group.packets.front();
    if (view.syn && group.synCount == 1 && group.outstanding && !head.view.syn &&
        flows.LookupQueued(head, Clock::now()).action == FlowTable::Action::Wait) {
        group.request = ++nextRequest;
        group.outstanding = false;
    }
    if (group.readyGeneration) ScheduleReady(key, group); else Request(key);
}

void NetworkRuntime::Impl::ExpireWaiting() {
    FlowKey key{};
    const auto now = Clock::now();
    size_t budget = 128;
    size_t packetBudget = 128;
    while (budget-- && packetBudget && waitingDeadlines.PopDue(now, key)) {
        auto found = waiting.find(key);
        if (found == waiting.end()) continue;
        auto& group = found->second;
        while (packetBudget && !group.packets.empty() && now >= group.packets.front().received + std::chrono::seconds(5)) {
            --packetBudget;
            group.request = ++nextRequest; group.outstanding = false;
            auto packet = Take(group);
            if (SyntheticAddress(packet.view.tuple.remoteIp)) {
                Drop("synthetic_resolution_timeout");
                continue;
            }
            if (packet.view.tuple.ipv6 && !config->processes.empty()) {
                Drop("ipv6_owner_unresolved");
                continue;
            }
            auto result = flows.ExpireQueued(packet, now);
            if (!result.owner && diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.TracksPort(packet.view.tuple))
                diagnostics.ObserveUnowned(packet.view.tuple);
            logger->logLazy(LOGGER_LEVEL_DEBUG, [&] {return std::string("pending_timeout reason=") + result.reason + Describe(packet.view, packet.address);});
            if (result.action == FlowTable::Action::Send && !(diagnostics.enabled.load(std::memory_order_relaxed) &&
                diagnostics.TracksPort(packet.view.tuple) && diagnostics.RejectFallback(packet.view.tuple, result.route))) {
                logger->recordWarning(NetworkWarning::PendingPidFallback);
                Send(packet, result.route, false);
            } else if (std::string_view(result.reason) == "tcp_generation_unresolved") {
                Drop(result.reason, packet.failure ? packet.failure : result.detail);
            } else Drop(result.reason);
        }
        if (group.packets.empty()) RemoveWaiting(key);
        else {waitingDeadlines.Set(key, group.packets.front().received + std::chrono::seconds(5)); Request(key);}
    }
}

void NetworkRuntime::Impl::ResumeRoutes() {
    if (prepared) return;
    using Result = RouteQueue::Result;
    const auto now = Clock::now();
    routeWaiting.Drain(now, [&](size_t id) {
        const auto found = routes.find(id);
        if (found != routes.end() && found->second.Ready(windowsRoutes.Revision(), now)) return Result::Ready;
        return config->ById(id) ? Result::Queued : Result::Unavailable;
    }, [&](RouteQueue::Entry& item, Result result) {
        if (result == Result::Ready) {
            if (logger->isEnabled(LOGGER_LEVEL_WARNING)) item.packet.stages.Switch(PacketStages::Count, Clock::now());
            Send(item.packet, item.route, item.dirty, true);
        } else Drop(result == Result::Expired ? "interface_route_timeout" : "interface_route_unavailable");
    });
}

void NetworkRuntime::Impl::Send(const Packet& packet, const FlowRoute& route, bool dirty, bool resumed) {
    if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.TracksPort(packet.view.tuple) &&
        diagnostics.RejectFallback(packet.view.tuple, route)) { Drop("diagnostic_route_unconfirmed"); return; }
    auto* bytes = packet.bytes->data();
    auto address = packet.address;
    if (route.kind == FlowRoute::Kind::Direct) {
        if (route.translatedIp) TranslateDirect(bytes, packet.view, address, route.translatedIp, false, dirty);
        else if (dirty) UpdateChecksums(bytes, static_cast<UINT>(packet.view.length), address);
        AsyncTunnelSender::Timing timing{packet.captured, packet.waitedForRoute, packet.stages};
        const bool measure = packet.fromTunnel && logger->isEnabled(LOGGER_LEVEL_WARNING);
        if (measure) timing.stages.Switch(PacketStages::Sender, Clock::now());
        packetOutput({bytes, packet.view.length, address, true, measure ? &timing : nullptr}, {});
        return;
    }
    const auto* server = config->ById(route.serverId);
    if (route.kind != FlowRoute::Kind::Tunnel || !server) {Drop("route_server_unavailable"); return;}
    auto ready = routes.find(route.serverId);
    if (ready == routes.end() || !ready->second.Ready(windowsRoutes.Revision(), Clock::now()) ||
        (!resumed && routeWaiting.Pending(route.serverId))) {
        if (!config->fullRoutingServerId && packet.view.tuple.protocol == 17 && packet.view.tuple.remotePort == 53 &&
            packet.view.length >= packet.view.header + 20) {
            QueueRouteRefresh();
            DnsSendFailed(packet.view.tuple, route.serverId, Read16(bytes + packet.view.header + 8));
            return;
        }
        const auto result = routeWaiting.Push(packet, route, dirty, Clock::now(), logger->isEnabled(LOGGER_LEVEL_WARNING));
        if (result != RouteQueue::Result::Queued) {
            Drop(result == RouteQueue::Result::Bytes ? "interface_route_queue_bytes" : "interface_route_queue_full");
            return;
        }
        QueueRouteRefresh(); return;
    }
    if (packet.view.length > 65535) {Drop("tunnel_packet_too_large"); return;}
    auto work = packet.bytes.use_count() == 1 ? packet.bytes : buffers.Copy(bytes, packet.view.length);
    Transmit(work->data(), packet.view, address, route, dirty, *server, ready->second,
        {packet.captured, packet.waitedForRoute, packet.stages});
}

void NetworkRuntime::Impl::Transmit(uint8_t* work, const PacketView& view, const PacketContext& address, const FlowRoute& route,
    bool dirty, const Server& server, const TunnelRouteCache::Route& ready, AsyncTunnelSender::Timing timing) {
    const bool secondary = config->fullRoutingServerId && route.serverId != config->fullRoutingServerId;
    if ((route.diagnostic || secondary) && !diagnostics.MatchesForcedFlow(view.tuple, route.serverId)) {
        Drop(secondary ? "full_routing_wrong_server" : "diagnostic_route_expired");
        return;
    }
    if (route.translatedIp) {Write32(work + 16, route.translatedIp); dirty = true;}
    DiagnosticSession::PacketOptions options;
    if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.TracksPort(view.tuple))
        options = diagnostics.Options(view.tuple, server.transport->id, work, view.length);
    if (!options.preserveMss) dirty |= ClampMss(work, view, config->mss);
    const auto& transport = server.transport;
    const auto overheadBytes = transport->session->Overhead();
    if (options.dontFragment) {
        if (view.length + overheadBytes > ready.mtu) {
            diagnostics.RejectBeforeSend(options.session);
            return;
        }
        Write16(work + 6, 0x4000);
        dirty = true;
    }
    if (!options.preserveMss && view.tuple.protocol == 6 && view.syn) {
        const auto overhead = uint32_t(overheadBytes + view.header + size_t(work[view.header + 12] >> 4) * 4);
        if (ready.mtu > overhead) dirty |= ClampMss(work, view, static_cast<uint16_t>((std::min)(uint32_t(config->mss), ready.mtu - overhead)));
    }
    auto prepare = [&] {
        if (options.probe.run) diagnostics.load.Record(miga::diagnostics::LoadCounters::Selected, options.probe);
        WinDivertHelperCalcChecksums(work, static_cast<UINT>(view.length), nullptr, 0);
    };
    PacketContext outer{};
    outer.Outbound = outer.IPChecksum = outer.UDPChecksum = true;
    auto sendBatch = [&](const uint8_t* data, size_t bytes, size_t count, bool last) {
        const auto* sample = last && timing.received != Clock::time_point{} && logger->isEnabled(LOGGER_LEVEL_WARNING)
            ? &timing : nullptr;
        if (sample) timing.stages.Switch(PacketStages::Sender, Clock::now());
        if (options.session) {
            diagnostics.Submitted(options.session);
            return packetOutput({data, bytes, outer, false, sample, count, &ready.path},
                [this, id = options.session, sequence = options.sequence, probe = options.probe](bool success) {
                    diagnostics.Sent(id, success, sequence);
                    if (probe.run) diagnostics.load.Record(miga::diagnostics::LoadCounters::WireSent, probe, success);
                });
        }
        return packetOutput({data, bytes, outer, false, sample, count, &ready.path}, {});
    };
    struct Callbacks {
        decltype(prepare)& before;
        decltype(sendBatch)& send;
    } callbacks{prepare, sendBatch};
    DatagramOutput output{datagram, ready.path.source, transport->destination, transport->localPort, packetId,
        ready.mtu, options.dontFragment, &callbacks,
        [](void* context) { static_cast<Callbacks*>(context)->before(); },
        [](void* context, const uint8_t* data, size_t bytes, size_t count, bool last) {
            return static_cast<Callbacks*>(context)->send(data, bytes, count, last);
        }};
    Buffer icmp;
    bool pending = false;
    const bool splitDns = !config->fullRoutingServerId && view.tuple.protocol == 17 && view.tuple.remotePort == 53 &&
        view.length >= view.header + 20;
    const uint16_t dnsId = splitDns ? Read16(work + view.header + 8) : 0;
    const auto error = transport->session->Send(work, view.length, view.tuple.localIp, output, icmp, pending);
    if (splitDns && (pending || error)) {
        DnsSendFailed(view.tuple, route.serverId, dnsId);
        if (error) Drop(error);
        return;
    }
    if (pending) {
        if (sessionWaiting.size() >= 1024 || view.length > 4 * 1024 * 1024 - sessionWaitingBytes) { Drop("session_queue_full"); return; }
        sessionWaiting.push_back({{buffers.Copy(work, view.length), address, view, Clock::now(),
            timing.received, timing.waitedForRoute}, route, dirty});
        if (logger->isEnabled(LOGGER_LEVEL_WARNING)) {
            auto& queued = sessionWaiting.back().packet;
            queued.stages = timing.stages;
            queued.stages.Switch(PacketStages::Session, queued.received);
        }
        sessionWaitingBytes += view.length;
        return;
    }
    if (error) { Drop(error); return; }
    if (!icmp.empty()) {
        auto reply = address; reply.Outbound = 0; reply.IPChecksum = 1;
        packetOutput({icmp.data(), icmp.size(), reply}, {}); return;
    }
    ++sentTunnel;
}

void NetworkRuntime::Impl::DrainSessions() {
    const auto now = Clock::now(); const auto count = (std::min)(size_t(128), sessionWaiting.size());
    for (size_t n = 0; n < count; ++n) {
        auto pending = std::move(sessionWaiting.front()); sessionWaiting.pop_front(); sessionWaitingBytes -= pending.packet.view.length;
        const auto* server = config->ById(pending.route.serverId);
        if (!server || now - pending.packet.received >= std::chrono::seconds(30)) {Drop("session_not_ready"); continue;}
        const auto& tuple = pending.packet.view.tuple;
        if (!(tuple.ipv6 ? server->transport->session->HasAddress6(tuple.local6) :
              server->transport->session->HasAddress(tuple.localIp))) {
            sessionWaitingBytes += pending.packet.view.length; sessionWaiting.push_back(std::move(pending)); continue;
        }
        if (logger->isEnabled(LOGGER_LEVEL_WARNING)) pending.packet.stages.Switch(PacketStages::Count, now);
        Send(pending.packet, pending.route, pending.dirty);
    }
}

void NetworkRuntime::Impl::SendCaptured(uint8_t* bytes, const PacketView& view, const PacketContext& address,
    const FlowRoute& route, AsyncTunnelSender::Timing timing) {
    const auto* server = config->ById(route.serverId);
    if (route.kind != FlowRoute::Kind::Tunnel || !server) {Drop("route_server_unavailable"); return;}
    if (view.length > 65535) {Drop("tunnel_packet_too_large"); return;}
    auto ready = routes.find(route.serverId);
    if (ready != routes.end() && ready->second.Ready(windowsRoutes.Revision(), Clock::now()) &&
        !routeWaiting.Pending(route.serverId)) Transmit(bytes, view, address, route, false, *server, ready->second, timing);
    else Send({buffers.Copy(bytes, view.length), address, view, Clock::now(), timing.received, timing.waitedForRoute}, route, false);
}

void NetworkRuntime::Impl::Inbound(uint8_t* bytes, size_t size, PacketContext address, PacketView view,
    Clock::time_point capturedAt) {
    const Server* remote = nullptr;
    if (view.tuple.protocol == 17) {
        const auto found = config->inboundPorts.find(view.tuple.remotePort);
        if (found != config->inboundPorts.end()) {
            const auto& server = config->servers[found->second];
            if (htonl(view.tuple.localIp) == server.transport->destination &&
                server.transport->session->AcceptsPort(view.tuple.localPort)) remote = &server;
        }
    }
    if (!remote) {
        if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.RejectReply(view.IncomingTuple(), 0)) {
            Drop("diagnostic_direct_reply");
            return;
        }
        if (!view.tuple.ipv6 && syntheticDns.Port() && view.tuple.protocol == 17 && view.tuple.remotePort == syntheticDns.Port()) {
            SyntheticResponse(bytes, address, view, 0, capturedAt);
            return;
        }
        if (config->fullRoutingServerId && (view.tuple.ipv6 ? (view.tuple.local6[0] & 0xe0) == 0x20 : !Local(view.tuple.localIp))) {
            Drop("full_routing_direct_inbound");
            return;
        }
        if (view.tuple.protocol == 17 && view.tuple.localPort == 53 && config->hasDomainRules) {
            Packet packet{buffers.Copy(bytes, view.length), address, view, Clock::now()};
            if (!classifierCommands.TryPush([this, packet = std::move(packet)]() mutable {
                auto active = published.load(); if (!active) return;
                dns.Response(std::move(packet), 0, *active, Clock::now());
            })) ++dnsObservationsLost;
        }
        if (auto original = flows.Inbound(view, address.Timestamp, 0, Clock::now(), config->dnsResolverEnabled)) {
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
            lab253::Event("reverse", view.tuple.remotePort, *original);
#endif
            TranslateDirect(bytes, view, address, *original, true);
        }
        packetOutput({bytes, size, address, true}, {}); return;
    }
    const auto serverId = remote->transport->id;
    const bool secondaryInFullRouting = config->fullRoutingServerId && serverId != config->fullRoutingServerId;
    const size_t datagramLength = Read16(bytes + view.header + 4);
    if (datagramLength < 8 || view.header + datagramLength > view.length) {Drop("invalid_tunnel_payload"); return;}
    const auto length = datagramLength - 8;
    const bool adminOnly = secondaryInFullRouting && !diagnostics.enabled.load(std::memory_order_relaxed);
    std::string context;
    auto payload = remote->transport->session->Decode(bytes + view.header + 8, length, view.tuple.localPort,
        adminOnly, decodedPayload, context);
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    lab253::Event(payload.error || (!payload.bytes && context == "lab253-ignored") ? "tunnel-reject" : "tunnel-decode",
        view.tuple.localIp, Read16(bytes + 4));
#endif
    if (payload.error) {Drop(payload.error); return;}
    if (!payload.bytes) return;
    if (adminOnly) {Drop("full_routing_wrong_server"); return;}
    auto* inner = payload.bytes;
    size_t innerLength = payload.length;
    if (innerLength < 20) {Drop("invalid_inner_packet"); return;}
    if ((inner[0] >> 4) == 4 && (Read16(inner + 6) & 0x3fff)) {
        context.append(reinterpret_cast<const char*>(&serverId), sizeof(serverId));
        const auto result = innerReassembler.Add(inner, innerLength, innerReassembled, context, &capturedAt);
        if (result == miga::v2::Ipv4Reassembler::Result::Waiting) return;
        if (result == miga::v2::Ipv4Reassembler::Result::Rejected) {Drop("inner_fragment_invalid"); return;}
        inner = innerReassembled.data(); innerLength = innerReassembled.size();
    }
    PacketView decoded;
    if (!decoded.Read(inner, innerLength)) {Drop("invalid_inner_packet"); return;}
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    if (decoded.tuple.protocol == 17)
        lab253::Event("inner", decoded.tuple.remotePort, Read16(bytes + 4));
#endif
    address.IPv6 = decoded.tuple.ipv6;
    const auto interfaceIndex = decoded.tuple.ipv6 ? windowsRoutes.LocalInterface6(decoded.tuple.remote6, address.Network.IfIdx)
        : windowsRoutes.LocalInterface(htonl(decoded.tuple.remoteIp), address.Network.IfIdx);
    if (interfaceIndex != address.Network.IfIdx) {
        address.Network.IfIdx = interfaceIndex;
        address.Network.SubIfIdx = 0;
    }
    if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.RejectReply(decoded.IncomingTuple(), serverId)) {
        Drop("diagnostic_wrong_server");
        return;
    }
    if (secondaryInFullRouting && !diagnostics.MatchesForcedFlow(decoded.IncomingTuple(), serverId)) {
        Drop("full_routing_wrong_server");
        return;
    }
    if (!decoded.tuple.ipv6 && syntheticDns.Port() && decoded.tuple.protocol == 17 && decoded.tuple.remotePort == syntheticDns.Port()) {
        SyntheticResponse(inner, address, decoded, remote->transport->id, capturedAt);
        return;
    }
    const auto now = Clock::now();
    const bool legacyDnsResponse = !config->fullRoutingServerId && decoded.tuple.protocol == 17 && decoded.tuple.localPort == 53;
    const auto original = legacyDnsResponse ? flows.Reverse(decoded.IncomingTuple(), serverId, address.Timestamp, now)
        : flows.Inbound(decoded, address.Timestamp, serverId, now, true);
    if (original) {
        Write32(inner + 12, *original); decoded.tuple.localIp = *original;
    }
    if (!(decoded.tuple.protocol == 6 && (decoded.tcp.flags & 2) && diagnostics.enabled.load(std::memory_order_relaxed) &&
        diagnostics.TracksPort(decoded.IncomingTuple()) &&
        diagnostics.Options(decoded.IncomingTuple(), remote->transport->id).preserveMss)) {
        uint16_t maximum = config->mss;
        if (decoded.tuple.protocol == 6 && decoded.syn) {
            const auto route = routes.find(remote->transport->id);
            const auto overhead = uint32_t(remote->transport->session->Overhead() + decoded.header + size_t(inner[decoded.header + 12] >> 4) * 4);
            if (route != routes.end() && route->second.mtu > overhead)
                maximum = static_cast<uint16_t>((std::min)(uint32_t(maximum), route->second.mtu - overhead));
        }
        ClampMss(inner, decoded, maximum);
    }
    if (legacyDnsResponse) {
        Packet packet{buffers.Copy(inner, decoded.length), address, decoded, Clock::now(), capturedAt, false, true};
            if (!classifierCommands.TryPush([this, packet = std::move(packet), serverId]() mutable {
            auto active = published.load();
            if (!active || active->fullRoutingServerId || !active->ById(serverId)) return;
            auto response = dns.Response(std::move(packet), serverId, *active, Clock::now());
            if (response) networkCommands.Push([this, packet = std::move(*response), serverId]() mutable {
                if (config->fullRoutingServerId || !config->ById(serverId)) return;
                flows.Inbound(packet.view, packet.address.Timestamp, serverId, Clock::now());
                Send(packet, {}, true);
            });
        })) Drop("dns_queue_full");
        return;
    }
    UpdateChecksums(inner, static_cast<UINT>(decoded.length), address);
    AsyncTunnelSender::Timing timing{capturedAt, false};
    const auto* sample = logger->isEnabled(LOGGER_LEVEL_WARNING) ? &timing : nullptr;
    if (sample) timing.stages.Switch(PacketStages::Sender, Clock::now());
    miga::diagnostics::Probe loadProbe;
    if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.TracksPort(decoded.IncomingTuple()) &&
        diagnostics.load.enabled.load(std::memory_order_relaxed) && miga::diagnostics::ReadProbePacket(inner, decoded.length, loadProbe)) {
        diagnostics.load.Record(miga::diagnostics::LoadCounters::ClientReceived, loadProbe);
        packetOutput({inner, decoded.length, address, true, sample}, [this, loadProbe](bool success) {
            diagnostics.load.Record(miga::diagnostics::LoadCounters::Reinject, loadProbe, success);
        });
    } else packetOutput({inner, decoded.length, address, true, sample}, {});
}

void NetworkRuntime::Impl::PacketReceived(uint8_t* bytes, size_t size, PacketContext address, Clock::time_point capturedAt) {
    ++captured;
    if (size >= 20 && (bytes[0] >> 4) == 4 && DirectIp::Other(bytes[9])) {
        if (address.Outbound && SyntheticAddress(Read32(bytes + 16))) {
            PacketView view;
            if (!config->dnsResolverEnabled) Drop("synthetic_dns_disabled");
            else if (!DirectIp::Read(bytes, size, view)) Drop("synthetic_invalid_packet");
            else Defer(bytes, size, address, view, {capturedAt, true});
        } else {
            if (!address.Outbound) directIp.Restore(bytes, size, address, Clock::now());
            packetOutput({bytes, size, address}, {});
        }
        return;
    }
    if (size >= 20 && (bytes[0] >> 4) == 4 && (Read16(bytes + 6) & 0x3fff) && (bytes[9] == 6 || bytes[9] == 17)) {
        const auto result = reassembler.Add(bytes, size, outerReassembled, {}, &capturedAt);
        if (result == miga::v2::Ipv4Reassembler::Result::Rejected) {Drop("ipv4_fragment_invalid"); return;}
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
        lab253::Event(result == miga::v2::Ipv4Reassembler::Result::Waiting ? "fragment-wait" : "fragment-complete",
            Read16(bytes + 4), Read16(bytes + 6) & 8191);
#endif
        if (result == miga::v2::Ipv4Reassembler::Result::Waiting) return;
        bytes = outerReassembled.data(); size = outerReassembled.size();
        if (config->dnsResolverEnabled) address.TCPChecksum = address.UDPChecksum = 0;
        if (address.Outbound && !UpdateChecksums(bytes, static_cast<UINT>(size), address)) {
            Drop("winpkfilter_checksum_failed");
            return;
        }
    }
    PacketView view;
    if (!view.Read(bytes, size)) {
        if (address.Outbound && address.IPv6) {Drop("ipv6_invalid_packet"); return;}
        if (address.Outbound && size >= 20 && (bytes[0] >> 4) == 4 && SyntheticAddress(Read32(bytes + 16)))
            Drop("synthetic_invalid_packet");
        else if (config->fullRoutingServerId) Drop("full_routing_invalid_packet");
        else packetOutput({bytes, size, address}, {});
        return;
    }
    logger->logLazy(LOGGER_LEVEL_DEBUG, [&] {return "packet_received" + Describe(view, address);});
    if (view.tuple.protocol == 17 && (view.tuple.remotePort == BootstrapDnsPort || view.tuple.localPort == BootstrapDnsPort)) {
        const auto tuple = address.Outbound && view.tuple.remotePort == BootstrapDnsPort ? view.tuple : view.IncomingTuple();
        const auto active = bootstrapDnsTuple.load(std::memory_order_acquire);
        if (active && tuple.remotePort == BootstrapDnsPort && BootstrapDnsKey(tuple) == active) {
            if (address.Outbound) packetOutput({bytes, view.length, address, true}, {});
            else packetOutput({bytes, view.length, address}, {});
            return;
        }
    }
    if (!view.tuple.ipv6 && view.tuple.protocol == 17 && !(address.Outbound && SyntheticAddress(view.tuple.remoteIp))) {
        const auto tuple = address.Outbound ? view.tuple : view.IncomingTuple();
        if (diagnostics.DirectProbeMatches(tuple)) {
            if (address.Outbound) packetOutput({bytes, size, address, true}, {});
            else packetOutput({bytes, size, address}, {});
            return;
        }
        const auto matches = [&](const auto& session) {
            return session && session->IsControlTuple(tuple.remoteIp, tuple.remotePort, tuple.localPort, address.Outbound != 0);
        };
        const auto peers = config->controlPeers.equal_range(tuple.remoteIp);
        for (auto it = peers.first; it != peers.second; ++it) {
            if (matches(config->servers[it->second].transport->session)) {
                packetOutput({bytes, size, address}, {});
                return;
            }
        }
        if (const auto sessions = preparingSessions.load()) {
            const auto pending = sessions->equal_range(tuple.remoteIp);
            for (auto it = pending.first; it != pending.second; ++it) {
                if (matches(it->second.lock())) {
                    packetOutput({bytes, size, address}, {});
                    return;
                }
            }
        }
    }
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    if (!address.Outbound && !view.tuple.ipv6 && view.tuple.protocol == 17)
        lab253::Event("arrived", view.tuple.localIp, Read16(bytes + 4));
#endif
    if (!address.Outbound) {Inbound(bytes, size, address, view, capturedAt); return;}
    Outbound(bytes, address, view, true, capturedAt);
}

void NetworkRuntime::Impl::SyntheticResponse(uint8_t* bytes, const PacketContext& address, const PacketView& view,
    size_t server, Clock::time_point capturedAt) {
#if defined(MIGA_UDP_FUNCTIONAL_LAB) && MIGA_UDP_FUNCTIONAL_LAB
    if (!config->dnsResolverEnabled && view.length >= view.header + 10)
        lab253::Event("dns-disabled", view.tuple.localIp, Read16(bytes + view.header + 8));
#endif
    if (!config->dnsResolverEnabled) return;
    auto current = config;
    Packet packet{buffers.Copy(bytes, view.length), address, view, Clock::now(), capturedAt};
    if (!classifierCommands.TryPush([this, packet = std::move(packet), current, server] {
        const auto active = published.load();
        if (active != current) return;
        SyntheticDnsResolver::Outputs output;
        uint32_t wakeAddress = 0;
        syntheticDns.Response(packet, server, *current, buffers, Clock::now(), output, wakeAddress);
        if (server && !output.empty()) {
            output.back().packet.captured = packet.captured;
            output.back().packet.fromTunnel = true;
        }
        if (output.empty() && !wakeAddress) return;
        networkCommands.Push([this, current, output = std::move(output), wakeAddress] {
            if (prepared || config != current) return;
            for (const auto& item : output) Send(item.packet, item.route, true);
            if (wakeAddress) RetrySynthetic(wakeAddress);
        });
    })) Drop("synthetic_dns_queue_full");
}

void NetworkRuntime::Impl::RetrySynthetic(uint32_t ip, size_t failedServer) {
    for (auto& [key, group] : waiting)
        if (key.dstIp == ip && !group.readyGeneration) Request(key, failedServer);
}

void NetworkRuntime::Impl::Outbound(uint8_t* bytes, PacketContext address, const PacketView& view,
    bool allowSyntheticDns, Clock::time_point capturedAt, bool waitedForRoute, bool historyChecked) {
    const bool synthetic = SyntheticAddress(view.tuple.remoteIp);
    if (synthetic && !config->dnsResolverEnabled) {Drop("synthetic_dns_disabled"); return;}
    if (!view.tuple.ipv6 && allowSyntheticDns && config->dnsResolverEnabled && !synthetic && view.tuple.protocol == 17 && view.tuple.remotePort == 53) {
        auto current = config;
        Packet packet{buffers.Copy(bytes, view.length), address, view, Clock::now(), capturedAt, !config->fullRoutingServerId};
        if (!classifierCommands.TryPush([this, packet = std::move(packet), current, historyChecked] {
            const auto active = published.load();
            if (active != current) return;
            SyntheticDnsResolver::Outputs output;
            const auto now = Clock::now();
            const auto owner = directory.Find(packet.view.tuple, packet.address.Timestamp, false, now);
            bool pending = false;
            const auto inherited = owner ? InheritedRule(*current, owner->owner->process, pending) : std::string{};
            if (pending && !historyChecked && windowsCommands.TryPush([this, current, packet, process = owner->owner->process] {
                current->history->Flush(*process);
                networkCommands.Push([this, current, packet] {
                    if (!prepared && config == current)
                        Outbound(packet.bytes->data(), packet.address, packet.view, true, packet.captured, packet.waitedForRoute, true);
                });
            })) return;
            const auto* server = owner ? current->Process(inherited.empty() ? owner->owner->process->Name() : inherited) : nullptr;
            const auto handled = syntheticDns.Query(packet, *current, buffers, now, output,
                server ? server->transport->id : 0);
            if (handled && output.empty()) return;
            networkCommands.Push([this, packet, current, handled, output = std::move(output), now,
                finished = logger->isEnabled(LOGGER_LEVEL_WARNING) ? Clock::now() : Clock::time_point{}]() mutable {
                if (prepared || config != current) return;
                if (!handled) Outbound(packet.bytes->data(), packet.address, packet.view, false, packet.captured, packet.waitedForRoute);
                else for (auto& item : output) {
                    if (finished != Clock::time_point{} && item.packet.captured != Clock::time_point{} &&
                        logger->isEnabled(LOGGER_LEVEL_WARNING)) {
                        item.packet.stages.Switch(PacketStages::ClassifierQueue, packet.received);
                        item.packet.stages.Switch(PacketStages::Classification, now);
                        item.packet.stages.Switch(PacketStages::ClassifierQueue, finished);
                        item.packet.stages.Switch(PacketStages::Count, Clock::now());
                    }
                    Send(item.packet, item.route, true);
                }
            });
        })) Drop("synthetic_dns_queue_full");
        return;
    }
    if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.TracksPort(view.tuple))
        diagnostics.ObserveProbe(view.tuple, bytes, view.length);
    if (view.tuple.ipv6 && (view.tuple.remote6[0] & 0xe0) != 0x20) {
        packetOutput({bytes, view.length, address, true}, {});
        return;
    }
    if (!view.tuple.ipv6 && Local(view.tuple.remoteIp)) {
        if (diagnostics.enabled.load(std::memory_order_relaxed) && diagnostics.TracksPort(view.tuple) &&
            diagnostics.RejectFallback(view.tuple, {})) { Drop("diagnostic_destination_local"); return; }
        const bool privateDns = view.tuple.protocol == 17 && view.tuple.remotePort == 53 &&
            PrivateIpv4(view.tuple.remoteIp) &&
            (config->fullRoutingServerId || config->hasDomainRules || !config->processes.empty());
        if (!privateDns) {
            packetOutput({bytes, view.length, address, true}, {}); return;
        }
        if (config->fullRoutingServerId) {
            DnsMessage message;
            if (!message.Read(bytes, view) || message.response) {
                packetOutput({bytes, view.length, address, true}, {}); return;
            }
        }
    }
    if (config->fullRoutingServerId && !synthetic) {
        FlowRoute route{FlowRoute::Kind::Tunnel, config->fullRoutingServerId, 0};
        if (diagnostics.enabled.load(std::memory_order_relaxed)) {
            const auto owner = directory.Find(view.tuple, address.Timestamp, view.syn, Clock::now());
            if (owner && diagnostics.Selected(owner->owner->process)) {
                const auto& process = owner->owner->process;
                const bool forced = diagnostics.TracksPort(view.tuple) && diagnostics.Route(process, route, view.tuple);
                diagnostics.Observe(view.tuple, process, route, forced ? "diagnostic_override" : "full_routing");
            }
            if (diagnostics.TracksPort(view.tuple) && diagnostics.RejectFallback(view.tuple, route)) {
                Drop("diagnostic_route_unconfirmed");
                return;
            }
        }
        SendCaptured(bytes, view, address, route, {capturedAt, waitedForRoute});
        return;
    }
    auto result = flows.Lookup(view, address.Timestamp, Clock::now());
    logger->logLazy(LOGGER_LEVEL_DEBUG, [&] {
        return std::string("route_lookup reason=") + result.reason + Describe(view, address) +
            " generation=" + std::to_string(result.generation) + " server_id=" + std::to_string(result.route.serverId);
    });
    if (result.action == FlowTable::Action::Send && result.route.diagnostic &&
        !diagnostics.MatchesForcedFlow(view.tuple, result.route.serverId)) result.action = FlowTable::Action::Classify;
    if (result.action == FlowTable::Action::Send && diagnostics.enabled.load(std::memory_order_relaxed)) {
        if (result.owner && diagnostics.Selected(result.owner->owner->process))
            diagnostics.Observe(view.tuple, result.owner->owner->process, result.route, result.reason);
        if ((!result.owner || diagnostics.Selected(result.owner->owner->process)) &&
            diagnostics.TracksPort(view.tuple) && diagnostics.RejectFallback(view.tuple, result.route)) {
            Drop("diagnostic_route_unconfirmed"); return;
        }
    }
    const auto pending = waiting.find(FlowKey::From(view.tuple));
    const bool ordered = pending != waiting.end() && pending->second.readyGeneration == result.generation && result.generation;
    if (result.action == FlowTable::Action::Drop) {Drop(result.reason); return;}
    if (result.action == FlowTable::Action::Send && !ordered &&
        (synthetic || !(view.tuple.protocol == 17 && view.tuple.remotePort == 53))) {
        if (synthetic && !result.route.translatedIp) {Drop("synthetic_route_unavailable"); return;}
        if (result.route.kind == FlowRoute::Kind::Direct) {
            if (result.route.translatedIp) {
                TranslateDirect(bytes, view, address, result.route.translatedIp, false);
            }
            packetOutput({bytes, view.length, address, true}, {});
        } else SendCaptured(bytes, view, address, result.route, {capturedAt, waitedForRoute});
        return;
    }
    Defer(bytes, view.length, address, view, {capturedAt, waitedForRoute || result.action != FlowTable::Action::Send});
}

void NetworkRuntime::Impl::PublishConfiguration(std::shared_ptr<const Configuration> next) {
    std::lock_guard lock(publicationMutex);
    if (const auto previous = published.load()) {
        for (const auto& server : previous->servers) {
            if (!server.transport->session) continue;
            const auto kept = next && std::any_of(next->servers.begin(), next->servers.end(), [&](const auto& replacement) {
                return replacement.transport == server.transport && replacement.rules.profileId == server.rules.profileId;
            });
            if (!kept) server.transport->session->DisableSessionAdmin();
        }
    }
    if (next && WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) {
        for (const auto& server : next->servers)
            if (server.transport->session) server.transport->session->DisableSessionAdmin();
        next.reset();
    }
    published.store(std::move(next));
}

std::shared_ptr<Transport> NetworkRuntime::Impl::FindAdminTransport(const std::string& profile) const {
    if (const auto active = published.load()) {
        for (const auto& server : active->servers)
            if (server.rules.profileId == profile && server.transport->session)
                return server.transport;
    }
    return {};
}

bool NetworkRuntime::Impl::MatchesOnlinePortsTarget(const std::string& profile, const std::string& credential,
                                                     const std::string& host) const {
    if (!running.load()) return false;
    const auto active = published.load();
    bool matched = false;
    if (active) for (const auto& server : active->servers) {
        if (server.rules.profileId != profile) continue;
        if (matched || server.rules.credentialId != credential || server.rules.serverIP != host || !server.transport->session)
            return false;
        matched = true;
    }
    return matched && running.load() && published.load() == active;
}

std::string NetworkRuntime::Impl::RequestProfileAdmin(const std::string& profile, const OperationId& operation,
                                                      const Buffer& command, const Fingerprint* fingerprint,
                                                      const OperationId* initiator) {
    if (!running.load()) return R"({"error":"session_changed"})";
    const auto transport = FindAdminTransport(profile);
    if (!transport) return R"({"error":"profile_not_configured"})";
    if (fingerprint && (!initiator || !transport->session->MatchesAdminIdentity(*fingerprint, *initiator)))
        return R"({"error":"admin_identity_changed"})";
    const auto result = transport->session->RequestSessionAdmin(operation, command);
    if (!running.load() || FindAdminTransport(profile) != transport) return R"({"error":"session_changed"})";
    return result;
}

void NetworkRuntime::Impl::ApplyPrepared() {
    if (!prepared) return;
    if (!prepared->config->dnsResolverEnabled) {
        auto& next = *prepared->config;
        next.dnsResolverReservedThrough = (std::max)(next.dnsResolverReservedThrough, syntheticDns.LastAllocated());
        next.dnsResolverReserveRange = next.dnsResolverReservedThrough != 0;
    }
    const auto transition = RoutingTransition::Between(*config, *prepared->config);
#ifndef MIGA_LAB_NO_PASS
    bool refreshPass = transition.resetFlows;
    refreshPass = refreshPass || config->kernelRules != prepared->config->kernelRules;
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    const bool dnsChange = config->hasDomainRules != prepared->config->hasDomainRules;
    refreshPass = refreshPass || dnsChange;
    if (transition.resetFlows || (refreshPass && filter.PassingTcp())) {
#else
    if (transition.resetFlows) {
#endif
        std::lock_guard lock(bindingsMutex);
        if (!SetPassLocked(false)) {
            if (prepared->completion) prepared->completion->set_value(std::nullopt);
            prepared.reset();
            return;
        }
    }
#endif
    config = std::move(prepared->config);
    ApplyRoutes(*config, std::move(prepared->routes));
    if (transition.resetFlows) flows.Clear();
#ifndef MIGA_LAB_NO_PASS
    if (transition.invalidateUdp) {
        flows.ApplyPolicy(!config->fullRoutingServerId);
        if (!transition.resetPending) {
            const auto now = Clock::now();
            for (auto& [key, group] : waiting)
                if (key.proto == 17)
                    for (auto& packet : group.packets) flows.RememberConflict(packet, now);
        }
    }
#endif
    if (transition.resetPending) {
#ifndef MIGA_LAB_NO_PASS
        ClearWaitingCoverage();
#endif
        directIp.Clear();
        waiting.clear(); waitingPorts.clear(); waitingDeadlines.Clear(); pendingPackets = pendingBytes = 0;
        readyWaiting.clear(); classificationRetries.clear();
        routeWaiting.clear();
        sessionWaiting.clear(); sessionWaitingBytes = 0;
    }
#ifndef MIGA_LAB_NO_PASS
    if (refreshPass && !config->fullRoutingServerId) {
        std::lock_guard lock(bindingsMutex);
        if (!SetPassLocked(true)) {
            if (prepared->completion) prepared->completion->set_value(std::nullopt);
            prepared.reset();
            return;
        }
    }
#endif
    restartRules.emplace(); restartRules->reserve(config->servers.size());
    restartFullRoutingProfileId.clear();
    for (const auto& server : config->servers) {
        restartRules->push_back(server.rules);
        if (server.transport->id == config->fullRoutingServerId) restartFullRoutingProfileId = server.rules.profileId;
    }
    restartKernelRules = config->kernelRules;
    restartMss = config->mss; restartLogLevel = config->logLevel;
    restartDnsResolverEnabled = config->dnsResolverEnabled;
    PublishConfiguration(config);
    if (auto sessions = preparingSessions.load()) {
        const auto active = [&](const auto& candidate) {
            const auto session = candidate.second.lock();
            return !session || std::any_of(config->servers.begin(), config->servers.end(), [&](const auto& server) {
                return server.transport->session == session;
            });
        };
        if (std::all_of(sessions->begin(), sessions->end(), active))
            preparingSessions.compare_exchange_strong(sessions, {});
    }
    std::unordered_set<size_t> ids;
    for (const auto& server : config->servers) ids.insert(server.transport->id);
    flows.Servers(ids);
    logger->setLevel(config->logLevel);
    if (prepared->completion) prepared->completion->set_value(std::move(prepared->revision));
    prepared.reset();
    ResumeRoutes();
    for (auto& entry : waiting) {entry.second.outstanding = false; Request(entry.first);}
    logger->log(LOGGER_LEVEL_INFO, "runtime_config_applied version=" + std::to_string(config->version));
}

void NetworkRuntime::Impl::NetworkLoop() {
#ifndef MIGA_LAB_NO_PASS
    {
        std::lock_guard lock(bindingsMutex);
        if (!SetPassLocked(!config->fullRoutingServerId)) return;
    }
#endif
    while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        std::function<void()> command;
        for (size_t i = 0; i < 32 && networkCommands.Pop(command); ++i) {command(); command = {};}
#ifndef MIGA_LAB_NO_PASS
        if (captureLost) break;
        if (bindingsRevision.load() != windowsRoutes.Revision() && filter.PassingTcp()) {
            std::lock_guard lock(bindingsMutex);
            if (!SetPassLocked(false)) break;
        }
#endif
        ApplyPrepared();
#ifndef MIGA_LAB_NO_PASS
        if (captureLost) break;
#endif
        if (!prepared) {
            const auto retryCount = (std::min)(classificationRetries.size(), size_t(32));
            for (size_t i = 0; i < retryCount; ++i) {
                const auto key = classificationRetries.front(); classificationRetries.pop_front();
                auto found = waiting.find(key); if (found != waiting.end()) found->second.retryQueued = false;
                Request(key);
            }
            DrainReady(); ExpireWaiting(); DrainSessions();
            if (Clock::now() >= routeWaiting.Deadline()) ResumeRoutes();
        }
        if (!prepared && filter.Wait(0) < WAIT_ABANDONED_0) {
            const auto observed = Clock::now();
            if (!filter.Read([&](uint8_t* bytes, size_t size, PacketContext address) {
                PacketReceived(bytes, size, address, observed);
            })) {
                Error("winpkfilter_read_failed", GetLastError());
                break;
            }
            logger->recordDelay(NetworkWarning::BatchProcessing, observed);
        }
#ifndef MIGA_LAB_NO_PASS
        if (captureLost) break;
#endif
        if (!filter.Flush()) Error("winpkfilter_send_failed", GetLastError());
        const auto now = Clock::now();
        const bool busy = prepared.has_value();
        const auto due = prepared ? now + std::chrono::milliseconds(10) :
            (std::min)(waitingDeadlines.Next(now + std::chrono::hours(24)), routeWaiting.Deadline());
        auto wait = static_cast<DWORD>((std::min)(int64_t(busy ? 10 : INFINITE - 1),
            (std::max)(int64_t(0), std::chrono::duration_cast<std::chrono::milliseconds>(due - now).count())));
        if (!sessionWaiting.empty()) wait = (std::min)(wait, DWORD(20));
        if (!readyWaiting.empty() && !prepared) wait = 0;
        if (!classificationRetries.empty() && !prepared) wait = (std::min)(wait, DWORD(1));
        HANDLE events[]{stop, networkCommands.Event()};
        if ((prepared ? WaitForMultipleObjects(2, events, FALSE, wait) :
            filter.Wait(wait, stop, events[1])) == WAIT_FAILED) break;
    }
    Halt();
}

bool NetworkRuntime::Impl::Start() {
    if (running.load() && WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) return true;
    if (!stop) return false;
    Stop();
    startupFailure = CaptureState::Healthy;
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return false;
    winsock = true;
    captured.store(0); sentTunnel.store(0); deferred.store(0); dropped.store(0);
    dnsObservationsLost = 0; lastSummary = Clock::now();
    outboundDelay = {}; inboundDelay = {};
    ResetEvent(stop);
    networkCommands.Reset(); classifierCommands.Reset(); windowsCommands.Reset(); socketCommands.Reset();
    if (windowsRoutes.Start() != NO_ERROR) return false;
    const auto dnsEnabled = restartRules ? restartDnsResolverEnabled : initial->GetDnsResolverEnabled();
    const auto dnsGuard = syntheticDns.Preflight(dnsEnabled);
    if (!dnsGuard) {
        Error("synthetic_dns_init_failed", ERROR_NOT_READY);
        Stop();
        return false;
    }
    bindingsRevision.store(windowsRoutes.Revision());
    if (!filter.Open()) {
        startupFailure = filter.Failure();
        Error("winpkfilter_open_failed", GetLastError());
        return false;
    }
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    captureLost = false;
    captureUncertain.store(false);
    const auto addresses = UdpDnsCoverage::System();
    udpDnsReady = addresses && udpDns.Refresh(*addresses, *this);
    if (captureLost) return false;
#endif
    config = Prepare(restartRules ? *restartRules : initial->GetServers(),
        restartRules ? restartMss : initial->GetTunnelMaxMss(),
        restartRules ? restartLogLevel : initial->GetLogLevel(),
        restartRules ? restartFullRoutingProfileId : initial->GetFullRoutingProfileId(),
        dnsEnabled, *dnsGuard, {}, routes);
    if (!config) return false;
#ifndef MIGA_LAB_NO_PASS
    flows.ApplyPolicy(!config->fullRoutingServerId);
    config->kernelRules = restartRules ? restartKernelRules : initial->GetKernelRules();
    captureManaged = true;
    splitReady = true;
    captureLost = resumeAfterDiagnostics = false;
    captureUncertain.store(false);
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    flows.SetUdpCoverage([this](uint32_t ip) { return RequireUdp(ip); },
        [this](uint32_t ip) { ReleaseUdp(ip); });
#endif
    flows.SetTcpCoverage([this](uint32_t ip) { return RequireTcp(ip); },
        [this](uint32_t ip) { ReleaseTcp(ip); });
#endif
    published.store(config);
    socket = WinDivertOpen("protocol == 6 or protocol == 17", WINDIVERT_LAYER_SOCKET, 0,
        WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
    if (socket == INVALID_HANDLE_VALUE) {Error("socket_open_failed", GetLastError()); return false;}
    ConfigureProbes();
    socketThread = std::thread([this] {try {SocketLoop();} catch (...) {Error("socket_thread_failed", ERROR_NOT_ENOUGH_MEMORY); Halt();}});
    SeedSockets();
#ifndef MIGA_LAB_NO_PASS
    if (const auto failures = directory.TakeCapacityFailures()) {
        splitReady = false;
        logger->log(LOGGER_LEVEL_WARNING, "socket_owner_capacity count=" + std::to_string(failures));
    }
#endif
    if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT) return false;
    running.store(true);
    classifierThread = std::thread([this] {Worker(classifierCommands, &Impl::DnsWait);});
    windowsThread = std::thread([this] {Worker(windowsCommands);});
    maintenanceThread = std::thread([this] {try {Maintenance();} catch (...) {Error("maintenance_thread_failed", ERROR_NOT_ENOUGH_MEMORY); Halt();}});
    networkThread = std::thread([this] {
        try {NetworkLoop();} catch (...) {
            Error("network_thread_failed", ERROR_NOT_ENOUGH_MEMORY); Halt();
        }
    });
    profiles.Start([this](const std::string& profile) {
        const auto active = published.load();
        if (active) for (const auto& server : active->servers)
            if (server.rules.profileId == profile && server.transport->session)
            {
                const auto& session = server.transport->session;
                return session->Details();
            }
        return ProtocolProfiles::ProfileStatus{};
    }, [this](const std::string& profile) {
        const auto active = published.load();
        if (active) for (const auto& server : active->servers) {
            if (server.rules.profileId != profile || !server.transport->session) continue;
            const auto access = server.transport->session->OpenDiagnostics();
            if (!access.port) return std::string();
            const auto address = ntohl(server.transport->destination);
            const auto host = std::to_string(address >> 24) + "." + std::to_string((address >> 16) & 255) + "." +
                std::to_string((address >> 8) & 255) + "." + std::to_string(address & 255);
            return DiagnosticSession::Json{{"ok", true}, {"host", host},
                {"port", access.port}, {"fingerprint", access.fingerprint}, {"ticket", access.ticket}}.dump();
        }
        return std::string();
    }, [this](const std::string& profile, const std::string& action) {
        const auto active = published.load();
        if (active) for (const auto& server : active->servers) {
            const auto& session = server.transport->session;
            if (server.rules.profileId != profile || !session) continue;
            if (action.empty()) return session->CompatibilityAction();
            if (action == "try_legacy" && session->RequestCompatibility()) return std::string("accepted");
        }
        return std::string();
    }, [this](const std::string& profile, const OperationId& operation, const Buffer& command) {
        return RequestProfileAdmin(profile, operation, command);
    }, [this](const std::string& profile, uint16_t first, uint16_t last) {
        const auto active = published.load();
        if (active) for (const auto& server : active->servers)
            if (server.rules.credentialId == profile && server.transport->session)
                server.transport->session->SetControlPortRange(first, last);
    }, [this](uint32_t pid, const std::string& host, const std::string& profile) {
        const auto owner = LoadInstalledMigaAgentIdentity(pid);
        std::vector<std::string> result;
        if (!owner || !owner->isAlive())
            return result;
        for (const auto address : ControlEntryAddresses(host, profile))
            result.push_back(Ip(address));
        return result;
    }, [this](const std::string& profile, const std::string& credential, const std::string& host) {
        return MatchesOnlinePortsTarget(profile, credential, host);
    }, [this](const std::string& profile, const OperationId& operation, const Buffer& command,
              const Fingerprint& fingerprint, const OperationId& initiator) {
        return RequestProfileAdmin(profile, operation, command, &fingerprint, &initiator);
    });
    diagnostics.Start([this](DWORD pid, const DiagnosticSession::Json& request) {
        using Json = DiagnosticSession::Json;
        const auto target = request.value("target_pid", pid);
        if (target != pid && request.value("mode", "tunnel") != "rules")
            return Json{{"ok", false}, {"error", "external_process_requires_rules_mode"}};
        auto owner = processes.Get(target, LoadWindowsProcessIdentity);
        if (!owner->isAlive()) return Json{{"ok", false}, {"error", "process_unavailable"}};
        const auto profileValue = request.find("profile_id");
        const auto profile = profileValue != request.end() && profileValue->is_string() ? profileValue->get<std::string>() : std::string();
        const auto force = request.value("mode", "tunnel") == "tunnel";
        auto active = published.load();
        const Server* selected = nullptr;
        if (active) for (const auto& item : active->servers) {
            if (profile.empty() || item.rules.profileId != profile) continue;
            if (selected) return Json{{"ok", false}, {"error", "ambiguous_server"}};
            selected = &item;
        }
        const bool ready = selected && selected->transport->session && selected->transport->session->Status() == "ready";
#ifndef MIGA_LAB_NO_PASS
        auto completion = std::make_shared<std::promise<bool>>();
        auto result = completion->get_future();
        if (!networkCommands.TryPush([this, completion, owner, server = ready ? selected->transport->id : 0, force, ready] {
            std::lock_guard lock(bindingsMutex);
            if (!SetPassLocked(false)) {completion->set_value(false); return;}
            resumeAfterDiagnostics = true;
            diagnostics.Configure(owner, server, ready && force);
            completion->set_value(true);
        })) return Json{{"ok", false}, {"error", "capture_unavailable"}};
        while (result.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready)
            if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT)
                return Json{{"ok", false}, {"error", "capture_stopped"}};
        if (!result.get()) return Json{{"ok", false}, {"error", "capture_unconfirmed"}};
#else
        diagnostics.Configure(owner, ready ? selected->transport->id : 0, ready && force);
#endif
        if (ready) {
            return Json{{"ok", true}, {"pid", owner->pid}, {"server_id", selected->transport->id}, {"mode", force ? "tunnel" : "rules"}};
        }
        return Json{{"ok", true}, {"pid", owner->pid}, {"local_only", true}, {"mode", "rules"}};
    });
    logger->log(LOGGER_LEVEL_INFO, "network_runtime_started");
    return true;
}

void NetworkRuntime::Impl::Stop() {
    const bool active = running.load() || networkThread.joinable() || socket != INVALID_HANDLE_VALUE;
    running.store(false);
    SetEvent(stop);
    PublishConfiguration({});
    profiles.Stop();
    networkCommands.Close(); classifierCommands.Close(); windowsCommands.Close(); socketCommands.Close();
    if (socket != INVALID_HANDLE_VALUE) socketApi.shutdown(socket, WINDIVERT_SHUTDOWN_RECV);
    for (auto* thread : {&networkThread, &socketThread, &classifierThread, &windowsThread, &maintenanceThread})
        if (thread->joinable()) thread->join();
    diagnostics.Stop();
    if (active) {lastSummary = Clock::now() - std::chrono::seconds(5); Summary();}
#ifndef MIGA_LAB_NO_PASS
    captureManaged = false;
#endif
    filter.Close();
#ifndef MIGA_LAB_NO_PASS
#ifndef MIGA_LAB_TCP_ONLY
    udpServers.Clear(*this);
    udpDns.Clear(*this);
    udpDnsReady = false;
#endif
    ClearWaitingCoverage();
#endif
    windowsRoutes.Stop();
    if (socket != INVALID_HANDLE_VALUE) socketApi.close(socket);
    socket = INVALID_HANDLE_VALUE;
    networkCommands.Reset(); classifierCommands.Reset(); windowsCommands.Reset(); socketCommands.Reset();
    waiting.clear(); waitingPorts.clear(); waitingDeadlines.Clear(); pendingPackets = pendingBytes = 0;
    readyWaiting.clear(); classificationRetries.clear(); routeRefreshPending.store(false); processes.Clear();
    sessionWaiting.clear(); sessionWaitingBytes = 0; reassembler.Clear(); innerReassembler.Clear();
    dropSamples.clear();
    flows.Clear(); directIp.Clear(); directory.Clear(); dns.Clear(); routes.clear(); routeCache.clear(); routeWaiting.clear(); prepared.reset(); config.reset();
    preparingSessions.store({});
    syntheticDns.Stop();
    if (winsock) {WSACleanup(); winsock = false;}
    if (active) logger->log(LOGGER_LEVEL_INFO, "network_runtime_stopped");
}

void NetworkRuntime::Impl::ReadReload(const std::string& path, const ReloadCompletion& completion) {
    ConfigManager next(logger);
    if (!next.Load(path)) {
        completion->set_value(std::nullopt);
        return;
    }
    const auto resolverEnabled = next.GetDnsResolverEnabled();
#if !defined(MIGA_LAB_NO_PASS) && !defined(MIGA_LAB_TCP_ONLY)
    if (resolverEnabled && !syntheticDns.Port() && !OnNetwork([this] { return OpenResolverPort(); })) {
        completion->set_value(std::nullopt);
        return;
    }
#endif
    const auto guard = syntheticDns.Preflight(resolverEnabled);
    if (!guard) {
        Error("synthetic_dns_init_failed", ERROR_NOT_READY);
        completion->set_value(std::nullopt);
        return;
    }
    ReloadInput input{next.GetServers(), next.GetTunnelMaxMss(), next.GetLogLevel(), next.GetFullRoutingProfileId(),
                      resolverEnabled, *guard, next.GetRevision(), published.load()};
    input.kernelRules = next.GetKernelRules();
    if (!windowsCommands.Push([this, input = std::move(input), completion] { PrepareReload(input, completion); }))
        completion->set_value(std::nullopt);
}

void NetworkRuntime::Impl::PrepareReload(const ReloadInput& input, const ReloadCompletion& completion) {
    Prepared next;
    next.config = Prepare(input.servers, input.mss, input.level, input.fullProfileId, input.resolverEnabled,
                          input.reservedThrough, input.previous, next.routes);
    if (next.config) next.config->kernelRules = input.kernelRules;
    next.completion = completion;
    next.revision = input.revision;
    if (!next.config || !networkCommands.Push([this, next = std::move(next), previous = input.previous]() mutable {
        if (prepared || config != previous) next.completion->set_value(std::nullopt);
        else prepared.emplace(std::move(next));
    })) completion->set_value(std::nullopt);
}

bool NetworkRuntime::Impl::Reload(const std::string& path, std::string* revision) {
    if (!running.load()) return false;
    auto completion = std::make_shared<std::promise<ReloadResult>>();
    auto future = completion->get_future();
    if (!classifierCommands.TryPush([this, path, completion] { ReadReload(path, completion); })) return false;
    completion.reset();
    try {
        auto applied = future.get();
        if (!applied) return false;
        if (revision) *revision = std::move(*applied);
        return true;
    } catch (const std::future_error&) { return false; }
}
