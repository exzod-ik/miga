    static void UdpSwitchTests(Logger& logger, ConfigManager& source, bool agentFiles) {
        auto runtime = Fixture(logger, source);
        auto& r = *runtime;
        auto& filter = r.filter;
        assert(filter.Bind(adapter, adapter, 7));
        r.config->kernelRules = false;
        r.captureManaged = r.splitReady = true;
        const auto revision = r.windowsRoutes.Revision();
        r.bindingsRevision.store(revision);
        r.flows.ApplyPolicy(true);
        r.flows.SetTcpCoverage([&](uint32_t ip) { return r.RequireTcp(ip); },
            [&](uint32_t ip) { r.ReleaseTcp(ip); });
        r.flows.SetUdpCoverage([&](uint32_t ip) { return r.RequireUdp(ip); },
            [&](uint32_t ip) { r.ReleaseUdp(ip); });
        constexpr uint32_t dns = 0xc0000235, translated = 0xcb007108, freeIp = 0xcb007109;
        assert(r.udpServers.Acquire({r.config->servers[0].transport, r.config->servers[1].transport}, r));
        r.udpDnsReady = r.udpDns.Refresh({dns}, r);
        assert(r.udpDnsReady);
        assert(r.RequireTcp(translated));
        auto packet = MakePacket(false, 53008);
        packet.view.tuple.remoteIp = 0xc6120001;
        RouteDecision decision{{FlowRoute::Kind::Direct, 0, translated}, {}};
        decision.ownerIndependent = true;
        assert(r.flows.Commit(packet.view, 200, decision, Clock::now()));
        auto tcp = MakePacket(true, 53009);
        tcp.view.tuple.remoteIp = packet.view.tuple.remoteIp;
        assert(r.flows.Commit(tcp.view, 200, decision, Clock::now()));
        const auto lookup = [&](auto& p) { return r.flows.Lookup(p.view, 201, Clock::now()); };
        const auto tcpId = lookup(tcp).generation;
        const auto udpId = lookup(packet).generation;
        assert(tcpId && udpId);
        const auto pinned = [&] {
            const auto check = [&](auto& p, uint64_t id) {
                const auto flow = lookup(p);
                assert(flow.action == FlowTable::Action::Send && flow.generation == id);
                assert(flow.route.kind == FlowRoute::Kind::Direct && flow.route.translatedIp == translated);
            };
            check(tcp, tcpId);
            check(packet, udpId);
        };
        const auto apply = [&](bool enabled, bool domains, size_t full = 0, bool changeLog = false) {
            Impl::Prepared next;
            next.config = std::make_shared<Configuration>(*r.config);
            ++next.config->version;
            next.config->kernelRules = enabled;
            if (changeLog) ++next.config->logLevel;
            next.config->hasDomainRules = domains;
            next.config->fullRoutingServerId = full;
            next.routes = r.routes;
            r.prepared.emplace(std::move(next));
            r.ApplyPrepared();
        };
        const auto action = [](HANDLE device, uint32_t ip, uint16_t port, uint8_t protocol = IPPROTO_UDP,
            DWORD direction = PACKET_FLAG_ON_RECEIVE) -> DWORD {
            for (const auto& rule : rules) {
                if (rule.m_Adapter.QuadPart != reinterpret_cast<uintptr_t>(device) ||
                    !(rule.m_dwDirectionFlags & direction)) continue;
                if (rule.m_ValidFields & DATA_LINK_LAYER_VALID) {
                    if (rule.m_DataLinkFilter.m_Eth8023Filter.m_Protocol != 0x0800) continue;
                }
                if (rule.m_ValidFields & NETWORK_LAYER_VALID) {
                    const auto& net = rule.m_NetworkFilter.m_IPv4;
                    if (rule.m_NetworkFilter.m_dwUnionSelector != IPV4 || net.m_Protocol != protocol) continue;
                    if ((net.m_ValidFields & IP_V4_FILTER_SRC_ADDRESS) && net.m_SrcAddress.m_IpSubnet.m_Ip != htonl(ip)) continue;
                }
                if (rule.m_ValidFields & TRANSPORT_LAYER_VALID) {
                    const auto& ports = rule.m_TransportFilter.m_TcpUdp;
                    if (ports.m_ValidFields != TCPUDP_SRC_PORT || ports.m_SourcePort.m_StartRange != port) continue;
                }
                return rule.m_FilterAction;
            }
            return 0;
        };
        const auto covered = [&](HANDLE device) {
            for (auto ip : {dns, translated, 0xc6336401u, 0xc6336402u})
                assert(action(device, ip, 20000) == FILTER_PACKET_REDIRECT);
            assert(action(device, translated, 443, IPPROTO_TCP) == FILTER_PACKET_REDIRECT);
            assert(action(device, freeIp, 443, IPPROTO_TCP) == FILTER_PACKET_PASS);
            assert(action(device, freeIp, 443) == FILTER_PACKET_PASS);
            assert(action(device, freeIp, 443, IPPROTO_UDP, PACKET_FLAG_ON_SEND) == FILTER_PACKET_REDIRECT);
        };
        const auto fullCapture = [&](HANDLE device) {
            assert(!filter.PassingTcp() && !filter.PassingUdp());
            for (auto protocol : {IPPROTO_TCP, IPPROTO_UDP})
                for (auto ip : {freeIp, translated, dns})
                    for (auto direction : {PACKET_FLAG_ON_SEND, PACKET_FLAG_ON_RECEIVE})
                        assert(action(device, ip, 443, protocol, direction) == FILTER_PACKET_REDIRECT);
        };
        assert(!filter.PassingUdp());
        if (agentFiles) {
            ConfigManager saved(&logger, [](const std::string& id, miga::runtime::ProfileEndpoint& endpoint) {
                endpoint.host = "192.0.2.1";
                return id == std::string(32, 'a');
            });
            const auto reload = [&](const char* file, bool enabled) {
                assert(saved.Load(file) && saved.GetKernelRules() == enabled);
                assert(saved.GetFullRoutingProfileId().empty() && saved.GetServers().size() == 1);
                const bool domains = !saved.GetServers().front().domainRules.empty();
                assert(domains);
                apply(saved.GetKernelRules(), domains);
                pinned();
            };
            reload("pass-legacy.json", true);
            covered(adapter);
            assert(action(adapter, freeIp, 53) == FILTER_PACKET_REDIRECT);
            reload("pass-off.json", false);
            fullCapture(adapter);
            failInstall = true;
            reload("pass-on.json", true);
            failInstall = false;
            assert(!r.captureLost);
            fullCapture(adapter);
            reload("pass-off.json", false);
            reload("pass-on.json", true);
            covered(adapter);
            reload("pass-off.json", false);
        }
        apply(false, false);
        auto direct = MakePacket(false, 53010);
        direct.view.tuple.remoteIp = 0xcb007110;
        const auto fallback = r.flows.Expire(direct.view, 200, Clock::now());
        assert(fallback.action == FlowTable::Action::Send && fallback.generation && !fallback.owner);
        apply(true, false);
        pinned();
        const auto saved = lookup(direct);
        assert(saved.action == FlowTable::Action::Send && saved.generation == fallback.generation);
        apply(false, false);
        assert(lookup(direct).action == FlowTable::Action::Send);
        apply(false, false, 0, true);
        const auto afterLog = r.flows.Expire(direct.view, 202, Clock::now());
        assert(afterLog.action == FlowTable::Action::Send && afterLog.generation == fallback.generation);
        apply(true, false);
        assert(filter.PassingUdp() && filter.PassingTcp());
        covered(adapter);
        assert(action(adapter, freeIp, 53) == FILTER_PACKET_PASS);
        apply(true, true);
        assert(lookup(direct).action == FlowTable::Action::Classify);
        covered(adapter);
        assert(action(adapter, freeIp, 53) == FILTER_PACKET_REDIRECT);
        assert(r.OpenResolverPort() && filter.PassingUdp());
        const auto resolver = r.syntheticDns.Port();
        assert(resolver);
        const auto protectedPort = [&](HANDLE device) {
            for (const auto& rule : rules) {
                if (rule.m_Adapter.QuadPart != reinterpret_cast<uintptr_t>(device)) continue;
                if (rule.m_FilterAction == FILTER_PACKET_PASS) return false;
                if ((rule.m_ValidFields & TRANSPORT_LAYER_VALID) &&
                    rule.m_TransportFilter.m_TcpUdp.m_ValidFields == TCPUDP_DEST_PORT &&
                    rule.m_TransportFilter.m_TcpUdp.m_DestPort.m_StartRange == resolver) return true;
            }
            return false;
        };
        assert(protectedPort(adapter));
        apply(false, true);
        fullCapture(adapter);
        pinned();
        assert(filter.RequiresUdp(translated));
        apply(true, true);
        assert(lookup(direct).action == FlowTable::Action::Classify);
        covered(adapter);
        assert(filter.Refresh({{adapter, 7}, {second, 8}}));
        assert(!filter.PassingUdp() && r.SetPassLocked(true));
        covered(adapter);
        covered(second);
        assert(protectedPort(adapter) && protectedPort(second));
        r.splitReady = false;
        assert(r.SetPassLocked(true) && !filter.PassingUdp() && !filter.PassingTcp());
        r.splitReady = true;
        assert(r.SetPassLocked(true) && filter.PassingUdp());
        r.captureUncertain.store(true);
        assert(r.SetPassLocked(true) && !filter.PassingUdp() && !r.captureUncertain.load());
        assert(r.SetPassLocked(true) && filter.PassingUdp());
        r.diagnostics.enabled.store(true);
        assert(r.SetPassLocked(true) && !filter.PassingTcp() && !filter.PassingUdp());
        r.diagnostics.enabled.store(false);
        r.resumeAfterDiagnostics = true;
        r.MaintainCapture();
        covered(second);
        r.udpDnsReady = false;
        assert(r.SetPassLocked(true) && filter.PassingTcp() && !filter.PassingUdp());
        r.udpDnsReady = true;
        assert(r.SetPassLocked(true));
        covered(adapter);
        apply(true, true, 1);
        fullCapture(adapter);
        fullCapture(second);
        assert(!filter.RequiresUdp(translated));
        apply(true, true);
        assert(filter.PassingUdp() && action(second, translated, 443) == FILTER_PACKET_PASS);
        assert(action(second, translated, 443, IPPROTO_TCP) == FILTER_PACKET_REDIRECT);
        r.bindingsRevision.store(revision + 1);
        assert(r.SetPassLocked(true) && !filter.PassingTcp() && !filter.PassingUdp());
        assert(!r.RequireUdp(freeIp));
        r.bindingsRevision.store(revision);
        afterTableWrite = [&] { r.bindingsRevision.store(revision + 1); };
        assert(r.SetPassLocked(true) && !filter.PassingUdp() && !filter.PassingTcp());
        afterTableWrite = {};
        r.bindingsRevision.store(revision);
        failInstall = true;
        assert(r.SetPassLocked(true) && !filter.PassingUdp() && !r.captureLost);
        failInstall = false;
        fullCapture(adapter);
        fullCapture(second);
        assert(r.SetPassLocked(true) && filter.PassingUdp());
        failSecond = true;
        assert(r.RequireUdp(freeIp) && !filter.PassingUdp() && !filter.PassingTcp());
        failSecond = false;
        assert(r.SetPassLocked(true) && action(second, freeIp, 443) == FILTER_PACKET_REDIRECT);
        r.ReleaseUdp(freeIp);
        r.ReleaseTcp(translated);
        failInstall = true;
        assert(!r.SetPassLocked(false) && r.captureLost);
        failInstall = false;

        r.Stop();
        auto stopping = Fixture(logger, source);
        auto& active = *stopping;
        assert(active.filter.Bind(adapter, adapter, 7));
        active.captureManaged = active.splitReady = true;
        active.config->kernelRules = true;
        active.bindingsRevision.store(active.windowsRoutes.Revision());
        active.udpDnsReady = active.udpDns.Refresh({dns}, active);
        assert(active.SetPassLocked(true) && active.filter.PassingUdp());
        active.flows.SetUdpCoverage([](uint32_t) { return false; }, [](uint32_t) { assert(false); });
        FlowTable::CommitFailure failure;
        assert(!active.flows.CommitQueued(packet, decision, Clock::now(), &failure));
        assert(failure.action == FlowTable::FailureAction::Drop && !active.flows.Size());
        bool rewritten = false;
        afterTableWrite = [&] { rewritten = true; };
        std::thread shutdown([&] { active.Stop(); });
        shutdown.join();
        afterTableWrite = {};
        assert(!rewritten && !active.captureLost && rules.empty());
    }
