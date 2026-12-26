    static void SyntheticDnsNetworkTests(Logger& logger, ConfigManager& source) {
        auto runtime = Fixture(logger, source);
        runtime->config->dnsResolverEnabled = true;
        runtime->config->dnsResolverReserveRange = true;
        runtime->config->servers[0].rules.processRules.clear();
        runtime->config->servers[1].rules.processRules.clear();
        runtime->config->Index();
        const auto resolver = uint32_t(0xc0a80001);
        const auto shared = uint32_t(0xcb007125);
        const auto directName = "example.com";
        const auto tunnelName = "example.net";

        WSADATA winsock{};
        assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
        SyntheticDnsResolverTestAccess::StartResolver(runtime->syntheticDns);
        const auto port = runtime->syntheticDns.Port();
        assert(port != 0);
        const auto readPacket = [](Packet& packet) {
            auto& bytes = *packet.bytes;
            Write16(bytes.data() + 2, static_cast<uint16_t>(bytes.size()));
            if (bytes[9] == 17) Write16(bytes.data() + 24, static_cast<uint16_t>(bytes.size() - 20));
            assert(packet.view.Read(bytes.data(), bytes.size()));
        };
        const auto dns = [&](std::span<const uint8_t> wire, const SocketTuple& tuple, bool outbound) {
            auto packet = MakePacket(false, tuple.localPort, tuple.remotePort);
            auto& bytes = *packet.bytes;
            bytes.resize(28);
            bytes.insert(bytes.end(), wire.begin(), wire.end());
            Write32(bytes.data() + 12, tuple.localIp);
            Write32(bytes.data() + 16, tuple.remoteIp);
            packet.address.Outbound = outbound;
            readPacket(packet);
            return packet;
        };
        const auto answer = [&](const std::vector<uint8_t>& query, std::optional<uint32_t> address,
            uint32_t ttl = 60, uint8_t code = 0) {
            const auto question = ParseSyntheticDnsQuestion(std::span<const uint8_t>(query).subspan(28));
            assert(question);
            const auto wire = BuildSyntheticDnsAnswer(*question, address, code, ttl);
            return dns(wire, {17, Read32(query.data() + 16), 53, Read32(query.data() + 12),
                Read16(query.data() + 20)}, false);
        };
        const auto unwrap = [&](const std::vector<uint8_t>& outer, size_t serverId) {
            const auto& transport = runtime->config->ById(serverId)->transport;
            assert(Read32(outer.data() + 16) == ntohl(transport->destination));
            const auto state = Native(transport->session).Snapshot();
            miga::v2::Bytes result;
            assert(miga::v2::DecryptData(state->keys.dataC2S, state->keys.prefixC2S,
                outer.data() + 28, outer.size() - 28, result));
            return result;
        };
        const auto fromServer = [&](Packet response, size_t serverId) {
            const auto& transport = runtime->config->ById(serverId)->transport;
            const auto state = Native(transport->session).Snapshot();
            miga::v2::Bytes encrypted;
            const auto localIp = state->addresses.begin()->first;
            assert(miga::v2::EncryptData(state->keys.dataS2C, state->keys.prefixS2C,
                response.bytes->data(), response.bytes->size(), encrypted));
            TunnelDatagram wrapper;
            assert(wrapper.Build(encrypted.data(), encrypted.size(), transport->destination, htonl(localIp),
                state->port, transport->localPort, 1, 1500, [&](const uint8_t* data, size_t length, size_t count, bool) {
                    assert(count == 1);
                    response.bytes = std::make_shared<std::vector<uint8_t>>(data, data + length);
                    Receive(*runtime, response);
                    return true;
                }));
            Pump(*runtime);
        };
        const auto receive = [&](Packet packet) {Receive(*runtime, packet); Pump(*runtime);};
        const auto observe = [&](const Packet& packet, uint64_t endpoint, const char* name) {
            runtime->directory.Observe(packet.view.tuple,
                std::make_shared<const SocketOwner>(SocketOwner{Identity(1200, name), endpoint, 100}), Clock::now());
        };
        const auto dnsAddress = [&](uint16_t id, uint16_t port = 53000, uint32_t ttl = 60) {
            const auto& result = submissions.back();
            PacketView view;
            DnsMessage message;
            assert(Read16(result.data() + 28) == id);
            assert(Read32(result.data() + 12) == resolver && Read16(result.data() + 22) == port);
            assert(view.Read(result.data(), result.size()) && message.Read(result.data(), view));
            assert(message.addresses.size() == 1 && message.addresses.front().second == ttl);
            const auto address = message.addresses.front().first;
            assert(SyntheticDnsStore::Contains(address));
            return address;
        };
        const auto learn = [&](const char* name, uint16_t id) {
            const auto wire = BuildSyntheticDnsQuery(name, 1, id);
            auto query = dns(wire, {17, 0xc0000201, 53000, resolver, 53}, true);
            query.address.Network = {37, 9};
            if (id == 1000) observe(query, 100, "unrelated.exe");
            const auto before = submissions.size();
            receive(query);
            assert(submissions.size() == before + 3);
            const auto directQuery = submissions[before];
            const auto firstQuery = unwrap(submissions[before + 1], 1);
            const auto secondQuery = unwrap(submissions[before + 2], 2);
            receive(query);
            assert(submissions.size() == before + 3);
            fromServer(answer(secondQuery, shared), 2);
            assert(submissions.size() == before + 5);
            receive(answer(directQuery, shared));
            assert(submissions.size() == before + 5);
            fromServer(answer(firstQuery, shared), 1);
            assert(submissions.size() == before + 5);
            assert(!lastSubmissionOutbound && lastInterface.IfIdx == 37 && lastInterface.SubIfIdx == 9);
            return dnsAddress(id);
        };

        const auto directIp = learn(directName, 1000);
        auto before = submissions.size();
        const auto repeated = BuildSyntheticDnsQuery(directName, 1, 1002);
        receive(dns(repeated, {17, 0xc0000201, 53000, resolver, 53}, true));
        assert(submissions.size() == before + 3);
        receive(answer(submissions[before], shared));
        assert(submissions.size() == before + 4 && dnsAddress(1002) == directIp);

        auto direct = MakePacket(true, 53200);
        Write32(direct.bytes->data() + 16, directIp);
        readPacket(direct);
        observe(direct, 101, "unrelated.exe");
        before = submissions.size();
        receive(direct);
        assert(submissions.size() == before + 1);
        assert(Read32(submissions.back().data() + 16) == shared);
        const auto tcpReply = [&](uint16_t destinationPort, uint32_t localIp) {
            auto packet = MakePacket(true, 443, destinationPort);
            Write32(packet.bytes->data() + 12, shared);
            Write32(packet.bytes->data() + 16, localIp);
            (*packet.bytes)[33] = 0x12;
            packet.address.Outbound = 0;
            packet.address.Timestamp = 210;
            readPacket(packet);
            return packet;
        };
        auto directReply = tcpReply(53200, direct.view.tuple.localIp);
        assert(UpdateChecksums(directReply.bytes->data(), static_cast<UINT>(directReply.bytes->size()), directReply.address));
        assert(directReply.address.IPChecksum && directReply.address.TCPChecksum);
        auto expectedReply = *directReply.bytes;
        Write32(expectedReply.data() + 12, directIp);
        assert(WinDivertHelperCalcChecksums(expectedReply.data(), static_cast<UINT>(expectedReply.size()), nullptr, 0));
        receive(directReply);
        assert(submissions.back() == expectedReply);
        assert(submissions.size() == before + 2);
        assert(Read32(submissions.back().data() + 12) == directIp);

        auto split = std::make_shared<Configuration>(*runtime->config);
        ++split->version;
        split->servers[0].rules.processRules = {"chrome.exe"};
        split->servers[1].rules.processRules = {"late.exe"};
        split->Index();
        runtime->config = split;
        runtime->published.store(split);
        before = submissions.size();
        auto tunnelDns = dns(BuildSyntheticDnsQuery(tunnelName, 1, 1001), {17, 0xc0000201, 53001, resolver, 53}, true);
        observe(tunnelDns, 110, "chrome.exe");
        receive(tunnelDns);
        assert(submissions.size() == before + 3);
        const auto firstQuery = unwrap(submissions[before], 1);
        const auto directQuery = submissions[before + 1];
        const auto lateQuery = unwrap(submissions[before + 2], 2);
        fromServer(answer(firstQuery, shared), 2);
        assert(submissions.size() == before + 3);
        receive(answer(directQuery, 0xcb007180, 20));
        assert(submissions.size() == before + 4);
        fromServer(answer(firstQuery, shared, 120), 1);
        assert(submissions.size() == before + 4);
        const auto tunnelIp = dnsAddress(1001, 53001, 20);
        assert(directIp != tunnelIp);

        const uint32_t local = 0xc0000201, real = 0xcb007180;
        const auto other = [&](uint8_t protocol, uint32_t src, uint32_t dst, uint8_t type, uint16_t seq) {
            Packet packet{};
            packet.bytes = std::make_shared<std::vector<uint8_t>>(28);
            auto* data = packet.bytes->data();
            data[0] = 0x45; data[8] = 64; data[9] = protocol;
            Write16(data + 2, 28); Write32(data + 12, src); Write32(data + 16, dst);
            data[20] = type; Write16(data + 24, 1234); Write16(data + 26, seq);
            packet.address.Outbound = src == local;
            UpdateChecksums(data, 28, packet.address);
            return packet;
        };
        const auto captured = [](const Packet& packet) {
            const auto address = ToWinDivert(packet.address);
            return WinDivertHelperEvalFilter(DirectIp::Filter, packet.bytes->data(),
                static_cast<UINT>(packet.bytes->size()), &address);
        };
        auto echo = other(1, local, tunnelIp, 8, 10);
        assert(captured(echo) && !captured(other(1, local, real, 8, 10)));
        before = submissions.size();
        receive(echo);
        assert(submissions.size() == before + 1 && submissions.back() == *other(1, local, real, 8, 10).bytes);
        const auto reply = other(1, real, local, 0, 10);
        assert(captured(reply));
        auto unrelated = other(1, real, local, 0, 11);
        receive(unrelated);
        assert(submissions.back() == *unrelated.bytes);
        auto damaged = other(1, real, local, 0, 10);
        (*damaged.bytes)[22] ^= 1;
        receive(damaged);
        assert(submissions.back() == *damaged.bytes);
        receive(reply);
        assert(submissions.back() == *other(1, tunnelIp, local, 0, 10).bytes);
        receive(reply);
        assert(submissions.back() == *reply.bytes);
        receive(other(1, local, tunnelIp, 8, 12));
        const auto expiredHop = [&](const std::vector<uint8_t>& original) {
            auto error = other(1, 0xcb007110, local, 11, 0);
            auto& data = *error.bytes;
            data.insert(data.end(), original.begin(), original.end());
            Write16(data.data() + 2, static_cast<uint16_t>(data.size()));
            assert(WinDivertHelperCalcChecksums(data.data(), static_cast<UINT>(data.size()), nullptr, 0));
            return error;
        };
        receive(expiredHop(submissions.back()));
        assert(submissions.back() == *expiredHop(*other(1, local, tunnelIp, 8, 12).bytes).bytes);
        auto generic = other(47, local, tunnelIp, 0, 0);
        assert(captured(generic));
        receive(generic);
        assert(submissions.back() == *other(47, local, real, 0, 0).bytes);
        receive(other(47, real, local, 0, 0));
        assert(submissions.back() == *other(47, tunnelIp, local, 0, 0).bytes);
        before = submissions.size();
        receive(other(1, local, 0xc613fffe, 8, 13));
        assert(submissions.size() == before);

        auto pendingDns = dns(BuildSyntheticDnsQuery("pending.example", 1, 1007),
            {17, local, 53001, resolver, 53}, true);
        receive(pendingDns);
        assert(submissions.size() == before + 3);
        const auto pendingDirect = submissions[before + 1];
        fromServer(answer(unwrap(submissions[before], 1), shared), 1);
        const auto pendingIp = dnsAddress(1007, 53001);
        receive(other(1, local, pendingIp, 8, 14));
        assert(submissions.size() == before + 4);
        receive(answer(pendingDirect, real));
        assert(submissions.size() == before + 5 && submissions.back() == *other(1, local, real, 8, 14).bytes);
        receive(other(1, local, tunnelIp, 8, 15));
        receive(other(1, real, local, 0, 15));
        assert(submissions.back() == *other(1, tunnelIp, local, 0, 15).bytes);
        receive(other(1, real, local, 0, 14));
        assert(submissions.back() == *other(1, pendingIp, local, 0, 14).bytes);
        before = submissions.size();
        receive(other(47, local, pendingIp, 0, 0));
        assert(submissions.size() == before);
        receive(other(47, real, local, 0, 0));
        assert(submissions.back() == *other(47, tunnelIp, local, 0, 0).bytes);

        auto tunnel = MakePacket(true, 53201);
        Write32(tunnel.bytes->data() + 16, tunnelIp);
        readPacket(tunnel);
        observe(tunnel, 102, "chrome.exe");
        before = submissions.size();
        receive(tunnel);
        assert(submissions.size() == before + 1);
        const auto outgoing = unwrap(submissions.back(), 1);
        assert(Read32(outgoing.data() + 16) == shared && Read16(outgoing.data() + 20) == 53201);
        fromServer(tcpReply(53201, Read32(outgoing.data() + 12)), 1);
        assert(submissions.size() == before + 2);
        assert(Read32(submissions.back().data() + 12) == tunnelIp);
        receive(tunnel);
        assert(submissions.size() == before + 3);
        assert(Read32(unwrap(submissions.back(), 1).data() + 16) == shared);

        auto directSameName = MakePacket(true, 53206);
        Write32(directSameName.bytes->data() + 16, tunnelIp);
        readPacket(directSameName);
        observe(directSameName, 106, "unrelated.exe");
        receive(directSameName);
        assert(submissions.size() == before + 4 && Read32(submissions.back().data() + 16) == 0xcb007180);
        auto late = MakePacket(true, 53207);
        Write32(late.bytes->data() + 16, tunnelIp);
        readPacket(late);
        observe(late, 107, "late.exe");
        receive(late);
        assert(submissions.size() == before + 4);
        fromServer(answer(lateQuery, 0xcb007155), 2);
        assert(submissions.size() == before + 5 && Read32(unwrap(submissions.back(), 2).data() + 16) == 0xcb007155);

        const auto checkUdpChecksums = [](const std::vector<uint8_t>& datagram) {
            assert(datagram[9] == 17 && Read16(datagram.data() + 10) && Read16(datagram.data() + 26));
            auto recalculated = datagram;
            Write16(recalculated.data() + 10, 0);
            Write16(recalculated.data() + 26, 0);
            assert(WinDivertHelperCalcChecksums(recalculated.data(), static_cast<UINT>(recalculated.size()), nullptr, 0));
            assert(recalculated == datagram);
        };
        auto udp = MakePacket(false, 53205, 443);
        Write32(udp.bytes->data() + 16, tunnelIp);
        readPacket(udp);
        observe(udp, 105, "chrome.exe");
        before = submissions.size();
        receive(udp);
        assert(submissions.size() == before + 1);
        const auto outgoingUdp = unwrap(submissions.back(), 1);
        assert(Read32(outgoingUdp.data() + 16) == shared);
        checkUdpChecksums(outgoingUdp);

        auto udpReply = MakePacket(false, 443, 53205);
        Write32(udpReply.bytes->data() + 12, shared);
        Write32(udpReply.bytes->data() + 16, Read32(outgoingUdp.data() + 12));
        udpReply.address.Outbound = 0;
        udpReply.address.Timestamp = 210;
        readPacket(udpReply);
        fromServer(udpReply, 1);
        assert(submissions.size() == before + 2);
        assert(Read32(submissions.back().data() + 12) == tunnelIp);
        checkUdpChecksums(submissions.back());

        auto unknown = MakePacket(true, 53202);
        Write32(unknown.bytes->data() + 16, 0xc613ffff);
        readPacket(unknown);
        observe(unknown, 103, "unrelated.exe");
        before = submissions.size();
        receive(unknown);
        assert(submissions.size() == before);

        const auto queryName = [&](const char* name, uint16_t id) {
            receive(dns(BuildSyntheticDnsQuery(name, 1, id), {17, local, 53000, resolver, 53}, true));
        };
        const auto negative = [&](const std::vector<uint8_t>& query, uint8_t code) {
            return answer(query, std::nullopt, 0, code);
        };
        const auto checkNegative = [&](size_t index, uint16_t id, uint8_t code) {
            const auto& reply = submissions.at(index);
            assert(Read16(reply.data() + 28) == id);
            const auto parsed = ReadSyntheticDnsResponse(std::span<const uint8_t>(reply).subspan(28));
            assert(parsed && parsed->responseCode == code && parsed->addresses.empty());
        };

        queryName("wpad.example", 1004);
        assert(submissions.size() == before + 3);
        receive(negative(submissions[before], 3));
        queryName("wpad.example", 1008);
        fromServer(negative(unwrap(submissions[before + 2], 2), 3), 2);
        assert(submissions.size() == before + 3);
        fromServer(negative(unwrap(submissions[before + 1], 1), 3), 1);
        assert(submissions.size() == before + 5);
        checkNegative(before + 3, 1004, 3);
        checkNegative(before + 4, 1008, 3);

        for (const uint8_t code : {0, 2}) {
            before = submissions.size();
            queryName("empty.example", 1009);
            fromServer(negative(unwrap(submissions[before + 1], 1), code), 1);
            receive(negative(submissions[before], 3));
            assert(submissions.size() == before + 3);
            fromServer(negative(unwrap(submissions[before + 2], 2), 0), 2);
            assert(submissions.size() == before + 4);
            checkNegative(before + 3, 1009, code);
        }

        before = submissions.size();
        queryName("split.example", 1010);
        receive(negative(submissions[before], 3));
        assert(submissions.size() == before + 3);
        fromServer(answer(unwrap(submissions[before + 1], 1), shared), 1);
        assert(submissions.size() == before + 4);
        const auto splitIp = dnsAddress(1010);
        const auto connectToSplit = [&](Packet packet, uint64_t endpoint, const char* process) {
            Write32(packet.bytes->data() + 16, splitIp);
            readPacket(packet);
            observe(packet, endpoint, process);
            receive(packet);
            return packet;
        };
        const auto checkLocalError = [&](size_t length, uint8_t protocol) {
            const auto& reply = submissions.back();
            assert(!lastSubmissionOutbound && reply.size() == length && reply[9] == protocol);
            assert(Read32(reply.data() + 12) == splitIp && Read32(reply.data() + 16) == local);
            auto recalculated = reply;
            assert(WinDivertHelperCalcChecksums(recalculated.data(), static_cast<UINT>(length), nullptr, 0));
            assert(reply == recalculated);
        };
        connectToSplit(MakePacket(true, 53208, 80), 111, "unrelated.exe");
        assert(submissions.size() == before + 5);
        checkLocalError(40, 6);
        const auto& reset = submissions.back();
        assert(Read16(reset.data() + 20) == 80 && Read16(reset.data() + 22) == 53208);
        assert(reset[33] == 0x14 && Read32(reset.data() + 28) == 124);
        auto invalidSyn = MakePacket(true, 53210);
        (*invalidSyn.bytes)[33] = 0x12;
        connectToSplit(invalidSyn, 113, "unrelated.exe");
        receive(other(1, local, splitIp, 8, 16));
        assert(submissions.size() == before + 5);
        const auto deniedUdp = connectToSplit(MakePacket(false, 53209), 112, "late.exe");
        assert(submissions.size() == before + 5);
        fromServer(negative(unwrap(submissions[before + 2], 2), 0), 2);
        assert(submissions.size() == before + 6);
        checkLocalError(56, 1);
        const auto& unreachable = submissions.back();
        assert(unreachable[20] == 3 && unreachable[21] == 1);
        assert(std::equal(deniedUdp.bytes->begin(), deniedUdp.bytes->begin() + 28, unreachable.begin() + 28));
        connectToSplit(MakePacket(true, 53211), 114, "chrome.exe");
        assert(submissions.size() == before + 7 && Read32(unwrap(submissions.back(), 1).data() + 16) == shared);

        before = submissions.size();
        queryName("partial.example", 1011);
        fromServer(negative(unwrap(submissions[before + 1], 1), 2), 1);
        assert(submissions.size() == before + 3);
        receive(answer(submissions[before], shared));
        assert(submissions.size() == before + 4);
        const auto partialIp = dnsAddress(1011);
        auto failed = MakePacket(true, 53212);
        Write32(failed.bytes->data() + 16, partialIp);
        readPacket(failed);
        observe(failed, 115, "chrome.exe");
        receive(failed);
        assert(submissions.size() == before + 4);
        fromServer(negative(unwrap(submissions[before + 2], 2), 3), 2);
        assert(submissions.size() == before + 4);

        before = submissions.size();
        queryName("timeout.example", 1005);
        assert(submissions.size() == before + 3);
        const auto firstTimeoutQuery = submissions[before];
        fromServer(negative(unwrap(submissions[before + 1], 1), 3), 1);
        fromServer(negative(unwrap(submissions[before + 2], 2), 3), 2);
        assert(submissions.size() == before + 3);
        SyntheticDnsResolver::Outputs retries;
        const auto retryTime = Clock::now() + std::chrono::milliseconds(2100);
        runtime->syntheticDns.Cleanup(retryTime, *runtime->config, runtime->buffers, retries);
        const auto retried = std::find_if(retries.begin(), retries.end(), [&](const auto& item) {
            return item.route.kind == FlowRoute::Kind::Direct &&
                std::equal(item.packet.bytes->begin() + 28, item.packet.bytes->end(),
                    firstTimeoutQuery.begin() + 28, firstTimeoutQuery.end());
        });
        assert(retried != retries.end() && retried->packet.address.Outbound);
        assert(Read16(retried->packet.bytes->data() + 20) == port);
        retries.clear();
        runtime->syntheticDns.Cleanup(retryTime + std::chrono::milliseconds(500), *runtime->config, runtime->buffers, retries);
        assert(retries.empty());
        SyntheticDnsResolver::Outputs expired;
        runtime->syntheticDns.Cleanup(Clock::now() + std::chrono::seconds(4), *runtime->config, runtime->buffers, expired);
        assert(expired.size() == 1);
        const auto& failure = *expired.front().packet.bytes;
        assert(Read16(failure.data() + 28) == 1005 && (failure[31] & 15) == 2);

        before = submissions.size();
        using Access = miga::v2::ProtocolV2SessionTestAccess;
        auto& firstSession = Native(runtime->config->ById(1)->transport->session);
        auto& secondSession = Native(runtime->config->ById(2)->transport->session);
        const auto checkLoss = [&] {
            runtime->nextDnsCheck = {};
            runtime->DnsWait();
            Pump(*runtime);
            assert(runtime->sessionWaiting.empty() && runtime->routeWaiting.empty());
        };
        const auto connect = [&](uint32_t ip, uint16_t sourcePort, const char* process) {
            auto packet = MakePacket(true, sourcePort);
            Write32(packet.bytes->data() + 16, ip);
            readPacket(packet);
            observe(packet, sourcePort, process);
            receive(packet);
        };

        queryName("lost.example", 1100);
        assert(submissions.size() == before + 3);
        receive(negative(submissions[before], 3));
        fromServer(negative(unwrap(submissions[before + 2], 2), 3), 2);
        assert(submissions.size() == before + 3);
        Access::Disconnect(firstSession);
        checkLoss();
        assert(submissions.size() == before + 4);
        checkNegative(before + 3, 1100, 3);

        before = submissions.size();
        queryName("single.example", 1101);
        assert(submissions.size() == before + 2);
        const auto liveQuery = unwrap(submissions[before + 1], 2);
        receive(answer(submissions[before], shared));
        const auto singleIp = dnsAddress(1101);
        fromServer(answer(liveQuery, 0xcb007156), 2);
        connect(singleIp, 53300, "late.exe");
        assert(submissions.size() == before + 4 && Read32(unwrap(submissions.back(), 2).data() + 16) == 0xcb007156);
        connect(singleIp, 53301, "chrome.exe");
        assert(submissions.size() == before + 5 && !lastSubmissionOutbound && submissions.back()[33] == 0x14);

        before = submissions.size();
        queryName("during.example", 1102);
        receive(answer(submissions[before], shared));
        const auto duringIp = dnsAddress(1102);
        connect(duringIp, 53302, "late.exe");
        assert(submissions.size() == before + 3);
        Access::Disconnect(secondSession);
        checkLoss();
        assert(submissions.size() == before + 4 && !lastSubmissionOutbound && submissions.back()[33] == 0x14);

        before = submissions.size();
        queryName("offline.example", 1103);
        assert(submissions.size() == before + 1 && Read32(submissions.back().data() + 16) == resolver);
        receive(answer(submissions[before], shared));
        const auto offlineIp = dnsAddress(1103);
        connect(offlineIp, 53303, "unrelated.exe");
        assert(submissions.size() == before + 3 && Read32(submissions.back().data() + 16) == shared);
        connect(offlineIp, 53304, "late.exe");
        assert(submissions.size() == before + 4 && !lastSubmissionOutbound && submissions.back()[33] == 0x14);
        queryName("absent.example", 1104);
        receive(negative(submissions[before + 4], 3));
        assert(submissions.size() == before + 6);
        checkNegative(before + 5, 1104, 3);

        SyntheticDnsResolver::Outputs offlineRetries;
        runtime->syntheticDns.Cleanup(Clock::now() + std::chrono::milliseconds(2100), *runtime->config,
            runtime->buffers, offlineRetries);
        assert(offlineRetries.empty());
        Access::Ready(firstSession, 20001);
        before = submissions.size();
        runtime->DrainSessions();
        connect(offlineIp, 53305, "chrome.exe");
        assert(submissions.size() == before + 1);
        fromServer(answer(unwrap(submissions.back(), 1), shared), 1);
        assert(submissions.size() == before + 2 && Read32(unwrap(submissions.back(), 1).data() + 16) == shared);

        before = submissions.size();
        auto race = dns(BuildSyntheticDnsQuery("race.example", 1, 1105), {17, local, 53000, resolver, 53}, true);
        Receive(*runtime, race);
        std::function<void()> classify;
        assert(runtime->classifierCommands.Pop(classify));
        classify();
        Access::Disconnect(firstSession);
        Pump(*runtime);
        assert(runtime->sessionWaiting.empty() && submissions.size() == before + 1);
        receive(negative(submissions[before], 3));
        checkNegative(before + 1, 1105, 3);

        Access::Ready(firstSession, 20001);
        Access::Ready(secondSession, 20002);
        before = submissions.size();
        runtime->DrainSessions();
        auto savedRoute = runtime->routes.extract(1);
        queryName("route.example", 1106);
        assert(runtime->routeWaiting.empty() && submissions.size() == before + 2);
        runtime->routes.insert(std::move(savedRoute));
        receive(negative(submissions[before], 3));
        fromServer(negative(unwrap(submissions[before + 1], 2), 3), 2);
        checkNegative(before + 2, 1106, 3);

        before = submissions.size();
        auto full = std::make_shared<Configuration>(*runtime->config);
        ++full->version;
        full->fullRoutingServerId = 2;
        full->dnsResolverEnabled = false;
        runtime->config = full;
        runtime->published.store(full);
        receive(echo);
        assert(submissions.size() == before);
        receive(dns(BuildSyntheticDnsQuery(tunnelName, 1, 1003), {17, 0xc0000201, 53000, resolver, 53}, true));
        assert(submissions.size() == before + 1);
        const auto fullQuery = unwrap(submissions.back(), 2);
        assert(Read16(fullQuery.data() + 20) == 53000);
        assert(Read16(fullQuery.data() + 28) == 1003);
        Access::Disconnect(secondSession);
        receive(dns(BuildSyntheticDnsQuery(tunnelName, 1, 1107), {17, local, 53000, resolver, 53}, true));
        assert(submissions.size() == before + 1 && runtime->sessionWaiting.size() == 1);

        runtime->Stop();
        assert(runtime->syntheticDns.Port() == 0);
        WSACleanup();
    }
