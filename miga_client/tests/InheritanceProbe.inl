    static int InheritanceProbe(int argc, char** argv) {
        WSADATA wsa{};
        Check(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
        if (argc == 5) {
            auto parent = reinterpret_cast<HANDLE>(_strtoui64(argv[3], nullptr, 10));
            if (parent && WaitForSingleObject(parent, 5000) != WAIT_OBJECT_0) return 2;
            if (parent) CloseHandle(parent);
            const auto port = atoi(argv[4]);
            bool tcp = port % 2 == 0;
            SOCKET s = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
            sockaddr_in target{};
            target.sin_family = AF_INET;
            target.sin_addr.s_addr = htonl(0xcb007101);
            target.sin_port = htons(static_cast<u_short>(port));
            u_long on = 1;
            ioctlsocket(s, FIONBIO, &on);
            connect(s, reinterpret_cast<sockaddr*>(&target), sizeof(target));
            if (!tcp) send(s, "x", 1, 0);
            WaitForSingleObject(reinterpret_cast<HANDLE>(_strtoui64(argv[2], nullptr, 10)), 8000);
            closesocket(s);
            return 0;
        }
        auto launch = [](const std::string& exe, std::string args) {
            STARTUPINFOA startup{};
            startup.cb = sizeof(startup);
            PROCESS_INFORMATION info{};
            auto command = exe + " " + args;
            Check(CreateProcessA(nullptr, command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                nullptr, nullptr, &startup, &info) != FALSE, "CreateProcess");
            CloseHandle(info.hThread);
            return info.hProcess;
        };
        if (argc == 4) {
            HANDLE parent = nullptr;
            Check(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &parent,
                SYNCHRONIZE, TRUE, 0) != FALSE, "DuplicateHandle");
            if (std::string_view(argv[1]) == "--grandparent")
                CloseHandle(launch("middle38.exe", std::string("--parent ") + argv[2] + " " + argv[3]));
            else if (std::string_view(argv[1]) == "--live") {
                CloseHandle(launch("child38.exe", std::string("--child ") + argv[2] + " 0 " + argv[3]));
                WaitForSingleObject(reinterpret_cast<HANDLE>(_strtoui64(argv[2], nullptr, 10)), 8000);
            } else
                CloseHandle(launch("child38.exe", std::string("--child ") + argv[2] + " " +
                    std::to_string(reinterpret_cast<uintptr_t>(parent)) + " " + argv[3]));
            return 0;
        }
        Logger logger;
        logger.enable(LOGGER_LEVEL_NONE, false);
        ConfigManager source(&logger);
        auto history = ProcessHistory::Start();
        Check(history != nullptr, "ETW start");
        const auto network = WinDivertOpen("outbound and ip.DstAddr == 203.0.113.1 and ((tcp.Syn and tcp.DstPort >= 38100 and tcp.DstPort < 38200) or (udp.DstPort >= 38100 and udp.DstPort < 38200))",
            WINDIVERT_LAYER_NETWORK, 123, WINDIVERT_FLAG_RECV_ONLY);
        Check(network != INVALID_HANDLE_VALUE, "WinDivert NETWORK");
        const auto sockets = WinDivertOpen("event == CONNECT and remotePort >= 38100 and remotePort < 38200",
            WINDIVERT_LAYER_SOCKET, 123, WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        Check(sockets != INVALID_HANDLE_VALUE, "WinDivert SOCKET");
        auto receive = [](HANDLE handle, WINDIVERT_ADDRESS& address, void* bytes, UINT capacity) {
            OVERLAPPED op{};
            op.hEvent = CreateEvent(nullptr, TRUE, FALSE, nullptr);
            DWORD length = 0;
            UINT size = sizeof(address);
            if (!WinDivertRecvEx(handle, bytes, capacity, nullptr, 0, &address, &size, &op)) {
                Check(GetLastError() == ERROR_IO_PENDING, "receive");
                Check(WaitForSingleObject(op.hEvent, 6000) == WAIT_OBJECT_0, "capture timeout");
            }
            Check(GetOverlappedResult(handle, &op, &length, TRUE) != FALSE, "capture failed");
            CloseHandle(op.hEvent);
            return length;
        };
        SECURITY_ATTRIBUTES attr{sizeof(attr), nullptr, TRUE};
        for (int i = 0; i < 60; ++i) {
            const int port = 38100 + i;
            const int mode = i / 2 % 6;
            const unsigned expected = mode == 1 ? 0 : mode == 2 || mode == 4 ? 2 : 1;
            auto runtime = Fixture(logger, source);
            auto current = runtime->config;
            current->servers[0].rules.processRules = {"launcher38.exe"};
            if (mode != 1) current->servers[0].rules.childProcesses = {"launcher38.exe"};
            if (mode == 2) current->servers[1].rules.processRules = {"child38.exe"};
            if (mode == 4) {
                current->servers[1].rules.processRules = {"middle38.exe"};
                current->servers[1].rules.childProcesses = {"middle38.exe"};
            }
            current->Index();
            if (!current->childProcesses.empty()) current->history = history;
            HANDLE done = CreateEvent(&attr, TRUE, FALSE, nullptr);
            HANDLE launcher = launch("launcher38.exe", std::string(mode == 5 ? "--live " : mode >= 3 ? "--grandparent " : "--parent ") +
                std::to_string(reinterpret_cast<uintptr_t>(done)) + " " + std::to_string(port));
            WINDIVERT_ADDRESS event{};
            do { receive(sockets, event, nullptr, 0); } while (event.Socket.RemotePort != port);
            auto identity = LoadWindowsProcessIdentity(event.Socket.ProcessId);
            Check(identity && identity->Name() == "child38.exe", "child identity");
            Packet packet;
            packet.bytes = std::make_shared<std::vector<uint8_t>>(2048);
            do {
                WINDIVERT_ADDRESS address{};
                auto length = receive(network, address, packet.bytes->data(), 2048);
                packet.address = FromWinDivert(address);
                Check(packet.view.Read(packet.bytes->data(), length), "packet parse");
            } while (packet.view.tuple.remotePort != port);
            packet.bytes->resize(packet.view.length);
            packet.received = Clock::now();
            Check(i % 2 ? packet.view.tuple.protocol == 17 : packet.view.syn, "first packet");
            Check(WaitForSingleObject(launcher, 0) == (mode == 5 ? WAIT_TIMEOUT : WAIT_OBJECT_0), "launcher state");
            CloseHandle(launcher);
            Check(event.Socket.LocalPort == packet.view.tuple.localPort, "wrong port");
            runtime->directory.Observe(packet.view.tuple, std::make_shared<const SocketOwner>(SocketOwner{
                identity, event.Socket.EndpointId, event.Timestamp, false, SocketOrigin::Connect, event.Socket.ParentEndpointId}), Clock::now());
            for (auto& server : current->servers)
                miga::v2::ProtocolV2SessionTestAccess::Ready(Native(server.transport->session),
                    server.rules.portStart, false, packet.view.tuple.localIp);
            submissions.clear();
            Receive(*runtime, packet);
            Pump(*runtime);
            std::function<void()> work;
            while (runtime->windowsCommands.Pop(work)) { work(); Pump(*runtime); }
            if (submissions.empty()) {
                bool pending = false;
                auto match = history->Match(*identity, current->childProcesses, pending);
                auto route = runtime->flows.Lookup(packet.view, packet.address.Timestamp, Clock::now());
                std::cout << "owner=" << bool(runtime->directory.Find(packet.view.tuple, packet.address.Timestamp, packet.view.syn, Clock::now()))
                    << " match=" << match << " pending=" << pending << " queue=" << runtime->pendingPackets
                    << " drop=" << runtime->dropped << " route=" << route.route.serverId << " reason=" << route.reason
                    << " session=" << runtime->sessionWaiting.size() << " interface=" << runtime->routeWaiting.size() << std::endl;
            }
            if (mode == 0) {
                bool pending = false;
                ProcessIdentity reused(identity->pid, [] {return true;}, [] {return "child38.exe";}, identity->created + 1);
                Check(history->Match(reused, current->childProcesses, pending).empty(), "PID reuse");
                if (i == 0) {
                    auto restarted = ProcessHistory::Start();
                    Check(restarted && restarted->Match(*identity, current->childProcesses, pending).empty(), "history restart");
                }
            }
            SetEvent(done);
            CloseHandle(done);
            const auto dst = submissions.empty() ? 0 : Read32(submissions.front().data() + 16);
            std::cout << port << " mode=" << mode << " dst=" << std::hex << dst << std::dec <<
                " us=" << std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - packet.received).count() << std::endl;
            Check(submissions.size() == 1 && dst == (expected ? 0xc6336400u + expected : 0xcb007101u), "first packet route");
        }
        WinDivertClose(sockets);
        WinDivertClose(network);
        return 0;
    }
