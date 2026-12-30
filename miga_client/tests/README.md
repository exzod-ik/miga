# Client regression tests

See [CPU measurements on an isolated VM](../../tests/performance/README.md) for the separate A/A and A/B procedure.

### Optional Windows VM inheritance test

Use an isolated Windows VM with explicit approval to load WinDivert. The normal test run skips this probe. Place the x64 network runtime test executable in a dedicated working directory with WinDivert.dll, WinDivert64.sys and the matching Visual C++ runtime. Make three copies of the executable named `launcher38.exe`, `middle38.exe` and `child38.exe` in that directory. Run `network-runtime-tests.exe --inheritance-vm` there as administrator.

The probe uses real ETW and WinDivert SOCKET and NETWORK events for 60 first packets to the documentation address 203.0.113.1 on ports 38100–38159. It checks direct output and two tunnel destinations at the mock send boundary. It covers a terminated launcher, inheritance off, a child override, a terminated intermediate process, nearest ancestor priority and a live launcher. It also checks a mismatched creation time for the same PID and a new ETW session without prior history. Remove the temporary driver registration and probe files after testing if the test created them.

### Windows TCP and UDP PASS integration

From an x64 Visual Studio Developer PowerShell with `MigaNdisApiDirectory` set, run `./miga_client/tests/test-pass-integration.ps1`. The script uses an isolated workspace under `Build/.work`. It requires the local WinDivert import library and DLL, the .NET SDK and read access to the Windows UDP owner table.

The agent tests save a synthetic legacy configuration and both explicit settings. The native test loads the same files through ConfigManager and applies the resulting options to a simulated runtime with active translated TCP and UDP flows. It checks generation continuity, DNS and server exceptions, both traffic directions, fallback after a failed table write, explicit re-enabling and Full routing. The script also runs the standalone switch, packet queue and UDP coverage suites. Service control and WinpkFilter are simulated. The tests do not establish live driver delivery or performance.

### Windows Split lab tests

From an x64 Visual Studio Developer PowerShell, set `MigaNdisApiDirectory` to the NDISAPI SDK source directory used for the [lab builds](../../tests/performance/README.md). Run the socket generation and filter table tests together in the TCP-only reference configuration.

```powershell
.\miga_client\tests\test-split-lab.ps1
```

The tests use an isolated directory under `Build\.work` and a simulated filter driver. They do not start a service, load a driver, or verify live packet delivery. The standard suite below uses the normal build settings.

The lab tests also check that incoming traffic cannot refresh ordinary DIRECT routes, the 124-minute TCP probe preserves the route while Windows confirms its state, and a cached address cannot collide with a reverse translation. The clock is advanced in the tests. Build `NetworkRuntimeTests` with the normal client settings and run `--packet-delay` to exercise policy changes before and after a queued send. The first UDP datagram uses the new policy while the established TCP generation keeps its route.

The same packet-delay run checks that the prototype withholds a synthetic TCP SYN until capture is confirmed, translates the first SYN-ACK and rejects a switch to Full when capture cannot be verified. The state tests cover a failed translation replacement and reference release.

For the adapter tests, build `WinpkFilterTests.cpp` with the command from `build-winpkfilter.cmd`. The simulated driver checks the priority of source TCP redirects over receive-only IPv4 TCP PASS, preservation of the standard rules, adapter changes, failed updates and recovery. Live delivery and the continuity of table replacement require a separate isolated test.

The standard build covers TCP and UDP PASS. The simulated adapter tests check port exceptions, independent TCP and UDP references, batch cleanup and recovery after one adapter rejects a rule. Use `/DMIGA_LAB_TCP_ONLY=1` on all translation units to check the TCP-only reference against the same simulator.

On Windows the kernel rules setting defaults to enabled when `experimental_kernel_rules` is absent. An explicit `false` selects full capture. An unavailable DNS snapshot keeps UDP captured. For a TCP-only reference client use `/p:MigaKernelRulesDiagnostic=true /p:MigaUdpPassLab=false`. Functional fault injection requires the separate `MigaUdpFunctionalLab` switch and is excluded from ordinary builds.

For the offline MIGA-2.51 switch test, use the NetworkRuntimeTests compiler command below with an additional `/DMIGA_UDP_RUNTIME_TEST=1` and omit the NDISAPI implementation source `ndisapi.cpp`. Keep its SDK headers. The test binary provides the simulated table and adapter functions. Run `network-runtime-tests.exe --udp-switch` in a separate Build directory. This exercises live flow protection, DNS port opening, adapter changes, interrupted table updates, Full, diagnostics and fallback. It does not load a driver. Use the normal test build for the other routing suites.

For MIGA-2.48 through MIGA-2.50, build the NetworkRuntimeTests target from `run-tests.cmd` with the standard client settings. Run `network-runtime-tests.exe --udp-coverage` and the default routing suite. The targeted suite covers server ownership and rollback, rejection of unprotected queued UDP, DNS, translation checksums, tunnel decoding and control. It uses simulated packet output. The Full routing fixture needs a local loopback socket and read access to the Windows UDP owner table. Run `RuntimeStateTests` with standard settings for the UDP lifetime cases. Build `UdpDnsCoverageTests.cpp` with the client and Shared include paths, C++20 and ws2_32.lib, and run it with standard settings and with `/DMIGA_LAB_TCP_ONLY=1`. The tests use simulated resolver lists and advance the expiry clock directly.

### Standard suite

From an x64 Visual Studio Developer Command Prompt:

```bat
miga_client\tests\run-tests.cmd
```

The script builds and runs tests sequentially under Build/tests; tests sharing object filenames must not be built concurrently. No service or WinDivert driver is started. NetworkRuntimeTests substitute receive/send/completion APIs and keep their fixtures and log under Build/tests/runtime. Other configuration/log fixtures also stay under Build/tests.

| Test | Coverage |
| --- | --- |
| RuntimeStateTests | Current SocketDirectory/FlowTable: PID 4 suppression, CLOSE and owner removal, same/different SYN sequence, new EndpointId and wildcard local IP, late ACK, startup direct routes, FIN/RST timers, wrong-server inbound activity, UDP multiple peers/reuse, removed servers, idle probes and stale results. |
| NetworkQueueTests | Current RuntimeMailbox: bounded backpressure, ownership transfer, stop/reset, event wakeup, 10,000 ordered concurrent items, delay accounting; IPv4 batch boundaries, maximum length, IHL and truncated TCP parsing. |
| ProcessIdentityTests | PID reuse, retained process identity across queued work, concurrent name cache, retry after failure, bounded eviction/cleanup and real Windows process handles. |
| RoutingIndexTests | Range normalization against linear lookup, edge addresses, configuration parsing and replacement, failed load preserving prior configuration. |
| NetworkRuntimeTests | Production runtime with substituted WinDivert API: process isolation, owner deadlines, FIFO, tunnel wire round trip and reverse IP, route unavailability/recovery, direct DNS reinjection, private resolver routing in split and full modes, DNS replies in both orders, multiple A records, ID collision isolation, TTL, process/static/dynamic priority, server reorder, reload barrier, idle wakeup, cancellation and repeated network-loop stop/start. |
| LoggerTests | Sync/async recording, captured timestamps, escaping, concurrent aggregates, queue overflow and level change without file truncation. |
| PacketBufferPoolTests | Size classes, reuse, source preservation, cross-thread returns and buffers surviving pool destruction. |
| ServiceLifecycleTests | SCM command dispatch, service status transitions, rejection during shutdown and final error reporting. |
| TunnelControlTests | Idle startup, retry after missing configuration, DNS flush ordering on start, reload, stop and shutdown, failed flush and receipt lifetime. Uses a simulated network runtime and DNS API. |
| TunnelSendTests | MTU fragmentation, checksums, asynchronous completion/error/cancellation, slot lifetime, batch limits, partial flush and restart. |

После сборки запустите из корня репозитория `Build\tests\network-runtime-tests.exe --benchmark`. Тест измеряет путь от входа в PacketReceived до синхронной подмены WinDivertSendEx для установленных IPv4-потоков TCP и UDP, отдельно для исходящего и входящего трафика через VPS и напрямую. При включённом резолвере используется готовое соответствие виртуального и реального IP. Размеры IP-пакетов — 40 и 1400 байт, пачка — 64 пакета. После 64 прогревочных пачек выводятся медиана и 95-й процентиль среднего времени на пакет в пачке. По умолчанию флаги валидности контрольных сумм сброшены. Параметр `--benchmark-valid-checksums` измеряет случай, когда суммы уже вычислены до перехвата. Сравнивайте сборки с одинаковой оптимизацией при одинаковой загрузке машины.

Old architecture tests have been removed after migrating relevant regression cases to the current runtime and mailbox. The pre-cleanup source snapshot is in Artifacts/previous-builds/backups/before-legacy-cleanup-20261104-005019.

See [../ARCHITECTURE.md](../ARCHITECTURE.md) for the current thread ownership and limits. Native capture, real startup snapshot races, interface-change notifications, driver fragment reassembly, MSI installation and actual CPU/latency improvement require live verification. Windows test builds do not prove Linux toolchain compatibility.

Миграция Windows: `dotnet run --project "MIGA Agent/tests/InvitationTests.csproj" -c Release` проверяет перенос правил и глобальных настроек, состояния приглашений, повторную загрузку, отклонение повреждённых данных и атомарную запись на изолированных файлах. RoutingIndexTests проверяет отключение транспортов при requires_invitation, отклонение противоречивых состояний и восстановление маршрутов после импорта всех профилей.

Авторизация диагностики: ProtocolV2SessionTests проверяет DiagnosticOpen/DiagnosticReply через настоящий loopback Noise-сеанс. `dotnet run --project miga_diagnostics/tests/LocalDiagnosticsTests.csproj -c Release` проверяет локальные capture/route без авторизации, пропуск серверных проб и отсутствие открытия серверного канала при локальном выборе; используется уникальный тестовый named pipe, рабочая служба и сеть не затрагиваются. Тесты Agent проверяют совпадение, подмену и неверный формат отпечатка TLS.

Profile pipe delivery regression (Windows, isolated unique pipe, no installed service):

    miga_client\tests\run-v2-profile-pipe-tests.cmd

Runs the production profile server loop with a test pipe name and test-user ACL. Checks delayed reads after the server closes its handle, repeated listeners, a disconnected peer, and bounded stop while waiting for a request or connection. It does not load or save real profiles.
