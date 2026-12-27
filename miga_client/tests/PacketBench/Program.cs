using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

enum Mode { Baseline, Pass, NdisIn, NdisBoth, DivertIn, DivertBoth }

[StructLayout(LayoutKind.Sequential)]
sealed class Stats
{
    public long inbound, outbound, bytesIn, bytesOut, reads, writesIn, writesOut;
    public long readTicks, inTicks, outTicks, kernel, user, cycles;
    public long hitsIn, hitsOut, bad, failed, error, cleanup, unexpected, activeTicks, matchedBytesIn;
}

static class Program
{
    const string Host = "speed.cloudflare.com";
    const int MiB = 1024 * 1024;
    const int Size = 32 * MiB;
    static readonly Mode[] Plan = [Mode.Baseline, Mode.Pass, Mode.NdisIn, Mode.DivertIn, Mode.NdisBoth, Mode.DivertBoth];
    static readonly JsonSerializerOptions Format = new() { IncludeFields = true, WriteIndented = true };
    static readonly CancellationTokenSource Abort = new();
    static nint library;

    [DllImport("PacketCapture", ExactSpelling = true)]
    static extern int StructureTest(int size);
    [DllImport("PacketCapture", ExactSpelling = true, CharSet = CharSet.Ansi)]
    static extern int Capture(Mode mode, uint ip, ushort port, string adapter, nint dll,
        SafeHandle ready, SafeHandle stop, [In, Out] Stats stats);
    [DllImport("kernel32.dll")]
    static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

    record Snapshot(long Time, long Idle, long Kernel, long User, long Test, long Miga, long AdGuard)
    {
        static long Cpu(string name)
        {
            long result = 0;
            foreach (var p in Process.GetProcessesByName(name))
            {
                using (p)
                {
                    try { result += p.TotalProcessorTime.Ticks; }
                    catch { return -1; }
                }
            }
            return result;
        }

        public static Snapshot Take()
        {
            using var self = Process.GetCurrentProcess();
            var miga = Cpu("miga_client");
            var adguard = Cpu("AdguardSvc");
            if (!GetSystemTimes(out long idle, out long kernel, out long user)) throw new InvalidOperationException();
            return new(Stopwatch.GetTimestamp(), idle, kernel, user, self.TotalProcessorTime.Ticks, miga, adguard);
        }

        public object Compare(Snapshot end, Stats s)
        {
            long total = end.Kernel - Kernel + end.User - User;
            long idle = end.Idle - Idle;
            long packets = s.inbound + s.outbound;
            double? Percent(long value) => total > 0 && value >= 0 ? Math.Round(100.0 * value / total, 4) : null;
            double? ProcessPercent(long start, long finish) => start > 0 && finish > 0 ? Percent(finish - start) : null;
            return new {
                elapsedSec = Stopwatch.GetElapsedTime(Time, end.Time).TotalSeconds,
                systemBusyPct = Percent(total - idle), systemKernelBusyPct = Percent(end.Kernel - Kernel - idle),
                benchIncludingWorkerPct = Percent(end.Test - Test), migaPct = ProcessPercent(Miga, end.Miga),
                adGuardPct = ProcessPercent(AdGuard, end.AdGuard),
                workerPct = Percent(s.kernel + s.user), workerKernelPct = Percent(s.kernel),
                workerKernelMs = s.kernel / 10000.0, workerUserMs = s.user / 10000.0,
                workerUsPerPacket = packets > 0 ? (double?)((s.kernel + s.user) / (10.0 * packets)) : null,
                workerCyclesPerPacket = packets > 0 ? (double?)s.cycles / packets : null
            };
        }
    }

    sealed class Result(Mode stage)
    {
        public string mode = stage.ToString();
        public string status = "Pending";
        public int nativeCode;
        public int httpCode;
        public long received;
        public double bodySec;
        public double MiBps => bodySec > 0 ? Math.Round(received / bodySec / MiB, 3) : 0;
        public Stats stats = new();
        public object? cpu;
    }

    static async Task Download(Socket socket, int target, Result row, CancellationToken token)
    {
        int calls = 0;
        using var handler = new SocketsHttpHandler {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectCallback = (_, _) => {
                if (Interlocked.Increment(ref calls) != 1) throw new IOException();
                return ValueTask.FromResult<Stream>(new NetworkStream(socket, false));
            }
        };
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{Host}/__down?bytes={target}") {
            Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        request.Headers.CacheControl = new() { NoCache = true };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        row.httpCode = (int)response.StatusCode;
        if (row.httpCode != 200 || response.Content.Headers.ContentLength is long len && len != target)
            throw new InvalidDataException();
        using var stream = await response.Content.ReadAsStreamAsync(token);
        byte[] buffer = new byte[65536];
        var watch = Stopwatch.StartNew();
        while (row.received < target)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, target - (int)row.received)), token);
            if (n == 0) throw new EndOfStreamException();
            row.received += n;
            int wait = (int)(row.received * 1000 / (10 * MiB) - watch.ElapsedMilliseconds);
            if (wait >= 5) await Task.Delay(wait, token);
        }
        row.bodySec = watch.Elapsed.TotalSeconds;
    }

    static async Task<Result> RunStage(Mode mode, IPAddress peer, int target)
    {
        var row = new Result(mode);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(Abort.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(25));
        var token = deadline.Token;
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
            { ExclusiveAddressUse = true, NoDelay = true, ReceiveBufferSize = 256 * 1024 };
        using var ready = new ManualResetEvent(false);
        using var stop = new ManualResetEvent(false);
        Task<int>? worker = null;
        Snapshot? first = null;
        try
        {
            socket.Bind(new IPEndPoint(IPAddress.Any, 0));
            await socket.ConnectAsync(peer, 443, token);
            var local = (IPEndPoint)socket.LocalEndPoint!;
            if (mode != Mode.Baseline)
            {
                var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(a =>
                    a.GetIPProperties().UnicastAddresses.Any(ip => ip.Address.Equals(local.Address)));
                string guid = Guid.Parse(adapter.Id).ToString("D");
                uint address = BitConverter.ToUInt32(local.Address.GetAddressBytes());
                worker = Task.Factory.StartNew(() => Capture(mode, address, (ushort)local.Port, guid, library,
                    ready.SafeWaitHandle, stop.SafeWaitHandle, row.stats), CancellationToken.None,
                    TaskCreationOptions.LongRunning, TaskScheduler.Default);
                while (!ready.WaitOne(10))
                {
                    if (worker.IsCompleted) return row;
                    token.ThrowIfCancellationRequested();
                }
            }
            first = Snapshot.Take();
            await Download(socket, target, row, token);
            row.status = "OK";
        }
        catch (OperationCanceledException) { row.status = Abort.IsCancellationRequested ? "Cancelled" : "Timeout"; }
        catch (Exception e) { row.status = e.GetBaseException().GetType().Name; }
        finally
        {
            stop.Set();
            if (worker != null) row.nativeCode = await worker;
            if (first != null) row.cpu = first.Compare(Snapshot.Take(), row.stats);
            if (row.stats.cleanup != 0) row.status = "CleanupFailed";
            else if (row.nativeCode != 0) row.status = "DriverError";
        }
        if (row.status == "OK" && mode != Mode.Baseline)
        {
            if (mode == Mode.Pass ? row.stats.matchedBytesIn < target * 0.95 || row.stats.hitsOut == 0 :
                row.stats.bytesIn < target * 0.95 || (mode is Mode.NdisBoth or Mode.DivertBoth && row.stats.outbound == 0))
                row.status = "CoverageUnverified";
        }
        return row;
    }

    static nint LoadWinDivert()
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "M.I.G.A", "WinDivert.dll");
        if (!File.Exists(path)) return 0;
        using var file = File.OpenRead(path);
        if (Convert.ToHexString(SHA256.HashData(file)) != "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2")
            return 0;
        return NativeLibrary.Load(path);
    }

    static readonly System.Net.IPNetwork Synthetic = System.Net.IPNetwork.Parse("198.18.0.0/15");
    static readonly System.Net.IPNetwork[] Excluded = new[] {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"
    }.Select(System.Net.IPNetwork.Parse).ToArray();

    static bool PublicV4(IPAddress ip) => ip.AddressFamily == AddressFamily.InterNetwork &&
        !Synthetic.Contains(ip) && !Excluded.Any(network => network.Contains(ip));

    static async Task<(IPAddress Peer, bool SyntheticDns)> Resolve()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Abort.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        var addresses = await Dns.GetHostAddressesAsync(Host, AddressFamily.InterNetwork, timeout.Token);
        bool synthetic = addresses.Any(Synthetic.Contains);
        if (!synthetic && addresses.FirstOrDefault(PublicV4) is { } peer) return (peer, false);
        using var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false })
            { MaxResponseContentBufferSize = 65536 };
        client.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
        using var reply = await client.GetAsync($"https://cloudflare-dns.com/dns-query?name={Host}&type=A", timeout.Token);
        reply.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await reply.Content.ReadAsByteArrayAsync(timeout.Token));
        var root = document.RootElement;
        if (root.GetProperty("Status").GetInt32() == 0 && root.TryGetProperty("Answer", out var answers))
            foreach (var answer in answers.EnumerateArray())
                if (answer.GetProperty("type").GetInt32() == 1 &&
                    string.Equals(answer.GetProperty("name").GetString()?.TrimEnd('.'), Host, StringComparison.OrdinalIgnoreCase) &&
                    IPAddress.TryParse(answer.GetProperty("data").GetString(), out var ip) && PublicV4(ip))
                    return (ip, synthetic);
        throw new InvalidDataException();
    }

    static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        try
        {
            if (StructureTest(Marshal.SizeOf<Stats>()) != 1) throw new InvalidDataException();
            library = LoadWinDivert();
            using (var ready = new ManualResetEvent(false))
            using (var stop = new ManualResetEvent(true))
            {
                var test = new Stats();
                if (Capture(Mode.Baseline, 0x0100007f, 54321, "", library, ready.SafeWaitHandle, stop.SafeWaitHandle, test) != 0
                    || test.matchedBytesIn != 54321 || !ready.WaitOne(0)) throw new InvalidDataException();
            }
            if (args is ["--self-test"] or ["--smoke"])
            {
                Console.WriteLine($"Native ABI OK, WinDivert filter check = {library != 0}");
                var s = Snapshot.Take();
                var output = args[0] == "--self-test" ? new Result(Mode.Baseline) {
                    status = "OK", cpu = s.Compare(Snapshot.Take(), new Stats())
                } : Smoke().GetAwaiter().GetResult();
                Console.WriteLine(JsonSerializer.Serialize(output, Format));
                return output.status == "OK" ? 0 : 1;
            }
            if (args.Length > 0 || !new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("Запустите Run.cmd и подтвердите UAC.");
                return 1;
            }
            using var gate = new Mutex(true, @"Global\MigaPacketBench39", out bool created);
            if (!created) throw new InvalidOperationException();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; Abort.Cancel(); };
            return Measure().GetAwaiter().GetResult();
        }
        catch (Exception e)
        {
            Console.WriteLine($"Ошибка запуска — {e.GetType().Name} ({e.HResult:X8})");
            return 1;
        }
    }

    static async Task<Result> Smoke()
    {
        var (peer, synthetic) = await Resolve();
        Console.WriteLine($"System DNS synthetic = {synthetic}, public target = {PublicV4(peer)}");
        return await RunStage(Mode.Baseline, peer, MiB);
    }

    static async Task<int> Measure()
    {
        var directory = Directory.CreateDirectory(Path.GetFullPath(
            Path.Combine(AppContext.BaseDirectory, "../../Artifacts/issue39/winpkfilter")));
        var file = Path.Combine(directory.FullName, $"PacketBench-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..6]}.json");
        using var output = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        Console.WriteLine("Cloudflare HTTPS, две проверки по 1 МиБ и 12 этапов по 32 МиБ. Для остановки нажмите Ctrl+C.");
        Console.WriteLine(file);
        var rows = new List<Result>();
        var probes = new List<Result>();
        bool? systemDnsSynthetic = null;
        string state = "Running";
        var plan = Plan.Concat(Plan.Reverse()).ToArray();
        void Save()
        {
            var data = JsonSerializer.SerializeToUtf8Bytes(new {
                schema = 2, state, logicalProcessors = Environment.ProcessorCount, qpcHz = Stopwatch.Frequency,
                systemDnsSynthetic, probeBytes = MiB, probes,
                targetBytes = Size, rateLimitMiBps = 10, winDivertLoaded = library != 0,
                units = "CPU percent of machine. Worker CPU in 100ns. *Ticks are elapsed QPC, not CPU. Divert writesIn/inTicks combine directions. NDIS bytes include L2.",
                rows
            }, Format);
            output.Position = 0;
            output.Write(data);
            output.SetLength(data.Length);
            output.Flush(true);
        }
        try
        {
            Save();
            var (peer, synthetic) = await Resolve();
            systemDnsSynthetic = synthetic;
            Console.WriteLine($"Синтетический ответ DNS — {synthetic}. Подключение к публичному IPv4 с проверкой TLS.");
            foreach (var mode in new[] { Mode.NdisBoth, Mode.DivertBoth })
            {
                Abort.Token.ThrowIfCancellationRequested();
                var probe = await RunStage(mode, peer, MiB);
                probes.Add(probe);
                Console.WriteLine($"Проверка {mode} — {probe.status}, RX/TX {probe.stats.inbound}/{probe.stats.outbound}");
                Save();
                if (probe.status is not ("OK" or "CoverageUnverified")) break;
            }
            bool skipDivert = probes.Count == 2 && probes[1].nativeCode is 30 or 32 && probes[1].stats.cleanup == 0;
            if (probes.Count != 2 || probes[0].status != "OK" || (!skipDivert && probes[1].status != "OK"))
            {
                state = "ProbeFailed";
                Console.WriteLine($"Проверка перехвата не пройдена. Отчёт — {file}");
                return 2;
            }
            foreach (var mode in plan)
            {
                Abort.Token.ThrowIfCancellationRequested();
                Console.Write($"[{rows.Count + 1,2}/{plan.Length}] {mode,-12} ");
                var row = skipDivert && mode >= Mode.DivertIn ?
                    new Result(mode) { status = "WinDivertUnavailable" } : await RunStage(mode, peer, Size);
                rows.Add(row);
                Console.WriteLine($"{row.status}  {row.MiBps:F1} МиБ/с  RX/TX {row.stats.inbound}/{row.stats.outbound}  код {row.nativeCode}");
                Save();
                if (row.nativeCode == 32 && row.stats.cleanup == 0) skipDivert = true;
                else if (row.status is not ("OK" or "CoverageUnverified" or "WinDivertUnavailable")) break;
                await Task.Delay(300, Abort.Token);
            }
            state = rows.Count == plan.Length && rows.All(x => x.status == "OK") ? "Complete" : "Partial";
        }
        catch (Exception e) { state = Abort.IsCancellationRequested ? "Cancelled" : e.GetBaseException().GetType().Name; }
        finally { Save(); }
        Console.WriteLine($"{state} — {file}");
        return state == "Complete" ? 0 : 2;
    }
}
