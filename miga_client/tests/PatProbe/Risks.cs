using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.ComponentModel;

internal static partial class Program
{
    private static StreamWriter Report(string name)
    {
        var writer = new StreamWriter(new FileStream($"{name}-{DateTime.UtcNow:yyyyMMdd-HHmmss}.txt",
            FileMode.CreateNew, FileAccess.Write, FileShare.Read)) { AutoFlush = true };
        log = writer;
        return writer;
    }

    private static void LocalTests()
    {
        foreach (bool tcp in new[] { true, false })
        {
            int port;
            using (var lease = Bind(tcp, true))
            {
                port = Port(lease);
                try
                {
                    using var collision = Bind(tcp, true, port, 1);
                    throw new Exception("Double allocation");
                }
                catch (InvalidOperationException) { }
                using var independent = Bind(!tcp, true, port, 1);
                using var second = Bind(tcp, true);
                if (Port(second) == port) throw new Exception("Same endpoint collision");
                var one = new Rewrite(tcp, true, Synthetic, 51001, 443, IPAddress.Loopback, port);
                var two = one with { Port = 51002 };
                var wires = new HashSet<(IPAddress, int, int)>();
                bool Accept(Rewrite r) => wires.Add((r.ToIp, r.RemotePort, r.ToPort));
                if (!Accept(one) || Accept(two) || !Accept(two with { ToPort = Port(second) }))
                    throw new Exception("Reverse collision");
            }
            using var reuse = Bind(tcp, true, port, 1);
            log.WriteLine($"{(tcp ? "TCP" : "UDP")} exclusive=blocked exhaustedOnePort=true otherProtocol=free sameEndpointCollision=true reopened=true");
        }
        foreach (ushort field in new ushort[] { 0x2000, 0x0001 })
        {
            byte[] p = new byte[36];
            p[0] = 0x45;
            p[9] = 17;
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(6), field);
            Synthetic.GetAddressBytes().CopyTo(p, 16);
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(20), 51001);
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(22), 3478);
            var rule = new Rewrite(false, true, Synthetic, 51001, 3478, IPAddress.Loopback, 40001);
            var original = p.ToArray();
            if (rule.Apply(p) || !p.SequenceEqual(original)) throw new Exception("Fragment changed");
        }
        log.WriteLine("raw UDP fragments first/later rejected unchanged");
    }

    private static IPEndPoint Loop(Socket s) => new(IPAddress.Loopback, Port(s));

    private static PacketTap LoopTap(Socket app, Socket lease, Socket peer, bool forward, bool tcp = false)
    {
        var rule = new Rewrite(tcp, forward, IPAddress.Loopback, Port(forward ? app : lease), Port(peer),
            IPAddress.Loopback, Port(forward ? lease : app));
        var filter = $"loopback and outbound and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and " +
            $"{(tcp ? "tcp" : "udp")} and localPort == {Port(forward ? app : peer)} and remotePort == {Port(forward ? peer : lease)}";
        return new PacketTap(filter, 10, rule);
    }

    private static async Task<bool> Received(Socket s, Socket peer, byte[] expected, int timeout = 850)
    {
        using var limit = new CancellationTokenSource(timeout);
        var buffer = new byte[expected.Length + 1];
        try
        {
            var result = await s.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), limit.Token);
            return result.RemoteEndPoint.Equals(Loop(peer)) && expected.AsSpan().SequenceEqual(buffer.AsSpan(0, result.ReceivedBytes));
        }
        catch (OperationCanceledException) { return false; }
    }

    private static async Task<bool> LoopUdp()
    {
        using var a = Bind(false, false);
        using var b = Bind(false, false);
        using var server = Bind(false, false);
        using var peer = Bind(false, false);
        using var lease = Bind(false, true);
        using var reserve = Bind(false, true);
        var old = RandomNumberGenerator.GetBytes(36);
        using var fwd = LoopTap(a, lease, server, true);
        using var rev = LoopTap(a, lease, server, false);
        bool ok = true;
        foreach (int n in new[] { 36, 1472, 4096, 32000 })
        {
            var bytes = RandomNumberGenerator.GetBytes(n);
            await a.SendToAsync(bytes, SocketFlags.None, Loop(server));
            bool request = await Received(server, lease, bytes);
            await server.SendToAsync(bytes, SocketFlags.None, Loop(lease));
            bool reply = await Received(a, server, bytes);
            log.WriteLine($"loop udp size={n} request={request} reply={reply}");
            ok &= request && reply;
        }
        int otherAtLease = 0, otherAtApp = 0;
        for (int i = 0; i < 3; i++)
        {
            await peer.SendToAsync(old, SocketFlags.None, Loop(lease));
            if (await Received(lease, peer, old, 300)) otherAtLease++;
            if (await Received(a, peer, old, 100)) otherAtApp++;
        }
        await a.SendToAsync(old, SocketFlags.None, Loop(server));
        bool pending = await Received(server, lease, old);
        rev.Dispose();
        fwd.Dispose();
        using var fwd2 = LoopTap(b, lease, server, true);
        using var rev2 = LoopTap(b, lease, server, false);
        var fresh = RandomNumberGenerator.GetBytes(36);
        await b.SendToAsync(fresh, SocketFlags.None, Loop(server));
        bool current = await Received(server, lease, fresh);
        await server.SendToAsync(old, SocketFlags.None, Loop(lease));
        bool staleAtB = await Received(b, server, old);
        rev2.Dispose();
        fwd2.Dispose();
        using var safe = LoopTap(b, reserve, server, false);
        await server.SendToAsync(old, SocketFlags.None, Loop(lease));
        await server.SendToAsync(fresh, SocketFlags.None, Loop(reserve));
        bool isolated = await Received(lease, server, old) && await Received(b, server, fresh) && !await Received(b, server, old, 120);
        safe.Dispose();
        log.WriteLine($"loop alternateSender lease={otherAtLease} app={otherAtApp} pendingA={pending} currentB={current} delayedAtoB={staleAtB} separatePortIsolated={isolated}");
        return ok && pending && current && otherAtLease > 0 && otherAtApp == 0 && staleAtB && isolated
            && new[] { rev, fwd, rev2, fwd2, safe }.All(t => t.Error == 0 && t.Sent > 0);
    }

    private static async Task<bool> LoopTcp(bool pat)
    {
        using var client = Bind(true, false);
        using var lease = Bind(true, true);
        using var server = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
        server.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        using var fwd = pat ? LoopTap(client, lease, server, true, true) : null;
        using var rev = pat ? LoopTap(client, lease, server, false, true) : null;
        using var limit = new CancellationTokenSource(12000);
        var token = limit.Token;
        server.Listen(1);
        string stage = "connect";
        int completed = 0;
        using var trace = token.Register(() => log.WriteLine($"timeout pat={pat} stage={stage} blocks={completed} fwd={fwd?.Sent} rev={rev?.Sent} synAck={rev?.SynAck} rst={fwd?.Resets + rev?.Resets} errors={fwd?.Error},{rev?.Error}"));
        await client.ConnectAsync(Loop(server), token);
        stage = "accept";
        using var accepted = await server.AcceptAsync(token);
        if (!accepted.RemoteEndPoint!.Equals(Loop(pat ? lease : client))) return false;
        client.NoDelay = accepted.NoDelay = true;
        using var sender = new NetworkStream(client);
        using var receiver = new NetworkStream(accepted);
        var block = RandomNumberGenerator.GetBytes(16384);
        var response = new byte[block.Length];
        var watch = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < 512; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(block, i);
            stage = "request";
            await sender.WriteAsync(block, token);
            await receiver.ReadExactlyAsync(response, token);
            if (!response.SequenceEqual(block)) return false;
            stage = "reply";
            await receiver.WriteAsync(response, token);
            await sender.ReadExactlyAsync(response, token);
            if (!response.SequenceEqual(block)) return false;
            completed++;
        }
        stage = "close";
        client.Shutdown(SocketShutdown.Send);
        bool eof = await receiver.ReadAsync(response, token) == 0;
        accepted.Shutdown(SocketShutdown.Send);
        eof &= await sender.ReadAsync(response, token) == 0;
        await Task.Delay(50);
        log.WriteLine($"loop tcp pat={pat} 8MiBEachWay=true eof={eof} ms={watch.ElapsedMilliseconds} fwd={fwd?.Sent} rev={rev?.Sent} rst={fwd?.Resets + rev?.Resets}");
        return eof && (!pat || (fwd!.Error == 0 && rev!.Error == 0 && fwd.Sent > 0 && rev.Sent > 0));
    }

    private static IPEndPoint? Mapped(ReadOnlySpan<byte> reply)
    {
        for (int pos = 20; pos <= reply.Length - 4;)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(reply[pos..]);
            int size = BinaryPrimitives.ReadUInt16BigEndian(reply[(pos + 2)..]);
            pos += 4;
            if (pos + size > reply.Length) break;
            if (type == 0x20 && size == 8 && reply[pos + 1] == 1)
            {
                int port = BinaryPrimitives.ReadUInt16BigEndian(reply[(pos + 2)..]) ^ 0x2112;
                var ip = reply.Slice(pos + 4, 4).ToArray();
                for (int i = 0; i < 4; i++) ip[i] ^= reply[4 + i];
                return new IPEndPoint(new IPAddress(ip), port);
            }
            pos += (size + 3) & ~3;
        }
        return null;
    }

    private static async Task<bool> StunPair(IPAddress first, IPAddress second, string mode)
    {
        using var app = Bind(false, false);
        using var one = Bind(false, true);
        using var two = Bind(false, true);
        int local = Port(app);
        int p1 = mode == "control" ? local : Port(one);
        int p2 = mode switch { "shared" => p1, "split" => Port(two), _ => local };
        var logical2 = IPAddress.Parse("198.19.255.253");
        var r1 = new Rewrite(false, true, Synthetic, local, 3478, first, p1);
        var r2 = new Rewrite(false, true, logical2, local, 3478, second, p2);
        PacketTap? Open(Rewrite r, bool forward)
        {
            if (r.Port == r.ToPort) return null;
            var rule = forward ? r : new Rewrite(false, false, r.ToIp, r.ToPort, 3478, r.Ip, local);
            return new PacketTap(rule.Filter, (short)(forward ? 10 : -10), rule);
        }
        using var f1 = Open(r1, true);
        using var f2 = Open(r2, true);
        using var b1 = Open(r1, false);
        using var b2 = Open(r2, false);
        async Task<IPEndPoint?> Get(Rewrite r)
        {
            var target = new IPEndPoint(r.Port == r.ToPort ? r.ToIp : r.Ip, 3478);
            var response = new byte[2048];
            var query = Query(true);
            using var limit = new CancellationTokenSource(1800);
            await app.SendToAsync(query, SocketFlags.None, target, limit.Token);
            try
            {
                while (true)
                {
                    var result = await app.ReceiveFromAsync(response, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), limit.Token);
                    var body = response.AsSpan(0, result.ReceivedBytes);
                    if (target.Equals(result.RemoteEndPoint) && Reply(query, body, true)) return Mapped(body);
                }
            }
            catch (OperationCanceledException) { return null; }
        }
        var a = await Get(r1);
        var b = await Get(r2);
        var c = await Get(r1);
        bool valid = a != null && b != null && c != null;
        log.WriteLine($"STUN {mode} valid={valid} sameExternal={(valid ? a!.Equals(b) : null as bool?)} samePort={(valid ? a!.Port == b!.Port : null as bool?)} stableA={(valid ? a!.Equals(c) : null as bool?)}");
        return valid && new[] { f1, f2, b1, b2 }.All(t => t == null || (t.Error == 0 && t.Sent > 0));
    }

    private static async Task<int> Risks(string[] args)
    {
        var targets = args.Skip(1).Select(IPAddress.Parse).ToArray();
        if (targets.Any(ip => ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip))
            || targets.Distinct().Count() != 3) return 2;
        using var report = Report("risks");
        LocalTests();
        int failed = 0;
        async Task Check(string name, Func<Task<bool>> test)
        {
            try
            {
                bool ok = await test();
                log.WriteLine($"{name} verified={ok}");
                if (!ok) failed++;
            }
            catch (Exception ex)
            {
                failed++;
                log.WriteLine($"{name} failed={ex.GetType().Name} detail={ex.GetBaseException().GetType().Name} win32={(ex as Win32Exception)?.NativeErrorCode}");
            }
        }
        await Check("tcpControl", () => LoopTcp(false));
        await Check("tcpPat", () => LoopTcp(true));
        await Check("udpFirstControl", () => FirstDatagrams(false));
        await Check("udpFirstPat", () => FirstDatagrams(true));
        await Check("udpRiskReproduction", LoopUdp);
        await Check("icmpControl", () => TimeExceeded(targets[1], false, 4));
        await Check("icmpPat", () => TimeExceeded(targets[1], true, 4));
        await Check("http3Control", () => Http3(false));
        await Check("http3Pat", () => Http3(true));
        foreach (string mode in new[] { "control", "split", "shared", "mixed" })
            await Check(mode, () => StunPair(targets[1], targets[2], mode));
        var https = new Target("HTTPS", targets[0], 443, true);
        await Check("httpsControl", () => Run(https, Mode.Control));
        await Check("httpsSameServer", async () =>
        {
            var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Run(https, Mode.Both)));
            return results.All(v => v);
        });
        return failed == 0 ? 0 : 1;
    }
}
