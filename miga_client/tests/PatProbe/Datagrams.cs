using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

internal static partial class Program
{
    private static async Task<bool> FirstDatagrams(bool pat)
    {
        int[] received = new int[3];
        int[] seen = new int[3];
        int errors = 0;
        const int count = 10;
        for (int k = 0; k < count; k++)
        {
            using var client = Bind(false, false);
            using var peer = Bind(false, false);
            using var lease = Bind(false, true);
            using var tap = pat ? LoopTap(client, lease, peer, true) : null;
            for (int i = 0; i < received.Length; i++)
            {
                var data = RandomNumberGenerator.GetBytes(36);
                int previous = tap?.Sent ?? 0;
                await client.SendToAsync(data, SocketFlags.None, Loop(peer));
                if (await Received(peer, pat ? lease : client, data, 180)) received[i]++;
                if (tap != null && tap.Sent > previous) seen[i]++;
            }
            tap?.Dispose();
            if (tap?.Error > 0) errors++;
        }
        log.WriteLine($"firstUdp pat={pat} runs={count} delivered={string.Join(',', received)} rewritten={string.Join(',', seen)} errors={errors}");
        return errors == 0 && received.All(n => n == count);
    }

    private static async Task<bool> TimeExceeded(IPAddress target, bool pat, short ttl)
    {
        using var app = Bind(false, false);
        using var lease = Bind(false, true);
        app.Ttl = ttl;
        int local = Port(app);
        int port = pat ? Port(lease) : local;
        var logical = pat ? Synthetic : target;
        var rule = new Rewrite(false, true, logical, local, 3478, target, port);
        int matches = 0;
        void Observe(ReadOnlySpan<byte> p)
        {
            if (p.Length < 56 || p[9] != 1) return;
            int h = (p[0] & 15) * 4;
            if (h < 20 || p.Length < h + 36 || p[h] != 11) return;
            var quoted = p[(h + 8)..];
            int q = (quoted[0] & 15) * 4;
            if (q < 20 || quoted.Length < q + 8 || quoted[9] != 17 || !quoted[16..20].SequenceEqual(target.GetAddressBytes())) return;
            if (BinaryPrimitives.ReadUInt16BigEndian(quoted[q..]) == port &&
                BinaryPrimitives.ReadUInt16BigEndian(quoted[(q + 2)..]) == 3478) Interlocked.Increment(ref matches);
        }
        using var pre = new PacketTap("inbound and icmp and icmp.Type == 11", 20, null, Observe);
        using var tx = new PacketTap(rule.Filter, 10, pat ? rule : null);
        using var post = new PacketTap((rule with { Ip = target, Port = port }).Filter, -20, null);
        await app.SendToAsync(Query(true), SocketFlags.None, new IPEndPoint(logical, 3478));
        await Task.Delay(1200);
        pre.Dispose();
        tx.Dispose();
        post.Dispose();
        log.WriteLine($"ttl={ttl} pat={pat} impostor={tx.Impostors} postTtl={post.LastTtl} sent={post.Packets} quotedWire={matches} differsFromApp={pat && matches > 0} errors={pre.Error},{tx.Error},{post.Error}");
        return post.Packets > 0 && matches > 0 && pre.Error == 0 && tx.Error == 0 && post.Error == 0;
    }

    private static async Task<bool> Padded(IPAddress target, bool pat)
    {
        using var app = Bind(false, false);
        using var lease = Bind(false, true);
        app.DontFragment = false;
        int port = Port(pat ? lease : app);
        var logical = pat ? Synthetic : target;
        var request = new Rewrite(false, true, logical, Port(app), 3478, target, port);
        var response = new Rewrite(false, false, target, port, 3478, logical, Port(app));
        using var reverse = new PacketTap(response.Filter, -10, pat ? response : null);
        using var forward = new PacketTap(request.Filter, 10, pat ? request : null);
        using var post = new PacketTap((request with { Ip = target, Port = port }).Filter, -20, null);
        await app.ConnectAsync(new IPEndPoint(logical, 3478));
        int count = 0;
        foreach (int size in new[] { 20, 1200, 1472, 1800, 20 })
        {
            byte[] q = Query(true);
            if (size > 20)
            {
                Array.Resize(ref q, size);
                BinaryPrimitives.WriteUInt16BigEndian(q.AsSpan(2), (ushort)(size - 20));
                q[21] = 0x26;
                BinaryPrimitives.WriteUInt16BigEndian(q.AsSpan(22), (ushort)(size - 24));
            }
            using var deadline = new CancellationTokenSource(1300);
            byte[] buffer = new byte[4096];
            string result = "timeout";
            try
            {
                await app.SendAsync(q, SocketFlags.None, deadline.Token);
                while (true)
                {
                    int n = await app.ReceiveAsync(buffer, SocketFlags.None, deadline.Token);
                    if (n < 20 || !buffer.AsSpan(4, 16).SequenceEqual(q.AsSpan(4))) continue;
                    result = Reply(q, buffer.AsSpan(0, n), true) ? "binding" : "otherSTUN";
                    count++;
                    break;
                }
            }
            catch (OperationCanceledException) { }
            catch (SocketException e) { result = e.SocketErrorCode.ToString(); }
            log.WriteLine($"udp pat={pat} bytes={size} reply={result} maxIpBefore={forward.MaxSize} maxIpAfter={post.MaxSize} errors={forward.Error},{reverse.Error},{post.Error}");
        }
        return count == 5 && forward.Error == 0 && reverse.Error == 0 && post.Error == 0;
    }

    private static async Task<int> Edges(IPAddress ip)
    {
        using var report = Report("edges");
        int errors = 0;
        async Task Test(string name, Func<Task<bool>> run)
        {
            try
            {
                bool ok = await run();
                log.WriteLine($"{name} ok={ok}");
                if (!ok) errors++;
            }
            catch (Exception e)
            {
                log.WriteLine($"{name} exception={e.GetType().Name} code={(e as System.ComponentModel.Win32Exception)?.NativeErrorCode}");
                errors++;
            }
        }
        foreach (bool pat in new[] { false, true })
        {
            await Test($"icmpPat={pat}", () => TimeExceeded(ip, pat, 4));
            await Test($"paddedPat={pat}", () => Padded(ip, pat));
        }
        for (int i = 1; i <= 5; i++)
        {
            await Test($"control{i}", () => LoopTcp(false));
            await Test($"pat{i}", () => LoopTcp(true));
        }
        return errors == 0 ? 0 : 1;
    }
}
