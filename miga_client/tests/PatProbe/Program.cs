using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

internal static partial class Program
{
    private enum Mode { Control, Port, Address, Both }
    private sealed record Target(string Name, IPAddress Ip, int Port, bool Tcp);
    private static readonly IPAddress Synthetic = IPAddress.Parse("198.19.255.254");
    private static readonly object Gate = new();
    private static TextWriter log = Console.Out;

    private static Socket Bind(bool tcp, bool translated, int first = 40000, int count = 1000)
    {
        int start = Random.Shared.Next(count);
        for (int i = 0; i < (translated ? count : 1); ++i)
        {
            var socket = new Socket(AddressFamily.InterNetwork, tcp ? SocketType.Stream : SocketType.Dgram,
                tcp ? ProtocolType.Tcp : ProtocolType.Udp);
            try
            {
                socket.ExclusiveAddressUse = true;
                socket.Bind(new IPEndPoint(IPAddress.Any, translated ? first + (start + i) % count : 0));
                return socket;
            }
            catch (SocketException e) when (translated && e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
            {
                socket.Dispose();
            }
            catch { socket.Dispose(); throw; }
        }
        throw new InvalidOperationException("No free PAT port");
    }

    private static int Port(Socket socket) => ((IPEndPoint)socket.LocalEndPoint!).Port;
    private static byte[] Query(bool stun)
    {
        if (stun)
        {
            var binding = new byte[20];
            binding[1] = 1;
            BinaryPrimitives.WriteUInt32BigEndian(binding.AsSpan(4), 0x2112a442);
            RandomNumberGenerator.Fill(binding.AsSpan(8));
            return binding;
        }
        byte[] dns = Convert.FromHexString("000001000001000000000000076578616D706C6503636F6D0000010001");
        RandomNumberGenerator.Fill(dns.AsSpan(0, 2));
        return dns;
    }

    private static bool Reply(byte[] request, ReadOnlySpan<byte> reply, bool stun)
    {
        if (stun)
            return reply.Length >= 20 && reply[0] == 1 && reply[1] == 1 && reply[4..20].SequenceEqual(request.AsSpan(4))
                && BinaryPrimitives.ReadUInt16BigEndian(reply[2..]) + 20 == reply.Length;
        return reply.Length >= request.Length && reply[..2].SequenceEqual(request.AsSpan(0, 2))
            && (reply[2] & 128) != 0 && (reply[3] & 15) == 0 && BinaryPrimitives.ReadUInt16BigEndian(reply[6..]) > 0
            && reply[12..request.Length].SequenceEqual(request.AsSpan(12));
    }

    private static async Task<string> TcpExchange(Socket socket, Target target, Action<string> stage, Action<string> closed, CancellationToken token)
    {
        using var stream = new NetworkStream(socket, false);
        if (target.Port == 443)
        {
            using var tls = new SslStream(stream, true);
            const string host = "cloudflare-dns.com";
            stage("tls");
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, token);
            bool adguard = tls.RemoteCertificate?.Issuer.Contains("Adguard", StringComparison.OrdinalIgnoreCase) == true;
            var request = Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
            stage("http_request");
            await tls.WriteAsync(request, token);
            byte[] header = new byte[12];
            stage("http_response");
            await tls.ReadExactlyAsync(header, token);
            if (!header.AsSpan().StartsWith("HTTP/1."u8) || !int.TryParse(Encoding.ASCII.GetString(header, 9, 3), out _))
                return "invalid_http";
            stage("http_headers");
            var buffer = new byte[8192];
            int used = 0;
            while (used < buffer.Length && buffer.AsSpan(0, used).IndexOf("\r\n\r\n"u8) < 0)
            {
                int read = await tls.ReadAsync(buffer.AsMemory(used), token);
                if (read == 0) return "partial_http";
                used += read;
            }
            if (buffer.AsSpan(0, used).IndexOf("\r\n\r\n"u8) < 0) return "large_http_headers";
            stage("tls_close");
            await tls.ShutdownAsync().WaitAsync(token);
            using var finish = CancellationTokenSource.CreateLinkedTokenSource(token);
            finish.CancelAfter(1500);
            while (await tls.ReadAsync(buffer, finish.Token) != 0) { }
            closed("tls_eof");
            return $"https_{Encoding.ASCII.GetString(header, 9, 3)}_adguardIssuer={adguard}";
        }
        stage("tcp_dns");
        var q = Query(false);
        byte[] framed = new byte[q.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)q.Length);
        q.CopyTo(framed, 2);
        await stream.WriteAsync(framed, token);
        await stream.ReadExactlyAsync(framed.AsMemory(0, 2), token);
        var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(framed)];
        await stream.ReadExactlyAsync(response, token);
        return Reply(q, response, false) ? "dns_ok" : "invalid_dns";
    }

    private static async Task<string> UdpExchange(Socket socket, bool stun)
    {
        string result = "";
        byte[] response = new byte[4096];
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var query = Query(stun);
            using var timeout = new CancellationTokenSource(1400);
            try
            {
                await socket.SendAsync(query, SocketFlags.None, timeout.Token);
                while (true)
                {
                    var count = await socket.ReceiveAsync(response, SocketFlags.None, timeout.Token);
                    if (Reply(query, response.AsSpan(0, count), stun)) { result += "1"; break; }
                }
            }
            catch (OperationCanceledException) { result += "0"; }
            catch (SocketException) { result += "E"; }
            await Task.Delay(80);
        }
        return result;
    }

    private static async Task<bool> Run(Target target, Mode mode, Socket? shared = null)
    {
        using var reservation = shared == null && mode is Mode.Port or Mode.Both ? Bind(target.Tcp, true) : null;
        using var client = Bind(target.Tcp, false);
        int local = Port(client), translated = (shared ?? reservation) is Socket reserved ? Port(reserved) : local;
        IPAddress logical = mode is Mode.Address or Mode.Both ? Synthetic : target.Ip;
        var outbound = new Rewrite(target.Tcp, true, logical, local, target.Port, target.Ip, translated);
        var inbound = new Rewrite(target.Tcp, false, target.Ip, translated, target.Port, logical, local);
        bool control = mode == Mode.Control;
        using var atNetwork = new PacketTap(inbound.Filter, 20, null);
        using var onWire = new PacketTap((outbound with { Ip = target.Ip, Port = translated }).Filter, -20, null);
        using var reverse = new PacketTap(inbound.Filter, -10, control ? null : inbound);
        using var forward = new PacketTap(outbound.Filter, 10, control ? null : outbound);
        string status = "pending", stage = "connect", close = "default";
        bool connected = false;
        int resetsAtShutdown = -1, resetsAtEof = -1;
        using var deadline = new CancellationTokenSource(4500);
        try
        {
            await client.ConnectAsync(new IPEndPoint(logical, target.Port), deadline.Token);
            connected = true;
            stage = target.Tcp ? "tcp" : "udp";
            status = target.Tcp ? await TcpExchange(client, target, s =>
            {
                stage = s;
                if (s == "tls_close") resetsAtShutdown = Volatile.Read(ref atNetwork.Resets);
            }, s =>
            {
                close = s;
                resetsAtEof = Volatile.Read(ref atNetwork.Resets);
            }, deadline.Token) : await UdpExchange(client, target.Port != 53);
            stage = "done";
            if (target.Tcp && target.Port == 53)
            {
                using var finish = new CancellationTokenSource(800);
                try
                {
                    client.Shutdown(SocketShutdown.Send);
                    var tail = new byte[4096];
                    while (await client.ReceiveAsync(tail, SocketFlags.None, finish.Token) != 0) { }
                    close = "eof";
                }
                catch (SocketException ex) { close = ex.SocketErrorCode.ToString(); }
                catch (OperationCanceledException) { close = "timeout"; }
            }
        }
        catch (OperationCanceledException) { status = "timeout"; }
        catch (AuthenticationException) { status = "tls_rejected"; }
        catch (SocketException ex) { status = $"socket_{ex.SocketErrorCode}"; }
        catch (IOException ex) { status = ex.InnerException is SocketException se ? $"io_{se.SocketErrorCode}" : ex.GetType().Name; }
        finally
        {
            client.Dispose();
            await Task.Delay(target.Tcp ? 300 : 100);
            forward.Dispose();
            reverse.Dispose();
            onWire.Dispose();
            atNetwork.Dispose();
        }
        lock (Gate)
        {
            log.WriteLine($"{target.Name} {(shared == null ? mode.ToString() : "Shared")} connected={connected} status={status} " +
                $"stage={stage} close={close} out={forward.Packets} sent={forward.Sent} postOut={onWire.Packets} preIn={atNetwork.Packets} " +
                $"in={reverse.Packets} restored={reverse.Sent} synAck={reverse.SynAck} rstOut={onWire.Resets} " +
                $"rstIn={atNetwork.Resets} atShutdown={resetsAtShutdown} atEof={resetsAtEof} finOut={onWire.Fin} finIn={reverse.Fin} " +
                $"errors={forward.Error},{reverse.Error},{onWire.Error},{atNetwork.Error}");
        }
        return stage == "done" && (target.Tcp ? status == "dns_ok" || status.StartsWith("https_") : status == "111")
            && forward.Error == 0 && reverse.Error == 0 && onWire.Error == 0 && atNetwork.Error == 0
            && forward.Packets > 0 && reverse.Packets > 0
            && (target.Port == 53 || (onWire.Packets > 0 && atNetwork.Packets > 0))
            && (control || (forward.Packets == forward.Sent && reverse.Packets == reverse.Sent));
    }

    private static async Task<int> Main(string[] args)
    {
        PacketTap.Load();
        if (args is ["--self-test"]) { PacketTap.SelfTest(); return 0; }
        if (args is ["--local"]) { LocalTests(); return 0; }
        if (args is ["--http3-control"]) return await Http3(false) ? 0 : 1;
        if (args is ["--measure"]) return Measure();
        if (args is ["--edges", var host] && IPAddress.TryParse(host, out var ip)
            && ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip)) return await Edges(ip);
        if (args is ["--risks", _, _, _]) return await Risks(args);
        if (args.Length is not (5 or 6) || args[0] != "--live") return 2;
        IPAddress[] servers = args.Skip(1).Select(IPAddress.Parse).ToArray();
        if (servers.Any(ip => ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip))
            || servers.Distinct().Count() != servers.Length) return 2;
        var https = new Target("TCP-HTTPS", servers[0], 443, true);
        var https2 = new Target("TCP-HTTPS2", servers[1], 443, true);
        var dnsTcp = new Target("TCP-DNS", servers[0], 53, true);
        var dnsUdp = new Target("UDP-DNS", servers[0], 53, false);
        var stun = new Target("UDP-STUN", servers[2], 3478, false);
        var stun2 = new Target("UDP-STUN2", servers[3], 3478, false);
        using var report = new StreamWriter(new FileStream($"pat-{DateTime.UtcNow:yyyyMMdd-HHmmss}.txt",
            FileMode.CreateNew, FileAccess.Write, FileShare.Read)) { AutoFlush = true };
        log = report;
        try
        {
            PacketTap.SelfTest();
            var controls = await Task.WhenAll(new[] { https, dnsTcp, dnsUdp, stun, stun2, https2 }.Select(t => Run(t, Mode.Control)));
            if (!controls[4] && servers.Length == 5)
            {
                stun2 = new Target("UDP-STUN3", servers[4], 443, false);
                controls[4] = await Run(stun2, Mode.Control);
            }
            bool passed = controls.All(value => value);
            foreach (var mode in new[] { Mode.Port, Mode.Address, Mode.Both })
            {
                var results = await Task.WhenAll(new[] { https, dnsTcp, dnsUdp, stun, stun2 }.Select(t => Run(t, mode)));
                passed &= results.All(value => value);
            }
            using var tcp = Bind(true, true);
            using var udp = Bind(false, true);
            var shared = await Task.WhenAll(Run(https, Mode.Both, tcp), Run(https2, Mode.Both, tcp),
                Run(stun, Mode.Both, udp), Run(stun2, Mode.Both, udp));
            return passed && shared.All(value => value) ? 0 : 1;
        }
        catch (Exception ex)
        {
            log.WriteLine($"fatal={ex.GetType().Name} win32={(ex as Win32Exception)?.NativeErrorCode}");
            return 3;
        }
    }
}
