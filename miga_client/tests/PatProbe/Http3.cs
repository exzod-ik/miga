using System.Buffers.Binary;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection;

internal static partial class Program
{
    private static async Task<bool> Http3(bool pat)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        san.AddDnsName("localhost");
        request.CertificateExtensions.Add(san.Build());
        using var temporary = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        using var certificate = X509CertificateLoader.LoadPkcs12(temporary.Export(X509ContentType.Pfx), null);
        using var lease = Bind(false, true);
        int mapped = Port(lease);
        int actual = 0, source = 0;
        int server;
        using (var candidate = Bind(false, false)) server = Port(candidate);
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { Args = [] });
        builder.WebHost.UseKestrelCore().UseKestrelHttpsConfiguration().UseQuic();
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, server, l =>
        {
            l.Protocols = HttpProtocols.Http3;
            l.UseHttps(certificate);
        }));
        await using var app = builder.Build();
        var body = RandomNumberGenerator.GetBytes(128 * 1024);
        var path = "/" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        app.MapGet(path, (HttpContext ctx) =>
        {
            Volatile.Write(ref actual, ctx.Connection.RemotePort);
            return Results.Bytes(body);
        });
        using var timeout = new CancellationTokenSource(10000);
        await app.StartAsync(timeout.Token);
        const string local = "outbound and loopback and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and udp";
        bool Forward(Span<byte> p)
        {
            int h = (p[0] & 15) * 4;
            if (h < 20 || p.Length < h + 8) return false;
            int port = BinaryPrimitives.ReadUInt16BigEndian(p[h..]);
            int previous = Interlocked.CompareExchange(ref source, port, 0);
            if (previous != 0 && previous != port) return true;
            return new Rewrite(false, true, IPAddress.Loopback, port, server, IPAddress.Loopback, mapped).Apply(p);
        }
        bool Reverse(Span<byte> p)
        {
            int port = Volatile.Read(ref source);
            return port != 0 && new Rewrite(false, false, IPAddress.Loopback, mapped, server, IPAddress.Loopback, port).Apply(p);
        }
        using var back = pat ? new PacketTap($"{local} and udp.SrcPort == {server} and udp.DstPort == {mapped}", 10, null, Reverse) : null;
        using var forward = pat ? new PacketTap($"{local} and udp.DstPort == {server}", 10, null, Forward) : null;
        using var handler = new HttpClientHandler
        {
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) => cert != null && certificate.Equals(cert)
        };
        using var http = new HttpClient(handler) { DefaultRequestVersion = HttpVersion.Version30, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };
        http.DefaultRequestHeaders.Host = $"localhost:{server}";
        int success = 0;
        try
        {
            for (int i = 0; i < 3; i++)
            {
                using var reply = await http.GetAsync($"https://127.0.0.1:{server}{path}", timeout.Token);
                var bytes = await reply.Content.ReadAsByteArrayAsync(timeout.Token);
                if (reply.Version.Major == 3 && reply.IsSuccessStatusCode && body.SequenceEqual(bytes)) success++;
            }
        }
        finally
        {
            http.Dispose();
            using var stop = new CancellationTokenSource(1800);
            await app.StopAsync(stop.Token);
            log.WriteLine($"http3 pat={pat} verifiedBodies={success} translated={actual == mapped} fwd={forward?.Sent} rev={back?.Sent} errors={forward?.Error},{back?.Error}");
        }
        return success == 3 && (pat ? actual == mapped && forward!.Sent > 0 && back!.Sent > 0
            && forward.Error == 0 && back.Error == 0 : actual != 0 && actual != mapped);
    }
}
