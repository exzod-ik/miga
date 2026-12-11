using System.IO;
using System.Net;
using System.ServiceProcess;
using System.Threading.Channels;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using MIGA_Agent.Services;

internal static class ServerControlPortsTests
{
    internal static async Task RunAsync()
    {
        const int port = 12345;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var replies = Channel.CreateUnbounded<byte[]>();
        var request = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var rejectedReplies = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int reads = 0;
        Task Send(byte[] packet, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            request.SetResult(packet);
            return Task.CompletedTask;
        }
        Task<byte[]> Receive(CancellationToken token)
        {
            if (++reads == 3) rejectedReplies.SetResult();
            return replies.Reader.ReadAsync(token).AsTask();
        }
        var key = RandomNumberGenerator.GetBytes(32);
        var id = RandomNumberGenerator.GetBytes(16);
        var ssh = DispatchProxy.Create<ISshManager, ProbeSsh>();
        var fake = (ProbeSsh)(object)ssh;
        fake.Reply = JsonSerializer.Serialize(new ServerControlPorts.Result("probe_ready", Start: port,
            ProbeId: System.Buffers.Text.Base64Url.EncodeToString(id),
            ProbeKey: System.Buffers.Text.Base64Url.EncodeToString(key)));

        var pending = ServerControlPorts.ProbeAsync(ssh, port, Send, Receive);
        var packet = await request.Task.WaitAsync(deadline.Token);
        if (fake.Preparations != 1 || packet.Length is < 384 or > 768 || !packet.AsSpan(0, 16).SequenceEqual(id))
            throw new InvalidDataException("Windows did not use the one-time ticket from SSH.");
        var tag = HMACSHA256.HashData(key, new byte[] { 0 }.Concat(packet[..^32]).ToArray());
        if (!packet.AsSpan(packet.Length - 32).SequenceEqual(tag))
            throw new InvalidDataException("Invalid probe authentication tag.");

        await replies.Writer.WriteAsync(packet, deadline.Token);
        var body = RandomNumberGenerator.GetBytes(packet.Length - 32);
        var invalid = body.Concat(new byte[32]).ToArray();
        await replies.Writer.WriteAsync(invalid, deadline.Token);
        if (await Task.WhenAny(rejectedReplies.Task, pending).WaitAsync(deadline.Token) == pending)
            throw new InvalidDataException("Windows accepted an unauthenticated reply.");
        var replyTag = HMACSHA256.HashData(key, new byte[] { 1 }.Concat(tag).Concat(body).ToArray());
        await replies.Writer.WriteAsync(body.Concat(replyTag).ToArray(), deadline.Token);
        await pending;

        fake.Reply = """{"status":"error","reason":"probe_upgrade_required"}""";
        try
        {
            await ServerControlPorts.ProbeAsync(ssh, port,
                (_, _) => throw new InvalidOperationException("Windows sent a probe to an unsupported server."), Receive);
            throw new InvalidOperationException("Windows accepted a server without protected probes.");
        }
        catch (InvalidDataException error) when (error.Message ==
            ServerControlPorts.Failure(new("error", "probe_upgrade_required"))) { }
        if (fake.Preparations != 2) throw new InvalidDataException("Expected a new SSH ticket for each check.");
        Console.WriteLine("Windows UDP probe: SSH ticket, authenticated reply, rejection of forged replies, no legacy fallback");

        await CheckNewEntryAsync(id, key, EntryReply.ForgedReady, deadline.Token);
        await CheckNewEntryAsync(id, key, EntryReply.MissingPath, deadline.Token);
        await CheckNewEntryAsync(id, key, EntryReply.ReplayedPath, deadline.Token);
        await CheckNewEntryAsync(id, key, EntryReply.Valid, deadline.Token);
        Console.WriteLine("Windows control entry: bootstrap and both scheduled return paths, forged and missing reply rejection");
        await CheckControlEntryTargetsAsync(deadline.Token);
        Console.WriteLine("Windows control entry: SSH and VPN address selection rejects Synthetic DNS results");
    }

    private static async Task CheckControlEntryTargetsAsync(CancellationToken cancellation)
    {
        var real = IPAddress.Parse("203.0.113.30");
        var another = IPAddress.Parse("203.0.113.31");
        var synthetic = IPAddress.Parse("198.18.1.2");
        var otherSynthetic = IPAddress.Parse("198.19.255.254");
        string profile = new('a', 32);
        var resolved = new List<(string Host, string? Profile)>();
        int systemCalls = 0;
        Task<IPAddress[]> Service(string host, string? selected, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            resolved.Add((host, selected));
            return Task.FromResult<IPAddress[]>(host == "synthetic.example" ? [synthetic] :
                selected == null ? [real, synthetic, another] : [real]);
        }
        Task<IPAddress[]> SystemDns(string host, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            systemCalls++;
            return Task.FromResult<IPAddress[]>(host == "synthetic.example" ? [synthetic]
                : [synthetic, real, IPAddress.IPv6Loopback, otherSynthetic]);
        }
        Task<IPAddress[]> Resolve(string host, string? selected, ServiceControllerStatus? state) =>
            ServerAdministration.ResolveControlEntryAddressesAsync(host, selected, state, Service, SystemDns, cancellation);
        async Task Reject(string host, string? selected, ServiceControllerStatus? state)
        {
            try
            {
                await Resolve(host, selected, state);
                throw new InvalidDataException("Unsafe control entry address was accepted.");
            }
            catch (SshCommandFailure error) when (error.ServerErrorCode == "control_entry_target_unavailable") { }
        }

        if (!(await Resolve("ssh.example", null, ServiceControllerStatus.Running)).SequenceEqual([real, another]) ||
            !(await Resolve("vpn.example", profile, ServiceControllerStatus.Running)).SequenceEqual([real]) ||
            !resolved.SequenceEqual([("ssh.example", (string?)null), ("vpn.example", profile)]) || systemCalls != 0)
            throw new InvalidDataException("SSH or VPN target did not use the expected local service binding.");
        await Reject("synthetic.example", null, ServiceControllerStatus.Running);
        await Reject("vpn.example", profile, ServiceControllerStatus.Stopped);
        await Reject("vpn.example", profile, null);
        await Reject("ssh.example", null, ServiceControllerStatus.StartPending);
        if (resolved.Count != 3 || systemCalls != 0)
            throw new InvalidDataException("A service-bound target fell back to system DNS.");
        if (!(await Resolve("203.0.113.30", null, null)).SequenceEqual([real]) || systemCalls != 0 ||
            !(await Resolve("ssh.example", null, ServiceControllerStatus.Stopped)).SequenceEqual([real]) ||
            systemCalls != 1)
            throw new InvalidDataException("Offline SSH target selection did not preserve the real IPv4.");
        await Reject("198.19.255.254", null, null);
        await Reject("synthetic.example", null, ServiceControllerStatus.Stopped);
    }

    private enum EntryReply { Valid, ForgedReady, MissingPath, ReplayedPath }

    private static async Task CheckNewEntryAsync(byte[] id, byte[] key, EntryReply mode, CancellationToken cancellation)
    {
        const int entry = 21000, legacy = 21001, challenge = 21002;
        var replies = Channel.CreateUnbounded<byte[]>();
        byte[] readyTag = [];
        var pathTags = new Dictionary<int, byte[]>();
        var acknowledged = new Dictionary<int, int>();
        byte[] legacyResponse = [];
        bool missingReply = false;
        byte[] Tag(byte direction, byte[] previous, byte[] body) =>
            HMACSHA256.HashData(key, new[] { direction }.Concat(previous).Concat(body).ToArray());
        Task Send(byte[] packet, int port, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (packet.Length != 384 || !packet.AsSpan(0, 16).SequenceEqual(id))
                throw new InvalidDataException("Invalid control entry datagram.");
            if (port == entry)
            {
                var helloTag = Tag(2, [], packet[..^32]);
                if (readyTag.Length != 0 || !packet.AsSpan(352).SequenceEqual(helloTag))
                    throw new InvalidDataException("Invalid control entry Hello.");
                var body = RandomNumberGenerator.GetBytes(352);
                readyTag = Tag(3, helloTag, body);
                if (mode == EntryReply.ForgedReady) readyTag[0] ^= 1;
                return replies.Writer.WriteAsync(body.Concat(readyTag).ToArray(), token).AsTask();
            }
            if (port is not (legacy or challenge))
                throw new InvalidDataException("Unexpected scheduled port.");
            if (!pathTags.TryGetValue(port, out var pathTag))
            {
                var check = Tag(4, readyTag, packet[..^32]);
                if (!packet.AsSpan(352).SequenceEqual(check))
                    throw new InvalidDataException("Invalid scheduled port check.");
                var body = RandomNumberGenerator.GetBytes(352);
                pathTags[port] = Tag(5, check, body);
                if (port == challenge && mode == EntryReply.MissingPath)
                {
                    missingReply = true;
                    return Task.CompletedTask;
                }
                var response = body.Concat(pathTags[port]).ToArray();
                if (port == legacy) legacyResponse = response;
                if (port == challenge && mode == EntryReply.ReplayedPath) response = legacyResponse;
                return replies.Writer.WriteAsync(response, token).AsTask();
            }
            if (!packet.AsSpan(352).SequenceEqual(Tag(6, pathTag, packet[..^32])))
                throw new InvalidDataException("Invalid control entry ACK.");
            acknowledged[port] = acknowledged.GetValueOrDefault(port) + 1;
            return Task.CompletedTask;
        }
        bool verified = false;
        try
        {
            verified = await ServerAdministration.CheckUdpExchangeAsync(id, key, entry, [legacy, challenge], Send,
                token => missingReply ? Task.FromCanceled<byte[]>(new CancellationToken(true)) :
                    replies.Reader.ReadAsync(token).AsTask(), cancellation);
        }
        catch (OperationCanceledException) when (mode == EntryReply.MissingPath && missingReply) { }
        int legacyCount = mode == EntryReply.ForgedReady ? 0 : 3;
        int challengeCount = mode == EntryReply.Valid ? 3 : 0;
        if (verified != (mode == EntryReply.Valid) || acknowledged.GetValueOrDefault(legacy) != legacyCount ||
            acknowledged.GetValueOrDefault(challenge) != challengeCount)
            throw new InvalidDataException("Unexpected control entry result.");
    }

    public class ProbeSsh : DispatchProxy
    {
        public string Reply { get; set; } = "";
        public int Preparations { get; private set; }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name != nameof(ISshManager.ExecuteCheckedAsync) ||
                args is not [string command, ..] || !command.StartsWith("python3 - prepare-probe ", StringComparison.Ordinal))
                throw new InvalidOperationException("Unexpected SSH operation.");
            Preparations++;
            return Task.FromResult(Reply);
        }
    }
}
