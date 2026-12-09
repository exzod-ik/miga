using System.IO;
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
