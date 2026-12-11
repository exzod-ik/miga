using System.Buffers.Binary;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal sealed class ControlEntryRoute : IAsyncDisposable
{
    private readonly NamedPipeClientStream pipe = new(".", "MigaDiagnostics-v1", PipeDirection.InOut, PipeOptions.Asynchronous);
    private readonly CancellationTokenSource stopWatch = new();
    private readonly StreamReader reader;
    private Task? watcher;

    private ControlEntryRoute()
    {
        reader = new(pipe, Encoding.UTF8, false, 256, leaveOpen: true);
    }

    internal static async Task<ControlEntryRoute> OpenAsync(IPEndPoint local, IPAddress remote, int[] ports,
        CancellationTokenSource operation)
    {
        var route = new ControlEntryRoute();
        try
        {
            await route.pipe.ConnectAsync(operation.Token);
            ProtocolV2ProfileService.VerifyServerIdentity(route.pipe);
            var request = JsonSerializer.Serialize(new
            {
                command = "control_entry_register",
                local_ip = BinaryPrimitives.ReadUInt32BigEndian(local.Address.GetAddressBytes()),
                local_port = local.Port,
                remote_ip = BinaryPrimitives.ReadUInt32BigEndian(remote.GetAddressBytes()),
                remote_ports = ports
            });
            if (!await route.RequestAsync(request, operation.Token))
                throw new IOException();
            route.watcher = route.WatchAsync(operation);
            return route;
        }
        catch
        {
            await route.DisposeAsync();
            throw;
        }
    }

    private async Task<bool> RequestAsync(string command, CancellationToken token)
    {
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(command + "\n"), token);
        var line = await reader.ReadLineAsync(token);
        if (line == null) return false;
        using var reply = JsonDocument.Parse(line);
        return reply.RootElement.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True;
    }

    private async Task WatchAsync(CancellationTokenSource operation)
    {
        try { await reader.ReadAsync(new char[1].AsMemory(), stopWatch.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stopWatch.IsCancellationRequested) { return; }
        catch (IOException) { }
        if (!stopWatch.IsCancellationRequested) operation.Cancel();
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (watcher != null)
            {
                stopWatch.Cancel();
                await watcher;
                using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                try { await RequestAsync("""{"command":"direct_probe_end"}""", timeout.Token); }
                catch (Exception error) when (error is IOException or OperationCanceledException or InvalidOperationException) { }
            }
        }
        finally
        {
            pipe.Dispose();
            reader.Dispose();
            stopWatch.Dispose();
        }
    }
}
