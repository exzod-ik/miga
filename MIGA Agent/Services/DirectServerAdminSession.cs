using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal sealed class DirectServerAdminSession : IDisposable
{
    private readonly Process process;
    private readonly SemaphoreSlim commands = new(1);
    private int disposed;

    private DirectServerAdminSession(Process process) => this.process = process;

    internal bool IsAlive => Volatile.Read(ref disposed) == 0 && !process.HasExited;

    internal static async Task<DirectServerAdminSession> OpenAsync(string configPath, string credentialId,
        string fingerprint, string clientId)
    {
        string folder = Path.GetDirectoryName(Path.GetFullPath(configPath))!;
        var start = new ProcessStartInfo(Path.Combine(folder, "miga_client.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = folder,
            RedirectStandardInput = true, RedirectStandardOutput = true,
            StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
        };
        foreach (string argument in new[] { "--profile-admin-session", credentialId, fingerprint, clientId })
            start.ArgumentList.Add(argument);
        var session = new DirectServerAdminSession(Process.Start(start) ?? throw new IOException("Не удалось открыть сеанс MIGA 2.1."));
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            if (await session.process.StandardOutput.ReadLineAsync(timeout.Token) != "ready")
                throw new IOException("MIGA 2.1 не установила сеанс. Проверьте доступность VPS и версию клиента.");
            return session;
        }
        catch (OperationCanceledException error)
        {
            session.Dispose();
            throw new IOException("Истекло время подключения к VPS по MIGA 2.1.", error);
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    internal async Task<JsonElement> RequestAsync(Guid requestId, JsonElement command, Func<bool> isCurrent)
    {
        await commands.WaitAsync();
        bool submitted = false;
        try
        {
            if (!IsAlive || !isCurrent()) throw new ServerAdminAccessException("Сеанс MIGA 2.1 отключён.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var payload = (requestId.ToString("N") + " " + command.GetRawText()).AsMemory();
            submitted = true;
            await process.StandardInput.WriteLineAsync(payload, timeout.Token);
            await process.StandardInput.FlushAsync(timeout.Token);
            string? line = await process.StandardOutput.ReadLineAsync(timeout.Token);
            if (line is null or { Length: > 8192 }) throw new IOException("Сеанс MIGA 2.1 не вернул ответ.");
            using var response = JsonDocument.Parse(line);
            if (response.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException();
            return response.RootElement.Clone();
        }
        catch (Exception error) when (submitted && error is IOException or OperationCanceledException or InvalidOperationException or JsonException)
        {
            Dispose();
            throw new ServerAdminOutcomeUnknownException();
        }
        finally { commands.Release(); }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        _ = CloseAsync(process);
    }

    private static async Task CloseAsync(Process owned)
    {
        using (owned)
        {
            try { owned.StandardInput.Close(); }
            catch (IOException) { }
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try { await owned.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { owned.Kill(); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
            }
        }
    }
}
