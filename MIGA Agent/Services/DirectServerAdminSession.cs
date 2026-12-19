using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal interface IDirectServerAdminSession : IDisposable
{
    bool IsAlive { get; }
    Task<JsonElement> RequestAsync(Guid requestId, JsonElement command, Func<bool> isCurrent);
    Task DisconnectAsync();
}

internal sealed class DirectServerAdminSession : IDirectServerAdminSession
{
    private readonly Process process;
    private readonly SemaphoreSlim commands = new(1);
    private volatile Task? closing;

    private DirectServerAdminSession(Process process) => this.process = process;

    public bool IsAlive => closing == null && !process.HasExited;

    internal static async Task<IDirectServerAdminSession> OpenAsync(string configPath, string credentialId,
        string fingerprint, string clientId)
    {
        string folder = Path.GetDirectoryName(Path.GetFullPath(configPath))!;
        var start = new ProcessStartInfo(Path.Combine(folder, "miga_client.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = folder,
            RedirectStandardInput = true, RedirectStandardOutput = true,
            StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
        };
        foreach (string argument in new[] { "--invitation-admin-session", fingerprint, clientId })
            start.ArgumentList.Add(argument);
        const string launchFailure = "Не удалось запустить miga_client.exe. Проверьте установку MIGA.";
        DirectServerAdminSession session;
        try
        {
            session = new(Process.Start(start) ?? throw new ServerAdminAccessException(launchFailure));
        }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        {
            throw new ServerAdminAccessException(launchFailure);
        }
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var invitation = await new ProfileService().ExportAsync(credentialId, timeout.Token);
            await session.process.StandardInput.WriteLineAsync(invitation.AsMemory(), timeout.Token);
            await session.process.StandardInput.FlushAsync(timeout.Token);
            await WaitForReadyAsync(session.process.StandardOutput, timeout.Token);
            return session;
        }
        catch
        {
            await session.DisconnectAsync();
            throw;
        }
    }

    internal static async Task WaitForReadyAsync(TextReader output, CancellationToken cancellationToken)
    {
        try
        {
            if (await output.ReadLineAsync(cancellationToken) != "ready")
                throw new ServerAdminAccessException("Не удалось открыть сеанс управления MIGA. Проверьте доступность сервера и поддержку MIGA 2.1.");
        }
        catch (OperationCanceledException)
        {
            throw new ServerAdminAccessException("Истекло время подключения к серверу по MIGA. Повторите попытку.");
        }
        catch (IOException)
        {
            throw new ServerAdminAccessException("Не удалось получить подтверждение от локального клиента MIGA.");
        }
    }

    public async Task<JsonElement> RequestAsync(Guid requestId, JsonElement command, Func<bool> isCurrent)
    {
        await commands.WaitAsync();
        bool submitted = false;
        try
        {
            if (!IsAlive || !isCurrent()) throw new ServerAdminAccessException("Сеанс MIGA отключён.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var payload = (requestId.ToString("N") + " " + command.GetRawText()).AsMemory();
            submitted = true;
            await process.StandardInput.WriteLineAsync(payload, timeout.Token);
            await process.StandardInput.FlushAsync(timeout.Token);
            string? line = await process.StandardOutput.ReadLineAsync(timeout.Token);
            if (line is null or { Length: > 8192 }) throw new IOException("Сеанс MIGA не вернул ответ.");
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

    public void Dispose() => _ = DisconnectAsync();

    public Task DisconnectAsync()
    {
        lock (commands) return closing ??= CloseAsync();
    }

    private async Task CloseAsync()
    {
        await commands.WaitAsync();
        commands.Release();
        using (var owned = process)
        {
            try { owned.StandardInput.Close(); }
            catch (IOException) { }
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try { await owned.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try
                {
                    owned.Kill();
                    await owned.WaitForExitAsync();
                }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
            }
        }
    }
}
