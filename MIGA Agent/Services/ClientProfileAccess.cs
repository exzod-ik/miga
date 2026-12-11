using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

public sealed class ProfileNotPublishedException() : IOException("Профиль ещё не появился в работающей конфигурации локальной службы.");

public sealed record ProfileSessionStatus(string State, string? CompatibilityAction = null,
    string? Reason = null, uint RetryAfterMs = 0)
{
    internal string? Protocol { get; init; }
    internal bool AdminReady { get; init; }
}

public interface IClientProfileAccess
{
    Task<string> GetStatusAsync(string profileId);
    async Task<ProfileSessionStatus> GetSessionStatusAsync(string profileId) => new(await GetStatusAsync(profileId));
    Task<bool> RequestCompatibilityAsync(string profileId, string action) => Task.FromResult(false);
    Task<JsonElement> RunBoundServerAdminAsync(string profileId, Guid operationId, JsonElement command,
        string expectedFingerprint, string expectedClientId) => throw new NotSupportedException();
    Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles);
    Task<string> ExportAccessAsync(string profileId) => throw new NotSupportedException();
    Task RemoveUnreferencedAccessAsync(string profileId) => throw new NotSupportedException();
    Task UpdateControlPortsAsync(string profileId, JsonElement update) => throw new NotSupportedException();
    Task CheckOnlineControlPortsTargetAsync(string profileId, string credentialId, string host) => throw new NotSupportedException();
    Task UpdateOnlineControlPortsAsync(string profileId, string credentialId, string host, JsonElement update) => throw new NotSupportedException();
}

internal sealed class ClientProfileAccess(IClientConfigService config) : IClientProfileAccess
{
    public Task<string> GetStatusAsync(string profileId) => new ProtocolV2ProfileService().GetStatusAsync(profileId);
    public Task<ProfileSessionStatus> GetSessionStatusAsync(string profileId) => new ProtocolV2ProfileService().GetSessionStatusAsync(profileId);
    public Task<bool> RequestCompatibilityAsync(string profileId, string action) => new ProtocolV2ProfileService().RequestCompatibilityAsync(profileId, action);
    public Task<JsonElement> RunBoundServerAdminAsync(string profileId, Guid operationId, JsonElement command,
        string expectedFingerprint, string expectedClientId) =>
        new ProtocolV2ProfileService().RunSessionAdminAsync(profileId, operationId, command, expectedFingerprint, expectedClientId);
    public Task UpdateControlPortsAsync(string profileId, JsonElement update) =>
        new ProtocolV2ProfileService().UpdateControlPortsAsync(profileId, update);
    public Task CheckOnlineControlPortsTargetAsync(string profileId, string credentialId, string host) =>
        new ProtocolV2ProfileService().CheckOnlineControlPortsTargetAsync(profileId, credentialId, host);
    public Task UpdateOnlineControlPortsAsync(string profileId, string credentialId, string host, JsonElement update) =>
        new ProtocolV2ProfileService().UpdateOnlineControlPortsAsync(profileId, credentialId, host, update);

    public async Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles)
    {
        var profile = await RunAsync(["--import-profile"], new[] { invitation }.Concat(existingProfiles.Where(IsProfileId)));
        if (profile != null && IsProfileId(profile)) return profile;
        throw new IOException("Хранилище вернуло неверный идентификатор VPN-профиля.");
    }

    public async Task<string> ExportAccessAsync(string profileId)
    {
        if (!IsProfileId(profileId)) throw new InvalidDataException("Неверная ссылка на VPN-профиль.");
        var invitation = await RunAsync(["--export-profile", profileId]) ??
            throw new IOException("Сохранённое VPN-приглашение недоступно.");
        ProtocolV2Invitation.Parse(invitation);
        return invitation;
    }

    public async Task RemoveUnreferencedAccessAsync(string profileId)
    {
        if (!IsProfileId(profileId)) throw new InvalidDataException("Неверная ссылка на временный VPN-профиль.");
        await RunAsync(["--remove-unreferenced-profile", profileId]);
    }

    private async Task<string?> RunAsync(string[] arguments, IEnumerable<string>? input = null)
    {
        string exe = Path.Combine(Path.GetDirectoryName(config.ConfigFilePath)!, "miga_client.exe");
        if (!File.Exists(exe)) throw new IOException("Исполняемый файл локальной службы не найден.");
        var start = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = input != null, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(exe)!
        };
        if (input != null) start.StandardInputEncoding = new UTF8Encoding(false);
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException("Не удалось открыть хранилище профилей MIGA.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var reply = process.StandardOutput.ReadLineAsync(timeout.Token);
        var errors = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            if (input != null)
            {
                foreach (var line in input) await process.StandardInput.WriteLineAsync(line.AsMemory(), timeout.Token);
                process.StandardInput.Close();
            }
            await process.WaitForExitAsync(timeout.Token);
            await errors;
            string? response = await reply;
            if (process.ExitCode == 0 && response is not { Length: > 4096 }) return response;
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill();
            throw new IOException("Хранилище профилей MIGA не ответило вовремя.");
        }
        catch (IOException error)
        {
            throw new IOException("Не удалось выполнить операцию с VPN-профилем. Проверьте версию и права доступа к локальной службе.", error);
        }
        throw new IOException("Не удалось выполнить операцию с VPN-профилем. Проверьте версию и права доступа к локальной службе.");
    }

    private static bool IsProfileId(string value) => value.Length == 32 && value.All(char.IsAsciiHexDigitLower);
}
