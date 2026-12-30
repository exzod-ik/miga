using System.IO;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

public sealed class ProfileNotPublishedException() : IOException("Профиль ещё не появился в работающей конфигурации локальной службы.");

public sealed record ProfileSessionStatus(string State, string? CompatibilityAction = null,
    string? Reason = null, uint RetryAfterMs = 0)
{
    internal string? TransportFailure { get; init; }
    internal string? Protocol { get; init; }
    internal bool AdminReady { get; init; }
    internal string? Stage { get; init; }
    internal ulong Generation { get; init; }
    internal bool Ipv6 { get; init; }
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

internal sealed class ClientProfileAccess : IClientProfileAccess
{
    public Task<string> GetStatusAsync(string profileId) => new ProfileService().GetStatusAsync(profileId);
    public Task<ProfileSessionStatus> GetSessionStatusAsync(string profileId) => new ProfileService().GetSessionStatusAsync(profileId);
    public Task<bool> RequestCompatibilityAsync(string profileId, string action) => new ProfileService().RequestCompatibilityAsync(profileId, action);
    public Task<JsonElement> RunBoundServerAdminAsync(string profileId, Guid operationId, JsonElement command,
        string expectedFingerprint, string expectedClientId) =>
        new ProfileService().RunSessionAdminAsync(profileId, operationId, command, expectedFingerprint, expectedClientId);
    public Task UpdateControlPortsAsync(string profileId, JsonElement update) =>
        new ProfileService().UpdateControlPortsAsync(profileId, update);
    public Task CheckOnlineControlPortsTargetAsync(string profileId, string credentialId, string host) =>
        new ProfileService().CheckOnlineControlPortsTargetAsync(profileId, credentialId, host);
    public Task UpdateOnlineControlPortsAsync(string profileId, string credentialId, string host, JsonElement update) =>
        new ProfileService().UpdateOnlineControlPortsAsync(profileId, credentialId, host, update);

    public async Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles)
    {
        using var reply = await ProfileService.RequestAsync(JsonSerializer.Serialize(new
        {
            operation = "import", invitation, existing = existingProfiles.Where(IsProfileId).Take(1000)
        }), TimeSpan.FromSeconds(15), CancellationToken.None, storage: true);
        if (reply.RootElement.GetProperty("ok").GetBoolean() &&
            reply.RootElement.GetProperty("profile_id").GetString() is string id && IsProfileId(id)) return id;
        throw new IOException("Не удалось сохранить VPN-профиль в локальной службе.");
    }

    public Task<string> ExportAccessAsync(string profileId) => new ProfileService().ExportAsync(profileId);

    public async Task RemoveUnreferencedAccessAsync(string profileId)
    {
        if (!IsProfileId(profileId)) throw new InvalidDataException("Неверная ссылка на временный VPN-профиль.");
        using var reply = await ProfileService.RequestAsync(JsonSerializer.Serialize(new
        {
            operation = "remove_unreferenced", profile_id = profileId
        }), TimeSpan.FromSeconds(15), CancellationToken.None, storage: true);
        if (!reply.RootElement.GetProperty("ok").GetBoolean())
            throw new IOException("Не удалось удалить временный VPN-профиль.");
    }

    private static bool IsProfileId(string value) => value.Length == 32 && value.All(char.IsAsciiHexDigitLower);
}
