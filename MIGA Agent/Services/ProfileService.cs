using System.IO;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

public sealed partial class ProfileService
{
    public async Task<string> ExportAsync(string profileId, CancellationToken cancellationToken = default)
    {
        if (profileId.Length != 32 || profileId.Any(c => !char.IsAsciiHexDigitLower(c)))
            throw new InvalidDataException("Неверная ссылка на профиль.");
        using var reply = await RequestAsync(JsonSerializer.Serialize(new { operation = "export", profile_id = profileId }), TimeSpan.FromSeconds(5), cancellationToken, 8192, storage: true);
        if (!reply.RootElement.GetProperty("ok").GetBoolean())
            throw new IOException("Сохранённое приглашение недоступно.");
        string value = reply.RootElement.GetProperty("invitation").GetString() ?? "";
        ProtocolInvitation.Parse(value);
        return value;
    }

    public Task<JsonElement> RunSessionAdminAsync(string profileId, Guid operationId, JsonElement command,
        CancellationToken cancellationToken = default) =>
        RunSessionAdminAsync(profileId, operationId, command, null, null, cancellationToken);

    internal async Task<JsonElement> RunSessionAdminAsync(string profileId, Guid operationId, JsonElement command,
        string? expectedFingerprint, string? expectedClientId, CancellationToken cancellationToken = default)
    {
        if (profileId.Length != 32 || !profileId.All(char.IsAsciiHexDigitLower) || operationId == Guid.Empty ||
            command.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Неверный запрос управления приглашениями.");
        var request = new Dictionary<string, object?>
        {
            ["operation"] = expectedFingerprint is null ? "session_admin" : "session_admin_bound",
            ["profile_id"] = profileId,
            ["operation_id"] = operationId.ToString("N"),
            ["command"] = command
        };
        if (expectedFingerprint is not null)
        {
            if (expectedFingerprint.Length != 64 || !expectedFingerprint.All(char.IsAsciiHexDigit) ||
                expectedClientId is not { Length: 32 } || !expectedClientId.All(char.IsAsciiHexDigit))
                throw new InvalidDataException("Неверная идентичность сеанса администрирования.");
            request["server_key_sha256"] = expectedFingerprint.ToLowerInvariant();
            request["client_id"] = expectedClientId.ToLowerInvariant();
        }
        using var reply = await RequestAsync(JsonSerializer.Serialize(request), TimeSpan.FromSeconds(10), cancellationToken, 8192);
        if (!reply.RootElement.TryGetProperty("profile_id", out var profile) || profile.GetString() != profileId ||
            !reply.RootElement.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Object)
            throw new IOException("Локальная служба не вернула результат для выбранного профиля.");
        return result.Clone();
    }

    public async Task<System.Text.Json.Nodes.JsonObject> OpenDiagnosticsAsync(string profileId, CancellationToken cancellationToken = default)
    {
        using var reply = await RequestAsync(JsonSerializer.Serialize(new { operation = "diagnostics", profile_id = profileId }), TimeSpan.FromSeconds(14), cancellationToken);
        if (!reply.RootElement.GetProperty("ok").GetBoolean())
            throw new IOException("Серверная диагностика недоступна. Дождитесь подключения и убедитесь, что сервер обновлён.");
        return System.Text.Json.Nodes.JsonNode.Parse(reply.RootElement.GetRawText())!.AsObject();
    }

    internal static async Task<IPAddress[]> ResolveControlEntryAddressesAsync(string host, string? profileId,
        CancellationToken cancellationToken)
    {
        if (profileId == null)
            host = IPAddress.TryParse(host, out var literal) ? literal.ToString() : new IdnMapping().GetAscii(host);
        using var reply = await RequestAsync(JsonSerializer.Serialize(new
        {
            operation = "control_entry_target",
            host,
            profile_id = profileId ?? ""
        }), TimeSpan.FromSeconds(8), cancellationToken);
        var result = reply.RootElement;
        if (!result.TryGetProperty("ok", out var ok) || ok.ValueKind != JsonValueKind.True ||
            !result.TryGetProperty("ipv4", out var ipv4) || ipv4.ValueKind != JsonValueKind.Array || ipv4.GetArrayLength() > 4)
            return [];
        var addresses = new List<IPAddress>();
        foreach (var entry in ipv4.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.String || !IPAddress.TryParse(entry.GetString(), out var address))
                return [];
            addresses.Add(address);
        }
        return addresses.ToArray();
    }
    public async Task<string> GetStatusAsync(string profileId, CancellationToken cancellationToken = default) =>
        (await GetSessionStatusAsync(profileId, cancellationToken)).State;

    public async Task<ProfileSessionStatus> GetSessionStatusAsync(string profileId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(profileId) || profileId.Length > 128 || profileId.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
            throw new InvalidDataException("Неверная ссылка на профиль.");
        using var reply = await RequestAsync(JsonSerializer.Serialize(new { operation = "status", profile_id = profileId }), TimeSpan.FromSeconds(5), cancellationToken);
        return ParseSessionStatus(reply.RootElement);
    }

    internal static ProfileSessionStatus ParseSessionStatus(JsonElement reply)
    {
        if (!reply.GetProperty("ok").GetBoolean())
            throw new ProfileNotPublishedException();
        string state = reply.GetProperty("state").GetString() ?? "";
        if (state is not ("ready" or "connecting" or "unavailable" or "recovering"))
            throw new IOException("Неизвестное состояние подключения.");
        string? action = reply.TryGetProperty("login_action", out var value) ? value.GetString() : null;
        string? reason = reply.TryGetProperty("reason", out var reasonValue) ? reasonValue.GetString() : null;
        string? transportFailure = reason is "encode" or "invalid_identity" or "noise_start" or "noise_reply" or "resume_mismatch"
            ? reason : null;
        if (reason is not ("server_busy" or "invitation_busy" or "allocate_denied" or "binding_denied" or
            "invitation_limit" or "server_limit" or "probe_timeout" or "login_timeout" or "commit_unknown" or
            "commit_expired" or "channel_expired" or "allocation_expired" or "renewal_timeout")) reason = null;
        uint retryAfterMs = 0;
        if ((reason ?? transportFailure) is not null && reply.TryGetProperty("retry_after_ms", out var retryValue) &&
            retryValue.ValueKind == JsonValueKind.Number && retryValue.TryGetUInt32(out var parsedRetry) &&
            parsedRetry <= 300_000)
            retryAfterMs = parsedRetry;
        string? protocol = reply.TryGetProperty("protocol", out var version) ? version.GetString() : null;
        var transport = ProtocolCatalog.Current.Transport(protocol);
        return new(state, action == "try_legacy" ? action : null, reason, retryAfterMs)
        {
            TransportFailure = transportFailure,
            Protocol = transport?.Version,
            Generation = reply.TryGetProperty("generation", out var gen) && gen.TryGetUInt64(out var number) ? number : 0,
            Ipv6 = reply.TryGetProperty("ipv6", out var ipv6) && ipv6.ValueKind == JsonValueKind.True,
            Stage = transport?.ReportsStage == true && reply.TryGetProperty("stage", out var stage) ? stage.GetString() : null,
            AdminReady = transport?.CanAdminister(state, reply.TryGetProperty("session_admin_ready", out var admin) &&
                admin.ValueKind == JsonValueKind.True) == true
        };
    }

    public async Task<bool> RequestCompatibilityAsync(string profileId, string action, CancellationToken cancellationToken = default)
    {
        if (action != "try_legacy" || profileId.Length != 32 ||
            !profileId.All(char.IsAsciiHexDigitLower)) return false;
        using var reply = await RequestAsync(JsonSerializer.Serialize(new { operation = action, profile_id = profileId }),
            TimeSpan.FromSeconds(5), cancellationToken);
        return reply.RootElement.GetProperty("ok").GetBoolean();
    }

    internal static async Task<bool> SaveConfigAsync(byte[] data, ClientConfigSnapshot? expected)
    {
        if (data.Length > 64 * 1024 * 1024) throw new IOException("Конфигурация MIGA превышает 64 МБ.");
        var request = new Dictionary<string, object?> { ["operation"] = "save_config", ["size"] = data.Length };
        if (expected != null) request["expected"] = expected.Revision?.ToLowerInvariant();
        using var reply = await RequestAsync(JsonSerializer.Serialize(request), TimeSpan.FromSeconds(30),
            CancellationToken.None, storage: true, payload: data);
        if (reply.RootElement.GetProperty("ok").GetBoolean()) return true;
        if (reply.RootElement.TryGetProperty("conflict", out var conflict) && conflict.GetBoolean()) return false;
        throw new IOException("Локальная служба не смогла сохранить конфигурацию MIGA.");
    }

    internal static async Task<JsonDocument> RequestAsync(string request, TimeSpan duration, CancellationToken cancellationToken,
        int responseLimit = 4096, bool storage = false, byte[]? payload = null)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(duration);
        using var pipe = new NamedPipeClientStream(".", storage ? "MigaStorage-v1" : "MigaProfiles-v2", PipeDirection.InOut, PipeOptions.Asynchronous, System.Security.Principal.TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(timeout.Token);
        VerifyServerIdentity(pipe);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, true);
        await writer.WriteLineAsync(request.AsMemory(), timeout.Token);
        if (payload != null) await pipe.WriteAsync(payload, timeout.Token);
        var response = new StringBuilder();
        var buffer = new char[1];
        while (response.Length <= responseLimit)
        {
            if (await reader.ReadAsync(buffer.AsMemory(), timeout.Token) == 0) throw new IOException("Локальная служба закрыла канал импорта.");
            if (buffer[0] == '\n') break;
            response.Append(buffer[0]);
        }
        if (response.Length > responseLimit) throw new IOException("Неверный ответ локальной службы.");
        return JsonDocument.Parse(response.ToString());
    }

    internal static void VerifyServerIdentity(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pipeProcess) || pipeProcess == 0)
            throw new IOException("Не удалось проверить локальную службу.");
        IntPtr manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new IOException("Не удалось проверить локальную службу.");
        try
        {
            IntPtr service = OpenService(manager, "MigaClient", 4);
            if (service == IntPtr.Zero) throw new IOException("Локальная служба не найдена.");
            try
            {
                if (!QueryServiceStatusEx(service, 0, out ServiceStatusProcess status, Marshal.SizeOf<ServiceStatusProcess>(), out _) || status.CurrentState != 4 || status.ProcessId != pipeProcess)
                    throw new IOException("Канал импорта не принадлежит локальной службе.");
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessId, ServiceFlags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string serviceName, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int informationLevel, out ServiceStatusProcess status, int size, out int required);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);

}
