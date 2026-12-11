using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal delegate Task<JsonElement> ServerAdminRequest(Guid requestId, string scope, string operation,
    IReadOnlyDictionary<string, object?>? fields);

internal static class ServerAdministration
{
    private static readonly Dictionary<string, string> Options = new(StringComparer.Ordinal)
    {
        ["id"] = "--id", ["after"] = "--after", ["name"] = "--name", ["role"] = "--role",
        ["limit"] = "--limit", ["revision"] = "--revision", ["max_sessions"] = "--max-sessions",
        ["dns_server"] = "--dns-server", ["log_level"] = "--log-level",
        ["first_port"] = "--first-port", ["last_port"] = "--last-port"
    };

    private static readonly HashSet<(string, string)> Commands =
    [
        ("client", "capabilities"), ("client", "list"), ("client", "add"), ("client", "update"),
        ("client", "disconnect"), ("client", "revoke"), ("session", "list"), ("session", "disconnect"),
        ("settings", "get"), ("settings", "set"), ("server", "status"), ("server", "version"),
        ("server", "network"), ("server", "time"), ("server", "sync_time"), ("udp_probe", "prepare"),
        ("control_ports", "get"), ("control_ports", "check"), ("control_ports", "begin"),
        ("control_ports", "status"), ("control_ports", "package")
    ];

    internal static ServerAdminRequest ViaProfile(IClientProfileAccess access, string profileId,
        string expectedFingerprint, string expectedClientId) => ViaVpn((id, command) =>
            access.RunBoundServerAdminAsync(profileId, id, command, expectedFingerprint, expectedClientId));

    internal static ServerAdminRequest ViaVpn(Func<Guid, JsonElement, Task<JsonElement>> request) => async (requestId, scope, operation, fields) =>
    {
        var command = fields is null ? new Dictionary<string, object?>() : new(fields);
        command["operation"] = operation;
        if (scope != "client") command["scope"] = scope;
        return EnsureSuccess(await request(requestId == Guid.Empty ? Guid.NewGuid() : requestId,
            JsonSerializer.SerializeToElement(command)));
    };

    internal static ServerAdminRequest ViaSsh(ISshManager ssh, Func<bool>? verifyBinding = null) => async (requestId, scope, operation, fields) =>
    {
        if (!Commands.Contains((scope, operation))) throw new InvalidDataException();
        bool paged = scope == "client" && operation == "list";
        string command = $"miga-server {scope} {operation}" + (paged ? " --page" : "") + " --json";
        if (requestId != Guid.Empty)
            command += " --request-id " + requestId.ToString("N");
        if (fields is not null)
            foreach (var (key, value) in fields)
                command += " " + Options[key] + " " + Quote(Convert.ToString(value, CultureInfo.InvariantCulture) ?? "");
        bool firstPage = paged && requestId == Guid.Empty && fields is null or { Count: 0 };
        try
        {
            var result = await ReadAsync(command, allowLegacyArray: firstPage);
            if (paged && !(firstPage && result.ValueKind == JsonValueKind.Array) && !IsClientPage(result))
                throw new InvalidDataException("Сервер вернул неверный формат страницы приглашений.");
            return result;
        }
        catch (SshCommandFailure error) when (firstPage && error.PageOptionUnsupported)
        {
            var legacy = await ReadAsync("miga-server client list --json", allowLegacyArray: true);
            if (legacy.ValueKind != JsonValueKind.Array)
                throw new InvalidDataException("Сервер не вернул полный список приглашений.");
            return legacy;
        }

        async Task<JsonElement> ReadAsync(string shellCommand, bool allowLegacyArray)
        {
            if (verifyBinding?.Invoke() == false)
                throw new SshCommandFailure("""{"error":"admin_identity_changed"}""", 1);
            string response = await ssh.ExecuteCheckedAsync(shellCommand, TimeSpan.FromSeconds(20));
            int sizeLimit = allowLegacyArray && response.AsSpan().TrimStart().StartsWith("[", StringComparison.Ordinal)
                ? 1024 * 1024 : 128 * 1024;
            if (response.Length > sizeLimit || Encoding.UTF8.GetByteCount(response) > sizeLimit)
                throw new InvalidDataException("Ответ сервера превышает допустимый размер.");
            using var document = JsonDocument.Parse(response);
            return EnsureSuccess(document.RootElement.Clone());
        }
    };

    internal static async Task<bool> IsAdminClientAsync(ServerAdminRequest request, string clientId)
    {
        var cursors = new HashSet<string>(StringComparer.Ordinal);
        string? cursor = null;
        do
        {
            var reply = await request(Guid.Empty, "client", "list",
                cursor == null ? null : new Dictionary<string, object?> { ["after"] = cursor });
            bool legacy = cursor == null && reply.ValueKind == JsonValueKind.Array;
            var clients = legacy ? reply : reply.GetProperty("clients");
            foreach (var client in clients.EnumerateArray())
                if (ProtocolV2Invitation.ParseClientId(client.GetProperty("id").GetString() ?? "") == clientId)
                    return client.TryGetProperty("role", out var role) && role.GetString() == "admin";
            cursor = legacy ? null : reply.GetProperty("next").GetString();
            if (cursor != null && !cursors.Add(cursor)) throw new InvalidDataException();
        }
        while (cursor != null);
        return false;
    }

    private static bool IsClientPage(JsonElement result) =>
        result.ValueKind == JsonValueKind.Object && result.TryGetProperty("clients", out var clients) &&
        clients.ValueKind == JsonValueKind.Array && result.TryGetProperty("next", out var next) &&
        (next.ValueKind == JsonValueKind.Null || next.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(next.GetString()));

    internal static JsonElement EnsureSuccess(JsonElement result)
    {
        if (result.ValueKind == JsonValueKind.Object && result.TryGetProperty("error", out _))
            throw new SshCommandFailure(result.GetRawText(), 1);
        return result;
    }

    internal static ServerAdminRequest WithMutationRetries(ServerAdminRequest request)
    {
        var pending = new Dictionary<(string, string, string), Guid>();
        return async (id, scope, operation, fields) =>
        {
            if (id == Guid.Empty) return await request(id, scope, operation, fields);
            var identity = (scope, operation, JsonSerializer.Serialize(fields));
            if (pending.TryGetValue(identity, out var previous))
                id = previous;
            else
                pending.Add(identity, id);
            try
            {
                var result = await request(id, scope, operation, fields);
                pending.Remove(identity);
                return result;
            }
            catch (SshCommandFailure error) when (IsDefiniteMutationRejection(error))
            {
                pending.Remove(identity);
                throw;
            }
        };
    }

    internal static bool IsDefiniteMutationRejection(SshCommandFailure error) =>
        error.ServerErrorCode is "invalid_role" or "invalid_limit" or "invalid_id" or
            "revision_required" or "revision_conflict" or "invalid_dns_server" or "invalid_log_level" or
            "settings_update_busy" or "dns_reconcile_pending" or "control_port_recovery_required" or
            "config_read_failed" or "config_write_failed" or "dns_apply_failed" or "server_not_running" or
            "probe_expired" or "probe_busy" or "probe_unavailable" or "session_not_found" or
            "control_ports_too_narrow" or "control_ports_unchanged" or "control_ports_busy" or
            "control_port_occupied" or "control_ports_session_reserve" or "control_port_unavailable";

    private static string Quote(string value)
    {
        if (value.Contains('\0')) throw new InvalidDataException();
        return "'" + value.Replace("'", "'\"'\"'") + "'";
    }

    internal static byte[] DecodeBase64Url(string value)
    {
        string text = value.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '='));
    }

    internal static async Task<IPAddress[]> ResolveControlEntryAddressesAsync(string host, string? profileId,
        ServiceControllerStatus? state, Func<string, string?, CancellationToken, Task<IPAddress[]>> service,
        Func<string, CancellationToken, Task<IPAddress[]>> system, CancellationToken cancellation)
    {
        static bool RealIpv4(IPAddress address)
        {
            byte[] value = address.GetAddressBytes();
            return value.Length == 4 && value[0] is > 0 and < 224 && !(value[0] == 198 && value[1] is 18 or 19);
        }

        if (state == ServiceControllerStatus.Running)
        {
            var addresses = await service(host, profileId, cancellation);
            var eligible = addresses.Where(RealIpv4).Distinct().Take(4).ToArray();
            if (eligible.Length != 0 && (profileId == null || addresses.Length == 1))
                return eligible;
        }
        else if (profileId == null && state is (null or ServiceControllerStatus.Stopped))
        {
            IPAddress[] addresses = IPAddress.TryParse(host, out var literal) ? [literal] : await system(host, cancellation);
            var eligible = addresses.Where(RealIpv4).Distinct().Take(4).ToArray();
            if (eligible.Length != 0)
                return eligible;
        }
        throw new SshCommandFailure("""{"error":"control_entry_target_unavailable"}""", 1);
    }

    internal static async Task<bool> CheckUdpAsync(string host, JsonElement ticket, bool confirmControlEntry = false,
        string? profileId = null)
    {
        var id = DecodeBase64Url(ticket.GetProperty("id").GetString() ?? "");
        var key = DecodeBase64Url(ticket.GetProperty("key").GetString() ?? "");
        try
        {
            if (id.Length != 16 || key.Length != 32) throw new InvalidDataException();
            int entryPort = ticket.GetProperty(confirmControlEntry ? "bootstrap_port" : "port").GetInt32();
            int[]? scheduled = confirmControlEntry
                ? ticket.GetProperty("scheduled_ports").EnumerateArray().Select(port => port.GetInt32()).ToArray()
                : null;
            if (entryPort is < 1024 or > 65535 || (scheduled != null &&
                (scheduled.Length is < 1 or > 2 || scheduled.Any(port => port is < 1024 or > 65535 || port == entryPort) ||
                 scheduled.Distinct().Count() != scheduled.Length)))
                throw new InvalidDataException();
            using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(confirmControlEntry ? 15 : 4));
            var localService = confirmControlEntry ? new LocalServiceManager() : null;
            var addresses = localService == null
                ? await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cancel.Token)
                : await ResolveControlEntryAddressesAsync(host, profileId, localService.GetStatus(),
                    ProtocolV2ProfileService.ResolveControlEntryAddressesAsync,
                    (name, token) => Dns.GetHostAddressesAsync(name, AddressFamily.InterNetwork, token), cancel.Token);
            foreach (var address in addresses.Take(4))
            {
                using var udp = new UdpClient(AddressFamily.InterNetwork);
                int connectedPort = 0;
                IPEndPoint? source = null;
                ControlEntryRoute? route = null;
                async Task Send(byte[] packet, int destination, CancellationToken token)
                {
                    if (destination != connectedPort)
                    {
                        udp.Connect(address, destination);
                        connectedPort = destination;
                    }
                    if ((source != null && !source.Equals(udp.Client.LocalEndPoint)) ||
                        (localService != null && route == null &&
                         localService.GetStatus() is not (null or ServiceControllerStatus.Stopped)))
                        throw new SshCommandFailure("""{"error":"control_entry_route_unavailable"}""", 1);
                    await udp.SendAsync(packet, token);
                }
                async Task<byte[]> Receive(CancellationToken token)
                {
                    using var response = CancellationTokenSource.CreateLinkedTokenSource(token);
                    if (confirmControlEntry) response.CancelAfter(TimeSpan.FromMilliseconds(1500));
                    return (await udp.ReceiveAsync(response.Token)).Buffer;
                }
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancel.Token);
                attempt.CancelAfter(TimeSpan.FromMilliseconds(confirmControlEntry ? 6500 : 900));
                try
                {
                    if (scheduled != null && localService != null)
                    {
                        udp.ExclusiveAddressUse = true;
                        udp.Connect(address, entryPort);
                        connectedPort = entryPort;
                        source = (IPEndPoint)udp.Client.LocalEndPoint!;
                        var state = localService.GetStatus();
                        if (profileId != null && state != ServiceControllerStatus.Running)
                            throw new SshCommandFailure("""{"error":"control_entry_target_unavailable"}""", 1);
                        if (state is not (null or ServiceControllerStatus.Stopped))
                        {
                            try
                            {
                                route = await ControlEntryRoute.OpenAsync(source, address, [entryPort, ..scheduled], attempt);
                            }
                            catch (Exception error) when (error is IOException or OperationCanceledException or UnauthorizedAccessException)
                            {
                                throw new SshCommandFailure("""{"error":"control_entry_route_unavailable"}""", 1);
                            }
                        }
                    }
                    if (await CheckUdpExchangeAsync(id, key, entryPort, scheduled, Send, Receive, attempt.Token))
                        return true;
                }
                catch (Exception error) when (error is OperationCanceledException or SocketException) { }
                finally
                {
                    if (route != null) await route.DisposeAsync();
                }
            }
            return false;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static async Task<bool> CheckUdpExchangeAsync(byte[] id, byte[] key, int entryPort, IReadOnlyList<int>? scheduled,
        Func<byte[], int, CancellationToken, Task> send,
        Func<CancellationToken, Task<byte[]>> receive, CancellationToken cancellation)
    {
        byte[] Tag(byte direction, ReadOnlySpan<byte> body, byte[]? previous)
        {
            int prefix = 1 + (previous?.Length ?? 0);
            var input = new byte[prefix + body.Length];
            input[0] = direction;
            previous?.CopyTo(input, 1);
            body.CopyTo(input.AsSpan(prefix));
            return HMACSHA256.HashData(key, input);
        }

        byte[] NewMessage(byte direction, byte[]? previous)
        {
            var message = RandomNumberGenerator.GetBytes(384);
            id.CopyTo(message, 0);
            Tag(direction, message.AsSpan(0, 352), previous).CopyTo(message, 352);
            return message;
        }

        async Task<byte[]?> Exchange(int port, byte requestDirection, byte replyDirection, byte[]? previous)
        {
            var message = NewMessage(requestDirection, previous);
            await send(message, port, cancellation);
            var reply = await receive(cancellation);
            if (reply.Length != message.Length)
                return null;
            var tag = Tag(replyDirection, reply.AsSpan(0, 352), message[352..]);
            return CryptographicOperations.FixedTimeEquals(tag, reply.AsSpan(352)) ? tag : null;
        }

        var ready = await Exchange(entryPort, scheduled == null ? (byte)0 : (byte)2, scheduled == null ? (byte)1 : (byte)3, null);
        if (ready == null)
            return false;
        if (scheduled == null)
            return true;
        foreach (int port in scheduled)
        {
            var path = await Exchange(port, 4, 5, ready);
            if (path == null)
                return false;
            var acknowledgement = NewMessage(6, path);
            for (int repeat = 0; repeat < 3; repeat++)
            {
                if (repeat != 0) await Task.Delay(50, cancellation);
                await send(acknowledgement, port, cancellation);
            }
        }
        return true;
    }
}
