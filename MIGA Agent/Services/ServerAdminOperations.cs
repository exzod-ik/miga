using System.IO;
using System.Text.Json;

namespace MIGA_Agent.Services;

internal sealed record ServerAdminChannel(string Label, string Initiator, string Host, JsonElement Capabilities,
    ServerAdminRequest Request, ViewModels.ManagedServerViewModel? Ssh = null, string? ProfileId = null,
    Func<Task>? CheckPortTarget = null, bool? SshServiceActive = null, bool Direct = false)
{
    internal bool Supports(string feature) => (!Direct || feature != "control_ports") && Capabilities.TryGetProperty(feature, out var value) &&
        (value.ValueKind == JsonValueKind.True || value.ValueKind == JsonValueKind.Number && value.GetInt32() == 1);

    internal bool IsOwnVpnClient(string clientId) => Initiator == "vpn:" + clientId;

    internal string? ClientRoleRestriction => !Supports("client_roles")
        ? "Этот канал не поддерживает изменение роли приглашения."
        : SshServiceActive == false ? "Изменение роли по SSH доступно при запущенной службе MIGA." : null;

    internal void CheckClientCommand(string operation, IReadOnlyDictionary<string, object?>? fields)
    {
        bool editsRole = fields?.ContainsKey("role") == true;
        if (editsRole && ClientRoleRestriction is { } restriction)
            throw new ServerAdminAccessException(restriction);
        if (!Initiator.StartsWith("vpn:", StringComparison.Ordinal) ||
            fields?.GetValueOrDefault("id") is not string encodedId ||
            (operation is not ("disconnect" or "revoke") && !(operation == "update" && editsRole))) return;
        if (IsOwnVpnClient(Models.ProtocolV2Invitation.ParseClientId(encodedId)))
            throw new ServerAdminAccessException(
                "Сеансы, отзыв и роль собственного приглашения доступны по SSH или из другого административного VPN-профиля.");
    }
}

internal sealed class ServerAdminAccessException(string message) : InvalidOperationException(message);

internal sealed class ServerAdminOutcomeUnknownException() : IOException("Исход операции не подтверждён. Проверьте исход в карточке сервера.");

internal sealed record ServerAdminIssuedInvitation(Guid Id, JsonElement Result, bool AdminRole);
internal sealed record ServerAdminCheckResult(string Message, ServerAdminIssuedInvitation? Invitation = null, Guid? ReviewedTimeSync = null);

internal sealed class ServerAdminOperations(string? fingerprint = null)
{
    private sealed record Pending(Guid Id, string Scope, string Operation, Dictionary<string, object?>? Fields,
        string Initiator, bool IdempotentIssuance)
    {
        internal ServerAdminIssuedInvitation? IssuedInvitation { get; set; }
        internal bool TimeSyncReviewed { get; set; }
    }

    private readonly List<Pending> pending = [];
    private bool working;

    internal bool HasPending => pending.Count > 0;
    internal bool HasSeveralPending => pending.Count > 1;
    internal event Action? Changed;

    internal void SelectNext()
    {
        if (working || !HasSeveralPending) return;
        var first = pending[0];
        pending.RemoveAt(0);
        pending.Add(first);
        Changed?.Invoke();
    }

    internal async Task<JsonElement> ExecuteAsync(ServerAdminChannel channel, Guid id, string scope, string operation,
        IReadOnlyDictionary<string, object?>? fields)
    {
        if (scope == "client") channel.CheckClientCommand(operation, fields);
        if (!IsMutation(scope, operation))
        {
            var result = await channel.Request(id, scope, operation, fields);
            if (scope == "control_ports" && operation == "status" && IsFinalPortState(result) &&
                pending.FirstOrDefault(item => item.Scope == scope && item.Initiator == channel.Initiator &&
                    fields?.GetValueOrDefault("id") as string == item.Id.ToString("N")) is { } matching)
                Complete(matching);
            return result;
        }
        if (working || pending.Any(item => item.Scope == scope &&
            (scope is not ("client" or "session") || Equals(item.Fields?.GetValueOrDefault("id"), fields?.GetValueOrDefault("id")))))
            throw new ServerAdminOutcomeUnknownException();

        working = true;
        var issuedId = id == Guid.Empty ? Guid.NewGuid() : id;
        bool deduplicatesAdd = channel.Supports("add_request_id") && scope == "client" && operation == "add";
        bool usesRequestId = channel.Ssh is null || channel.Supports("management") || deduplicatesAdd;
        var item = new Pending(issuedId, scope, operation, fields is null ? null : new(fields),
            channel.Initiator, deduplicatesAdd);
        pending.Add(item);
        Changed?.Invoke();
        try
        {
            var result = await channel.Request(usesRequestId ? issuedId : Guid.Empty, scope, operation, fields);
            if (scope == "client" && operation == "add")
            {
                StoreInvitation(item, result);
                return result;
            }
            if (scope != "control_ports" && IsSettingsOutcomeApplied(scope, result) || IsFinalPortState(result))
                Complete(item);
            else if (scope == "settings")
                throw new ServerAdminOutcomeUnknownException();
            return result;
        }
        catch (SshCommandFailure error) when (IsRejected(error) ||
            (item is { Scope: "server", Operation: "sync_time", Initiator: "ssh" } && error.ServerErrorCode == "admin_busy"))
        {
            Complete(item);
            throw;
        }
        catch (Exception)
        {
            throw new ServerAdminOutcomeUnknownException();
        }
        finally
        {
            working = false;
        }
    }

    internal async Task<ServerAdminCheckResult> CheckAsync(ServerAdminChannel channel, bool recoverIssuance)
    {
        if (pending.FirstOrDefault() is not { } item || working) throw new ServerAdminOutcomeUnknownException();
        working = true;
        try
        {
            if (item is { Scope: "client", Operation: "add" })
            {
                if (item.IssuedInvitation is { } issued) return new("Приглашение получено.", issued);
                if (!recoverIssuance || !item.IdempotentIssuance || channel.Initiator != item.Initiator ||
                    !channel.Supports("add_request_id"))
                    throw new ServerAdminOutcomeUnknownException();
                channel.CheckClientCommand(item.Operation, item.Fields);
                var response = await channel.Request(item.Id, item.Scope, item.Operation, item.Fields);
                return new("Приглашение получено.", StoreInvitation(item, response));
            }

            var options = item.Fields ?? [];
            var expected = JsonSerializer.SerializeToElement(options);
            if (item.Scope == "control_ports")
            {
                if (channel.Initiator != item.Initiator) throw new ServerAdminOutcomeUnknownException();
                var status = await channel.Request(Guid.Empty, item.Scope, "status",
                    new Dictionary<string, object?> { ["id"] = item.Id.ToString("N") });
                if (!IsFinalPortState(status)) throw new ServerAdminOutcomeUnknownException();
                Complete(item);
                return new(status.GetProperty("state").GetString() == "committed"
                    ? "Управляющие порты изменены. Подписанный пакет доступен в разделе портов."
                    : "Смена управляющих портов отменена сервером.");
            }

            if (item is { Scope: "server", Operation: "sync_time" })
            {
                item.TimeSyncReviewed = false;
                var current = await channel.Request(Guid.Empty, item.Scope, "time", null);
                string? state = current.GetProperty("sync_request").GetString();
                string status = state switch
                {
                    "running" => "Сейчас выполняется синхронизация часов.",
                    "requested" => "Последняя команда синхронизации часов завершилась.",
                    "failed" => "Последняя команда синхронизации часов завершилась с ошибкой.",
                    "idle" => "Сейчас синхронизация часов не выполняется.",
                    _ => "Состояние синхронизации часов недоступно."
                };
                item.TimeSyncReviewed = state is "requested" or "failed" or "idle";
                return new($"Исход операции {item.Id:N} не подтверждён. {status}",
                    ReviewedTimeSync: item.TimeSyncReviewed ? item.Id : null);
            }

            bool confirmed = item.Scope switch
            {
                "settings" => await MatchesSettingsAsync(),
                "client" or "session" => await MatchesListAsync(),
                _ => false
            };
            if (!confirmed) throw new ServerAdminOutcomeUnknownException();
            Complete(item);
            return new("Состояние сервера соответствует запросу.");

            async Task<bool> MatchesSettingsAsync()
            {
                var current = await channel.Request(Guid.Empty, item.Scope, "get", null);
                return RevisionAdvanced(current, expected) && MatchesFields(current, expected) &&
                    (!expected.TryGetProperty("dns_server", out _) ||
                        current.TryGetProperty("dns_reconcile_pending", out var dns) && dns.ValueKind == JsonValueKind.False);
            }

            async Task<bool> MatchesListAsync()
            {
                if (!expected.TryGetProperty("id", out var expectedId)) return false;
                JsonElement? row = await FindRowAsync(channel.Request, item.Scope, expectedId.GetString());
                if (item.Operation == "revoke" || item.Scope == "session") return row is null;
                if (row is not { } target) return false;
                return item.Operation == "disconnect"
                    ? target.GetProperty("sessions").GetInt32() == 0
                    : RevisionAdvanced(target, expected) && MatchesFields(target, expected);
            }
        }
        catch (Exception error) when (error is not ServerAdminAccessException)
        {
            throw new ServerAdminOutcomeUnknownException();
        }
        finally
        {
            working = false;
        }
    }

    internal ServerAdminIssuedInvitation? SelectedInvitation => pending.FirstOrDefault()?.IssuedInvitation;
    internal bool CanRecoverIssuance => pending.FirstOrDefault() is
        { Scope: "client", Operation: "add", IdempotentIssuance: true, IssuedInvitation: null };
    internal string? RequiredCheckInitiator => pending.FirstOrDefault() is { } item &&
        (CanRecoverIssuance || item.Scope == "control_ports") ? item.Initiator : null;
    internal string? PendingPortInitiator => pending.FirstOrDefault(item => item.Scope == "control_ports")?.Initiator;
    internal Guid? GetPendingPortId(string initiator) =>
        pending.FirstOrDefault(item => item.Scope == "control_ports" && item.Initiator == initiator)?.Id;
    internal string PendingLabel => pending.FirstOrDefault() is { } item
        ? (item.IssuedInvitation is null ? "Исход операции не подтверждён." : "Приглашение выдано.") +
            $" Идентификатор {item.Id:N}." +
            (pending.Count > 1 ? $" Всего операций для проверки: {pending.Count}." : "")
        : "";

    private void Complete(Pending item)
    {
        pending.Remove(item);
        Changed?.Invoke();
    }

    internal void AcknowledgeReviewedTimeSync(Guid id)
    {
        if (pending.FirstOrDefault(item => item.Id == id && item.TimeSyncReviewed) is { } reviewed)
            Complete(reviewed);
    }

    internal void AcknowledgeInvitation(Guid id)
    {
        if (pending.FirstOrDefault(item => item.Id == id && item.IssuedInvitation != null) is { } issued) Complete(issued);
    }

    private ServerAdminIssuedInvitation StoreInvitation(Pending item, JsonElement response)
    {
        var invitation = Models.ProtocolV2Invitation.Parse(Models.ProtocolV2Invitation.ReadIssuedInvitation(response));
        if (fingerprint != null && invitation.ServerKeyFingerprint != fingerprint)
            throw new InvalidDataException("Ключ службы в приглашении изменился.");
        var receipt = new ServerAdminIssuedInvitation(item.Id, response, item.Fields?.GetValueOrDefault("role") as string == "admin");
        item.IssuedInvitation = receipt;
        Changed?.Invoke();
        return receipt;
    }

    private static bool IsSettingsOutcomeApplied(string scope, JsonElement result) =>
        scope != "settings" || !result.TryGetProperty("dns_reconcile_pending", out var dns) || dns.ValueKind == JsonValueKind.False;

    private static bool IsMutation(string scope, string operation) =>
        operation is "add" or "update" or "revoke" or "disconnect" or "set" or "sync_time" ||
        scope == "control_ports" && operation == "begin";

    private static bool IsRejected(SshCommandFailure error) =>
        error.ServerErrorCode is "admin_identity_changed" or "session_not_ready" or "session_admin_unsupported" or
            "profile_not_configured" or "unknown_scope" or "unknown_operation" or
            "control_entry_target_unavailable" or "control_entry_route_unavailable" ||
        error.ServerErrorCode is not ("dns_apply_failed" or "config_write_failed") &&
            ServerAdministration.IsDefiniteMutationRejection(error);

    private static bool IsFinalPortState(JsonElement result) =>
        result.TryGetProperty("state", out var state) && state.GetString() is "committed" or "rolled_back";

    private static bool RevisionAdvanced(JsonElement current, JsonElement expected) =>
        current.TryGetProperty("revision", out var actual) && expected.TryGetProperty("revision", out var previous) &&
        actual.GetUInt64() > previous.GetUInt64();

    private static bool MatchesFields(JsonElement current, JsonElement expected) => expected.EnumerateObject()
        .Where(field => field.Name is not ("revision" or "id"))
        .All(field => current.TryGetProperty(field.Name, out var actual) && JsonElement.DeepEquals(actual, field.Value));

    private static async Task<JsonElement?> FindRowAsync(ServerAdminRequest request, string scope, string? id)
    {
        string? cursor = null;
        var cursors = new HashSet<string>(StringComparer.Ordinal);
        do
        {
            var fields = cursor is null ? null : new Dictionary<string, object?> { ["after"] = cursor };
            var result = await request(Guid.Empty, scope, "list", fields);
            bool legacy = cursor is null && result.ValueKind == JsonValueKind.Array;
            var list = legacy ? result : result.GetProperty(scope == "client" ? "clients" : "sessions");
            foreach (var row in list.EnumerateArray())
                if (row.GetProperty("id").GetString() == id) return row;
            cursor = legacy ? null : result.GetProperty("next").GetString();
            if (cursor is not null && (!cursors.Add(cursor) || cursors.Count > 512)) throw new InvalidDataException();
        } while (cursor is not null);
        return null;
    }
}
