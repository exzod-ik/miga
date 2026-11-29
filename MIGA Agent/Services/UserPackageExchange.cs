using System.IO;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal sealed record ExchangePreview(ClientConfig Config, IReadOnlyList<string> Changes,
    IReadOnlyList<ExchangeAccess> Access, int ForeignApps, bool ApplyToEmptyService = false);
internal sealed record ExchangeAccess(ServerEntry Target, string Invitation);

internal static class UserPackageExchange
{
    internal static string ExchangeId(ServerEntry server) => server.SharedId ??
        UserPackageCodec.StableId(server.ProfileId is { Length: > 0 } id ? $"profile/{id}" :
            $"endpoint/{server.ServerIp.ToLowerInvariant()}/{server.ControlPorts.Start}/{server.ControlPorts.End}");

    internal static async Task<ExchangePreview> PlanAsync(ClientConfig before, UserPackage package,
        bool replace, bool applyRouting, Func<string, Task<string>> readAccess)
    {
        var after = ClientConfigCodec.Decode(JsonSerializer.Serialize(before), out _);
        var destination = new Dictionary<string, ServerEntry>();
        var changes = new List<string>();
        var access = new List<ExchangeAccess>();
        var previous = after.Servers.ToArray();
        foreach (var row in package.Servers)
        {
            var matchesById = package.Legacy ? [] : previous.Where(s => ExchangeId(s) == row.Id).Take(2).ToArray();
            if (matchesById.Length > 1)
                throw new InvalidDataException($"UUID профиля «{row.Name}» совпал с несколькими локальными профилями.");
            var byId = matchesById.SingleOrDefault();
            if (byId != null && !SameEndpoint(byId, row))
                throw new InvalidDataException($"UUID профиля «{row.Name}» уже связан с другим адресом.");
            var byEndpoint = previous.Where(s => SameEndpoint(s, row)).ToArray();
            if (byId == null && byEndpoint.Length > 0 &&
                (byEndpoint.Length != 1 || package.Servers.Count(other => SameEndpoint(byEndpoint[0], other)) != 1))
                throw new InvalidDataException($"Неоднозначный адрес профиля «{row.Name}».");

            var existing = byId ?? byEndpoint.SingleOrDefault();
            // A match by UUID wins even if other local invitations use that endpoint.
            if (existing != null && destination.ContainsValue(existing))
                throw new InvalidDataException("Несколько профилей файла соответствуют одной локальной записи.");

            var server = existing ?? new ServerEntry
            {
                SharedId = row.Id, ConnectionName = row.Name, ServerIp = row.Host,
                Enabled = false, RequiresInvitation = true, ControlPorts = new() { Start = row.First, End = row.Last }
            };
            destination.Add(row.Id, server);
            if (existing == null)
            {
                after.Servers.Add(server);
                changes.Add($"Добавить профиль «{row.Name}»");
            }
            else if (replace && !package.Legacy && server.ConnectionName != row.Name)
            {
                changes.Add($"Переименовать «{DisplayName(server)}» в «{row.Name}»");
                server.ConnectionName = row.Name;
            }

            if (row.Invitation != null)
            {
                if (server.ProfileId is { Length: > 0 } existingId)
                {
                    if (!replace)
                    {
                        changes.Add($"Сохранить локальный доступ «{DisplayName(server)}»");
                        continue;
                    }
                    if (EquivalentAccess(await readAccess(existingId), row.Invitation))
                    {
                        changes.Add($"Приглашение «{DisplayName(server)}» уже сохранено");
                        continue;
                    }
                }
                string id = "preview-" + Guid.NewGuid().ToString("N");
                string? oldId = string.IsNullOrEmpty(server.ProfileId) ? null : server.ProfileId;
                if (oldId is { Length: > 0 }) RemapProfileId(after, oldId, id);
                if (server.RequiresInvitation) server.Enabled = true;
                server.RequiresInvitation = false;
                server.ProfileId = id;
                access.Add(new(server, row.Invitation));
                changes.Add($"{(oldId == null ? "Добавить" : "Заменить")} VPN-доступ «{DisplayName(server)}»");
            }
            else if (server.RequiresInvitation)
            {
                changes.Add($"«{DisplayName(server)}» — только настройки");
            }
        }

        int foreignApps = package.Platform == "windows" ? 0 : package.Servers.Sum(server => server.Apps.Count);
        if (!package.Legacy)
        {
            if (package.Platform == "windows")
                ApplyRules(after, package, destination, s => s.RedirectProcesses, p => p.Apps,
                    value => value.Trim().ToLowerInvariant(), (a,b) => a == b, replace, changes);
            ApplyRules(after, package, destination, s => s.RedirectIps, p => p.Ipv4,
                value => Ipv4Range.TryParse(value, out var range) ? range.ToString() : value,
                (a,b) => Ipv4Range.TryParse(a, out var first) && Ipv4Range.TryParse(b, out var second) && first.Overlaps(second),
                replace, changes);
            ApplyRules(after, package, destination, s => s.RedirectDomains, p => p.Domains,
                value => UserPackageCodec.Domain(value) ?? value,
                UserPackageCodec.DomainsOverlap, replace, changes);
        }

        if (applyRouting && package.Routing is { } routing)
        {
            var server = destination[routing.Primary];
            server.SharedId ??= ExchangeId(server);
            after.PendingPackageRouting = new() { Primary = server.SharedId, Split = routing.Split };
            if (!ApplyPending(after))
                changes.Add($"Основной профиль «{DisplayName(server)}» сохранён как ожидающий. Активный режим прежний. Нужен доступ и включённый профиль.");
            else
                changes.Add($"Основной профиль «{DisplayName(server)}», режим {(routing.Split ? "раздельный" : "полный")}");
        }
        else if (before.PendingPackageRouting != null && ApplyPending(after))
        {
            changes.Add("Применить ранее подтверждённый выбор основного профиля");
        }

        else if (access.Count > 0 && SelectFirstVpnProfile(before, after, access[0].Target))
        {
            changes.Add($"Основной профиль «{DisplayName(access[0].Target)}», режим полный");
        }

        ClientConfigCodec.Validate(after);
        return new(after, changes, access, foreignApps,
            ApplyToEmptyService: package.Legacy && before.Servers.Count == 0 && access.Count == 1);
    }

    internal static bool SelectFirstVpnProfile(ClientConfig before, ClientConfig after, ServerEntry first)
    {
        if (before.KeepSplitAfterLastProfile || before.Servers.Count != 0 ||
            first.ProfileId is not { Length: > 0 } id || !first.Enabled || first.RequiresInvitation ||
            after.Servers.Any(server => server.Enabled && server.RequiresInvitation)) return false;
        after.PrimaryProfileId = id;
        after.FullRoutingProfileId = id;
        after.RoutingMode = "full";
        return true;
    }

    internal static bool ApplyPending(ClientConfig config)
    {
        var routing = config.PendingPackageRouting;
        if (routing == null) return false;
        var server = config.Servers.FirstOrDefault(candidate => candidate.SharedId == routing.Primary);
        if (server?.ProfileId is not { Length: > 0 } id || !server.Enabled || server.RequiresInvitation ||
            !routing.Split && (config.Servers.Any(candidate => candidate.Enabled && candidate.RequiresInvitation) ||
                config.Servers.Count(candidate => candidate.Enabled && candidate.ProfileId == id) != 1)) return false;
        config.PrimaryProfileId = id;
        config.RoutingMode = routing.Split ? "split" : "full";
        config.FullRoutingProfileId = routing.Split ? "" : id;
        config.PendingPackageRouting = null;
        return true;
    }

    internal static void RemapProfileId(ClientConfig config, string previous, string next)
    {
        if (config.PrimaryProfileId == previous) config.PrimaryProfileId = next;
        if (config.FullRoutingProfileId == previous) config.FullRoutingProfileId = next;
    }

    internal static async Task<byte[]> ExportAsync(ClientConfig config, IReadOnlyList<ServerEntry> selected,
        IReadOnlyCollection<ServerEntry> withAccess, bool includeRouting, Func<string, Task<string>> readAccess)
    {
        string mainId = config.RoutingMode == "full" ? config.FullRoutingProfileId : config.PrimaryProfileId;
        var primary = config.Servers.FirstOrDefault(server => server.ProfileId == mainId) ??
            config.Servers.FirstOrDefault(server => server.Enabled && !server.RequiresInvitation);
        var deferred = config.PendingPackageRouting;
        if (deferred != null) primary = config.Servers.FirstOrDefault(server => server.SharedId == deferred.Primary);
        SharedRouting? routing = includeRouting && primary != null && selected.Contains(primary)
            ? new(ExchangeId(primary), deferred?.Split ?? config.RoutingMode == "split") : null;

        var rows = new List<SharedServer>();
        foreach (var server in selected)
        {
            rows.Add(new(ExchangeId(server), DisplayName(server), server.ServerIp,
                server.ControlPorts.Start, server.ControlPorts.End, server.RedirectProcesses,
                server.RedirectIps, server.RedirectDomains, null));
        }

        // Validate all portable parameters before accessing any stored credential.
        UserPackageCodec.Encode(new("windows", rows, routing));
        for (int index = 0; index < selected.Count; index++)
        {
            var server = selected[index];
            if (withAccess.Contains(server) && server.ProfileId is { Length: > 0 } id && !server.RequiresInvitation)
                rows[index] = rows[index] with { Invitation = await readAccess(id) };
        }
        return UserPackageCodec.Encode(new("windows", rows, routing));
    }

    internal static string DisplayName(ServerEntry server) =>
        string.IsNullOrWhiteSpace(server.ConnectionName) ? server.ServerIp : server.ConnectionName;

    private static bool EquivalentAccess(string first, string second)
    {
        if (first == second) return true;
        using var a = JsonDocument.Parse(InvitationBody(first));
        using var b = JsonDocument.Parse(InvitationBody(second));
        return JsonElement.DeepEquals(a.RootElement, b.RootElement);
    }

    private static byte[] InvitationBody(string invitation)
    {
        string base64 = invitation[6..].Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(base64.PadRight((base64.Length + 3) / 4 * 4, '='));
    }

    private static bool SameEndpoint(ServerEntry profile, SharedServer server) =>
        string.Equals(profile.ServerIp, server.Host, StringComparison.OrdinalIgnoreCase) &&
        profile.ControlPorts.Start == server.First && profile.ControlPorts.End == server.Last;

    private static void ApplyRules(ClientConfig config, UserPackage package, Dictionary<string, ServerEntry> mapping,
        Func<ServerEntry, List<string>> existingRules, Func<SharedServer, IReadOnlyList<string>> packageRules,
        Func<string, string> key, Func<string, string, bool> overlaps, bool replace, List<string> changes)
    {
        if (replace)
        {
            foreach (var row in package.Servers)
            {
                var local = mapping[row.Id];
                var desired = packageRules(row).ToHashSet(StringComparer.Ordinal);
                existingRules(local).RemoveAll(rule =>
                {
                    if (desired.Contains(key(rule))) return false;
                    changes.Add($"Удалить {rule} → {DisplayName(local)}");
                    return true;
                });
            }
        }
        var localRules = config.Servers.SelectMany(server => existingRules(server)
            .Select(value => (Owner: server, Key: key(value)))).ToList();
        foreach (var row in package.Servers)
        {
            var owner = mapping[row.Id];
            foreach (var incoming in packageRules(row))
            {
                string incomingKey = key(incoming);
                if (localRules.Any(rule => rule.Owner == owner && rule.Key == incomingKey)) continue;
                var conflict = localRules.FirstOrDefault(rule => rule.Owner != owner &&
                    (rule.Key == incomingKey || overlaps(rule.Key, incomingKey)));
                if (conflict.Owner != null)
                {
                    if (replace) throw new InvalidDataException($"Правило «{incoming}» пересекается с маршрутом вне области замены. Выберите дополнение.");
                    changes.Add($"Сохранить локальный маршрут {incoming} → {DisplayName(conflict.Owner)}");
                    continue;
                }
                existingRules(owner).Add(incomingKey);
                localRules.Add((owner, incomingKey));
                changes.Add($"Добавить {incomingKey} → {DisplayName(owner)}");
            }
        }
    }
}
