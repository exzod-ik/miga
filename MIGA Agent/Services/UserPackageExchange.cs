using System.IO;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal sealed record ExchangePreview(ClientConfig Config, IReadOnlyList<string> Changes,
    IReadOnlyList<ExchangeAccess> Access, int ForeignApps, bool ApplyToEmptyService = false);
internal sealed record ExchangeAccess(ServerEntry Target, string Invitation);
internal sealed record ExchangeMatch(int? Target, string Reason);
internal sealed record ExchangeMatching(IReadOnlyList<ExchangeMatch> Rows, IReadOnlyList<ProtocolV2Invitation?> LocalAccess);

internal static class UserPackageExchange
{
    internal static string ExchangeId(ServerEntry server) => server.SharedId ??
        UserPackageCodec.StableId(server.ProfileId is { Length: > 0 } id ? $"profile/{id}" :
            $"endpoint/{server.ServerIp.ToLowerInvariant()}/{server.ControlPorts.Start}/{server.ControlPorts.End}");

    // Non-negative targets index the local configuration. Negative targets reference a new profile by its source row.
    internal static int NewTarget(int sourceIndex) => -1 - sourceIndex;

    internal static async Task<ExchangeMatching> MatchAsync(ClientConfig config, UserPackage package, Func<string, Task<string>> readAccess)
    {
        var sources = package.Servers.Select(row => row.Invitation == null ? null : ProtocolV2Invitation.Parse(row.Invitation)).ToArray();
        var locals = new ProtocolV2Invitation?[config.Servers.Count];
        if (sources.Any(invitation => invitation != null))
        {
            var profiles = config.Servers.Select((profile, index) => (profile, index))
                .Where(entry => !string.IsNullOrEmpty(entry.profile.ProfileId))
                .GroupBy(entry => entry.profile.ProfileId!, StringComparer.Ordinal);
            await Parallel.ForEachAsync(profiles, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (group, _) =>
            {
                ProtocolV2Invitation access;
                try { access = ProtocolV2Invitation.Parse(await readAccess(group.Key)); }
                catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or NotSupportedException or UnauthorizedAccessException)
                {
                    return;
                }
                foreach (var entry in group) locals[entry.index] = access;
            });
        }

        var result = new List<ExchangeMatch>();
        for (int index = 0; index < package.Servers.Count; index++)
        {
            var row = package.Servers[index];
            var incoming = sources[index];
            var indices = Enumerable.Range(0, config.Servers.Count);
            var identical = indices.Where(i => SameAccess(incoming, locals[i])).ToArray();
            var derivedId = ImportedId(row, incoming);
            var byId = indices.Where(i => ExchangeId(config.Servers[i]) == derivedId ||
                !package.Legacy && ExchangeId(config.Servers[i]) == row.Id).ToArray();
            var exact = indices.Where(i => SameEndpoint(config.Servers[i], row)).ToArray();
            var sameIp = ClientConfigCodec.TryReadIpv4(row.Host, out _)
                ? indices.Where(i => SameHost(config.Servers[i], row)).ToArray() : [];
            bool Compatible(int i) => incoming == null || string.IsNullOrEmpty(config.Servers[i].ProfileId) ||
                locals[i]?.ServerKeyFingerprint == incoming.ServerKeyFingerprint;

            int? remembered = indices.Where(i => config.Servers[i].PackageImportSources?.Contains(derivedId) == true)
                .Select(i => (int?)i).SingleOrDefault();
            if (remembered is { } prior)
            {
                result.Add(Compatible(prior) && (identical.Length == 0 || identical.Length == 1 && identical[0] == prior)
                    ? new(prior, "ранее выбранная цель")
                    : new(null, "ранее выбранная цель и ключ доступа расходятся"));
            }
            else if (identical.Length == 1 && (byId.Length == 0 || byId.Contains(identical[0])))
                result.Add(new(identical[0], "идентичность VPN-доступа"));
            else if (identical.Length > 0)
                result.Add(new(null, "идентичность доступа и ID неоднозначны"));
            else if (byId.Length == 1 && SameHost(config.Servers[byId[0]], row) && Compatible(byId[0]))
                result.Add(new(byId[0], "ID профиля"));
            else if (byId.Length > 0)
                result.Add(new(null, "ID, адрес или ключ сервера расходятся"));
            else if (exact.Length == 1 && Compatible(exact[0]) &&
                package.Servers.Count(source => SameEndpoint(config.Servers[exact[0]], source)) == 1)
                result.Add(new(exact[0], "адрес и UDP-порты"));
            else if (exact.Length > 0)
                result.Add(new(null, "адрес и порты неоднозначны или ключ сервера не подтверждён"));
            else if (sameIp.Length == 1 && Compatible(sameIp[0]) &&
                package.Servers.Count(source => SameHost(config.Servers[sameIp[0]], source)) == 1)
                result.Add(new(sameIp[0], "единственный профиль с этим IP"));
            else if (sameIp.Length > 0)
                result.Add(new(null, "IP неоднозначен или ключ сервера не подтверждён"));
            else
                result.Add(new(NewTarget(index), "новый профиль"));
        }
        return new(result, locals);
    }

    internal static async Task<ExchangePreview> PlanAsync(ClientConfig before, UserPackage package,
        bool replace, bool applyRouting, Func<string, Task<string>> readAccess,
        IReadOnlyList<int?>? targets = null, ExchangeMatching? matching = null)
    {
        matching ??= await MatchAsync(before, package, readAccess);
        targets ??= matching.Rows.Select(row => row.Target).ToArray();
        if (targets.Count != package.Servers.Count || targets.Any(target => target is null || target < -package.Servers.Count || target >= before.Servers.Count))
            throw new InvalidDataException("Укажите целевой профиль для каждой строки файла.");

        var after = ClientConfigCodec.Decode(JsonSerializer.Serialize(before), out _);
        var destination = new Dictionary<string, ServerEntry>();
        var changes = new List<string>();
        var access = new List<ExchangeAccess>();
        var groups = Enumerable.Range(0, package.Servers.Count).GroupBy(index => targets[index]!.Value);
        var usedIds = after.Servers.Select(ExchangeId).ToHashSet(StringComparer.Ordinal);
        var stagedAccess = new HashSet<(string? ServerKey, string? ClientId)>();

        void AddAccess(ServerEntry server, string value)
        {
            var identity = ProtocolV2Invitation.Parse(value);
            if (!stagedAccess.Add((identity.ServerKeyFingerprint, identity.ClientId)))
                throw new InvalidDataException("Один VPN-доступ назначен нескольким новым профилям. Выберите одну цель для этих строк.");
            server.Enabled = true;
            server.RequiresInvitation = false;
            server.ProfileId = "preview-" + Guid.NewGuid().ToString("N");
            access.Add(new(server, value));
            changes.Add($"Добавить VPN-доступ «{DisplayName(server)}»");
        }

        foreach (var group in groups)
        {
            int target = group.Key;
            var rows = group.Select(index => package.Servers[index]).ToArray();
            ServerEntry server;
            if (target >= 0)
            {
                server = after.Servers[target];
                var invitations = rows.Where(row => row.Invitation != null).ToArray();
                if (invitations.Length > 0)
                {
                    if (server.RequiresInvitation && invitations.All(row => SameEndpoint(server, row)) &&
                        invitations.All(row => SameAccess(ProtocolV2Invitation.Parse(row.Invitation!),
                            ProtocolV2Invitation.Parse(invitations[0].Invitation!))))
                    {
                        var identity = ProtocolV2Invitation.Parse(invitations[0].Invitation!);
                        if (matching.LocalAccess.Any(local => SameAccess(identity, local)))
                            changes.Add($"Доступ из файла уже есть в другом профиле. «{DisplayName(server)}» пока содержит только настройки.");
                        else
                            AddAccess(server, invitations[0].Invitation!);
                    }
                    else if (!invitations.All(row => SameAccess(ProtocolV2Invitation.Parse(row.Invitation!), matching.LocalAccess[target])))
                    {
                        changes.Add($"Доступы из файла для «{DisplayName(server)}» пропущены. Реквизиты выбранного профиля сохранятся.");
                    }
                }
            }
            else
            {
                var source = package.Servers[-target - 1];
                var identity = source.Invitation == null ? null : ProtocolV2Invitation.Parse(source.Invitation);
                if (matching.LocalAccess.Any(local => SameAccess(identity, local)))
                    throw new InvalidDataException($"VPN-доступ «{source.Name}» уже есть. Выберите существующий профиль.");
                string id = usedIds.Add(source.Id) ? source.Id : ImportedId(source, identity);
                if (id != source.Id && !usedIds.Add(id))
                    throw new InvalidDataException($"Профиль «{source.Name}» уже создан. Выберите его из списка.");
                server = new()
                {
                    SharedId = id, ConnectionName = source.Name, ServerIp = source.Host,
                    Enabled = false, RequiresInvitation = true, ControlPorts = new() { Start = source.First, End = source.Last }
                };
                after.Servers.Add(server);
                changes.Add($"Добавить профиль «{source.Name}»");
                if (source.Invitation != null) AddAccess(server, source.Invitation);
                if (rows.Any(row => row.Invitation != null && !SameAccess(ProtocolV2Invitation.Parse(row.Invitation), identity)))
                    changes.Add($"Для нового профиля «{source.Name}» используется только его исходное приглашение.");
            }
            foreach (int index in group)
            {
                var row = package.Servers[index];
                // Remember an explicit mapping without changing the target's own ID or exporting the association.
                if (!package.Legacy && matching.Rows[index].Target != target)
                {
                    string sourceId = ImportedId(row, row.Invitation == null ? null : ProtocolV2Invitation.Parse(row.Invitation));
                    foreach (var previous in after.Servers.Where(candidate => candidate != server))
                    {
                        if (previous.PackageImportSources?.Remove(sourceId) == true && previous.PackageImportSources.Count == 0)
                            previous.PackageImportSources = null;
                    }
                    server.PackageImportSources ??= [];
                    if (!server.PackageImportSources.Contains(sourceId)) server.PackageImportSources.Add(sourceId);
                }
                destination.Add(row.Id, server);
                changes.Add($"«{row.Name}» ({row.Host}:{row.First}–{row.Last}) → «{DisplayName(server)}» ({server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End})");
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
        if (withAccess.Count > 1 || withAccess.Count == 1 && (selected.Count != 1 || !withAccess.Contains(selected[0])))
            throw new InvalidDataException("Для передачи VPN-доступа выберите один профиль.");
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

    private static bool SameAccess(ProtocolV2Invitation? first, ProtocolV2Invitation? second) =>
        first != null && second != null && first.ServerKeyFingerprint == second.ServerKeyFingerprint && first.ClientId == second.ClientId;

    private static string ImportedId(SharedServer source, ProtocolV2Invitation? access) =>
        UserPackageCodec.StableId($"import/{source.Id}/{source.Host.ToLowerInvariant()}/{source.First}/{source.Last}/{access?.ServerKeyFingerprint}/{access?.ClientId}");

    private static bool SameHost(ServerEntry profile, SharedServer server) =>
        string.Equals(profile.ServerIp, server.Host, StringComparison.OrdinalIgnoreCase);

    private static bool SameEndpoint(ServerEntry profile, SharedServer server) =>
        SameHost(profile, server) && profile.ControlPorts.Start == server.First && profile.ControlPorts.End == server.Last;

    private static void ApplyRules(ClientConfig config, UserPackage package, Dictionary<string, ServerEntry> mapping,
        Func<ServerEntry, List<string>> existingRules, Func<SharedServer, IReadOnlyList<string>> packageRules,
        Func<string, string> key, Func<string, string, bool> overlaps, bool replace, List<string> changes)
    {
        var desiredByTarget = package.Servers.GroupBy(row => mapping[row.Id])
            .ToDictionary(group => group.Key, group => group.SelectMany(packageRules).Select(key)
                .Distinct(StringComparer.Ordinal).ToArray());
        var desiredRules = desiredByTarget.SelectMany(pair => pair.Value.Select(rule => (Owner: pair.Key, Rule: rule))).ToArray();
        for (int i = 0; i < desiredRules.Length; i++)
            for (int j = i + 1; j < desiredRules.Length; j++)
                if (desiredRules[i].Owner != desiredRules[j].Owner && overlaps(desiredRules[i].Rule, desiredRules[j].Rule))
                    throw new InvalidDataException($"Правило «{desiredRules[j].Rule}» назначено разным целям. Выберите одну цель для пересекающихся правил.");

        foreach (var (owner, desired) in desiredByTarget)
        {
            var retained = new HashSet<string>(StringComparer.Ordinal);
            var desiredSet = desired.ToHashSet(StringComparer.Ordinal);
            existingRules(owner).RemoveAll(rule =>
            {
                string normalized = key(rule);
                if ((!replace || desiredSet.Contains(normalized)) && retained.Add(normalized)) return false;
                changes.Add($"Удалить {rule} → {DisplayName(owner)}");
                return true;
            });
        }

        var localRules = config.Servers.SelectMany(server => existingRules(server)
            .Select(value => (Owner: server, Key: key(value)))).ToList();
        foreach (var (owner, desired) in desiredByTarget)
        {
            foreach (string incoming in desired)
            {
                if (localRules.Any(rule => rule.Owner == owner && rule.Key == incoming)) continue;
                var conflict = localRules.FirstOrDefault(rule => rule.Owner != owner &&
                    (rule.Key == incoming || overlaps(rule.Key, incoming)));
                if (conflict.Owner != null)
                {
                    if (replace) throw new InvalidDataException($"Правило «{incoming}» пересекается с сохранённым назначением другого профиля. Выберите дополнение или другую цель.");
                    changes.Add($"Сохранить локальный маршрут {incoming} → {DisplayName(conflict.Owner)}");
                    continue;
                }
                existingRules(owner).Add(incoming);
                localRules.Add((owner, incoming));
                changes.Add($"Добавить {incoming} → {DisplayName(owner)}");
            }
        }
    }
}
