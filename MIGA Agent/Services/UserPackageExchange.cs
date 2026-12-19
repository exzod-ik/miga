using System.IO;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Services;

internal sealed record ExchangePreview(ClientConfig Config, IReadOnlyList<string> Changes,
    IReadOnlyList<ExchangeAccess> Access, int ForeignApps, bool IncludesRoutingMode = false, string? Theme = null)
{
    internal IReadOnlyList<string> Unchanged { get; init; } = [];
    internal IReadOnlyList<string> Skipped { get; init; } = [];
}
internal sealed record ExchangeAccess(ServerEntry Target, string Invitation);
internal sealed record ExchangeMatch(int? Target, string Reason);
internal sealed record ExchangeMatching(IReadOnlyList<ExchangeMatch> Rows, IReadOnlyList<ProtocolInvitation?> LocalAccess);
internal sealed record ExportRoute(ServerEntry Server, RedirectKind Kind, string Value);
internal sealed record ImportRoute(string ServerId, RedirectKind Kind, string Value);

internal static class UserPackageExchange
{
    internal const int SkipRouteTarget = int.MinValue;

    internal static string ExchangeId(ServerEntry server) => server.SharedId ??
        UserPackageCodec.StableId(server.ProfileId is { Length: > 0 } id ? $"profile/{id}" :
            $"endpoint/{server.ServerIp.ToLowerInvariant()}/{server.ControlPorts.Start}/{server.ControlPorts.End}");

    internal static int NewTarget(int sourceIndex) => -1 - sourceIndex;

    internal static async Task<ExchangeMatching> MatchAsync(ClientConfig config, UserPackage package, Func<string, Task<string>> readAccess)
    {
        var sources = package.Servers.Select(row => row.Invitation == null ? null : ProtocolInvitation.Parse(row.Invitation)).ToArray();
        var locals = new ProtocolInvitation?[config.Servers.Count];
        if (sources.Any(invitation => invitation != null))
        {
            var profiles = config.Servers.Select((profile, index) => (profile, index))
                .Where(entry => !string.IsNullOrEmpty(entry.profile.ProfileId))
                .GroupBy(entry => entry.profile.ProfileId!, StringComparer.Ordinal);
            await Parallel.ForEachAsync(profiles, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (group, _) =>
            {
                ProtocolInvitation access;
                try { access = ProtocolInvitation.Parse(await readAccess(group.Key)); }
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
                locals[i] is { } local && ProtocolCatalog.Current.SameFamily(local.Protocol, incoming.Protocol) &&
                local.ServerKeyFingerprint == incoming.ServerKeyFingerprint;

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
                result.Add(new(byId[0], "ID записи сервера"));
            else if (byId.Length > 0)
                result.Add(new(null, "ID, адрес или ключ сервера расходятся"));
            else if (exact.Length == 1 && Compatible(exact[0]) &&
                package.Servers.Count(source => SameEndpoint(config.Servers[exact[0]], source)) == 1)
                result.Add(new(exact[0], "адрес и UDP-порты"));
            else if (exact.Length > 0)
                result.Add(new(null, "адрес и порты неоднозначны или ключ сервера не подтверждён"));
            else if (sameIp.Length == 1 && Compatible(sameIp[0]) &&
                package.Servers.Count(source => SameHost(config.Servers[sameIp[0]], source)) == 1)
                result.Add(new(sameIp[0], "единственный сервер с этим IP"));
            else if (sameIp.Length > 0)
                result.Add(new(null, "IP неоднозначен или ключ сервера не подтверждён"));
            else
                result.Add(row.RoutesOnly ? new(SkipRouteTarget, "сервер отсутствует") : new(NewTarget(index), "новый сервер"));
        }
        return new(result, locals);
    }

    internal static async Task<ExchangePreview?> PlanDeviceInvitationAsync(ClientConfig before, string payload, string serverName,
        Func<string, Task<string>> readAccess)
    {
        var package = MigaIncomingData.Decode(payload);
        if (!package.Legacy || package.Servers.Count != 1 || package.Servers[0].Invitation is not { } value)
            throw new InvalidDataException("Для этого устройства требуется персональное приглашение.");

        var source = package.Servers[0];
        if (!string.IsNullOrWhiteSpace(serverName))
            package = package with { Servers = [source with { Name = serverName }] };

        var matching = await MatchAsync(before, package, readAccess);
        var invitation = ProtocolInvitation.Parse(value);
        if (matching.LocalAccess.Any(local => SameAccess(invitation, local))) return null;

        int target = NewTarget(0);
        if (matching.Rows[0].Target is int index && index >= 0)
        {
            var existing = before.Servers[index];
            if (existing.RequiresInvitation && string.IsNullOrEmpty(existing.ProfileId) && SameEndpoint(existing, source))
                target = index;
        }

        return await PlanAsync(before, package, replace: false, applyRouting: false, readAccess, [target], matching);
    }

    internal static async Task<ExchangePreview> PlanAsync(ClientConfig before, UserPackage package,
        bool replace, bool applyRouting, Func<string, Task<string>> readAccess,
        IReadOnlyList<int?>? targets = null, ExchangeMatching? matching = null, bool applyPendingRouting = true)
    {
        matching ??= await MatchAsync(before, package, readAccess);
        targets ??= matching.Rows.Select(row => row.Target).ToArray();
        if (targets.Count != package.Servers.Count || targets.Where((target, index) => package.Servers[index].RoutesOnly
                ? target == null || target != SkipRouteTarget && (target < 0 || target >= before.Servers.Count)
                : target == null || target < -package.Servers.Count || target >= before.Servers.Count ||
                    target < 0 && package.Servers[-target.Value - 1].RoutesOnly).Any())
            throw new InvalidDataException("Укажите целевой сервер для каждой строки файла.");

        var after = ClientConfigCodec.Decode(JsonSerializer.Serialize(before), out _);
        var destination = new Dictionary<string, ServerEntry>();
        var changes = new List<string>();
        var unchanged = new List<string>();
        var skipped = new List<string>();
        var access = new List<ExchangeAccess>();
        var groups = Enumerable.Range(0, package.Servers.Count).Where(index => targets[index] != SkipRouteTarget).GroupBy(index => targets[index]!.Value);
        var usedIds = after.Servers.Select(ExchangeId).ToHashSet(StringComparer.Ordinal);
        var stagedAccess = new HashSet<(string Family, string? ServerKey, string? ClientId)>();

        if (package.Settings is { Mss: int mss, Log: string log, Dns: bool dns })
        {
            DescribeSetting("TCP MSS", $"{after.TunnelMaxMss} байт", $"{mss} байт");
            DescribeSetting("Уровень журнала", LogLabel(after.LogLevel), LogLabel(log));
            DescribeSetting("Встроенный DNS-резолвер", after.DnsResolverEnabled ? "включён" : "выключен", dns ? "включён" : "выключен");
            after.TunnelMaxMss = mss;
            after.LogLevel = log;
            after.DnsResolverEnabled = dns;
        }
        if (package.Settings?.AndroidStrictFull != null) skipped.Add("Строгий режим применяется в Android.");
        skipped.AddRange(package.Servers.Where((_, index) => targets[index] == SkipRouteTarget)
            .Select(server => $"Маршруты для «{server.Name}»: сервер отсутствует или пропущен."));

        void DescribeSetting(string label, string previous, string imported)
        {
            if (previous == imported) unchanged.Add($"{label}: {imported}");
            else changes.Add($"{label}: {previous} → {imported}");
        }

        void AddAccess(ServerEntry server, string value)
        {
            var identity = ProtocolInvitation.Parse(value);
            if (!stagedAccess.Add((ProtocolCatalog.Current.Family(identity.Protocol), identity.ServerKeyFingerprint, identity.ClientId)))
                throw new InvalidDataException("Один VPN-доступ назначен нескольким новым серверам. Выберите одну цель для этих строк.");
            if (identity.Protocol != ServerProtocol.Auto || !ProtocolCatalog.Current.SameFamily(server.Protocol, identity.Protocol))
                server.Protocol = identity.Protocol;
            server.Enabled = true;
            server.RequiresInvitation = false;
            server.ProfileId = Guid.NewGuid().ToString("N");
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
                        invitations.All(row => SameAccess(ProtocolInvitation.Parse(row.Invitation!),
                            ProtocolInvitation.Parse(invitations[0].Invitation!))))
                    {
                        var identity = ProtocolInvitation.Parse(invitations[0].Invitation!);
                        if (matching.LocalAccess.Any(local => SameAccess(identity, local)))
                            skipped.Add($"Приглашение для «{DisplayName(server)}»: этот доступ уже используется другим сервером.");
                        else
                            AddAccess(server, invitations[0].Invitation!);
                    }
                    else if (!invitations.All(row => SameAccess(ProtocolInvitation.Parse(row.Invitation!), matching.LocalAccess[target])))
                    {
                        skipped.Add($"Приглашение для «{DisplayName(server)}»: сохраняется текущий доступ.");
                    }
                    else unchanged.Add($"Доступ к серверу «{DisplayName(server)}» уже добавлен.");
                }
                string targetName = DisplayName(server);
                string endpoint = $"{server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End}";
                foreach (var row in rows.Where(row => !row.RoutesOnly))
                {
                    unchanged.Add(row.Name == targetName && SameEndpoint(server, row)
                        ? $"Сервер «{targetName}» ({endpoint}) уже в списке."
                        : $"Запись «{row.Name}» сопоставлена с «{targetName}» ({endpoint}). Имя и адрес сохранённого сервера останутся прежними.");
                }
            }
            else
            {
                var source = package.Servers[-target - 1];
                var identity = source.Invitation == null ? null : ProtocolInvitation.Parse(source.Invitation);
                if (matching.LocalAccess.Any(local => SameAccess(identity, local)))
                    throw new InvalidDataException($"VPN-доступ «{source.Name}» уже есть. Выберите сервер из списка.");
                string id = usedIds.Add(source.Id) ? source.Id : ImportedId(source, identity);
                if (id != source.Id && !usedIds.Add(id))
                    throw new InvalidDataException($"Сервер «{source.Name}» уже добавлен. Выберите его из списка.");
                server = new()
                {
                    SharedId = id, ConnectionName = source.Name, ServerIp = source.Host,
                    Enabled = false, RequiresInvitation = true, ControlPorts = new() { Start = source.First, End = source.Last }
                };
                after.Servers.Add(server);
                string endpoint = $"{source.Host}:{source.First}–{source.Last}";
                changes.Add(source.Invitation == null
                    ? $"Добавить сервер «{source.Name}» ({endpoint}). Для подключения потребуется приглашение."
                    : $"Добавить сервер «{source.Name}» ({endpoint}).");
                if (source.Invitation != null) AddAccess(server, source.Invitation);
                if (rows.Any(row => row.Invitation != null && !SameAccess(ProtocolInvitation.Parse(row.Invitation), identity)))
                    skipped.Add($"Другие приглашения для «{source.Name}»: используется приглашение выбранной записи.");
            }
            foreach (int index in group)
            {
                var row = package.Servers[index];
                if (!package.Legacy && !row.RoutesOnly && matching.Rows[index].Target != target)
                {
                    string sourceId = ImportedId(row, row.Invitation == null ? null : ProtocolInvitation.Parse(row.Invitation));
                    foreach (var previous in after.Servers.Where(candidate => candidate != server))
                    {
                        if (previous.PackageImportSources?.Remove(sourceId) == true && previous.PackageImportSources.Count == 0)
                            previous.PackageImportSources = null;
                    }
                    server.PackageImportSources ??= [];
                    if (!server.PackageImportSources.Contains(sourceId))
                    {
                        server.PackageImportSources.Add(sourceId);
                        changes.Add($"Запомнить сопоставление «{row.Name}» с сервером «{DisplayName(server)}».");
                    }
                }
                destination.Add(row.Id, server);
            }
        }

        int foreignApps = package.Platform == "windows" ? 0 : package.Servers.Sum(server => server.Apps.Count);
        if (applyRouting && package.Routing is { } routing && destination.TryGetValue(routing.Primary, out var serverForRouting))
        {
            var server = serverForRouting;
            string mode = routing.Split ? "split" : "full";
            string routingDescription = $"Основной сервер «{DisplayName(server)}», режим {(routing.Split ? "раздельный" : "полный")}";
            if (after.PendingPackageRouting == null && after.RoutingMode == mode && server.ProfileId is { Length: > 0 } id &&
                after.PrimaryProfileId == id && (routing.Split || after.FullRoutingProfileId == id))
                unchanged.Add(routingDescription);
            else
            {
                if (ApplyRouting(after, server, routing.Split))
                    changes.Add($"Установить: {routingDescription}.");
                else
                {
                    server.SharedId ??= ExchangeId(server);
                    after.PendingPackageRouting = new() { Primary = server.SharedId, Split = routing.Split };
                    if (before.PendingPackageRouting is { } previous && previous.Primary == server.SharedId && previous.Split == routing.Split)
                        unchanged.Add($"Выбор уже сохранён до подключения сервера: {routingDescription}.");
                    else
                        changes.Add($"Сохранить выбор: {routingDescription}. Он вступит в силу, когда сервер будет включён и получит приглашение.");
                }
            }
        }
        else if (applyPendingRouting && before.PendingPackageRouting != null && ApplyPending(after))
        {
            changes.Add("Применить ранее подтверждённый выбор основного сервера");
        }

        else if (applyPendingRouting && access.Count > 0 && SelectFirstVpnProfile(before, after, access[0].Target))
        {
            changes.Add($"Основной сервер «{DisplayName(access[0].Target)}», режим полный");
        }

        if (!package.Legacy)
        {
            if (package.Platform == "windows")
                ApplyRules(after, package, destination, RedirectKind.Process, s => s.RedirectProcesses, p => p.Apps,
                    value => value.Trim().ToLowerInvariant(), (a,b) => a == b, replace, changes, unchanged, skipped);
            ApplyRules(after, package, destination, RedirectKind.Ip, s => s.RedirectIps, p => p.Ipv4,
                value => Ipv4Range.TryParse(value, out var range) ? range.ToString() : value,
                (a,b) => Ipv4Range.TryParse(a, out var first) && Ipv4Range.TryParse(b, out var second) && first.Overlaps(second),
                replace, changes, unchanged, skipped);
            ApplyRules(after, package, destination, RedirectKind.Domain, s => s.RedirectDomains, p => p.Domains,
                value => UserPackageCodec.Domain(value) ?? value,
                UserPackageCodec.DomainsOverlap, replace, changes, unchanged, skipped);
        }

        if (applyRouting && package.Routing is { } omitted && !destination.ContainsKey(omitted.Primary))
            skipped.Add("Основной сервер и режим маршрутизации: сервер из файла не выбран.");

        ClientConfigCodec.Validate(after);
        return new(after, changes, access, foreignApps,
            IncludesRoutingMode: applyRouting && package.Routing is { } importedMode && destination.ContainsKey(importedMode.Primary),
            Theme: package.Settings?.Theme)
        {
            Unchanged = unchanged,
            Skipped = skipped
        };
    }

    internal static bool SelectFirstVpnProfile(ClientConfig before, ClientConfig after, ServerEntry first)
    {
        if (before.Servers.Count != 0 ||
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
        return server != null && ApplyRouting(config, server, routing.Split);
    }

    private static bool ApplyRouting(ClientConfig config, ServerEntry server, bool split)
    {
        if (server.ProfileId is not { Length: > 0 } id || !server.Enabled || server.RequiresInvitation ||
            !split && (config.Servers.Any(candidate => candidate.Enabled && candidate.RequiresInvitation) ||
                config.Servers.Count(candidate => candidate.Enabled && candidate.ProfileId == id) != 1)) return false;
        config.PrimaryProfileId = id;
        config.RoutingMode = split ? "split" : "full";
        config.FullRoutingProfileId = split ? "" : id;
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
        if (withAccess.Any(server => !selected.Contains(server)))
            throw new InvalidDataException("Проверьте выбор серверов.");
        var primary = ExportPrimary(config);
        var routing = includeRouting && primary != null && selected.Contains(primary) ? ExportRouting(config, primary) : null;

        var rows = new List<SharedServer>();
        var export = ExportRoutes(config, selected.SelectMany(server => ListRoutes(server, config)));
        foreach (var server in selected)
        {
            var rules = export[server].ToLookup(r => r.Kind, r => r.Value);
            rows.Add(new(ExchangeId(server), DisplayName(server), server.ServerIp,
                server.ControlPorts.Start, server.ControlPorts.End, rules[RedirectKind.Process].ToArray(),
                rules[RedirectKind.Ip].ToArray(), rules[RedirectKind.Domain].ToArray(), null)
                { ChildApps = ExportChildren(config, server, rules[RedirectKind.Process]) });
        }

        return await EncodeWithAccessAsync(new("windows", rows, routing), withAccess, readAccess);
    }

    private static async Task<byte[]> EncodeWithAccessAsync(UserPackage package, IEnumerable<ServerEntry> selected,
        Func<string, Task<string>> readAccess)
    {
        var servers = selected.Where(server => !server.RequiresInvitation).ToDictionary(ExchangeId);
        var rows = package.Servers.ToArray();
        for (int index = 0; index < rows.Length; index++)
        {
            var row = rows[index];
            if (row.RoutesOnly || !servers.TryGetValue(row.Id, out var server)) continue;
            try
            {
                if (string.IsNullOrEmpty(server.ProfileId)) throw new InvalidDataException();
                var invitation = await readAccess(server.ProfileId);
                if (string.IsNullOrWhiteSpace(invitation)) throw new InvalidDataException();
                rows[index] = row with { Invitation = invitation };
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                throw new InvalidDataException($"Не удалось получить приглашение для сервера «{row.Name}».");
            }
        }
        return UserPackageCodec.Encode(package with { Servers = rows });
    }

    internal static IEnumerable<ExportRoute> ListRoutes(ServerEntry server, ClientConfig? config = null)
    {
        var local = config?.RuleLists.Where(l => l.Source == null && server.Binding.Lists.ContainsKey(l.Id)).ToArray() ?? [];
        return server.RedirectProcesses.Concat(local.SelectMany(l => l.Apps)).Distinct().Select(value => new ExportRoute(server, RedirectKind.Process, value))
            .Concat(server.RedirectIps.Concat(local.SelectMany(l => l.Ips)).Distinct().Select(value => new ExportRoute(server, RedirectKind.Ip, value)))
            .Concat(server.RedirectDomains.Concat(local.SelectMany(l => l.Domains)).Distinct().Select(value => new ExportRoute(server, RedirectKind.Domain, value)));
    }

    internal static IEnumerable<ImportRoute> ListImportRoutes(SharedServer server, string platform) =>
        (platform == "windows" ? server.Apps : []).Select(value => new ImportRoute(server.Id, RedirectKind.Process, value))
            .Concat(server.Ipv4.Select(value => new ImportRoute(server.Id, RedirectKind.Ip, value)))
            .Concat(server.Domains.Select(value => new ImportRoute(server.Id, RedirectKind.Domain, value)));

    internal static UserPackage SelectImport(UserPackage package, IReadOnlySet<string> servers, IEnumerable<ImportRoute> routes,
        bool includeRouting, bool includeSettings)
    {
        var rules = routes.ToLookup(route => route.ServerId, StringComparer.Ordinal);
        var routing = includeRouting ? package.Routing : null;
        var rows = new List<SharedServer>();
        foreach (var row in package.Servers)
        {
            bool includeServer = !row.RoutesOnly && servers.Contains(row.Id);
            if (!includeServer && !rules.Contains(row.Id) && routing?.Primary != row.Id) continue;
            rows.Add(row with
            {
                Apps = Values(row.Id, RedirectKind.Process),
                ChildApps = row.ChildApps.Intersect(Values(row.Id, RedirectKind.Process), StringComparer.OrdinalIgnoreCase).ToArray(),
                Ipv4 = Values(row.Id, RedirectKind.Ip),
                Domains = Values(row.Id, RedirectKind.Domain),
                Invitation = includeServer ? row.Invitation : null,
                RoutesOnly = !includeServer
            });
        }
        return package with { Servers = rows, Routing = routing, Settings = includeSettings ? package.Settings : null };

        string[] Values(string id, RedirectKind kind) => rules[id].Where(rule => rule.Kind == kind).Select(rule => rule.Value).ToArray();
    }

    internal static ServerEntry? ExportPrimary(ClientConfig config)
    {
        if (config.PendingPackageRouting is { } deferred)
            return config.Servers.FirstOrDefault(server => server.SharedId == deferred.Primary);
        string mainId = config.RoutingMode == "full" ? config.FullRoutingProfileId : config.PrimaryProfileId;
        return config.Servers.FirstOrDefault(server => server.ProfileId == mainId) ??
            config.Servers.FirstOrDefault(server => server.Enabled && !server.RequiresInvitation);
    }

    private static SharedRouting ExportRouting(ClientConfig config, ServerEntry primary) =>
        new(ExchangeId(primary), config.PendingPackageRouting?.Split ?? config.RoutingMode == "split");

    internal static Task<byte[]> ExportSelectionAsync(ClientConfig config, IReadOnlySet<ServerEntry> servers,
        IEnumerable<ExportRoute> routes, bool includeRouting, bool includeSettings, string theme, Func<string, Task<string>> readAccess) =>
        EncodeWithAccessAsync(BuildSelection(config, servers, routes, includeRouting, includeSettings, theme), servers, readAccess);

    internal static byte[] ExportSelection(ClientConfig config, IReadOnlySet<ServerEntry> servers, IEnumerable<ExportRoute> routes,
        bool includeRouting, bool includeSettings, string theme) =>
        UserPackageCodec.Encode(BuildSelection(config, servers, routes, includeRouting, includeSettings, theme));

    private static UserPackage BuildSelection(ClientConfig config, IReadOnlySet<ServerEntry> servers, IEnumerable<ExportRoute> routes,
        bool includeRouting, bool includeSettings, string theme)
    {
        var rules = ExportRoutes(config, routes);
        var primary = includeRouting ? ExportPrimary(config) : null;
        var rows = config.Servers.Where(server => servers.Contains(server) || rules.Contains(server) || server == primary)
            .Select(server => new SharedServer(ExchangeId(server), DisplayName(server), server.ServerIp,
                server.ControlPorts.Start, server.ControlPorts.End, Values(server, RedirectKind.Process),
                Values(server, RedirectKind.Ip), Values(server, RedirectKind.Domain), null, RoutesOnly: !servers.Contains(server))
                { ChildApps = ExportChildren(config, server, Values(server, RedirectKind.Process)) }).ToArray();
        SharedProgramSettings? settings = includeSettings ? new(config.TunnelMaxMss, config.LogLevel, config.DnsResolverEnabled, theme) : null;
        return new("windows", rows, primary != null ? ExportRouting(config, primary) : null, Settings: settings);

        string[] Values(ServerEntry server, RedirectKind kind) => rules[server].Where(rule => rule.Kind == kind).Select(rule => rule.Value).ToArray();
    }

    private static string[] ExportChildren(ClientConfig config, ServerEntry server, IEnumerable<string> values)
    {
        var flags = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var manual = server.ChildProcesses.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (server.Binding.Manual)
            foreach (var app in server.RedirectProcesses) flags.TryAdd(app, manual.Contains(app));
        var local = config.RuleLists.Where(l => l.Source == null).ToDictionary(l => l.Id);
        foreach (var (id, _) in server.Binding.Lists.OrderByDescending(x => x.Value))
            if (local.TryGetValue(id, out var list))
                foreach (var app in list.Apps) flags.TryAdd(app, list.IncludesChildren(app));
        return values.Where(x => flags.GetValueOrDefault(x, manual.Contains(x))).ToArray();
    }

    private static ILookup<ServerEntry, ExportRoute> ExportRoutes(ClientConfig config, IEnumerable<ExportRoute> routes)
    {
        var selected = routes.ToHashSet();
        if (selected.Select(r => r.Server).Distinct().Take(2).Count() < 2)
            return selected.ToLookup(r => r.Server);

        var activeDomains = config.Servers.Where(s => s.Enabled && !s.HiddenFromRoutes)
            .SelectMany(s => config.RuleLists.Where(l => l.Source == null && s.Binding.Lists.GetValueOrDefault(l.Id))
                .SelectMany(l => l.Domains).Concat(s.Binding.Manual ? s.RedirectDomains : [])
                .Select(value => new ExportRoute(s, RedirectKind.Domain, value)))
            .Where(selected.Contains).ToLookup(r => r.Value, r => r.Server);
        var omitted = selected.Where(r => r.Kind == RedirectKind.Domain && !activeDomains.Contains(r.Value) &&
            RulePlan.Wildcards(r.Value).Any(pattern => activeDomains[pattern].Any(server => server != r.Server))).ToHashSet();
        var domainOwners = new Dictionary<string, ServerEntry>();
        var exceptions = new List<(ExportRoute Target, ExportRoute Parent)>();
        var cuts = new Dictionary<ServerEntry, List<Ipv4Range>>();
        foreach (var issue in RulePlan.Create(config).Intersections)
        {
            var included = issue.Participants.Where(p => p.Local)
                .Select(p => new ExportRoute(config.Servers[p.Server], issue.Kind, p.Value))
                .Where(selected.Contains).Distinct().ToArray();
            if (included.Length < 2 || included.All(r => r.Server == included[0].Server)) continue;
            if (issue.Kind == RedirectKind.Domain && !included.Any(r => r.Value == issue.Value)) continue;
            if (issue.Winner is not { } winner || !included.Any(r => r.Server == config.Servers[winner.Server]))
                throw UserPackageCodec.ExportConflict(issue.Value);
            var owner = config.Servers[winner.Server];
            if (issue.Kind == RedirectKind.Domain)
            {
                domainOwners[issue.Value] = owner;
                var target = new ExportRoute(owner, issue.Kind, issue.Value);
                if (!selected.Contains(target))
                {
                    var parent = included.Where(r => r.Value != issue.Value).MaxBy(r => r.Value.Length)!;
                    exceptions.Add((target, parent));
                }
            }
            foreach (var rule in included.Where(r => r.Server != owner))
            {
                if (issue.Kind == RedirectKind.Ip)
                {
                    if (!Ipv4Range.TryParse(issue.Value, out var interval)) throw new InvalidDataException("Некорректный диапазон IP.");
                    if (!cuts.TryGetValue(rule.Server, out var ranges)) cuts[rule.Server] = ranges = [];
                    if (ranges.Count == 0 || ranges[^1] != interval) ranges.Add(interval);
                }
                else omitted.Add(rule with { Value = issue.Value });
            }
        }
        foreach (var (target, parent) in exceptions)
            if (domainOwners.GetValueOrDefault(parent.Value, parent.Server) != target.Server)
                selected.Add(target);
        return selected.Where(r => !omitted.Contains(r)).SelectMany(Parts).Distinct().ToLookup(r => r.Server);

        IEnumerable<ExportRoute> Parts(ExportRoute route)
        {
            if (route.Kind != RedirectKind.Ip || !cuts.TryGetValue(route.Server, out var ranges) ||
                !Ipv4Range.TryParse(route.Value, out var range))
            {
                yield return route;
                yield break;
            }
            var start = range.First;
            foreach (var cut in ranges)
            {
                if (cut.First > range.Last) break;
                if (cut.Last < start) continue;
                if (start < cut.First) yield return route with { Value = new Ipv4Range(start, cut.First - 1).ToString() };
                start = cut.Last + 1;
            }
            if (start <= range.Last) yield return route with { Value = new Ipv4Range(start, range.Last).ToString() };
        }
    }

    internal static async Task SaveFileAsync(string path, byte[] bytes)
    {
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(temporary, bytes);
            File.Move(temporary, path, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    internal static string DisplayName(ServerEntry server) =>
        string.IsNullOrWhiteSpace(server.ConnectionName) ? server.ServerIp : server.ConnectionName;

    private static string LogLabel(string value) => value switch
    {
        "debug" => "Отладка", "info" => "Информация", "warning" => "Предупреждения", "error" => "Ошибки", _ => "Выключено"
    };

    private static bool SameAccess(ProtocolInvitation? first, ProtocolInvitation? second) =>
        first != null && second != null && ProtocolCatalog.Current.SameFamily(first.Protocol, second.Protocol) &&
        first.ServerKeyFingerprint == second.ServerKeyFingerprint && first.ClientId == second.ClientId;

    private static string ImportedId(SharedServer source, ProtocolInvitation? access) =>
        UserPackageCodec.StableId($"import/{source.Id}/{source.Host.ToLowerInvariant()}/{source.First}/{source.Last}/{access?.ServerKeyFingerprint}/{access?.ClientId}");

    private static bool SameHost(ServerEntry profile, SharedServer server) =>
        string.Equals(profile.ServerIp, server.Host, StringComparison.OrdinalIgnoreCase);

    private static bool SameEndpoint(ServerEntry profile, SharedServer server) =>
        SameHost(profile, server) && profile.ControlPorts.Start == server.First && profile.ControlPorts.End == server.Last;

    private static void ApplyRules(ClientConfig config, UserPackage package, Dictionary<string, ServerEntry> mapping, RedirectKind kind,
        Func<ServerEntry, List<string>> existingRules, Func<SharedServer, IReadOnlyList<string>> packageRules,
        Func<string, string> key, Func<string, string, bool> overlaps, bool replace,
        List<string> changes, List<string> unchanged, List<string> skipped)
    {
        var childFlags = new Dictionary<(ServerEntry Owner, string App), bool>();
        if (kind == RedirectKind.Process)
            foreach (var row in package.Servers)
                if (mapping.TryGetValue(row.Id, out var target))
                {
                    var children = row.ChildApps.ToHashSet(StringComparer.OrdinalIgnoreCase);
                    foreach (var app in row.Apps) childFlags.TryAdd((target, key(app)), children.Contains(app));
                }
        var desiredByTarget = package.Servers.Where(row => mapping.ContainsKey(row.Id)).GroupBy(row => mapping[row.Id])
            .ToDictionary(group => group.Key, group => group.SelectMany(packageRules).Select(key)
                .Distinct(StringComparer.Ordinal).ToArray());
        var desiredRules = desiredByTarget.SelectMany(pair => pair.Value.Select(rule => (Owner: pair.Key, Rule: rule))).ToArray();
        for (int i = 0; i < desiredRules.Length; i++)
            for (int j = i + 1; j < desiredRules.Length; j++)
                if (desiredRules[i].Owner != desiredRules[j].Owner && (kind == RedirectKind.Domain
                    ? desiredRules[i].Rule == desiredRules[j].Rule : overlaps(desiredRules[i].Rule, desiredRules[j].Rule)))
                    throw new InvalidDataException($"Правило «{desiredRules[j].Rule}» назначено разным целям. Выберите одну цель для пересекающихся правил.");

        foreach (var (owner, desired) in desiredByTarget)
        {
            var retained = new HashSet<string>(StringComparer.Ordinal);
            var desiredSet = desired.ToHashSet(StringComparer.Ordinal);
            if (replace)
            {
                for (int i = 0; i < config.RuleLists.Count; i++)
                {
                    var list = config.RuleLists[i];
                    if (list.Source != null || !owner.Binding.Lists.ContainsKey(list.Id)) continue;
                    var values = kind == RedirectKind.Process ? list.Apps : kind == RedirectKind.Domain ? list.Domains : list.Ips;
                    var keep = values.Where(rule => desiredSet.Contains(key(rule))).ToArray();
                    var children = kind == RedirectKind.Process ? keep.Where(app => childFlags[(owner, key(app))]).ToArray() : [];
                    bool flagsChanged = kind == RedirectKind.Process &&
                        !children.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(list.ChildApps);
                    if (keep.Length == values.Length && !flagsChanged) continue;
                    if (config.Servers.Any(other => other != owner && other.Binding.Lists.ContainsKey(list.Id)))
                        throw new InvalidDataException($"Сначала выберите один сервер для списка «{list.Name}».");
                    foreach (var rule in values.Except(keep)) changes.Add($"Удалить {rule} из «{list.Name}» → {DisplayName(owner)}");
                    if (flagsChanged && keep.Any(app => list.IncludesChildren(app) != childFlags[(owner, key(app))]))
                        changes.Add($"Обновить наследование для приложений в «{list.Name}».");
                    config.RuleLists[i] = kind switch
                    {
                        RedirectKind.Process => list with { Apps = keep, ChildApps = children },
                        RedirectKind.Domain => list with { Domains = keep },
                        _ => list with { Ips = keep }
                    };
                }
            }
            existingRules(owner).RemoveAll(rule =>
            {
                string normalized = key(rule);
                if ((!replace || desiredSet.Contains(normalized)) && retained.Add(normalized)) return false;
                changes.Add($"Удалить {rule} → {DisplayName(owner)}");
                return true;
            });
        }

        if (kind == RedirectKind.Process)
            foreach (var owner in desiredByTarget.Keys)
                if (replace)
                {
                    var updated = owner.RedirectProcesses.Where(app => childFlags[(owner, key(app))]).ToList();
                    if (!updated.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(owner.ChildProcesses))
                        changes.Add($"Обновить наследование для приложений → {DisplayName(owner)}.");
                    owner.ChildProcesses = updated;
                }
        var localRules = config.Servers.SelectMany(server => ListRoutes(server, config)
            .Where(route => route.Kind == kind).Select(route => (Owner: server, Key: key(route.Value)))).ToList();
        var addedDomains = new Dictionary<string, ServerEntry>();
        bool nested = false;
        foreach (var (owner, desired) in desiredByTarget)
        {
            foreach (string incoming in desired)
            {
                if (localRules.Any(rule => rule.Owner == owner && rule.Key == incoming))
                {
                    unchanged.Add($"Маршрут {incoming} через «{DisplayName(owner)}» уже настроен.");
                    continue;
                }
                var conflict = localRules.FirstOrDefault(rule => rule.Owner != owner &&
                    (package.FirstDomainWins || !addedDomains.ContainsKey(rule.Key)) && (rule.Key == incoming || overlaps(rule.Key, incoming)));
                if (conflict.Owner != null)
                {
                    if (replace) throw new InvalidDataException($"Правило «{incoming}» пересекается с сохранённым назначением другого сервера. Выберите дополнение или другую цель.");
                    skipped.Add($"Маршрут {incoming} через «{DisplayName(owner)}»: пересекается с маршрутом {conflict.Key} через «{DisplayName(conflict.Owner)}».");
                    continue;
                }
                if (kind == RedirectKind.Domain)
                {
                    nested |= addedDomains.Any(pair => pair.Value != owner && overlaps(pair.Key, incoming));
                    addedDomains.Add(incoming, owner);
                }
                existingRules(owner).Add(incoming);
                if (kind == RedirectKind.Process && childFlags[(owner, incoming)])
                    owner.ChildProcesses.Add(incoming);
                localRules.Add((owner, incoming));
                changes.Add($"Добавить маршрут {incoming} через «{DisplayName(owner)}».");
            }
        }
        if (!nested) return;
        RulePlan.Migrate(config);
        var preview = new ClientConfig
        {
            RuleLists = config.RuleLists,
            Servers = config.Servers.Select(server => new ServerEntry
            {
                ProfileId = ExchangeId(server), Binding = server.Binding,
                Enabled = server.Enabled || addedDomains.ContainsValue(server), HiddenFromRoutes = server.HiddenFromRoutes
            }).ToList()
        };
        foreach (var issue in RulePlan.Create(preview).Intersections)
        {
            if (issue.Kind != RedirectKind.Domain || !addedDomains.TryGetValue(issue.Value, out var target)) continue;
            var winner = issue.Participants.FirstOrDefault(p => p.Local && config.Servers[p.Server] == target && p.Value == issue.Value);
            if (winner == null || issue.Candidates.Any(p => !addedDomains.ContainsKey(p.Value))) continue;
            foreach (var participant in issue.Candidates)
            {
                var server = config.Servers[participant.Server];
                server.SharedId ??= ExchangeId(server);
            }
            config.RuleChoices[issue.Key] = winner.Id;
            changes.Add($"Приоритет для {issue.Value} у сервера «{DisplayName(target)}».");
        }
    }
}
