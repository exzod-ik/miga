using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using MIGA_Agent.Models;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Services;

internal sealed class RulePlan
{
    internal List<string> Warnings { get; } = [];
    internal List<ServerEntry> Routes { get; } = [];
    private const int Limit = ClientConfigCodec.MaxRuleCount;

    internal static void Validate(ClientConfig config)
    {
        var ids = new HashSet<string>();
        var enabled = new HashSet<string>();
        foreach (var list in config.RuleLists)
        {
            if (list == null || !Guid.TryParseExact(list.Id, "D", out _) || !ids.Add(list.Id) ||
                ids.Count > 2000 || string.IsNullOrWhiteSpace(list.Name) || list.Name.Length > 100 ||
                list.Apps == null || list.Domains == null || list.Ips == null || list.Apps.Length > Limit || list.Domains.Length > Limit || list.Ips.Length > Limit ||
                list.Source != null && (list.RemoteId <= 0 || list.Version <= 0 || !RuleCatalog.Valid(list.Source)) ||
                list.ChildApps == null || list.ChildApps.Length > list.Apps.Length ||
                list.ChildApps.Except(list.Apps, StringComparer.OrdinalIgnoreCase).Any() ||
                !Valid(list.Apps, RedirectKind.Process) || !Valid(list.Domains, RedirectKind.Domain) ||
                !Valid(list.Ips, RedirectKind.Ip)) throw new InvalidDataException("Некорректный список правил.");
        }
        foreach (var server in config.Servers)
        {
            if (server?.Binding?.Lists == null || server.ChildProcesses.Except(server.RedirectProcesses, StringComparer.OrdinalIgnoreCase).Any() || server.Binding.Lists.Any(pair => !ids.Contains(pair.Key) ||
                pair.Value && server.Enabled && !enabled.Add(pair.Key)))
                throw new InvalidDataException("Проверьте назначения списков. Список может быть активен только на одном включённом сервере.");
        }

        static bool Valid(IEnumerable<string> values, RedirectKind kind) =>
            values.All(value => value != null && RoutingRuleInput.Normalize(kind, value) == value);
    }

    internal static byte[] Encode(ClientConfig config, JsonSerializerOptions options)
    {
        var plan = Create(config);
        if (config.RoutingMode == "split" && plan.Warnings.Count > 0)
            throw new InvalidDataException("Разрешите конфликты в разделе «Списки правил».");
        var json = JsonSerializer.SerializeToNode(config, options)!;
        for (int i = 0; i < config.Servers.Count; i++)
        {
            var server = json["servers"]![i]!;
            var effective = plan.Routes[i];
            var manual = new JsonObject();
            Set("redirect_processes", effective.RedirectProcesses);
            Set("child_processes", effective.ChildProcesses);
            Set("redirect_domains", effective.RedirectDomains);
            Set("redirect_ips", effective.RedirectIps);
            server["manual_rules"] = manual;

            void Set(string key, List<string> values)
            {
                if (values.Count > Limit) throw new InvalidDataException("Слишком много правил у сервера.");
                manual[key] = server[key]!.DeepClone();
                server[key] = JsonSerializer.SerializeToNode(values);
            }
        }
        return JsonSerializer.SerializeToUtf8Bytes(json, options);
    }

    internal sealed record Origin(string Id, string Name, int Server, string ServerId, string Label, bool Local, string Value, bool IncludeChildren = false);
    internal sealed record Intersection(RedirectKind Kind, string Value, string Key, string Group, Origin[] Participants,
        Origin[] Candidates, Origin? Winner)
    {
        public bool Affects(string id) => Participants.Any(p => p.Id == id && p.Server != Winner?.Server);
        public string Message => Winner == null ? $"Конфликт · {Value}" : $"{Value} → {Winner.Label} · {Winner.Name}";
    }

    internal List<Intersection> Intersections { get; } = [];

    internal static bool Migrate(ClientConfig config)
    {
        bool changed = false;
        foreach (var server in config.Servers)
        {
            if (server.RedirectProcesses.Count + server.RedirectDomains.Count + server.RedirectIps.Count == 0) continue;
            var label = string.IsNullOrWhiteSpace(server.ConnectionName) ? $"Сервер {config.Servers.IndexOf(server) + 1}" : server.ConnectionName;
            var root = "Мои правила · " + label;
            var name = root[..Math.Min(90, root.Length)];
            for (int i = 2; config.RuleLists.Any(l => l.Name.Equals(name, StringComparison.OrdinalIgnoreCase)); i++)
                name = root[..Math.Min(90, root.Length)] + $" ({i})";
            string id;
            int seq = 0;
            do
            {
                var bytes = SHA256.HashData(Encoding.UTF8.GetBytes($"local:{server.ProfileId}:{label}:{seq++}"));
                id = new Guid(bytes.AsSpan(0, 16)).ToString();
            } while (config.RuleLists.Any(l => l.Id == id));
            var list = new RuleList(id, name, RuleCatalog.Normalize(RedirectKind.Process, [.. server.RedirectProcesses]),
                RuleCatalog.Normalize(RedirectKind.Domain, [.. server.RedirectDomains]), RuleCatalog.Normalize(RedirectKind.Ip, [.. server.RedirectIps]))
                { ChildApps = RuleCatalog.Normalize(RedirectKind.Process, [.. server.ChildProcesses]) };
            config.RuleLists.Add(list);
            server.Binding.Lists[id] = server.Binding.Manual;
            server.Binding = server.Binding with { Manual = true };
            server.RedirectProcesses = [];
            server.ChildProcesses = [];
            server.RedirectDomains = [];
            server.RedirectIps = [];
            changed = true;
        }
        if (changed) Validate(config);
        return changed;
    }

    internal void RebindChoices(ClientConfig config)
    {
        var chosen = Intersections.Where(row => row.Winner != null && row.Winner.Id == config.RuleChoices.GetValueOrDefault(row.Key))
            .ToDictionary(row => (row.Kind, row.Value));
        if (chosen.Count == 0) return;
        foreach (var row in Create(config).Intersections)
        {
            if (!chosen.TryGetValue((row.Kind, row.Value), out var previous) || previous.Key == row.Key) continue;
            var winner = previous.Winner!.Id;
            if (!row.Candidates.Any(candidate => candidate.Id == winner)) continue;
            config.RuleChoices.Remove(previous.Key);
            config.RuleChoices[row.Key] = winner;
        }
    }

    internal static RulePlan Create(ClientConfig config)
    {
        var plan = new RulePlan();
        var apps = new Dictionary<string, List<Origin>>(StringComparer.OrdinalIgnoreCase);
        var domains = new Dictionary<string, List<Origin>>(StringComparer.OrdinalIgnoreCase);
        var inactiveDomains = new Dictionary<string, List<Origin>>(StringComparer.OrdinalIgnoreCase);
        var bounds = new SortedDictionary<BigInteger, List<(Origin Rule, int Delta)>>();
        var byId = config.RuleLists.ToDictionary(l => l.Id);
        for (int i = 0; i < config.Servers.Count; i++)
        {
            var server = config.Servers[i];
            plan.Routes.Add(new());
            if (server.HiddenFromRoutes) continue;
            var label = string.IsNullOrEmpty(server.ConnectionName) ? $"Сервер {i + 1}" : server.ConnectionName;
            var identity = server.ProfileId ?? server.SharedId ?? label;
            if (!server.Enabled)
            {
                if (config.RuleChoices.Count > 0)
                    foreach (var (id, active) in server.Binding.Lists)
                        if (active && byId.TryGetValue(id, out var list) && list.Source == null)
                            foreach (var domain in list.Domains)
                                Bucket(inactiveDomains, domain).Add(new(id, list.Name, i, identity, label, true, domain));
                continue;
            }
            if (server.Binding.Manual) Add("legacy:" + identity, label, true, server.RedirectProcesses, server.RedirectDomains, server.RedirectIps, server.ChildProcesses);
            foreach (var (id, active) in server.Binding.Lists)
                if (active && byId.TryGetValue(id, out var list)) Add(id, list.Name, list.Source == null, list.Apps, list.Domains, list.Ips, list.ChildApps);

            void Add(string id, string name, bool local, IEnumerable<string> processes, IEnumerable<string> names, IEnumerable<string> ips, IEnumerable<string> children)
            {
                Origin Rule(string value) => new(id, name, i, identity, label, local, value);
                var inherited = children.ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var app in processes) Bucket(apps, app).Add(Rule(app) with { IncludeChildren = inherited.Contains(app) });
                foreach (var domain in names) Bucket(domains, domain).Add(Rule(domain));
                foreach (var ip in ips)
                {
                    var (first, last) = Range(ip);
                    if (!bounds.TryGetValue(first, out var start)) bounds[first] = start = [];
                    if (!bounds.TryGetValue(last + 1, out var end)) bounds[last + 1] = end = [];
                    var rule = Rule(ip);
                    start.Add((rule, 1));
                    end.Add((rule, -1));
                }
            }
        }
        foreach (var (app, owners) in apps)
            if (Resolve(RedirectKind.Process, app, owners) is int i) plan.Routes[i].RedirectProcesses.Add(app);
        foreach (var (domain, owners) in domains)
        {
            var matches = new List<Origin>(owners);
            foreach (var suffix in Wildcards(domain))
                if (suffix != domain && domains.TryGetValue(suffix, out var also)) matches.AddRange(also);
            if (Resolve(RedirectKind.Domain, domain, matches) is int i) plan.Routes[i].RedirectDomains.Add(domain);
        }
        var current = new Dictionary<Origin, int>();
        BigInteger previous = 0;
        foreach (var (point, changes) in bounds)
        {
            if (current.Count > 0)
            {
                var interval = previous == point - 1 ? Address(previous) : $"{Address(previous)}-{Address(point - 1)}";
                if (Resolve(RedirectKind.Ip, interval, current.Keys) is int i) plan.Routes[i].RedirectIps.Add(interval);
            }
            foreach (var (rule, delta) in changes)
            {
                current[rule] = current.GetValueOrDefault(rule) + delta;
                if (current[rule] == 0) current.Remove(rule);
            }
            previous = point;
        }
        return plan;

        static List<Origin> Bucket(Dictionary<string, List<Origin>> map, string value) =>
            map.TryGetValue(value, out var found) ? found : map[value] = [];

        int? Resolve(RedirectKind kind, string value, ICollection<Origin> rules)
        {
            var first = rules.First();
            int? SelectOrigin(Origin? origin)
            {
                if (origin?.IncludeChildren == true) plan.Routes[origin.Server].ChildProcesses.Add(value);
                return origin?.Server;
            }
            if (rules.All(r => r.Server == first.Server))
                return SelectOrigin(kind == RedirectKind.Process ? rules.OrderByDescending(r => r.Local).First() : first);
            var all = rules.OrderBy(r => r.Id, StringComparer.Ordinal).ThenBy(r => r.Value, StringComparer.Ordinal).ToArray();
            bool local = all.Any(r => r.Local);
            var top = all.Where(r => r.Local == local).DistinctBy(r => r.Id).ToArray();
            string Group(Origin[] owners, Func<Origin, string> identity) =>
                kind + ":" + string.Join("|", owners.Select(r => r.Id + "@" + identity(r)));
            string ChoiceKey(string owners) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(owners + ":" + value.ToLowerInvariant())));
            string? ImportedKey(Origin[] owners)
            {
                var shared = ChoiceKey(Group(owners, r => config.Servers[r.Server].SharedId ?? r.ServerId));
                return config.RuleChoices.ContainsKey(shared) ? shared : null;
            }

            var group = Group(top, r => r.ServerId);
            string key = ChoiceKey(group);
            if (kind == RedirectKind.Domain && config.RuleChoices.Count > 0 && !config.RuleChoices.ContainsKey(key))
            {
                key = ImportedKey(top) ?? key;
                if (local && inactiveDomains.Count > 0 && !config.RuleChoices.ContainsKey(key))
                {
                    var extended = top.Concat(Wildcards(value).Where(pattern => pattern != value)
                        .SelectMany(pattern => inactiveDomains.GetValueOrDefault(pattern) ?? []))
                        .DistinctBy(r => r.Id).OrderBy(r => r.Id, StringComparer.Ordinal).ToArray();
                    if (extended.Length > top.Length && ImportedKey(extended) is { } fullKey &&
                        all.Any(r => r.Id == config.RuleChoices[fullKey] && r.Value == value)) key = fullKey;
                }
            }
            var winner = top.All(r => r.Server == top[0].Server) ? top[0] :
                top.FirstOrDefault(r => r.Id == config.RuleChoices.GetValueOrDefault(key));
            plan.Intersections.Add(new(kind, value, key, group, all, top, winner));
            if (winner == null) plan.Warnings.Add(value + " · " + string.Join(", ", top.Select(r => r.Label).Distinct()));
            return SelectOrigin(winner);
        }
    }

    private static string Address(BigInteger ip) => ip > uint.MaxValue ? Ipv6Range.Format(ip) : $"{ip >> 24}.{(ip >> 16) & 255}.{(ip >> 8) & 255}.{ip & 255}";

    private static (BigInteger First, BigInteger Last) Range(string value)
    {
        if (Ipv6Range.TryParse(value, out var range)) return (range.First, range.Last);
        var parts = value.Split('-');
        if (!ClientConfigCodec.TryReadIpv4(parts[0], out var first) ||
            !ClientConfigCodec.TryReadIpv4(parts[^1], out var last) || first > last)
            throw new InvalidDataException("Некорректный диапазон IP.");
        return (first, last);
    }

    internal static IEnumerable<string> Wildcards(string name)
    {
        var suffix = name.StartsWith("*.") ? name[2..] : name;
        while (suffix.IndexOf('.') is int dot && dot > 0)
        {
            yield return "*." + suffix;
            suffix = suffix[(dot + 1)..];
        }
    }

    internal static string? Overlap(RuleList a, RuleList b)
    {
        var same = a.Apps.Intersect(b.Apps, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
        if (same != null) return same;
        var left = a.Domains.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var right = b.Domains.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var d in left)
            if (right.Contains(d) || Wildcards(d).Any(right.Contains)) return d;
        foreach (var d in right)
            if (Wildcards(d).Any(left.Contains)) return d;
        var x = a.Ips.Select(Range).Order().ToArray();
        var y = b.Ips.Select(Range).Order().ToArray();
        for (int i = 0, j = 0; i < x.Length && j < y.Length;)
        {
            if (x[i].Last < y[j].First) i++;
            else if (y[j].Last < x[i].First) j++;
            else return Address(BigInteger.Max(x[i].First, y[j].First));
        }
        return null;
    }
}
