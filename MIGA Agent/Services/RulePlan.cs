using System.IO;
using System.Numerics;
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
                ids.Count > 1000 || string.IsNullOrWhiteSpace(list.Name) || list.Name.Length > 100 ||
                list.Apps == null || list.Domains == null || list.Ips == null || list.Count > Limit ||
                list.Source != null && (list.RemoteId <= 0 || list.Version <= 0 || !RuleCatalog.Valid(list.Source)) ||
                !Valid(list.Apps, RedirectKind.Process) || !Valid(list.Domains, RedirectKind.Domain) ||
                !Valid(list.Ips, RedirectKind.Ip)) throw new InvalidDataException("Некорректный список правил.");
        }
        foreach (var server in config.Servers)
        {
            if (server?.Binding?.Lists == null || server.Binding.Lists.Any(pair => !ids.Contains(pair.Key) ||
                pair.Value && server.Enabled && !enabled.Add(pair.Key)))
                throw new InvalidDataException("Проверьте назначения списков. Список может быть активен только на одном включённом сервере.");
        }

        static bool Valid(IEnumerable<string> values, RedirectKind kind) =>
            values.All(value => value != null && RoutingRuleInput.Normalize(kind, value) == value);
    }

    internal static byte[] Encode(ClientConfig config, JsonSerializerOptions options)
    {
        var plan = Create(config);
        var json = JsonSerializer.SerializeToNode(config, options)!;
        for (int i = 0; i < config.Servers.Count; i++)
        {
            var server = json["servers"]![i]!;
            var effective = plan.Routes[i];
            var manual = new JsonObject();
            Set("redirect_processes", effective.RedirectProcesses);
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

    internal static RulePlan Create(ClientConfig config)
    {
        var plan = new RulePlan();
        var apps = new Dictionary<string, HashSet<int>>(StringComparer.OrdinalIgnoreCase);
        var domains = new Dictionary<string, HashSet<int>>(StringComparer.OrdinalIgnoreCase);
        var bounds = new SortedDictionary<BigInteger, List<(int Server, int Delta)>>();
        var byId = config.RuleLists.ToDictionary(l => l.Id);
        for (int i = 0; i < config.Servers.Count; i++)
        {
            var server = config.Servers[i];
            plan.Routes.Add(new());
            if (!server.Enabled || server.HiddenFromRoutes) continue;
            if (server.Binding.Manual) Add(server.RedirectProcesses, server.RedirectDomains, server.RedirectIps);
            foreach (var (id, active) in server.Binding.Lists)
                if (active && byId.TryGetValue(id, out var list)) Add(list.Apps, list.Domains, list.Ips);

            void Add(IEnumerable<string> processes, IEnumerable<string> names, IEnumerable<string> ips)
            {
                foreach (var app in processes) Owners(apps, app).Add(i);
                foreach (var domain in names) Owners(domains, domain).Add(i);
                foreach (var ip in ips)
                {
                    var (first, last) = Range(ip);
                    if (!bounds.TryGetValue(first, out var start)) bounds[first] = start = [];
                    if (!bounds.TryGetValue(last + 1, out var end)) bounds[last + 1] = end = [];
                    start.Add((i, 1));
                    end.Add((i, -1));
                }
            }
        }
        foreach (var (app, owners) in apps)
            if (owners.Count == 1) plan.Routes[owners.First()].RedirectProcesses.Add(app);
            else Warn(app, owners);
        foreach (var (domain, owners) in domains)
        {
            foreach (var i in owners) plan.Routes[i].RedirectDomains.Add(domain);
            var matches = new HashSet<int>(owners);
            foreach (var suffix in Wildcards(domain))
                if (domains.TryGetValue(suffix, out var also)) matches.UnionWith(also);
            if (matches.Count > 1) Warn(domain, matches);
        }
        var current = new Dictionary<int, int>();
        BigInteger previous = 0;
        foreach (var (point, changes) in bounds)
        {
            if (current.Count > 0)
            {
                var interval = previous == point - 1 ? Address(previous) : $"{Address(previous)}-{Address(point - 1)}";
                if (current.Count == 1) plan.Routes[current.Keys.First()].RedirectIps.Add(interval);
                else Warn(interval, current.Keys);
            }
            foreach (var (server, delta) in changes)
            {
                current[server] = current.GetValueOrDefault(server) + delta;
                if (current[server] == 0) current.Remove(server);
            }
            previous = point;
        }
        return plan;

        static HashSet<int> Owners(Dictionary<string, HashSet<int>> map, string value) =>
            map.TryGetValue(value, out var found) ? found : map[value] = [];

        void Warn(string value, IEnumerable<int> owners)
        {
            if (plan.Warnings.Count < 100) plan.Warnings.Add(value + " — " + string.Join(", ", owners.Select(i =>
                string.IsNullOrEmpty(config.Servers[i].ConnectionName) ? $"Сервер {i+1}" : config.Servers[i].ConnectionName)));
            else if (plan.Warnings.Count == 100) plan.Warnings.Add("Есть и другие пересечения.");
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

    private static IEnumerable<string> Wildcards(string name)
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
