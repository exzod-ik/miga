using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Services;

internal sealed record SharedServer(string Id, string Name, string Host, int First, int Last,
    IReadOnlyList<string> Apps, IReadOnlyList<string> Ipv4, IReadOnlyList<string> Domains, string? Invitation, bool RoutesOnly = false)
{
    public string[] ChildApps { get; init; } = [];
}
internal sealed record SharedRouting(string Primary, bool Split);
internal sealed record SharedProgramSettings(int? Mss, string? Log, bool? Dns, string Theme, bool? AndroidStrictFull = null);
internal sealed record UserPackage(string Platform, IReadOnlyList<SharedServer> Servers, SharedRouting? Routing, bool Legacy = false,
    SharedProgramSettings? Settings = null, bool FirstDomainWins = false);

internal static class UserPackageCodec
{
    internal const int MaxBytes = 1_048_576;
    internal static readonly UTF8Encoding Utf8 = new(false, true);

    internal static UserPackage Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is 0 or > MaxBytes) throw Invalid();
        try
        {
            string text = Utf8.GetString(bytes);
            if (text.StartsWith('\uFEFF')) text = text[1..];
            text = text.Trim();
            if (ProtocolCatalog.Current.Recognizes(text))
            {
                var invite = ProtocolInvitation.Parse(text);
                return new("windows",
                    [new(StableId($"legacy/{invite.Host.ToLowerInvariant()}/{invite.FirstPort}/{invite.LastPort}"),
                        invite.Host, invite.Host, invite.FirstPort, invite.LastPort, [], [], [], text)], null, true);
            }

            using var document = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = 6 });
            var root = document.RootElement;
            int version = Integer(root.GetProperty("version"));
            string platform = Text(root, "platform");
            if (Text(root, "format") != "miga-user" || version is not (1 or 2 or 3) ||
                platform is not ("android" or "windows")) throw Invalid();
            if (version == 3)
            {
                Fields(root, ["format", "version", "platform", "servers", "domain_priority"], "routing", "settings");
                if (Text(root, "domain_priority") != "specific") throw Invalid();
            }
            else Fields(root, ["format", "version", "platform", "servers"], version == 2 ? ["routing", "settings"] : ["routing"]);
            SharedProgramSettings? settings = null;
            if (root.TryGetProperty("settings", out var values))
            {
                if (platform == "windows")
                {
                    Fields(values, ["mss", "log", "dns", "theme"]);
                    settings = new(Integer(values.GetProperty("mss")), Text(values, "log"), values.GetProperty("dns").GetBoolean(), Text(values, "theme"));
                    if (settings.Mss is < 1 or > 65535 || settings.Log is not ("none" or "error" or "warning" or "info" or "debug"))
                        throw Invalid();
                }
                else
                {
                    Fields(values, ["theme", "strict_full_mode"]);
                    settings = new(null, null, null, Text(values, "theme"), values.GetProperty("strict_full_mode").GetBoolean());
                }
                if (settings.Theme is not ("System" or "Light" or "Dark")) throw Invalid();
            }
            var array = root.GetProperty("servers");
            if (array.GetArrayLength() > 100 || array.GetArrayLength() == 0 && settings == null) throw Invalid();
            var servers = array.EnumerateArray().Select(row => ReadServer(row, platform, version)).ToArray();
            ValidateRules(servers, platform, exporting: false);
            if (servers.Select(server => server.Id).Distinct().Count() != servers.Length) throw Invalid();
            SharedRouting? routing = null;
            if (root.TryGetProperty("routing", out var routingElement))
            {
                Fields(routingElement, ["primary", "split"]);
                string primary = Text(routingElement, "primary");
                if (!servers.Any(server => server.Id == primary)) throw Invalid();
                routing = new(primary, routingElement.GetProperty("split").GetBoolean());
            }
            return new(platform, servers, routing, Settings: settings, FirstDomainWins: version < 3 && HasDomainExceptions(servers));
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or ArgumentException or OverflowException or KeyNotFoundException)
        {
            throw Invalid();
        }
    }

    internal static byte[] Encode(UserPackage package)
    {
        using var output = new MemoryStream();
        using (var writer = new Utf8JsonWriter(output, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteString("format", "miga-user");
            bool exceptions = !package.FirstDomainWins && HasDomainExceptions(package.Servers);
            writer.WriteNumber("version", exceptions ? 3 : package.Settings != null || package.Servers.Any(server => server.RoutesOnly ||
                server.First < 1024 || package.Platform == "windows" && (!PublicHost(server.Host) ||
                server.Ipv4.Any(value => Ipv4Range.TryParse(value, out var range) && !Ipv4Range.Public(range)))) ? 2 : 1);
            writer.WriteString("platform", package.Platform);
            if (exceptions) writer.WriteString("domain_priority", "specific");
            if (package.Settings is { } settings)
            {
                writer.WriteStartObject("settings");
                if (package.Platform == "windows")
                {
                    writer.WriteNumber("mss", settings.Mss!.Value);
                    writer.WriteString("log", settings.Log);
                    writer.WriteBoolean("dns", settings.Dns!.Value);
                }
                else writer.WriteBoolean("strict_full_mode", settings.AndroidStrictFull!.Value);
                writer.WriteString("theme", settings.Theme);
                writer.WriteEndObject();
            }
            writer.WriteStartArray("servers");
            foreach (var server in package.Servers)
            {
                writer.WriteStartObject();
                writer.WriteString("id", server.Id);
                writer.WriteString("name", server.Name);
                writer.WriteString("host", server.Host);
                writer.WriteStartArray("ports");
                writer.WriteNumberValue(server.First);
                writer.WriteNumberValue(server.Last);
                writer.WriteEndArray();
                WriteRules(writer, "apps", server.Apps);
                if (server.ChildApps.Length != 0) WriteRules(writer, "child_apps", server.ChildApps);
                WriteRules(writer, "ipv4", server.Ipv4);
                WriteRules(writer, "domains", server.Domains);
                if (server.Invitation != null) writer.WriteString("invitation", server.Invitation);
                if (server.RoutesOnly) writer.WriteBoolean("routes_only", true);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            if (package.Routing is { } routing)
            {
                writer.WriteStartObject("routing");
                writer.WriteString("primary", routing.Primary);
                writer.WriteBoolean("split", routing.Split);
                writer.WriteEndObject();
            }
            writer.WriteEndObject();
        }
        byte[] bytes = output.ToArray();
        var exported = Decode(bytes);
        ValidateRules(exported.Servers, exported.Platform, exporting: true);
        return bytes;
    }

    private static void WriteRules(Utf8JsonWriter writer, string name, IEnumerable<string> rules)
    {
        writer.WriteStartArray(name);
        foreach (var value in rules) writer.WriteStringValue(value);
        writer.WriteEndArray();
    }

    private static SharedServer ReadServer(JsonElement row, string platform, int version)
    {
        Fields(row, ["id", "name", "host", "ports", "apps", "ipv4", "domains"], version >= 2 ? ["invitation", "routes_only", "child_apps"] : ["invitation", "child_apps"]);
        string id = Text(row, "id"), name = Text(row, "name"), host = Text(row, "host");
        if (!CanonicalId(id) || string.IsNullOrWhiteSpace(name) || name.Length > 80 || name.Any(char.IsControl) ||
            (version == 1 ? !PublicHost(host) : host.Length > 253 || host.Any(char.IsWhiteSpace) ||
                Uri.CheckHostName(host) is not (UriHostNameType.IPv4 or UriHostNameType.Dns))) throw Invalid();
        var ports = row.GetProperty("ports");
        if (ports.GetArrayLength() != 2) throw Invalid();
        int first = Integer(ports[0]), last = Integer(ports[1]);
        if (first < (version == 1 ? 1024 : 1) || last < first || last > 65535) throw Invalid();

        string? invitation = row.TryGetProperty("invitation", out _) ? Text(row, "invitation") : null;
        bool routesOnly = row.TryGetProperty("routes_only", out var routes) && routes.GetBoolean();
        if (routesOnly && invitation != null) throw Invalid();
        if (invitation != null)
        {
            var parsed = ProtocolInvitation.Parse(invitation);
            if (host != parsed.Host || first != parsed.FirstPort || last != parsed.LastPort) throw Invalid();
        }

        var apps = ReadRules(row, "apps").Select(value =>
        {
            if (value.Length > 255 || string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl)) throw Invalid();
            if (platform == "windows") return RoutingRuleInput.Normalize(RedirectKind.Process, value) ?? throw Invalid();
            var segments = value.Split('.');
            if (segments.Length < 2 || segments.Any(segment => segment.Length == 0 ||
                segment.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '_'))) throw Invalid();
            return value;
        }).ToArray();
        var ip = ReadRules(row, "ipv4").Select(value =>
        {
            if (!Ipv4Range.TryParse(value, out var range) || version == 1 && !Ipv4Range.Public(range)) throw Invalid();
            return range.ToString();
        }).ToArray();
        var domains = ReadRules(row, "domains").Select(value => Domain(value) ?? throw Invalid()).ToArray();
        string[] children = row.TryGetProperty("child_apps", out _) ? ReadRules(row, "child_apps").ToArray() : [];
        if (children.Length > apps.Length || children.Length > 0 && platform != "windows" ||
            children.Except(apps, StringComparer.OrdinalIgnoreCase).Any()) throw Invalid();
        return new(id, name, host, first, last, apps, ip, domains, invitation, routesOnly) { ChildApps = children };
    }

    private static void ValidateRules(IReadOnlyList<SharedServer> servers, string platform, bool exporting)
    {
        var apps = servers.SelectMany(server => server.Apps).ToArray();
        var ips = servers.SelectMany(server => server.Ipv4.Select(value => (Value: value, server.Id))).ToArray();
        var domains = servers.SelectMany(server => server.Domains).ToArray();
        var appComparer = platform == "windows" ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        if (apps.Length > 1000 || ips.Length > 1000 || domains.Length > 1000 ||
            servers.Any(server => server.Apps.Distinct(appComparer).Count() != server.Apps.Count ||
                server.Ipv4.Distinct().Count() != server.Ipv4.Count || server.Domains.Distinct().Count() != server.Domains.Count))
            throw Invalid();
        if (!exporting) return;
        var duplicate = apps.GroupBy(value => value, appComparer).Concat(domains.GroupBy(value => value))
            .FirstOrDefault(group => group.Count() > 1);
        if (duplicate != null) throw ExportConflict(duplicate.Key);
        var ranges = ips.Select(ip => { Ipv4Range.TryParse(ip.Value, out var range); return (Range: range, ip.Id); }).ToArray();
        for (int i = 0; i < ranges.Length; i++)
            for (int j = i + 1; j < ranges.Length; j++)
                if (ranges[i].Id != ranges[j].Id && ranges[i].Range.Overlaps(ranges[j].Range)) throw ExportConflict(ips[j].Value);
    }

    internal static InvalidDataException ExportConflict(string value) =>
        new($"Для «{value}» выберите один сервер в экспорте или разрешите конфликт в списках правил.");

    internal static string? Domain(string value)
    {
        value = value.Trim();
        bool wildcard = value.StartsWith("*.", StringComparison.Ordinal);
        if (wildcard) value = value[2..];
        if (value.EndsWith('.')) value = value[..^1];
        if (value.Length is 0 or > 253 || value.EndsWith('.') || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return null;
        try { value = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(value).ToLowerInvariant(); }
        catch (ArgumentException) { return null; }
        var labels = value.Split('.');
        if (value.Length > 253 || labels.Length < 2 || labels.Any(label => label.Length is < 1 or > 63 ||
            label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))) return null;
        return wildcard ? "*." + value : value;
    }

    private static bool HasDomainExceptions(IReadOnlyList<SharedServer> servers)
    {
        var owners = servers.SelectMany(s => s.Domains.Select(value => (s.Id, value))).ToLookup(r => r.value, r => r.Id);
        return owners.Any(group => RulePlan.Wildcards(group.Key).Any(pattern =>
            pattern != group.Key && owners[pattern].Any(id => id != group.First())));
    }

    internal static bool DomainsOverlap(string a, string b) => Covers(a, b) || Covers(b, a);

    private static bool Covers(string pattern, string domain)
    {
        bool wildcard = pattern.StartsWith("*.", StringComparison.Ordinal);
        if (wildcard) pattern = pattern[2..];
        if (domain.StartsWith("*.", StringComparison.Ordinal)) domain = domain[2..];
        return pattern == domain || wildcard && domain.EndsWith("." + pattern, StringComparison.Ordinal);
    }

    internal static bool CanonicalId(string value) =>
        Guid.TryParseExact(value, "D", out var id) && id.ToString("D") == value;

    private static bool PublicHost(string host) => ClientConfigCodec.TryReadIpv4(host, out uint address) && Ipv4Range.Public(new(address, address));

    internal static string StableId(string value)
    {
        var hash = SHA256.HashData(Utf8.GetBytes("MIGA Windows package profile/" + value));
        hash[6] = (byte)((hash[6] & 15) | 0x80);
        hash[8] = (byte)((hash[8] & 63) | 0x80);
        return new Guid(hash.AsSpan(0, 16), bigEndian: true).ToString("D");
    }

    private static string[] ReadRules(JsonElement row, string field)
    {
        var values = row.GetProperty(field);
        if (values.GetArrayLength() > 1000) throw Invalid();
        return values.EnumerateArray().Select(value => value.GetString() ?? throw Invalid()).ToArray();
    }

    private static void Fields(JsonElement row, string[] required, params string[] optional)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in row.EnumerateObject())
            if ((!required.Contains(property.Name) && !optional.Contains(property.Name)) || !seen.Add(property.Name)) throw Invalid();
        if (!required.All(seen.Contains)) throw Invalid();
    }

    private static string Text(JsonElement row, string key) => row.GetProperty(key).GetString() ?? throw Invalid();
    private static int Integer(JsonElement value) =>
        value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number) ? number : throw Invalid();
    private static InvalidDataException Invalid() => new("Некорректный или неподдерживаемый пользовательский пакет MIGA.");
}

internal readonly record struct Ipv4Range(System.Numerics.BigInteger First, System.Numerics.BigInteger Last)
{
    private static readonly Ipv4Range[] Excluded =
    [
        Network(0x00000000, 8), Network(0x0a000000, 8), Network(0x64400000, 10), Network(0x7f000000, 8),
        Network(0xa9fe0000, 16), Network(0xac100000, 12), Network(0xc0000000, 24), Network(0xc0000200, 24),
        Network(0xc0a80000, 16), Network(0xc6336400, 24), Network(0xc6120000, 15), Network(0xcb007100, 24),
        Network(0xe0000000, 3)
    ];

    internal static bool Public(Ipv4Range range) => !Excluded.Any(range.Overlaps);
    internal bool Overlaps(Ipv4Range other) => First <= other.Last && other.First <= Last;
    public override string ToString() => First == Last ? Dotted(First) : $"{Dotted(First)}-{Dotted(Last)}";

    internal static bool TryParse(string value, out Ipv4Range range)
    {
        range = default;
        if (value.Contains(':'))
        {
            if (!Ipv6Range.TryParse(value, out var ipv6)) return false;
            range = new(ipv6.First, ipv6.Last);
            return true;
        }
        string[] parts = value.Trim().Split(['/', '-']);
        if (parts.Length is < 1 or > 2 || !ReadAddress(parts[0], out uint first)) return false;
        if (parts.Length == 1) { range = new(first, first); return true; }
        if (value.Contains('/'))
        {
            if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) || prefix is < 0 or > 32)
                return false;
            range = Network(first, prefix);
            return true;
        }
        if (!ReadAddress(parts[1], out uint last) || first > last) return false;
        range = new(first, last);
        return true;
    }

    private static bool ReadAddress(string value, out uint address)
    {
        address = 0;
        var parts = value.Trim().Split('.');
        if (parts.Length != 4) return false;
        foreach (var part in parts)
        {
            if (part.Length is < 1 or > 3 || !part.All(char.IsAsciiDigit) || !byte.TryParse(part, out byte octet)) return false;
            address = (address << 8) | octet;
        }
        return true;
    }

    private static Ipv4Range Network(uint address, int prefix)
    {
        uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        return new(address & mask, address | ~mask);
    }

    private static string Dotted(System.Numerics.BigInteger address) => address > uint.MaxValue ? Ipv6Range.Format(address) :
        $"{address >> 24}.{(address >> 16) & 255}.{(address >> 8) & 255}.{address & 255}";
}
