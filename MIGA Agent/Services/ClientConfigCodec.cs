using System.IO;
using System.Net;
using System.Numerics;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal readonly record struct Ipv6Range(BigInteger First, BigInteger Last)
{
    internal static bool TryParse(string text, out Ipv6Range range)
    {
        range = default;
        var parts = text.Split(['/', '-'], StringSplitOptions.TrimEntries);
        if (parts.Length > 2 || !Read(parts[0], out var first)) return false;
        var last = first;
        if (text.Contains('/'))
        {
            if (parts[1].Length is < 1 or > 3 || !parts[1].All(char.IsAsciiDigit) ||
                !int.TryParse(parts[1], out var bits) || bits is < 3 or > 128) return false;
            first = first >> (128 - bits) << (128 - bits);
            last = first + (BigInteger.One << (128 - bits)) - 1;
        }
        else if (parts.Length == 2 && (!Read(parts[1], out last) || last < first)) return false;
        range = new(first, last);
        return true;
    }

    private static bool Read(string value, out BigInteger address)
    {
        address = 0;
        if (value.Contains('%') || value.Contains('[') || !IPAddress.TryParse(value, out var ip) ||
            ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return false;
        address = new BigInteger(ip.GetAddressBytes(), true, true);
        return (address >> 125) == 1;
    }

    internal static string Format(BigInteger address) => new IPAddress(address.ToByteArray(true, true)).ToString();
    public override string ToString() => First == Last ? Format(First) : $"{Format(First)}-{Format(Last)}";
}

public static class ClientConfigCodec
{
    internal const int MaxRuleCount = 10000;

    public static ClientConfig Decode(string json, out bool migrated)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        CheckObject(root);
        bool hasVersion = root.TryGetProperty("config_version", out var configVersion);
        bool hasLegacyVersion = root.TryGetProperty("protocol", out var protocol);
        int version = hasVersion ? ReadVersion(configVersion) : hasLegacyVersion ? ReadVersion(protocol) : 1;
        if (hasVersion && hasLegacyVersion && version != ReadVersion(protocol)) throw Invalid();
        migrated = hasLegacyVersion || !hasVersion || version == 1;
        var config = new ClientConfig
        {
            MaxProtocolVersion = ReadString(root, "max_protocol_version", "auto"),
            LogLevel = ReadString(root, "log_level", "none"),
            KernelRules = ReadBoolean(root, "experimental_kernel_rules", true),
            DnsResolverEnabled = ReadBoolean(root, "dns_resolver_enabled", true),
            RoutingMode = ReadString(root, "routing_mode", "split"),
            FullRoutingProfileId = ReadString(root, "full_routing_profile_id", ""),
            PrimaryProfileId = ReadString(root, "primary_profile_id", ""),
            TunnelMaxMss = root.TryGetProperty("tunnel_max_mss", out var mss) && mss.ValueKind == JsonValueKind.Number && mss.TryGetInt32(out var value)
                ? value : root.TryGetProperty("tunnel_max_mss", out _) ? throw Invalid() : 1400
        };
        if (root.TryGetProperty("pending_package_routing", out var routing))
        {
            CheckObject(routing);
            config.PendingPackageRouting = new() { Primary = ReadString(routing, "primary", ""), Split = ReadBoolean(routing, "split", true) };
        }
        if (root.TryGetProperty("servers", out var servers))
        {
            if (servers.ValueKind != JsonValueKind.Array || servers.GetArrayLength() > 1000) throw Invalid();
            bool useLegacyLimit = !root.TryGetProperty("max_protocol_version", out _);
            foreach (var server in servers.EnumerateArray())
            {
                config.Servers.Add(ReadServer(server, version));
                if (!server.TryGetProperty("transport", out _)) continue;
                string mode = ReadString(server, "transport", "auto");
                if (mode is not ("auto" or "v2" or "3.0")) throw Invalid();
                if (useLegacyLimit && mode == "v2") config.MaxProtocolVersion = "2.1";
                migrated = true;
            }
        }
        else if (version == 1) config.Servers.Add(ReadServer(root, version));
        else throw Invalid();
        if (root.TryGetProperty("rule_lists", out var lists))
            config.RuleLists = lists.Deserialize<List<RuleList>>() ?? throw Invalid();
        else if (config.Servers.Count != 0) migrated = true;
        if (root.TryGetProperty("rule_choices", out var choices))
            config.RuleChoices = choices.Deserialize<Dictionary<string, string>>() ?? throw Invalid();
        Validate(config);
        return config;
    }

    private static ServerEntry ReadServer(JsonElement element, int version)
    {
        CheckObject(element);
        bool legacy = version == 1;
        bool hasProtocol = element.TryGetProperty("protocol", out var protocol);
        if (legacy ? hasProtocol && ReadVersion(protocol) != 1 : !hasProtocol) throw Invalid();
        var transport = legacy ? ServerProtocol.Auto : protocol.Deserialize<ServerProtocol>();
        bool pending = legacy;
        if (!legacy)
        {
            if (element.TryGetProperty("encryption", out _) || element.TryGetProperty("server_ports", out _)) throw Invalid();
            pending = ReadBoolean(element, "requires_invitation", false);
        }
        else
        {
            if (element.TryGetProperty("profile_id", out _) || element.TryGetProperty("credential_id", out _) ||
                element.TryGetProperty("requires_invitation", out _)) throw Invalid();
            if (!element.TryGetProperty("server_ports", out var ports) || ports.ValueKind != JsonValueKind.Object ||
                !element.TryGetProperty("encryption", out var encryption) || encryption.ValueKind != JsonValueKind.Object) throw Invalid();
        }
        var result = new ServerEntry
        {
            Protocol = transport,
            Enabled = ReadBoolean(element, "enabled", true),
            HiddenFromRoutes = !legacy && ReadBoolean(element, "hidden_from_routes", false),
            ServerIp = ReadString(element, "server_ip", ""),
            ConnectionName = ReadString(element, "connection_name", ""),
            ProfileId = legacy || !element.TryGetProperty("profile_id", out _) ? null : ReadString(element, "profile_id", ""),
            CredentialId = !legacy && element.TryGetProperty("credential_id", out _) ? ReadString(element, "credential_id", "") : null,
            RequiresInvitation = pending,
            SharedId = !legacy && element.TryGetProperty("shared_id", out _) ? ReadString(element, "shared_id", "") : null,
            PackageImportSources = !legacy && element.TryGetProperty("package_import_sources", out _)
                ? ReadRules(element, "package_import_sources") : null,
            ChildProcesses = ReadRules(element, "child_processes"),
            RedirectProcesses = ReadRules(element, "redirect_processes"),
            RedirectIps = ReadRules(element, "redirect_ips"),
            RedirectDomains = ReadRules(element, "redirect_domains")
        };
        if (element.TryGetProperty("rule_binding", out var binding))
            result.Binding = binding.Deserialize<RuleBinding>() ?? throw Invalid();
        if (element.TryGetProperty("manual_rules", out var manual))
        {
            CheckObject(manual);
            result.ChildProcesses = ReadRules(manual, "child_processes");
            result.RedirectProcesses = ReadRules(manual, "redirect_processes");
            result.RedirectDomains = ReadRules(manual, "redirect_domains");
            result.RedirectIps = ReadRules(manual, "redirect_ips");
        }
        if (!legacy && element.TryGetProperty("control_ports", out var control))
            result.ControlPorts = JsonSerializer.Deserialize<PortRange>(control.GetRawText()) ?? throw Invalid();
        return result;
    }

    public static void Validate(ClientConfig config)
    {
        if (config.ConfigVersion != 2 || config.LogLevel is not ("none" or "error" or "warning" or "info" or "debug") ||
            config.MaxProtocolVersion is not ("auto" or "2.0" or "2.1" or "3.0") ||
            config.TunnelMaxMss is < 1 or > 65535 || config.Servers == null || config.Servers.Count > 1000) throw Invalid();
        if (config.RoutingMode is not ("split" or "full") || config.FullRoutingProfileId == null ||
            (config.RoutingMode == "split" && config.FullRoutingProfileId.Length != 0)) throw Invalid();
        RulePlan.Validate(config);
        var sharedIds = new HashSet<string>(StringComparer.Ordinal);
        var importSources = new HashSet<string>(StringComparer.Ordinal);
        foreach (var server in config.Servers)
        {
            if (server == null || !ProtocolCatalog.Current.Supports(server.Protocol) ||
                string.IsNullOrWhiteSpace(server.ServerIp) ||
                server.ServerIp.Length > 253 || server.ConnectionName == null || server.ControlPorts == null ||
                server.ControlPorts.Start is < 1 or > 65535 || server.ControlPorts.End < server.ControlPorts.Start ||
                server.ControlPorts.End > 65535) throw Invalid();
            if (server.HiddenFromRoutes && server.Enabled) throw Invalid();
            if (server.SharedId is { } sharedId && (!Guid.TryParseExact(sharedId, "D", out var uuid) ||
                uuid.ToString("D") != sharedId || !sharedIds.Add(sharedId))) throw Invalid();
            if (server.PackageImportSources is { } sources && (sources.Count > MaxRuleCount ||
                sources.Any(id => !Guid.TryParseExact(id, "D", out var sourceId) || sourceId.ToString("D") != id || !importSources.Add(id)))) throw Invalid();
            if (server.RequiresInvitation)
            {
                if (!string.IsNullOrEmpty(server.ProfileId) || server.CredentialId != null) throw Invalid();
            }
            else if (string.IsNullOrEmpty(server.ProfileId) || server.ProfileId.Length > 128 ||
                server.ProfileId.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))) throw Invalid();
            if (server.CredentialId is { } credential &&
                (credential.Length != 32 || credential.Any(c => !char.IsAsciiHexDigitLower(c)))) throw Invalid();
            if (server.RedirectIps != null && server.RedirectIps.Any(value => value == null || !IsValidIpRule(value)))
                throw new InvalidDataException("Укажите адрес IPv4 или IPv6 либо диапазон одного семейства от меньшего адреса к большему.");
            foreach (var rules in new[] { server.RedirectProcesses, server.RedirectIps, server.RedirectDomains })
                if (rules == null || rules.Count > MaxRuleCount || rules.Any(string.IsNullOrWhiteSpace)) throw Invalid();
        }
        if (config.PendingPackageRouting is { } pending && !sharedIds.Contains(pending.Primary)) throw Invalid();
        if (config.PrimaryProfileId == null || (config.PrimaryProfileId.Length > 0 &&
            !config.Servers.Any(server => server.Enabled && !server.RequiresInvitation && server.ProfileId == config.PrimaryProfileId))) throw Invalid();
        if (config.RoutingMode == "full" && (config.FullRoutingProfileId.Length == 0 ||
            config.Servers.Any(server => server.Enabled && server.RequiresInvitation) ||
            config.Servers.Count(server => server.Enabled && server.ProfileId == config.FullRoutingProfileId) != 1)) throw Invalid();
    }

    public static bool IsValidIpRule(string value)
    {
        if (value.Contains(':')) return Ipv6Range.TryParse(value, out _);
        var endpoints = value.Split('-');
        if (endpoints.Length is < 1 or > 2 || !TryReadIpv4(endpoints[0], out uint first)) return false;
        return endpoints.Length == 1 || TryReadIpv4(endpoints[1], out uint last) && first <= last;
    }

    internal static bool TryReadIpv4(string value, out uint address)
    {
        address = 0;
        var octets = value.Split('.');
        if (octets.Length != 4) return false;
        foreach (string octet in octets)
        {
            if (octet.Length is < 1 or > 3 || octet.Length > 1 && octet[0] == '0' ||
                octet.Any(c => c is < '0' or > '9') || !byte.TryParse(octet, out byte number)) return false;
            address = (address << 8) | number;
        }
        return true;
    }

    private static int ReadVersion(JsonElement element) => element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out var value) && value is 1 or 2 ? value : throw Invalid();

    private static bool ReadBoolean(JsonElement element, string name, bool fallback) =>
        !element.TryGetProperty(name, out var value) ? fallback :
        value.ValueKind is JsonValueKind.True or JsonValueKind.False ? value.GetBoolean() : throw Invalid();

    private static string ReadString(JsonElement element, string name, string fallback) =>
        !element.TryGetProperty(name, out var value) ? fallback : value.ValueKind == JsonValueKind.String ? value.GetString()! : throw Invalid();

    private static List<string> ReadRules(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value)) return new();
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > MaxRuleCount) throw Invalid();
        return value.EnumerateArray().Select(item => item.ValueKind == JsonValueKind.String ? item.GetString()! : throw Invalid()).ToList();
    }

    private static void CheckObject(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object) throw Invalid();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject()) if (!names.Add(property.Name)) throw Invalid();
    }

    private static InvalidDataException Invalid() => new("Некорректная или неподдерживаемая конфигурация. Исходные настройки сохранены.");
}
