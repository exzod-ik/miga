using System.Globalization;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public enum RedirectKind { Process, Ip, Domain }

internal static class RoutingRuleInput
{
    internal static string? Normalize(RedirectKind kind, string value)
    {
        value = value.Trim();
        return kind switch
        {
            RedirectKind.Process => NormalizeProcess(value),
            RedirectKind.Ip => NormalizeIp(value),
            _ => NormalizeDomain(value)
        };
    }

    private static string? NormalizeProcess(string value) =>
        value.Length is > 4 and <= 255 && value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
        !value.Any(c => char.IsControl(c) || "<>:\"/\\|?*".Contains(c))
            ? value.ToLowerInvariant() : null;

    private static string? NormalizeIp(string value)
    {
        if (value.Contains(':'))
            return Ipv6Range.TryParse(value.Replace('–', '-').Replace('—', '-'), out var range) ? range.ToString() : null;
        var cidr = value.Split('/');
        if (cidr.Length == 1)
        {
            var endpoints = value.Replace('–', '-').Replace('—', '-').Split('-').Select(endpoint => endpoint.Trim()).ToArray();
            var rule = string.Join("-", endpoints);
            if (!ClientConfigCodec.IsValidIpRule(rule)) return null;
            return endpoints.Length == 2 && endpoints[0] == endpoints[1] ? endpoints[0] : rule;
        }

        if (cidr.Length != 2 || !ClientConfigCodec.TryReadIpv4(cidr[0], out uint address) ||
            cidr[1].Length is < 1 or > 2 || !cidr[1].All(char.IsAsciiDigit) ||
            !int.TryParse(cidr[1], out int prefix) || prefix > 32) return null;

        uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        string first = FormatIpv4(address & mask);
        return prefix == 32 ? first : $"{first}-{FormatIpv4(address | ~mask)}";
    }

    private static string FormatIpv4(uint address) =>
        $"{address >> 24}.{(address >> 16) & 255}.{(address >> 8) & 255}.{address & 255}";

    private static string? NormalizeDomain(string value)
    {
        bool wildcard = value.StartsWith("*.", StringComparison.Ordinal);
        if (wildcard) value = value[2..];
        if (value.EndsWith('.')) value = value[..^1];
        if (value.Length == 0 || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return null;

        try
        {
            value = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(value).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return null;
        }

        var labels = value.Split('.');
        if (value.Length > 253 || labels.Length < 2 || labels[^1].All(char.IsAsciiDigit) ||
            labels.Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
                label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))) return null;
        return wildcard ? "*." + value : value;
    }
}
