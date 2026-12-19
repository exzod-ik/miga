using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Services;

internal sealed record ServerIPv4(string Address, string Interface)
{
    internal const string Query = "LC_ALL=C ip -j -4 addr show";
    public string Label => $"{Address}  ·  {Interface}";

    private sealed record Link([property: JsonPropertyName("ifname")] string? Name,
        [property: JsonPropertyName("addr_info")] Entry?[]? Addresses);
    private sealed record Entry([property: JsonPropertyName("local")] string? Local);

    internal static ServerIPv4[] Parse(string output)
    {
        var choices = new List<ServerIPv4>();
        foreach (var link in JsonSerializer.Deserialize<Link?[]>(output) ?? [])
        {
            if (link?.Name is not { Length: > 0 and <= 15 } name || name == "lo" ||
                name.StartsWith("tun", StringComparison.Ordinal) ||
                !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or ':')) continue;
            foreach (var entry in link.Addresses ?? [])
                if (entry?.Local is { } address && IsValid(address)) choices.Add(new(address, name));
        }
        return choices.Distinct().GroupBy(choice => choice.Address).Where(group => group.Count() == 1)
            .Select(group => group.Single()).OrderBy(choice => choice.Interface, StringComparer.Ordinal).ToArray();
    }

    internal static bool IsValid(string value) =>
        IPAddress.TryParse(value, out var ip) && ip.ToString() == value &&
        ip.GetAddressBytes() is [> 0 and < 224 and not 127, _, _, _] and not [169, 254, _, _];
}
