using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Models;

[JsonConverter(typeof(ServerProtocolConverter))]
public readonly record struct ServerProtocol(string? Version)
{
    public static ServerProtocol Auto => default;
    public static ServerProtocol V20 => new("2.0");
    public static ServerProtocol V21 => new("2.1");
}

internal sealed record ProtocolDescriptor(string Prefix, IReadOnlyList<ServerProtocol> Versions,
    Func<string, ProtocolInvitation> Parse, IReadOnlyList<SessionProtocol> Transports,
    Func<ServerProtocol, bool> IsNegotiatedUpgrade);

internal sealed record SessionProtocol(string Version, bool SupportsAdministration, bool ReportsStage = false,
    bool RequiresGeneration = false)
{
    internal string? ConfirmedVersion(string state, ulong generation) =>
        state is "ready" or "recovering" && (!RequiresGeneration || generation > 0) ? Version : null;

    internal bool CanAdminister(string state, bool confirmed) =>
        SupportsAdministration && state == "ready" && confirmed;
}

internal sealed class ProtocolCatalog
{
    public static readonly ProtocolCatalog Current = new(
        new ProtocolDescriptor("miga2:", [ServerProtocol.Auto, ServerProtocol.V20, ServerProtocol.V21],
            ProtocolV2Invitation.Parse, [new("2.0", false), new("2.1", true), new("3.0", true, ReportsStage: true, RequiresGeneration: true)],
            version => version == ServerProtocol.V21));

    private readonly Dictionary<ServerProtocol, ProtocolDescriptor> versions = [];
    private readonly Dictionary<string, SessionProtocol> transports = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ProtocolDescriptor> prefixes = new(StringComparer.Ordinal);

    internal ProtocolCatalog(params ProtocolDescriptor[] providers)
    {
        foreach (var provider in providers)
        {
            if (provider.Prefix.Length < 2 || provider.Prefix.IndexOf(':') != provider.Prefix.Length - 1)
                throw new ArgumentException(nameof(provider.Prefix));
            prefixes.Add(provider.Prefix, provider);
            foreach (var transport in provider.Transports) transports.Add(transport.Version, transport);
            foreach (var version in provider.Versions) versions.Add(version, provider);
        }
    }

    private ProtocolDescriptor? Find(string text)
    {
        int end = text.IndexOf(':');
        return end < 1 ? null : prefixes.GetValueOrDefault(text[..(end + 1)]);
    }

    internal bool Recognizes(string text) => Find(text) != null;
    internal bool Supports(ServerProtocol version) => versions.ContainsKey(version);
    internal SessionProtocol? Transport(string? version) =>
        version == null ? null : transports.GetValueOrDefault(version);
    internal bool AllowsDirectAdministration(string maximum) =>
        maximum == "auto" ? transports.Values.Any(session => session.SupportsAdministration)
                          : Transport(maximum)?.SupportsAdministration == true;
    internal bool IsUpgrade(ServerProtocol version) =>
        versions.TryGetValue(version, out var provider) && provider.IsNegotiatedUpgrade(version);
    internal string Family(ServerProtocol version) => versions[version].Prefix;
    internal bool SameFamily(ServerProtocol first, ServerProtocol second) =>
        versions.TryGetValue(first, out var provider) && ReferenceEquals(provider, versions.GetValueOrDefault(second));

    internal ProtocolInvitation Parse(string text)
    {
        var provider = Find(text) ?? throw new InvalidDataException("Неизвестный формат приглашения MIGA.");
        var result = provider.Parse(text);
        if (!ReferenceEquals(provider, versions.GetValueOrDefault(result.Protocol)))
            throw new InvalidDataException("Версия не соответствует формату приглашения.");
        return result;
    }
}

internal sealed class ServerProtocolConverter : JsonConverter<ServerProtocol>
{
    public override ServerProtocol Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out int value) && value == 2)
            return ServerProtocol.Auto;
        if (reader.TokenType == JsonTokenType.String)
        {
            var version = new ServerProtocol(reader.GetString());
            if (ProtocolCatalog.Current.Supports(version)) return version;
        }
        throw new JsonException("Неподдерживаемая версия протокола.");
    }

    public override void Write(Utf8JsonWriter writer, ServerProtocol value, JsonSerializerOptions options)
    {
        if (!ProtocolCatalog.Current.Supports(value)) throw new JsonException("Неподдерживаемая версия протокола.");
        if (value == ServerProtocol.Auto) writer.WriteNumberValue(2);
        else writer.WriteStringValue(value.Version);
    }
}

public sealed record ProtocolInvitation(string Host, int FirstPort, int LastPort)
{
    public string? ServerKeyFingerprint { get; init; }
    internal string? ClientId { get; init; }
    public ServerProtocol Protocol { get; init; }

    public static string ReadIssuedInvitation(JsonElement reply) =>
        (reply.TryGetProperty("versioned_invitation", out var versioned) ? versioned : reply.GetProperty("invitation")).GetString()
        ?? throw new InvalidDataException("Сервер не вернул приглашение.");

    public static ProtocolInvitation Parse(string value) => ProtocolCatalog.Current.Parse(value);

    internal static string ParseClientId(string value)
    {
        var bytes = Decode(value);
        if (bytes.Length != 16) throw new InvalidDataException();
        return Convert.ToHexString(bytes);
    }

    internal static byte[] Decode(string value)
    {
        if (value.Length == 0 || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) || value.Length % 4 == 1)
            throw new FormatException();
        var bytes = Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4));
        if (Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') != value)
            throw new FormatException();
        return bytes;
    }
}
