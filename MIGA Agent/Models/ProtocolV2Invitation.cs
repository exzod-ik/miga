using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Models;

[JsonConverter(typeof(ServerProtocolConverter))]
public enum ServerProtocol
{
    Auto,
    V20,
    V21
}

internal sealed class ServerProtocolConverter : JsonConverter<ServerProtocol>
{
    public override ServerProtocol Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out int value) && value == 2)
            return ServerProtocol.Auto;
        if (reader.TokenType == JsonTokenType.String)
        {
            if (reader.ValueTextEquals("2.0")) return ServerProtocol.V20;
            if (reader.ValueTextEquals("2.1")) return ServerProtocol.V21;
        }
        throw new JsonException("Поддерживаются значения protocol 2, \"2.0\" и \"2.1\".");
    }

    public override void Write(Utf8JsonWriter writer, ServerProtocol value, JsonSerializerOptions options)
    {
        switch (value)
        {
            case ServerProtocol.Auto: writer.WriteNumberValue(2); break;
            case ServerProtocol.V20: writer.WriteStringValue("2.0"); break;
            case ServerProtocol.V21: writer.WriteStringValue("2.1"); break;
            default: throw new JsonException("Неподдерживаемая версия протокола.");
        }
    }
}

public sealed record ProtocolV2Invitation(string Host, int FirstPort, int LastPort)
{
    public string? ServerKeyFingerprint { get; init; }
    internal string? ClientId { get; init; }
    public ServerProtocol Protocol { get; init; }

    public static string ReadIssuedInvitation(JsonElement reply) =>
        (reply.TryGetProperty("versioned_invitation", out var versioned) ? versioned : reply.GetProperty("invitation")).GetString()
        ?? throw new InvalidDataException("Сервер не вернул приглашение.");

    public static ProtocolV2Invitation Parse(string value)
    {
        if (value.Length > 4096 || !value.StartsWith("miga2:", StringComparison.Ordinal))
            throw new InvalidDataException("Приглашение MIGA повреждено или имеет неподдерживаемый формат.");
        try
        {
            using var document = JsonDocument.Parse(Decode(value[6..]));
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException();
            var fields = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
                if (!fields.Add(property.Name)) throw new InvalidDataException();
            string[] expected = ["v", "host", "ports", "server_key", "server_secret", "client_id", "client_secret"];
            fields.Remove("protocol");
            if (!fields.SetEquals(expected) || root.GetProperty("v").GetInt32() != 2)
                throw new InvalidDataException();
            var protocol = root.TryGetProperty("protocol", out var version)
                ? version.GetString() switch
                {
                    "2.0" => ServerProtocol.V20,
                    "2.1" => ServerProtocol.V21,
                    _ => throw new InvalidDataException()
                }
                : ServerProtocol.Auto;
            var host = root.GetProperty("host").GetString() ?? "";
            if (host.Length is 0 or > 253 || host.Any(char.IsWhiteSpace) || host.Contains('\0'))
                throw new InvalidDataException();
            if (IPAddress.TryParse(host, out var address))
            {
                if (address.AddressFamily != AddressFamily.InterNetwork) throw new InvalidDataException();
            }
            else if (Uri.CheckHostName(host) != UriHostNameType.Dns) throw new InvalidDataException();
            var ports = root.GetProperty("ports");
            if (ports.ValueKind != JsonValueKind.Array || ports.GetArrayLength() != 2)
                throw new InvalidDataException();
            int first = ports[0].GetInt32(), last = ports[1].GetInt32();
            if (first < 1024 || last > 65535 || first > last) throw new InvalidDataException();
            foreach (var name in new[] { "server_key", "server_secret", "client_secret" })
                if (Decode(root.GetProperty(name).GetString() ?? "").Length != 32)
                    throw new InvalidDataException();
            return new(host, first, last)
            {
                Protocol = protocol,
                ClientId = ParseClientId(root.GetProperty("client_id").GetString() ?? ""),
                ServerKeyFingerprint = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Decode(root.GetProperty("server_key").GetString()!)))
            };
        }
        catch (Exception error) when (error is JsonException or FormatException or InvalidOperationException or KeyNotFoundException or InvalidDataException or OverflowException)
        {
            throw new InvalidDataException("Приглашение MIGA повреждено или имеет неподдерживаемый формат.");
        }
    }

    internal static string ParseClientId(string value)
    {
        var bytes = Decode(value);
        if (bytes.Length != 16) throw new InvalidDataException();
        return Convert.ToHexString(bytes);
    }

    private static byte[] Decode(string value)
    {
        if (value.Length == 0 || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) || value.Length % 4 == 1)
            throw new FormatException();
        var bytes = Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4));
        if (Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') != value)
            throw new FormatException();
        return bytes;
    }
}
