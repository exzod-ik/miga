using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Models;

internal static class ProtocolV2Invitation
{
    public static ProtocolInvitation Parse(string value)
    {
        if (value.Length > 4096 || !value.StartsWith("miga2:", StringComparison.Ordinal))
            throw new InvalidDataException("Приглашение MIGA повреждено или имеет неподдерживаемый формат.");
        try
        {
            using var document = JsonDocument.Parse(ProtocolInvitation.Decode(value[6..]));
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
                if (ProtocolInvitation.Decode(root.GetProperty(name).GetString() ?? "").Length != 32)
                    throw new InvalidDataException();
            return new(host, first, last)
            {
                Protocol = protocol,
                ClientId = ProtocolInvitation.ParseClientId(root.GetProperty("client_id").GetString() ?? ""),
                ServerKeyFingerprint = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(ProtocolInvitation.Decode(root.GetProperty("server_key").GetString()!)))
            };
        }
        catch (Exception error) when (error is JsonException or FormatException or InvalidOperationException or KeyNotFoundException or InvalidDataException or OverflowException)
        {
            throw new InvalidDataException("Приглашение MIGA повреждено или имеет неподдерживаемый формат.");
        }
    }
}
