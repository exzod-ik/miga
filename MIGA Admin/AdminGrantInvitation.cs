using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MIGA_Agent.Services;

internal sealed record AdminGrantEndpoint(string Host, int Port, string Installation, string Pin)
{
    internal static AdminGrantEndpoint FromProvisioning(VerifiedVpsManagement binding, string stdout)
    {
        if (stdout.Length > 32768) throw new InvalidDataException("Не удалось прочитать данные контура MIGA.");
        var fields = Regex.Matches(stdout, @"(?m)^installation=([A-Za-z0-9_-]{43}) port=([0-9]{1,5}) tls_sha256=([a-f0-9]{64})\r?$");
        if (fields.Count != 1) throw new InvalidDataException("Не удалось прочитать данные контура MIGA.");
        var result = fields[0].Groups;
        string installation = result[1].Value;
        byte[] publicKey = Convert.FromBase64String(installation.Replace('-', '+').Replace('_', '/') + "=");
        if (!string.Equals(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(publicKey)),
                binding.VpnFingerprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Ключ контура управления относится к другой установке MIGA.");
        var endpoint = new AdminGrantEndpoint(binding.VpnHost, int.Parse(result[2].Value, System.Globalization.CultureInfo.InvariantCulture),
            installation, result[3].Value);
        _ = endpoint.Address;
        return endpoint;
    }

    internal Uri Address
    {
        get
        {
            if (Host.Length is < 1 or > 253 || !Host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-') ||
                Port is < 1024 or > 65535 || !AdminGrantInvitation.IsKey(Installation) ||
                !Regex.IsMatch(Pin, @"\A[0-9a-f]{64}\z") ||
                !Uri.TryCreate($"https://{Host}:{Port}/", UriKind.Absolute, out var endpoint) || !string.Equals(endpoint.IdnHost, Host, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Некорректный адрес или ключ управления VPS.");
            return endpoint;
        }
    }
}

internal sealed class AdminGrantInvitation
{
    private const string Prefix = "miga-admin1:";
    private static readonly HashSet<string> Required = ["host", "port", "installation", "pin", "id", "token", "expires"];

    internal AdminGrantEndpoint Endpoint { get; }
    internal string Id { get; }
    internal string Token { get; }
    internal long Expires { get; }

    internal AdminGrantInvitation(AdminGrantEndpoint endpoint, string id, string token, long expires)
    {
        _ = endpoint.Address;
        if (!Regex.IsMatch(id, @"\A[0-9a-f]{32}\z") || !IsKey(token) || expires <= 0)
            throw new InvalidDataException("Некорректное административное приглашение MIGA.");
        Endpoint = endpoint;
        Id = id;
        Token = token;
        Expires = expires;
    }

    internal string Encode() => Prefix + Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
    {
        host = Endpoint.Host, port = Endpoint.Port, installation = Endpoint.Installation, pin = Endpoint.Pin,
        id = Id, token = Token, expires = Expires
    }));

    internal static bool HasPrefix(string input) => input.StartsWith(Prefix, StringComparison.Ordinal);

    internal static AdminGrantInvitation Parse(string input)
    {
        if (input.Length <= Prefix.Length || input.Length > 4096 || !HasPrefix(input))
            throw new InvalidDataException("Ожидается административное приглашение MIGA.");
        string encoded = input[Prefix.Length..];
        if (!encoded.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new InvalidDataException("Некорректное административное приглашение MIGA.");
        try
        {
            byte[] raw = Convert.FromBase64String(encoded.Replace('-', '+').Replace('_', '/') +
                new string('=', (4 - encoded.Length % 4) % 4));
            if (Base64Url(raw) != encoded) throw new FormatException();
            using var document = JsonDocument.Parse(raw);
            var fields = document.RootElement;
            if (fields.ValueKind != JsonValueKind.Object) throw new FormatException();
            var names = fields.EnumerateObject().Select(field => field.Name).ToArray();
            if (names.Length != Required.Count || !Required.SetEquals(names)) throw new FormatException();
            var endpoint = new AdminGrantEndpoint(ReadString(fields, "host"), fields.GetProperty("port").GetInt32(),
                ReadString(fields, "installation"), ReadString(fields, "pin"));
            return new AdminGrantInvitation(endpoint, ReadString(fields, "id"),
                ReadString(fields, "token"), fields.GetProperty("expires").GetInt64());
        }
        catch (Exception error) when (error is JsonException or FormatException or InvalidOperationException or ArgumentException)
        {
            throw new InvalidDataException("Некорректное административное приглашение MIGA.");
        }
    }

    private static string ReadString(JsonElement fields, string name) => fields.GetProperty(name).GetString() ?? throw new FormatException();

    internal static bool IsKey(string value) => value is { Length: 43 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
