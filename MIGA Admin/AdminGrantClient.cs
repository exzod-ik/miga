using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace MIGA_Agent.Services;

internal sealed class AdminDeviceKey
{
    private static readonly byte[] Purpose = "MIGA-admin-device-Ed25519-v1"u8.ToArray();
    private readonly Ed25519PrivateKeyParameters key;

    private AdminDeviceKey(byte[] seed) => key = new(seed);

    internal string PublicKey => Base64Url(key.GeneratePublicKey().GetEncoded());

    internal static AdminDeviceKey LoadOrCreate(string path)
    {
        if (File.Exists(path)) return Read(path);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        byte[] seed = RandomNumberGenerator.GetBytes(32);
        try
        {
            byte[] encrypted = ProtectedData.Protect(seed, Purpose, DataProtectionScope.CurrentUser);
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(encrypted);
                file.Flush(flushToDisk: true);
            }
            try { File.Move(temporary, path); }
            catch (IOException) when (File.Exists(path)) { return Read(path); }
            return new AdminDeviceKey(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            File.Delete(temporary);
        }
    }

    internal static AdminDeviceKey LoadExisting(string path) => Read(path);

    private static AdminDeviceKey Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length is <= 0 or > 4096) throw new InvalidDataException("Не удалось прочитать ключ устройства.");
        var encrypted = new byte[(int)file.Length];
        file.ReadExactly(encrypted);
        byte[] seed = ProtectedData.Unprotect(encrypted, Purpose, DataProtectionScope.CurrentUser);
        try
        {
            if (seed.Length != 32) throw new InvalidDataException("Не удалось прочитать ключ устройства.");
            return new AdminDeviceKey(seed);
        }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    internal string Sign(byte[] transcript)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, key);
        signer.BlockUpdate(transcript, 0, transcript.Length);
        return Base64Url(signer.GenerateSignature());
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

internal sealed class AdminGrantRefusedException(string code) : IOException("VPS отклонил запрос управления MIGA.")
{
    internal string Code { get; } = code;
}

internal sealed class AdminGrantClient : IDisposable
{
    internal const int MaxBodySize = 16384;
    private const int MaxResponseSize = 256 * 1024;
    private readonly HttpClient http;
    private readonly AdminDeviceKey key;
    private readonly string installation;
    private readonly string journalScope;

    internal AdminGrantClient(Uri endpoint, string certificateSha256, string installation, AdminDeviceKey key)
    {
        if (!endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps || endpoint.UserInfo.Length != 0 ||
            endpoint.AbsolutePath != "/" || endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0)
            throw new ArgumentException("Для управления нужен HTTPS-адрес VPS.", nameof(endpoint));
        if (certificateSha256.Length != 64 || !certificateSha256.All(char.IsAsciiHexDigit))
            throw new ArgumentException("Неверный отпечаток сертификата VPS.", nameof(certificateSha256));
        if (installation.Length is < 1 or > 128 || !installation.All(char.IsAscii))
            throw new ArgumentException("Неверная идентичность установки.", nameof(installation));
        byte[] pin = Convert.FromHexString(certificateSha256);
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) => cert is not null &&
                CryptographicOperations.FixedTimeEquals(pin, cert.GetCertHash(HashAlgorithmName.SHA256))
        };
        http = new HttpClient(handler) { BaseAddress = endpoint, Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = MaxResponseSize };
        this.installation = installation;
        this.key = key;
        journalScope = JsonSerializer.Serialize(new[] { endpoint.AbsoluteUri, Convert.ToHexString(pin), installation, key.PublicKey });
    }

    internal AdminGrantMutation OpenMutation(string directory, string slot, string operation, ReadOnlyMemory<byte> body)
    {
        return AdminGrantMutation.Open(directory, journalScope, slot, this, operation, body);
    }

    internal async Task<JsonElement> ExecuteAsync(string operation, string requestId, ReadOnlyMemory<byte> body,
        CancellationToken cancellationToken = default)
    {
        if (!IsOperation(operation) || requestId.Length != 32 || !requestId.All(IsLowerHex) || body.Length > MaxBodySize)
            throw new ArgumentException("Неверные параметры запроса управления.");
        // Freeze exact bytes before the challenge so caller changes cannot alter the signed operation.
        byte[] payload = body.ToArray();
        using (var json = JsonDocument.Parse(payload))
            if (json.RootElement.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Тело запроса управления должно быть объектом JSON.");
        string device = key.PublicKey;
        string bodyBase64 = Convert.ToBase64String(payload);
        JsonElement grant = await PostAsync("v1/challenge",
            new { installation, device, operation, request_id = requestId, body = bodyBase64 }, cancellationToken);
        string challenge = grant.ValueKind == JsonValueKind.Object && grant.TryGetProperty("challenge", out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()! : "";
        if (challenge.Length != 64 || !challenge.All(IsLowerHex))
            throw new InvalidDataException("VPS вернул неверный запрос доказательства ключа.");
        string signature = key.Sign(Transcript(installation, device, operation, requestId, challenge, payload));
        return await PostAsync("v1/execute",
            new { installation, device, operation, request_id = requestId, body = bodyBase64, challenge, signature },
            cancellationToken);
    }

    private async Task<JsonElement> PostAsync(string path, object request, CancellationToken cancellationToken)
    {
        using var body = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(request));
        body.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.PostAsync(path, body, cancellationToken);
        using var content = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var json = await JsonDocument.ParseAsync(content, cancellationToken: cancellationToken);
        var root = json.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException("VPS вернул неверный ответ.");
        if (root.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String &&
            error.GetString() is { Length: > 0 and <= 80 } code && code.All(c => char.IsAsciiLetterLower(c) || c == '_'))
            throw new AdminGrantRefusedException(code);
        response.EnsureSuccessStatusCode();
        if (!root.TryGetProperty("result", out var result)) throw new InvalidDataException("VPS не вернул результат операции.");
        return result.Clone();
    }

    internal static byte[] Transcript(string installation, string device, string operation, string requestId,
        string challenge, ReadOnlySpan<byte> payload)
    {
        var transcript = new StringBuilder("MIGA-ADMIN-REQUEST-1\n[");
        string[] fields = [installation, device, operation, requestId, challenge];
        for (int index = 0; index < fields.Length; index++)
        {
            if (index > 0) transcript.Append(',');
            transcript.Append('"');
            foreach (char value in fields[index])
            {
                transcript.Append(value switch
                {
                    '"' => "\\\"",
                    '\\' => "\\\\",
                    '\b' => "\\b", '\f' => "\\f", '\n' => "\\n", '\r' => "\\r", '\t' => "\\t",
                    < ' ' or >= '\u007f' => "\\u" + ((int)value).ToString("x4", CultureInfo.InvariantCulture),
                    _ => value.ToString()
                });
            }
            transcript.Append('"');
        }
        transcript.Append("]\n").Append(Convert.ToHexStringLower(SHA256.HashData(payload)));
        return Encoding.ASCII.GetBytes(transcript.ToString());
    }

    private static bool IsOperation(string value) => value is "invite_issue" or "invite_submit" or "invite_status" or
        "invite_active" or "invite_pending" or "invite_decide" or "invite_cancel" or "grant_list" or "grant_revoke" or
        "client_list" or "client_add" or "client_update" or "client_disconnect" or "client_revoke" or "settings_get" or "settings_set" or
        "server_inspect" or "server_recover" or "server_start" or "server_stop" or "server_restart" or "server_update" or
        "server_remove_preview" or "server_remove" or "server_remove_receipt" or
        "ports_read" or "ports_probe" or "ports_recover" or "ports_check" or "ports_apply";

    private static bool IsLowerHex(char value) => value is >= '0' and <= '9' or >= 'a' and <= 'f';

    public void Dispose() => http.Dispose();
}
