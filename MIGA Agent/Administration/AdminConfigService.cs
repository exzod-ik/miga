using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MIGA_Agent.Services;

public sealed record VerifiedVpsManagement(string VpnHost, string VpnFingerprint,
    string SshHost, int SshPort, string SshUser, string SshFingerprint);

public sealed record ManagedServerEntry(string Name, string Host, string User,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] VerifiedVpsManagement? VerifiedManagement = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? SshCredentialId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] VerifiedVpsManagement? AcceptedManagement = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool ManagementInspectionOnly = false)
{
    internal bool HasManagementContext(string endpoint, Func<string, int, string, bool> verifyPin) =>
        !ManagementInspectionOnly && VerifiedManagement is { } proof && proof.SshHost == Host && proof.SshUser == User &&
        proof.SshPort == 22 && proof.VpnFingerprint is { Length: 64 } && proof.VpnFingerprint.All(char.IsAsciiHexDigit) &&
        proof.SshFingerprint is { Length: 64 } && proof.SshFingerprint.All(char.IsAsciiHexDigit) &&
        (SameHost(proof.VpnHost, endpoint) || SameHost(Host, endpoint)) && verifyPin(Host, proof.SshPort, proof.SshFingerprint);

    internal static bool SameHost(string? left, string right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right)) return false;
        left = left.Trim().TrimEnd('.');
        right = right.Trim().TrimEnd('.');
        if (System.Net.IPAddress.TryParse(left, out var first) && System.Net.IPAddress.TryParse(right, out var second)) return first.Equals(second);
        try
        {
            var mapping = new System.Globalization.IdnMapping();
            return string.Equals(mapping.GetAscii(left), mapping.GetAscii(right), StringComparison.OrdinalIgnoreCase);
        }
        catch (ArgumentException) { return false; }
    }
}

internal sealed record AdminDirectory(List<ManagedServerEntry> Servers, string[] RemovedProfileIds);

public sealed class AdminConfigService
{
    public string FilePath { get; }
    public AdminConfigService(string? filePath = null)
    {
        FilePath = filePath ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "admin-servers.json");
    }

    public async Task<bool> HasVerifiedManagementAsync(string endpoint, Func<Task<string?>> readVpnFingerprint,
        Func<string, int, string, bool> verifyPin)
    {
        var entries = await ReadExistingAsync();
        return entries != null && await MatchesManagementAsync(entries, endpoint, readVpnFingerprint, verifyPin);
    }

    internal static async Task<bool> MatchesManagementAsync(IEnumerable<ManagedServerEntry> rows,
        string endpoint, Func<Task<string?>> readVpnFingerprint, Func<string, int, string, bool> verifyPin)
    {
        var candidates = rows.Where(row => row.HasManagementContext(endpoint, verifyPin)).ToArray();
        if (candidates.Length == 0 || await readVpnFingerprint() is not { } fingerprint) return false;
        return candidates.Any(row => string.Equals(row.VerifiedManagement!.VpnFingerprint, fingerprint, StringComparison.OrdinalIgnoreCase));
    }

    public FileStream AcquireEditorLock()
    {
        var path = Path.GetFullPath(FilePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        return new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }

    internal async Task<List<ManagedServerEntry>?> ReadExistingAsync() => (await ReadDirectoryAsync())?.Servers;

    internal async Task<AdminDirectory?> ReadDirectoryAsync()
    {
        string json;
        try { json = await File.ReadAllTextAsync(FilePath); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        using var document = JsonDocument.Parse(json);
        var directory = document.RootElement.ValueKind == JsonValueKind.Array
            ? new AdminDirectory(document.RootElement.Deserialize<List<ManagedServerEntry>>()!, [])
            : document.RootElement.Deserialize<AdminDirectory>();
        if (directory?.Servers is not { } entries || directory.RemovedProfileIds is not { } removed ||
            removed.Any(id => id is not { Length: 32 } || id.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))) ||
            entries.Any(entry => entry == null || entry.Name == null || entry.Host == null || entry.User == null ||
            entry.Host.Contains('\0') || entry.User.Contains('\0')))
            throw new InvalidDataException("Повреждён список серверов.");
        var credentialIds = new HashSet<Guid>();
        if (entries.Any(entry => entry.SshCredentialId is { } id && (id == Guid.Empty || !credentialIds.Add(id))))
            throw new InvalidDataException("Повреждены ссылки на сохранённые пароли SSH.");
        return directory;
    }

    public async Task<List<ManagedServerEntry>> LoadAsync(string? legacyPath = null)
        => (await LoadDirectoryAsync(legacyPath)).Servers;

    internal async Task<AdminDirectory> LoadDirectoryAsync(string? legacyPath)
    {
        if (await ReadDirectoryAsync() is { } directory) return directory;
        var result = new List<ManagedServerEntry>();
        if (legacyPath != null && File.Exists(legacyPath))
        {
            using var document = JsonDocument.Parse(await File.ReadAllTextAsync(legacyPath));
            var root = document.RootElement;
            IEnumerable<JsonElement> servers = root.TryGetProperty("servers", out var list) ? list.EnumerateArray() : new[] { root };
            foreach (var server in servers)
            {
                string Text(params string[] names)
                {
                    foreach (string name in names)
                        if (server.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String) return value.GetString() ?? "";
                    return "";
                }
                string host = Text("server_ip", "host");
                string user = Text("server_ssh_user", "ssh_user", "user");
                bool hasSshSettings = user.Length > 0 || server.TryGetProperty("host", out _) ||
                    server.TryGetProperty("server_ssh_password", out _);
                if (hasSshSettings && !string.IsNullOrWhiteSpace(host))
                    result.Add(new(Text("connection_name", "name"), host, user.Length > 0 ? user : "root"));
            }
        }
        return new AdminDirectory(result, []);
    }

    public Task SaveAsync(IEnumerable<ManagedServerEntry> servers) => SaveAsync(servers, []);

    internal async Task SaveAsync(IEnumerable<ManagedServerEntry> servers, IReadOnlyCollection<string> removedProfileIds)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(FilePath))!);
        string temporary = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            object directory = removedProfileIds.Count == 0 ? servers :
                new AdminDirectory(servers.ToList(), removedProfileIds.Order(StringComparer.OrdinalIgnoreCase).ToArray());
            await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(directory, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(temporary, FilePath, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
