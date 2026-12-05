using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MIGA_Agent.Services;

internal static class ServerAdminPackage
{
    private const string ManifestName = "SHA256SUMS";
    private static readonly Regex ManifestLine = new(@"\A([0-9a-f]{64}) [ *]([A-Za-z0-9_.-]+)\z");

    internal static async Task<string> PrepareAsync(string directory, int port, ISshManager ssh, Action onCleanupFailure)
    {
        var files = new Dictionary<string, Stream>(StringComparer.Ordinal);
        try
        {
            var manifest = OpenComponent(directory, ManifestName);
            files.Add(ManifestName, manifest);
            foreach (var (name, expectedHash) in ReadChecksums(manifest))
            {
                var file = OpenComponent(directory, name);
                files.Add(name, file);
                if (!SHA256.HashData(file).AsSpan().SequenceEqual(Convert.FromHexString(expectedHash)))
                    throw new InvalidDataException($"Контрольная сумма компонента ServerAdmin не совпадает: {name}.");
                file.Position = 0;
            }

            string staged = "/usr/local/.miga-admin-" + Guid.NewGuid().ToString("N");
            await ssh.ExecuteCheckedAsync($"mkdir -m 700 -- {staged}");
            try
            {
                foreach (var (name, file) in files)
                    await ssh.UploadFileAsync(file, $"{staged}/{name}");
                return await ssh.ExecuteCheckedAsync(
                    $"cd {staged} && bash install-admin.sh {port.ToString(CultureInfo.InvariantCulture)}", TimeSpan.FromMinutes(3));
            }
            finally
            {
                try
                {
                    string paths = string.Join(" ", files.Keys.Select(name => $"{staged}/{name}"));
                    await ssh.ExecuteCheckedAsync($"rm -f -- {paths} && rmdir -- {staged}");
                }
                catch { onCleanupFailure(); }
            }
        }
        finally
        {
            foreach (var file in files.Values)
                file.Dispose();
        }
    }

    private static FileStream OpenComponent(string directory, string name)
    {
        string path = Path.Combine(directory, name);
        if (!File.Exists(path) || (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new InvalidDataException($"В серверном комплекте администрирования MIGA отсутствует обычный файл {name}.");
        return File.OpenRead(path);
    }

    private static Dictionary<string, string> ReadChecksums(Stream manifest)
    {
        using var schemaStream = typeof(ServerAdminPackage).Assembly.GetManifestResourceStream("MIGA.Admin.ServerAdminPackageFiles")
            ?? throw new InvalidOperationException("Отсутствует описание состава ServerAdmin.");
        var schema = JsonSerializer.Deserialize<PackageSchema>(schemaStream)
            ?? throw new InvalidDataException("Некорректное описание состава ServerAdmin.");
        var allowed = new HashSet<string>(schema.Required.Concat(schema.LegacyOptional), StringComparer.Ordinal);
        var checksums = new Dictionary<string, string>(StringComparer.Ordinal);
        using var reader = new StreamReader(manifest, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        string text = reader.ReadToEnd();
        manifest.Position = 0;
        if (text.EndsWith('\n')) text = text[..^1];
        foreach (string line in text.Split('\n'))
        {
            var match = ManifestLine.Match(line);
            if (!match.Success)
                throw new InvalidDataException("Некорректная запись в SHA256SUMS комплекта ServerAdmin.");

            string name = match.Groups[2].Value;
            if (!allowed.Contains(name) || !checksums.TryAdd(name, match.Groups[1].Value))
                throw new InvalidDataException($"Недопустимый компонент в SHA256SUMS комплекта ServerAdmin: {name}.");
        }

        if (schema.Required.Any(name => !checksums.ContainsKey(name)))
            throw new InvalidDataException("В SHA256SUMS комплекта ServerAdmin отсутствуют обязательные компоненты.");
        return checksums;
    }

    private sealed record PackageSchema(string[] Required, string[] LegacyOptional);
}
