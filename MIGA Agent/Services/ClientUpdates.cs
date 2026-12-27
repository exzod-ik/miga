using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MIGA_Agent.Services;

internal sealed record ClientRelease(string Version, string Url, long Size, string Sha256, string Changes)
{
    internal static ClientRelease? Parse(string body, Version current)
    {
        using var doc = JsonDocument.Parse(body);
        if (!doc.RootElement.TryGetProperty("update", out var data))
            throw new InvalidDataException("Источник не поддерживает проверку обновлений.");
        if (data.ValueKind == JsonValueKind.Null) return null;
        var item = data.Deserialize<ClientRelease>(JsonSerializerOptions.Web);
        if (item is null || item.Version is null || !Regex.IsMatch(item.Version, @"\A(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}\z")
            || !System.Version.TryParse(item.Version, out var number) || item.Size is <= 0 or > 536870912
            || item.Sha256 is null || !Regex.IsMatch(item.Sha256, @"\A[0-9a-fA-F]{64}\z")
            || item.Changes is null or { Length: > 32768 } || item.Url is null or { Length: > 1024 }
            || !Uri.TryCreate(item.Url, UriKind.Absolute, out var uri) || !ValidLink(uri))
            throw new InvalidDataException("Проверьте данные обновления на портале.");
        if (uri.AbsolutePath.EndsWith(".msi", StringComparison.OrdinalIgnoreCase)) return null;
        if (!uri.AbsolutePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Ожидается установщик MIGA-Setup.exe.");
        return number > current ? item : null;
    }

    internal static bool ValidLink(Uri uri) => uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo == "" && uri.Fragment == "";
}

internal sealed class ClientUpdates
{
    private static readonly HttpClient Client = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        { Timeout = TimeSpan.FromSeconds(30) };
    private static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "Updates");
    private static readonly string Preferences = Path.Combine(Folder, "settings");
    private static readonly string Helper = Path.Combine(AppContext.BaseDirectory, "MigaUpdater.exe");
    internal static readonly Version Current = new(typeof(ClientUpdates).Assembly.GetName().Version!.ToString(3));
    internal bool Automatic { get; set; } = true;
    internal bool Download { get; set; }
    internal string Source { get; set; } = "";
    internal string Skip { get; set; } = "";
    internal DateTime LastCheck { get; set; }
    internal ClientRelease? Available { get; set; }

    internal static ClientUpdates Read()
    {
        try
        {
            var rows = File.ReadAllLines(Preferences);
            if (rows.Length == 6 && long.TryParse(rows[4], out var ticks))
            {
                var result = new ClientUpdates { Automatic = rows[0] == "1", Download = rows[1] == "1", Source = rows[2], Skip = rows[3],
                    LastCheck = new DateTime(ticks, DateTimeKind.Utc) };
                result.Available = ClientRelease.Parse(rows[5], Current);
                if (result.Available?.Version == result.Skip) result.Available = null;
                return result;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or JsonException or InvalidDataException or InvalidOperationException) { }
        return new();
    }

    internal void Save()
    {
        Directory.CreateDirectory(Folder);
        File.WriteAllLines(Preferences, [Automatic ? "1" : "0", Download ? "1" : "0", Source, Skip, LastCheck.Ticks.ToString(),
            JsonSerializer.Serialize(new { update = Available }, JsonSerializerOptions.Web)]);
    }

    internal void ChangeSource(string source)
    {
        if (Source == source) return;
        Source = source;
        Available = null;
        Skip = "";
        LastCheck = default;
    }

    internal static bool Due(DateTime check, DateTime now) => check > now || now - check >= TimeSpan.FromDays(1);

    internal static async Task<ClientRelease?> Check(string source)
    {
        if (!RuleCatalog.Valid(source)) throw new InvalidDataException("Проверьте адрес источника.");
        var url = source.TrimEnd('/') + "/api.php?action=update&platform=windows&format=exe";
        var body = await RuleCatalog.ReadDocument(url);
        return ClientRelease.Parse(body, Current);
    }

    private static string Package(ClientRelease item) => Path.Combine(Folder, item.Sha256 + ".exe");

    internal static bool Cached(ClientRelease item) => File.Exists(Package(item));

    internal static void Cleanup()
    {
        if (!Directory.Exists(Folder)) return;
        foreach (var path in Directory.EnumerateFiles(Folder))
        {
            var name = Path.GetFileName(path);
            if (!Regex.IsMatch(name, @"\A([0-9a-fA-F]{64}\.(?:msi|exe)(\.part)?|updater-[0-9a-f]{32}\.exe)\z")) continue;
            if (name.EndsWith(".exe") && !name.StartsWith("updater-", StringComparison.Ordinal) && File.GetLastWriteTimeUtc(path) > DateTime.UtcNow.AddDays(-7)) continue;
            try { File.Delete(path); } catch (IOException) { }
        }
    }

    private static async Task Fetch(ClientRelease item, string path, IProgress<int> progress, CancellationToken token)
    {
        var uri = new Uri(item.Url);
        for (int i = 0; i < 6 && ClientRelease.ValidLink(uri); i++)
        {
            using var response = await Client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token);
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308 && response.Headers.Location is { } next)
            {
                uri = new Uri(uri, next);
                continue;
            }
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is long length && length != item.Size)
                throw new InvalidDataException("Размер установщика не совпадает.");
            await using var input = await response.Content.ReadAsStreamAsync(token);
            await using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true);
            byte[] buffer = new byte[65536];
            long received = 0;
            int previous = -1;
            while (true)
            {
                int read = await input.ReadAsync(buffer, token);
                if (read == 0) break;
                received += read;
                if (received > item.Size) throw new InvalidDataException("Превышен размер установщика.");
                await output.WriteAsync(buffer.AsMemory(0, read), token);
                int percent = (int)(received * 100 / item.Size);
                if (previous != percent) progress.Report(percent);
                previous = percent;
            }
            if (received != item.Size) throw new InvalidDataException("Загрузка прервана.");
            return;
        }
        throw new InvalidDataException("Неверная ссылка на установщик.");
    }

    internal static async Task Prepare(ClientRelease item, IProgress<int> progress, CancellationToken token)
    {
        if (!File.Exists(Helper)) throw new InvalidOperationException("Обновление доступно в установленной версии M.I.G.A.");
        Directory.CreateDirectory(Folder);
        string path = Package(item), part = path + ".part";
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMinutes(15));
        if (!File.Exists(path))
        {
            try
            {
                await Fetch(item, part, progress, deadline.Token);
                File.Move(part, path);
            }
            finally { File.Delete(part); }
        }
        progress.Report(-1);
        try
        {
            await using var file = File.OpenRead(path);
            if (file.Length != item.Size || !CryptographicOperations.FixedTimeEquals(
                await SHA256.HashDataAsync(file, token), Convert.FromHexString(item.Sha256)))
                throw new InvalidDataException("Контрольная сумма не совпадает.");
            using var check = Process.Start(new ProcessStartInfo(Helper)
                { UseShellExecute = false, ArgumentList = { "--verify", path, item.Version } })!;
            await check.WaitForExitAsync();
            if (check.ExitCode != 0) throw new InvalidDataException("Установщик не прошёл проверку подписи, продукта или версии.");
        }
        catch (InvalidDataException) { File.Delete(path); throw; }
        token.ThrowIfCancellationRequested();
    }

    internal static async Task<bool> StartInstaller(ClientRelease item)
    {
        var copy = Path.Combine(Folder, $"updater-{Guid.NewGuid():N}.exe");
        File.Copy(Helper, copy);
        string name = $@"Local\MigaUpdate-{Guid.NewGuid():N}";
        using var started = new EventWaitHandle(false, EventResetMode.ManualReset, name);
        using var process = Process.Start(new ProcessStartInfo(copy)
        {
            UseShellExecute = false, WorkingDirectory = Environment.SystemDirectory,
            ArgumentList = { "--install", Package(item), item.Version, Environment.ProcessId.ToString(), name }
        })!;
        while (!started.WaitOne(0))
        {
            if (process.HasExited)
            {
                if (started.WaitOne(0)) return true;
                if (process.ExitCode == 1223) return false;
                throw new InvalidOperationException($"Не удалось запустить установку. Код {process.ExitCode}.");
            }
            await Task.Delay(100);
        }
        return true;
    }
}
