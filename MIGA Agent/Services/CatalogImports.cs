using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal sealed class CatalogImports
{
    internal sealed record Receipt(string Source, long Id, string Key);

    private readonly Dictionary<string, Receipt> _pending = new();
    private static readonly string QueuePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "MIGA", "pending-rule-imports");
    private static readonly SemaphoreSlim Delivery = new(1);
    private static readonly HttpClient Client = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        { Timeout = TimeSpan.FromSeconds(5), MaxResponseContentBufferSize = 4096 };

    private static bool ValidKey(string? key) => key is { Length: 64 } && key.All(char.IsAsciiHexDigitLower);

    internal void Stage(RuleList list, string? key)
    {
        if (ValidKey(key) && list.Source != null && RuleCatalog.Valid(list.Source) && list.RemoteId > 0)
            _pending[list.Id] = new(list.Source, list.RemoteId, key!);
    }

    internal void Discard() => _pending.Clear();

    internal Receipt[] Committed(IEnumerable<RuleList> lists)
    {
        if (_pending.Count == 0) return [];
        var receipts = lists.Select(list => _pending.TryGetValue(list.Id, out var receipt) &&
            list.RemoteId == receipt.Id && list.Source == receipt.Source ? receipt : null).OfType<Receipt>().ToArray();
        Discard();
        return receipts;
    }

    internal static string Fingerprint(string key, string device) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"miga-import-v1:windows:{key}:{device}")));

    internal async Task EnqueueAsync(IEnumerable<RuleList> lists)
    {
        var receipts = Committed(lists);
        if (receipts.Length == 0) return;
        try
        {
            Directory.CreateDirectory(QueuePath);
            foreach (var receipt in receipts)
                await File.WriteAllLinesAsync(Path.Combine(QueuePath, receipt.Key),
                    [receipt.Id.ToString(CultureInfo.InvariantCulture), receipt.Source]);
            _ = DeliverAsync();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    internal static async Task DeliverAsync()
    {
        await Delivery.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!Directory.Exists(QueuePath)) return;
            var device = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", null) as string;
            if (string.IsNullOrWhiteSpace(device)) return;
            foreach (var path in Directory.GetFiles(QueuePath))
            {
                var key = Path.GetFileName(path);
                if (!ValidKey(key)) continue;
                try
                {
                    var lines = await File.ReadAllLinesAsync(path).ConfigureAwait(false);
                    if (lines.Length != 2 || !long.TryParse(lines[0], out var id) || id <= 0 || !RuleCatalog.Valid(lines[1])) continue;
                    using var body = new FormUrlEncodedContent(new Dictionary<string, string>
                    {
                        ["action"] = "import", ["id"] = lines[0], ["key"] = key, ["device"] = Fingerprint(key, device)
                    });
                    using var request = new HttpRequestMessage(HttpMethod.Post, lines[1] + "/api.php") { Content = body };
                    var cookie = WebViewCatalog.CookieHeader(lines[1]);
                    if (cookie.Length > 0) request.Headers.TryAddWithoutValidation("Cookie", cookie);
                    using var response = await Client.SendAsync(request).ConfigureAwait(false);
                    if ((int)response.StatusCode is 204 or 400 or 404 or 410) File.Delete(path);
                }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        finally { Delivery.Release(); }
    }
}
