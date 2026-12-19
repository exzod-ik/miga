using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal sealed class CatalogBrowserUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

internal static class RuleCatalog
{
    private static readonly HttpClient Client = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 2_000_000 };
    private static readonly string FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "rules-source");
    private const string DefaultSource = "https://miga.exzod.dev";
    private static Func<string, Task<string>> Document = DirectAsync;
    internal static Func<string, Task<string>> UseWebView(Func<string, Task<string>> loader)
    {
        var previous = Document;
        Document = loader;
        return previous;
    }
    internal static string Source => ResolveSource(File.Exists(FileName) ? File.ReadAllText(FileName) : null);

    internal static string ResolveSource(string? value) => string.IsNullOrWhiteSpace(value) ? DefaultSource : value.Trim();

    internal static bool Valid(string value) => value.Length <= 1024 && Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
        uri.Scheme == "https" && uri.UserInfo.Length + uri.Query.Length + uri.Fragment.Length == 0;

    internal static RuleList? LocalCopy(IEnumerable<RuleList> lists, string source, long remoteId)
    {
        if (remoteId <= 0) return null;
        var catalog = new Uri(source.TrimEnd('/'));
        return lists.FirstOrDefault(list => list.RemoteId == remoteId && list.Source != null &&
            catalog.Equals(new Uri(list.Source.TrimEnd('/'))));
    }

    internal static string Save(string value)
    {
        if (value != "" && !Valid(value)) throw new InvalidDataException("Введите HTTPS-адрес репозитория без параметров.");
        Directory.CreateDirectory(Path.GetDirectoryName(FileName)!);
        var source = value.TrimEnd('/');
        File.WriteAllText(FileName, source);
        return ResolveSource(source);
    }

    internal sealed record Result(long Id, string Name, long Version, string Platform, string Author,
        string[]? Apps, string[]? Domains, string[]? Ips, string? ImportKey = null, string[]? ChildApps = null)
    {
        public string PlatformLabel => Platform == "universal" ? "Универсальный" : "Windows";
        internal bool Compatible => Platform == "windows" || Platform == "universal" && Apps is not { Length: > 0 };

        internal RuleList ToList(string source, string? id = null)
        {
            if (!Compatible) throw new InvalidDataException("Список несовместим с Windows.");
            var children = (ChildApps ?? []).ToHashSet(StringComparer.Ordinal);
            var inheritance = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (var app in Apps ?? throw new InvalidDataException("Отсутствует категория правил."))
            {
                var key = app == null ? null : RoutingRuleInput.Normalize(RedirectKind.Process, app);
                if (key == null) throw new InvalidDataException("Некорректное правило процесса.");
                var inherit = children.Contains(app!);
                if (!inheritance.TryAdd(key, inherit) && inheritance[key] != inherit)
                    throw new InvalidDataException($"Противоречивые правила наследования для «{app}».");
            }
            var list = new RuleList(id ?? Guid.NewGuid().ToString(), Name,
                inheritance.Keys.ToArray(), Normalize(RedirectKind.Domain, Domains),
                Normalize(RedirectKind.Ip, Ips), source, Id, Version)
            {
                ChildApps = Normalize(RedirectKind.Process, ChildApps ?? [])
            };
            RulePlan.Validate(new() { RuleLists = [list] });
            return list;
        }
    }

    internal static string[] Normalize(RedirectKind kind, string[]? values) =>
        (values ?? throw new InvalidDataException("Отсутствует категория правил."))
        .Select(x => x == null ? throw new InvalidDataException("Пустое правило.") :
            RoutingRuleInput.Normalize(kind, x) ?? throw new InvalidDataException($"Некорректное правило «{x}»."))
        .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    internal static async Task<Result[]> Load(string source, string query = "", long id = 0, int page = 1, bool importing = false)
    {
        if (!Valid(source)) throw new InvalidDataException("Задайте источник правил в настройках.");
        var receipt = importing && id > 0 ? "&import_key=1" : "";
        var url = $"{source}/api.php?platform=windows&include_universal=1&q={Uri.EscapeDataString(query)}&id={id}&page={page}{receipt}";
        var body = await ReadDocument(url).ConfigureAwait(false);
        return await Task.Run(() => Parse(body, id)).ConfigureAwait(false);
    }

    private static Result[] Parse(string body, long id)
    {
        var value = body.TrimStart();
        if (value.StartsWith('<')) throw new InvalidDataException("Источник вернул HTML вместо каталога. Проверьте компонент WebView2.");
        using var doc = JsonDocument.Parse(value);
        var rows = doc.RootElement.GetProperty("lists").Deserialize<Result[]>(new JsonSerializerOptions(JsonSerializerDefaults.Web));
        if (rows == null || rows.Length > 20 || rows.Any(r => r == null || r.Id <= 0 || !r.Compatible ||
            string.IsNullOrWhiteSpace(r.Name) || r.Name.Length > 100 || r.Version <= 0 || id != 0 && r.Id != id))
            throw new InvalidDataException("Источник вернул некорректный ответ.");
        return rows;
    }

    internal static async Task<string> ReadDocument(string url)
    {
        try { return await Document(url); }
        catch (CatalogBrowserUnavailableException) { return await DirectAsync(url); }
    }

    private static async Task<string> DirectAsync(string url) =>
        Encoding.UTF8.GetString(await Client.GetByteArrayAsync(url));
}
