using System.Collections.Concurrent;
using System.IO;
using System.Text.Json;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

namespace MIGA_Agent.Services;

internal static class WebViewCatalog
{
    private const int MaxLength = 2_000_000;
    private static readonly string ProfilePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "webview");
    private static readonly string CookiePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "webview-cookies");
    private static readonly ConcurrentDictionary<string, string> Cookies = new(StringComparer.OrdinalIgnoreCase);
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static Window? HostWindow;
    private static WebView2? HostView;
    private static CoreWebView2? HostCore;

    static WebViewCatalog()
    {
        try
        {
            if (!File.Exists(CookiePath)) return;
            foreach (var line in File.ReadAllLines(CookiePath))
            {
                var split = line.IndexOf('\t');
                if (split > 0) Cookies[line[..split]] = line[(split + 1)..];
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    internal static string CookieHeader(string source) =>
        Uri.TryCreate(source, UriKind.Absolute, out var uri) &&
        Cookies.TryGetValue(uri.GetLeftPart(UriPartial.Authority), out var value) ? value : "";

    internal static async Task<string> LoadAsync(string url)
    {
        var app = Application.Current ?? throw new CatalogBrowserUnavailableException("WebView2 недоступен.");
        if (!app.Dispatcher.CheckAccess())
            return await app.Dispatcher.InvokeAsync(() => LoadAsync(url)).Task.Unwrap();
        await Gate.WaitAsync();
        try { return await LoadCoreAsync(url); }
        finally { Gate.Release(); }
    }

    private static async Task<string> LoadCoreAsync(string url)
    {
        var core = await EnsureHostAsync();
        var navigated = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Completed(object? sender, CoreWebView2NavigationCompletedEventArgs args)
        {
            core.NavigationCompleted -= Completed;
            navigated.TrySetResult();
        }

        core.NavigationCompleted += Completed;
        try
        {
            core.Navigate(url);
            if (await Task.WhenAny(navigated.Task, Task.Delay(TimeSpan.FromSeconds(20))) != navigated.Task)
                throw new TimeoutException("Источник не ответил.");
        }
        finally
        {
            core.NavigationCompleted -= Completed;
        }

        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            var text = await ReadCatalogAsync();
            if (text != null)
            {
                await RememberCookiesAsync(core, url);
                return text;
            }
            await Task.Delay(200);
        }
        throw new TimeoutException("Источник не вернул каталог.");
    }

    private static async Task<CoreWebView2> EnsureHostAsync()
    {
        if (HostWindow != null && HostView != null && HostCore != null) return HostCore;

        var window = new Window
        {
            Width = 1, Height = 1, Left = -32_000, Top = -32_000,
            ShowInTaskbar = false, ShowActivated = false, Focusable = false,
            WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize,
            Owner = Application.Current?.MainWindow is { IsVisible: true } owner ? owner : null,
        };
        var web = new WebView2();
        window.Content = web;
        try
        {
            window.Show();
            var options = new CoreWebView2EnvironmentOptions(
                "--disable-background-timer-throttling --disable-renderer-backgrounding --disable-backgrounding-occluded-windows");
            var environment = await CoreWebView2Environment.CreateAsync(null, ProfilePath, options);
            await web.EnsureCoreWebView2Async(environment);
            var core = web.CoreWebView2;
            core.Settings.AreDefaultScriptDialogsEnabled = false;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.AreBrowserAcceleratorKeysEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            HostWindow = window;
            HostView = web;
            HostCore = core;
            return core;
        }
        catch (Exception ex)
        {
            web.Dispose();
            try { window.Close(); } catch { }
            throw new CatalogBrowserUnavailableException("Не удалось запустить WebView2.", ex);
        }
    }

    private const string Extract = """
        (() => {
          try {
            const pre = document.querySelector('pre');
            let text = pre && pre.textContent ? pre.textContent : '';
            if (!text && document.body) text = document.body.innerText || document.body.textContent || '';
            return text || '';
          } catch (e) { return ''; }
        })()
        """;

    private static async Task<string?> ReadCatalogAsync()
    {
        try
        {
            var raw = await HostView!.ExecuteScriptAsync(Extract);
            return await Task.Run(() =>
            {
                var text = JsonSerializer.Deserialize<string>(raw, Json) ?? "";
                return IsCatalog(text) ? text : null;
            });
        }
        catch (Exception) { return null; }
    }

    private static bool IsCatalog(string text)
    {
        if (text.Length is 0 or > MaxLength) return false;
        var value = text.Trim();
        if (value.Length == 0 || value[0] != '{') return false;
        try
        {
            using var doc = JsonDocument.Parse(value);
            return doc.RootElement.TryGetProperty("lists", out _) || doc.RootElement.TryGetProperty("update", out _);
        }
        catch (JsonException) { return false; }
    }

    private static async Task RememberCookiesAsync(CoreWebView2 core, string url)
    {
        try
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return;
            var cookies = await core.CookieManager.GetCookiesAsync(url);
            Cookies[uri.GetLeftPart(UriPartial.Authority)] = string.Join("; ", cookies.Select(c => c.Name + "=" + c.Value));
            Directory.CreateDirectory(Path.GetDirectoryName(CookiePath)!);
            File.WriteAllLines(CookiePath, Cookies.Select(pair => pair.Key + "\t" + pair.Value));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { }
    }
}
