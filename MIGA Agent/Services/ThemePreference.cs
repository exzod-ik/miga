using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace MIGA_Agent.Services;

internal static class ThemePreference
{
    internal static string FilePath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "theme");

    internal static string Read(string path)
    {
        try
        {
            var selected = File.ReadAllText(path).Trim();
            return selected is "Light" or "Dark" ? selected : "System";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return "System";
        }
    }

    private const string FluentThemes = "pack://application:,,,/PresentationFramework.Fluent;component/Themes/";
    private const int UseImmersiveDarkMode = 20;
    private const uint NonClientActivate = 0x0086;
    private const string BrandBrushKey = "MigaBrandBrush";
    private static readonly SolidColorBrush LightBrandBrush = new(Color.FromRgb(0x16, 0x74, 0xC5));
    private static readonly SolidColorBrush LightNavigationSelectionBrush = new(Color.FromRgb(0xAD, 0xD4, 0xF3));
    private static readonly SolidColorBrush LightRuleConflictBrush = new(Color.FromRgb(0xC4, 0x12, 0x1C));
    private static readonly SolidColorBrush DarkRuleConflictBrush = new(Color.FromRgb(0xFF, 0x56, 0x56));
    private static bool useDarkFrame;
    internal static string Selected { get; private set; } = "System";

    static ThemePreference()
    {
        LightBrandBrush.Freeze();
        LightNavigationSelectionBrush.Freeze();
        LightRuleConflictBrush.Freeze();
        DarkRuleConflictBrush.Freeze();
        EventManager.RegisterClassHandler(typeof(Window), FrameworkElement.LoadedEvent,
            new RoutedEventHandler((sender, _) => ApplyWindowFrame((Window)sender)));
    }

    internal static void Initialize(Application application)
    {
        Apply(application, Read(FilePath));
        SystemEvents.UserPreferenceChanged += OnUserPreferenceChanged;
        application.Exit += (_, _) => SystemEvents.UserPreferenceChanged -= OnUserPreferenceChanged;

        void OnUserPreferenceChanged(object sender, UserPreferenceChangedEventArgs e) =>
            _ = application.Dispatcher.InvokeAsync(() => Apply(application, Selected));
    }

    internal static void Apply(Application application, string selected)
    {
        string suffix = SystemParameters.HighContrast ? "HC" : selected switch
        {
            "Light" => "Light",
            "Dark" => "Dark",
            _ => SystemUsesLightTheme() ? "Light" : "Dark"
        };
        var source = new Uri($"{FluentThemes}Fluent.{suffix}.xaml");
        var dictionaries = application.Resources.MergedDictionaries;
        var current = dictionaries.FirstOrDefault(dictionary =>
            dictionary.Source?.OriginalString.StartsWith(FluentThemes, StringComparison.Ordinal) == true);
        if (current?.Source != source)
        {
            var theme = new ResourceDictionary { Source = source };
            if (current is null) dictionaries.Insert(0, theme);
            else dictionaries[dictionaries.IndexOf(current)] = theme;
        }
        bool light = suffix == "Light";
        bool lightBrandApplied = ReferenceEquals(application.Resources[BrandBrushKey], LightBrandBrush);
        if (light && !lightBrandApplied)
            application.Resources[BrandBrushKey] = LightBrandBrush;
        else if (!light && lightBrandApplied)
            application.Resources.Remove(BrandBrushKey);
        if (suffix == "Dark")
            application.Resources.Remove("MigaServerRowHoverBrush");
        else
            application.Resources["MigaServerRowHoverBrush"] = application.Resources["MigaIconHoverBrush"];
        application.Resources["MigaNavigationSelectionBrush"] = light ? LightNavigationSelectionBrush : application.Resources[BrandBrushKey];
        application.Resources["MigaRuleConflictBrush"] = SystemParameters.HighContrast
            ? application.Resources["SystemFillColorCriticalBrush"] : light ? LightRuleConflictBrush : DarkRuleConflictBrush;
        application.Resources["MigaNavigationSelectionTextBrush"] = application.Resources[light
            ? "TextFillColorPrimaryBrush" : "TextOnAccentFillColorSelectedTextBrush"];
        Selected = selected;
        useDarkFrame = suffix == "Dark";
        foreach (var window in application.Windows.OfType<Window>().ToArray())
            ApplyWindowFrame(window);
    }

    private static void ApplyWindowFrame(Window window)
    {
        var handle = new WindowInteropHelper(window).Handle;
        if (handle == IntPtr.Zero)
            return;

        int darkMode = useDarkFrame ? 1 : 0;
        if (DwmGetWindowAttribute(handle, UseImmersiveDarkMode, out int currentDarkMode, sizeof(int)) == 0 &&
            currentDarkMode == darkMode)
            return;

        if (DwmSetWindowAttribute(handle, UseImmersiveDarkMode, in darkMode, sizeof(int)) != 0 ||
            OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000) || !window.IsVisible || window.WindowState == WindowState.Minimized)
            return;

        int active = window.IsActive ? 1 : 0;
        SendMessageW(handle, NonClientActivate, 1 - active, IntPtr.Zero);
        SendMessageW(handle, NonClientActivate, active, IntPtr.Zero);
    }

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    private static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out int value, int size);

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    private static extern int DwmSetWindowAttribute(IntPtr window, int attribute, in int value, int size);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern IntPtr SendMessageW(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);

    private static bool SystemUsesLightTheme()
    {
        try
        {
            return Registry.GetValue(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "AppsUseLightTheme", 1) is not 0;
        }
        catch (Exception error) when (error is System.Security.SecurityException or IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    internal static void Save(string path, string selected)
    {
        string directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);
        string pending = Path.Combine(directory, $"theme-{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(pending, selected);
            File.Move(pending, path, overwrite: true);
        }
        finally
        {
            File.Delete(pending);
        }
    }
}
