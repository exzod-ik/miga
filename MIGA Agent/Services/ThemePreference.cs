using System.IO;
using System.Windows;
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
    internal static string Selected { get; private set; } = "System";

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
        Selected = selected;
    }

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
