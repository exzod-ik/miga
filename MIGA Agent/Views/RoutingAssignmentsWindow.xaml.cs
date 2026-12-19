using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.Win32;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views.Dialogs;

namespace MIGA_Agent.Views;

public partial class RoutingAssignmentsWindow : Window
{
    private readonly MainViewModel _model;
    private readonly RedirectKind _kind;
    private readonly ServerTabViewModel? _target;
    private readonly string? _listTarget;
    internal string[] Picked { get; private set; } = [];
    private readonly List<RoutingChoice> _choices;
    private ListCollectionView? _filteredChoices;
    private readonly string _listHeading;

    internal RoutingAssignmentsWindow(MainViewModel model, RedirectKind kind, ServerTabViewModel? target, bool transferOnly, IEnumerable<RoutingAssignment>? choices = null, string? listTarget = null)
    {
        _model = model;
        _listTarget = listTarget;
        _kind = kind;
        _target = target;
        _choices = (choices ?? model.GetRoutingAssignments(kind, excludeServer: transferOnly ? target : null))
            .Select(rule => new RoutingChoice(rule.Value, rule.Servers)).ToList();
        InitializeComponent();

        (Title, _listHeading) = kind switch
        {
            RedirectKind.Process when !transferOnly => ("Приложения и процессы", "Запущенные, установленные и назначенные"),
            RedirectKind.Process => ("Перенос правил для приложений", "Правила других списков"),
            RedirectKind.Ip => ("Назначение IP-адресов", "Правила других списков"),
            _ => ("Назначение доменов", "Правила других списков")
        };
        Heading.Text = Title;
        BrowseButton.Visibility = transferOnly ? Visibility.Collapsed : Visibility.Visible;
        if (transferOnly)
        {
            AssignButton.Content = "Перенести";
            if (_choices.Count == 0) Status.Text = "В других списках нет правил этой категории.";
        }
        else
        {
            ProcessHeader.Visibility = Visibility.Visible;
            Status.Visibility = Visibility.Collapsed;
            ChoicesList.ItemContainerStyle = (Style)ChoicesList.FindResource("ProcessRow");
            ChoicesList.ItemTemplate = (DataTemplate)ChoicesList.FindResource("ProcessChoice");
            Loaded += LoadRunningProcesses;
        }
        RefreshChoices();
    }

    public string Report { get; private set; } = string.Empty;

    private async void LoadRunningProcesses(object sender, RoutedEventArgs e)
    {
        Loaded -= LoadRunningProcesses;
        HashSet<string> names;
        try { names = await Task.Run(ReadRunningProcessNames); }
        catch (Win32Exception) { return; }
        catch (InvalidOperationException) { return; }
        if (!IsVisible) return;
        AddProcessChoices(names, select: false);
    }

    internal static string ProcessFileName(string? module, string processName) =>
        string.IsNullOrEmpty(module) ? processName + ".exe" : module;

    private static HashSet<string> ReadRunningProcessNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (process.Id is 0 or 4) continue;
                    string? name = null;
                    try { name = process.MainModule?.ModuleName; }
                    catch (Win32Exception) { }
                    names.Add(ProcessFileName(name, process.ProcessName));
                }
                catch (InvalidOperationException) { }
                catch (Win32Exception) { }
            }
        }
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var paths = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\App Paths");
                if (paths != null)
                    foreach (string exe in paths.GetSubKeyNames())
                        names.Add(exe);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }
        return names;
    }

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Выбрать приложения", Filter = "Все файлы (*.*)|*.*|Программы Windows (*.exe)|*.exe", Multiselect = true };
        if (dialog.ShowDialog(this) == true)
            AddProcessChoices(dialog.FileNames.Select(path => Path.GetFileName(path)), select: true);
    }

    private void AddProcessChoices(IEnumerable<string> names, bool select)
    {
        var known = _choices.ToDictionary(choice => choice.Value, StringComparer.OrdinalIgnoreCase);
        foreach (string name in names)
        {
            string? value = RoutingRuleInput.Normalize(RedirectKind.Process, name);
            if (value == null) continue;
            if (!known.TryGetValue(value, out var choice))
            {
                choice = new RoutingChoice(value, string.Empty);
                known.Add(value, choice);
                _choices.Add(choice);
            }
            if (select) choice.IsSelected = true;
        }
        RefreshChoices();
    }

    private void RefreshChoices()
    {
        _filteredChoices = new ListCollectionView(_choices.OrderBy(choice => choice.Value, StringComparer.OrdinalIgnoreCase).ToList())
        {
            Filter = item => item is RoutingChoice choice && choice.Value.Contains(SearchBox.Text.Trim(), StringComparison.OrdinalIgnoreCase)
        };
        ChoicesList.ItemsSource = _filteredChoices;
        UpdateControls();
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        _filteredChoices?.Refresh();
        UpdateControls();
    }

    private void SelectFound_Click(object sender, RoutedEventArgs e)
    {
        if (_filteredChoices == null) return;
        var found = _filteredChoices.Cast<RoutingChoice>().ToArray();
        bool select = found.Any(choice => !choice.IsSelected);
        foreach (var choice in found) choice.IsSelected = select;
        UpdateControls();
    }

    private void Choice_Changed(object sender, RoutedEventArgs e) => UpdateControls();

    private void UpdateControls()
    {
        if (_filteredChoices == null) return;
        bool hasFound = !_filteredChoices.IsEmpty;
        SelectFoundButton.IsEnabled = hasFound;
        bool allVisibleSelected = hasFound && _filteredChoices.Cast<RoutingChoice>().All(choice => choice.IsSelected);
        SelectFoundButton.Content = allVisibleSelected ? "Снять выделение найденных" : "Выбрать найденные";
        int selected = _choices.Count(choice => choice.IsSelected);
        ListLabel.Content = $"{_listHeading} · найдено {_filteredChoices.Count}, выбрано {selected}";
        AssignButton.IsEnabled = selected > 0;
    }

    private void Close_Click(object sender, RoutedEventArgs e) => DialogResult = false;

    private void Assign_Click(object sender, RoutedEventArgs e)
    {
        var selected = _choices.Where(choice => choice.IsSelected).Select(choice => choice.Value);
        if (_target == null)
        {
            Picked = selected.ToArray();
            if (_listTarget != null && !ConfirmTransfer(_listTarget, Picked)) return;
            DialogResult = true;
            return;
        }
        if (_model.AssignRoutingRules(_kind, _target, selected, string.Empty, ConfirmTransfer, out string report))
        {
            Report = report;
            DialogResult = true;
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(report)) Notifications.Center.Show("Маршрутизация", report, NotificationKind.Warning);
        }
    }

    private bool ConfirmTransfer(string target, IReadOnlyList<string> rules)
    {
        var dialog = new IssuesDialog("Подтвердите перенос назначений",
            $"Перенести указанные правила на «{target}»?", rules, "Подтвердить перенос") { Owner = this };
        return dialog.ShowDialog() == true;
    }

    private sealed class RoutingChoice(string value, string servers) : ObservableObject
    {
        private bool _isSelected;
        public string Value { get; } = value;
        public string Servers { get; } = servers;
        public string? ListHint => Servers.Length == 0 ? null : Servers;
        public bool IsSelected
        {
            get => _isSelected;
            set => SetProperty(ref _isSelected, value);
        }
    }
}
