using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.Win32;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views.Dialogs;

namespace MIGA_Agent.Views;

public partial class RoutingAssignmentsWindow : Window
{
    private readonly MainViewModel _model;
    private readonly RedirectKind _kind;
    private readonly List<RoutingChoice> _choices;
    private ListCollectionView? _filteredChoices;
    private readonly string _listHeading;
    private readonly bool _simple;

    internal RoutingAssignmentsWindow(MainViewModel model, RedirectKind kind, bool simple = false, ServerTabViewModel? initialServer = null)
    {
        _model = model;
        _kind = kind;
        _simple = simple;
        _choices = simple ? [] : model.GetRoutingAssignments(kind)
            .Select(rule => new RoutingChoice(rule.Value, rule.Servers)).ToList();
        InitializeComponent();

        (Title, _listHeading, InputHelp.Text) = kind switch
        {
            RedirectKind.Process => ("Приложения и процессы", "Запущенные, установленные и назначенные",
                "Одно имя файла .exe на строку."),
            RedirectKind.Ip => ("Назначение IP-адресов", "Поиск среди назначенных правил",
                "Один IPv4-адрес, подсеть CIDR или диапазон на строку. Для переноса отметьте правило в списке."),
            _ => ("Назначение доменов", "Поиск среди назначенных правил",
                "Один домен или маска *.example.org на строку. Для переноса отметьте правило в списке.")
        };
        if (_simple && kind != RedirectKind.Process) Title = kind == RedirectKind.Ip ? "IP-адреса" : "Домены";
        Heading.Text = Title;
        BrowseButton.Visibility = kind == RedirectKind.Process ? Visibility.Visible : Visibility.Collapsed;

        var servers = model.SavedClientProfiles
            .Select(server => new RoutingTarget(server, model.RoutingServerLabel(server))).ToList();
        TargetBox.ItemsSource = servers;
        TargetBox.SelectedItem = servers.FirstOrDefault(target => target.Server == (initialServer ?? model.SelectedServer)) ?? servers.FirstOrDefault();

        if (initialServer != null)
        {
            TargetBox.IsEnabled = false;
            AssignButton.Content = "Добавить";
        }
        RefreshChoices();
        if (_simple)
        {
            _listHeading = "Правила выбранного сервера";
            DeleteSelectedButton.Visibility = DeleteAllButton.Visibility = OpenPickerButton.Visibility = Visibility.Visible;
            AssignButton.Content = "Добавить";
            CloseButton.Content = "Готово";
            CloseButton.IsCancel = false;
            BrowseButton.Visibility = Visibility.Collapsed;
            InputHelp.Text = kind switch
            {
                RedirectKind.Process => "Одно имя файла .exe на строку.",
                RedirectKind.Ip => "Один IPv4-адрес, подсеть CIDR или диапазон на строку.",
                _ => "Один домен или маска *.example.org на строку."
            };
            ReloadSimpleChoices();
        }
        else if (kind == RedirectKind.Process) Loaded += LoadRunningProcesses;
        if (servers.Count == 0) Status.Text = "Добавьте приглашение и включите сервер для назначения правил.";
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
                    string name = process.ProcessName;
                    if (name.Length != 0) names.Add(name + ".exe");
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
                    foreach (string exe in paths.GetSubKeyNames().Where(name => name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)))
                        names.Add(exe);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }
        return names;
    }

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Выбрать приложения", Filter = "Приложения Windows (*.exe)|*.exe", Multiselect = true };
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
        if (_simple)
            foreach (var choice in _choices.Where(choice => !choice.Value.Contains(SearchBox.Text.Trim(), StringComparison.OrdinalIgnoreCase)))
                choice.IsSelected = false;
        UpdateControls();
    }

    private void SelectFound_Click(object sender, RoutedEventArgs e)
    {
        if (_filteredChoices == null) return;
        var found = _filteredChoices.Cast<RoutingChoice>().ToArray();
        bool select = found.Any(choice => !choice.IsSelected);
        if (_simple)
            foreach (var choice in _choices.Except(found)) choice.IsSelected = false;
        foreach (var choice in found) choice.IsSelected = select;
        UpdateControls();
    }

    private void Choice_Changed(object sender, RoutedEventArgs e) => UpdateControls();
    private void PasteBox_TextChanged(object sender, TextChangedEventArgs e) => UpdateControls();
    private void TargetBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_simple && ChoicesList != null) ReloadSimpleChoices();
        else UpdateControls();
    }

    private void ReloadSimpleChoices()
    {
        _choices.Clear();
        if (TargetBox.SelectedItem is RoutingTarget target)
            _choices.AddRange(_model.GetServerRoutingRules(_kind, target.Server).Select(item => new RoutingChoice(item.Value, "", item)));
        RefreshChoices();
    }

    private void UpdateControls()
    {
        if (_filteredChoices == null) return;
        bool hasFound = !_filteredChoices.IsEmpty;
        SelectFoundButton.IsEnabled = hasFound;
        bool allVisibleSelected = hasFound && _filteredChoices.Cast<RoutingChoice>().All(choice => choice.IsSelected);
        bool searching = !string.IsNullOrWhiteSpace(SearchBox.Text);
        SelectFoundButton.Content = !_simple || searching
            ? allVisibleSelected ? "Снять выделение найденных" : "Выбрать найденные"
            : allVisibleSelected ? "Снять выделение" : "Выбрать все";
        int selected = _choices.Count(choice => choice.IsSelected);
        ListLabel.Content = $"{_listHeading} · найдено {_filteredChoices.Count}, выбрано {selected}";
        bool target = TargetBox.SelectedItem != null;
        AssignButton.IsEnabled = target && ((!_simple && selected > 0) || !string.IsNullOrWhiteSpace(PasteBox.Text));
        DeleteSelectedButton.IsEnabled = target && selected > 0;
        DeleteAllButton.IsEnabled = target && _choices.Count > 0;
        DeleteAllButton.Content = $"Удалить все правила ({_choices.Count})";
        OpenPickerButton.IsEnabled = target;
    }

    private void OpenPicker_Click(object sender, RoutedEventArgs e)
    {
        if (TargetBox.SelectedItem is not RoutingTarget target) return;
        var picker = new RoutingAssignmentsWindow(_model, _kind, initialServer: target.Server) { Owner = this };
        if (picker.ShowDialog() == true) NoteChange(picker.Report);
    }

    private void DeleteSelected_Click(object sender, RoutedEventArgs e) => DeleteRules(all: false);
    private void DeleteAll_Click(object sender, RoutedEventArgs e) => DeleteRules(all: true);

    private void DeleteRules(bool all)
    {
        if (TargetBox.SelectedItem is not RoutingTarget target) return;
        var items = _choices.Where(choice => all || choice.IsSelected).Select(choice => choice.Item).OfType<RedirectItemViewModel>().ToArray();
        bool Confirm(int count) => MessageBox.Show(this,
            $"Удалить все правила этого типа у сервера «{target.Label}»? Будет удалено: {count}.",
            "Удалить все правила", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
        int deleted = _model.DeleteServerRoutingRules(_kind, target.Server, items, all ? Confirm : null);
        if (deleted > 0) NoteChange($"Удалено правил: {deleted}.");
    }

    private void NoteChange(string report)
    {
        Report = report;
        Status.Text = report;
        ReloadSimpleChoices();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => DialogResult = _simple && Report.Length > 0;

    private void Assign_Click(object sender, RoutedEventArgs e)
    {
        if (TargetBox.SelectedItem is not RoutingTarget target) return;
        IEnumerable<string> selected = _simple ? [] : _choices.Where(choice => choice.IsSelected).Select(choice => choice.Value);
        if (_model.AssignRoutingRules(_kind, target.Server, selected, PasteBox.Text, ConfirmTransfer, out string report))
        {
            if (_simple)
            {
                PasteBox.Clear();
                NoteChange(report);
                return;
            }
            Report = report;
            DialogResult = true;
        }
        else
        {
            Status.Text = report;
        }
    }

    private bool ConfirmTransfer(string target, IReadOnlyList<string> rules)
    {
        var dialog = new IssuesDialog("Подтвердите перенос назначений",
            $"Перенести указанные правила на «{target}»?", rules, "Подтвердить перенос") { Owner = this };
        return dialog.ShowDialog() == true;
    }

    private sealed record RoutingTarget(ServerTabViewModel Server, string Label);

    private sealed class RoutingChoice(string value, string servers, RedirectItemViewModel? item = null) : ObservableObject
    {
        private bool _isSelected;
        public string Value { get; } = value;
        public string Servers { get; } = servers;
        public RedirectItemViewModel? Item { get; } = item;
        public bool IsSelected
        {
            get => _isSelected;
            set => SetProperty(ref _isSelected, value);
        }
    }
}
