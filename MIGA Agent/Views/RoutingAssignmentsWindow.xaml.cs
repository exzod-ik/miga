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

    internal RoutingAssignmentsWindow(MainViewModel model, RedirectKind kind)
    {
        _model = model;
        _kind = kind;
        _choices = model.GetRoutingAssignments(kind)
            .Select(rule => new RoutingChoice(rule.Value, rule.Servers)).ToList();
        InitializeComponent();

        (Title, _listHeading, InputHelp.Text) = kind switch
        {
            RedirectKind.Process => ("Приложения и процессы", "Поиск среди запущенных и назначенных",
                "Одно имя файла .exe на строку."),
            RedirectKind.Ip => ("Назначение IP-адресов", "Поиск среди назначенных правил",
                "Один IPv4-адрес, подсеть CIDR или диапазон на строку. Для переноса отметьте правило в списке."),
            _ => ("Назначение доменов", "Поиск среди назначенных правил",
                "Один домен или маска *.example.org на строку. Для переноса отметьте правило в списке.")
        };
        Heading.Text = Title;
        BrowseButton.Visibility = kind == RedirectKind.Process ? Visibility.Visible : Visibility.Collapsed;

        var servers = model.Servers.Where(server => server.CanUseForFullRouting)
            .Select(server => new RoutingTarget(server, model.RoutingServerLabel(server))).ToList();
        TargetBox.ItemsSource = servers;
        TargetBox.SelectedItem = servers.FirstOrDefault(target => target.Server == model.SelectedServer) ?? servers.FirstOrDefault();

        RefreshChoices();
        if (kind == RedirectKind.Process) Loaded += LoadRunningProcesses;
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
    private void PasteBox_TextChanged(object sender, TextChangedEventArgs e) => UpdateControls();
    private void TargetBox_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateControls();

    private void UpdateControls()
    {
        if (_filteredChoices == null) return;
        bool hasFound = !_filteredChoices.IsEmpty;
        SelectFoundButton.IsEnabled = hasFound;
        SelectFoundButton.Content = hasFound && _filteredChoices.Cast<RoutingChoice>().All(choice => choice.IsSelected)
            ? "Снять выбор найденных" : "Выбрать найденные";
        int selected = _choices.Count(choice => choice.IsSelected);
        ListLabel.Content = $"{_listHeading} · найдено {_filteredChoices.Count}, выбрано {selected}";
        AssignButton.IsEnabled = TargetBox.SelectedItem != null &&
            (selected > 0 || !string.IsNullOrWhiteSpace(PasteBox.Text));
    }

    private void Assign_Click(object sender, RoutedEventArgs e)
    {
        if (TargetBox.SelectedItem is not RoutingTarget target) return;
        var selected = _choices.Where(choice => choice.IsSelected).Select(choice => choice.Value);
        if (_model.AssignRoutingRules(_kind, target.Server, selected, PasteBox.Text, ConfirmTransfer, out string report))
        {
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

    private sealed class RoutingChoice(string value, string servers) : ObservableObject
    {
        private bool _isSelected;
        public string Value { get; } = value;
        public string Servers { get; } = servers;
        public bool IsSelected
        {
            get => _isSelected;
            set => SetProperty(ref _isSelected, value);
        }
    }
}
