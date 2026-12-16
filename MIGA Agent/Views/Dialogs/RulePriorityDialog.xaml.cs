using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Views.Dialogs;

public partial class RulePriorityDialog : Window
{
    private sealed record Destination(int Server, string Label, string Lists, string Id);

    private sealed class ServerSwitch(Row row, Destination option, bool showLists) : ObservableObject
    {
        public string Rule => row.Entry.Key;
        public string Details => $"{option.Label} · {option.Lists}";
        public string Lists => showLists ? option.Lists : "";
        public bool Editable => row.Editable;
        public bool Active => row.Selected == option;
        public void Choose() => row.Selected = option;
        public void Refresh() => OnPropertyChanged(nameof(Active));
    }

    private sealed class SwitchColumn(int index, DataTemplate template) : DataGridTemplateColumn
    {
        protected override FrameworkElement GenerateElement(DataGridCell cell, object dataItem)
        {
            var presenter = new ContentPresenter { ContentTemplate = template };
            presenter.SetBinding(ContentPresenter.ContentProperty, new Binding($"DataContext.Switches[{index}]")
                { RelativeSource = new RelativeSource(RelativeSourceMode.FindAncestor, typeof(DataGridCell), 1) });
            return presenter;
        }
    }

    private sealed class Row : ObservableObject
    {
        private readonly Action<Row, bool> _changed;
        private Destination? _selected;
        public RulePlan.Intersection Entry { get; }
        public Destination[] Options { get; }
        public ServerSwitch?[] Switches { get; set; } = [];
        public bool Editable => Options.Length > 1;
        public string Priority => Selected?.Lists ?? "Конфликт";
        public string Sources => string.Join(Environment.NewLine, Entry.Participants.DistinctBy(p => p.Id)
            .Select(p => $"{p.Name} → {p.Label}"));
        public Destination? Selected
        {
            get => _selected;
            set { if (value != null) Select(value); }
        }

        public void Reset() => Select(null);

        private void Select(Destination? value)
        {
            bool assigned = _selected != null;
            if (!Editable || !SetProperty(ref _selected, value, nameof(Selected))) return;
            OnPropertyChanged(nameof(Priority));
            foreach (var item in Switches) item?.Refresh();
            _changed(this, assigned);
        }

        public Row(RulePlan.Intersection entry, Destination[] options, Action<Row, bool> changed)
        {
            Entry = entry;
            Options = options;
            _selected = options.FirstOrDefault(o => o.Server == entry.Winner?.Server);
            _changed = changed;
        }
    }

    private sealed record Assignment(int Server, string Label, Row[] Rows);
    private sealed record SwitchHeader(string Label, string Lists, Assignment? Assignment, string Action);

    private readonly Row[] _rows;
    private readonly int _editable;
    private int _remaining;
    private string? _conversionHint;
    internal Dictionary<string, string> Choices { get; } = [];
    internal HashSet<string> Resets { get; } = [];

    internal RulePriorityDialog(RulePlan.Intersection[] entries)
    {
        InitializeComponent();
        var repeated = entries.SelectMany(e => e.Candidates).DistinctBy(c => c.Server)
            .GroupBy(c => c.Label, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var options = entries.DistinctBy(e => e.Group).ToDictionary(e => e.Group,
            e => e.Candidates.GroupBy(c => c.Server).OrderBy(g => g.Key).Select(group =>
            {
                var first = group.First();
                string label = repeated.Contains(first.Label) ? $"{first.Label} (№ {first.Server + 1})" : first.Label;
                return new Destination(first.Server, label, string.Join(", ", group.Select(c => c.Name)), first.Id);
            }).ToArray());
        _rows = entries.Select(e => new Row(e, options[e.Group], SelectionChanged)).ToArray();
        _remaining = entries.Count(e => e.Winner == null);
        var editable = _rows.Where(row => row.Editable).ToArray();
        _editable = editable.Length;
        ResetAll.Visibility = _editable > 1 ? Visibility.Visible : Visibility.Collapsed;
        var assignments = editable.SelectMany(row => row.Options.Select(option => (option.Server, option.Label, Row: row)))
            .GroupBy(x => x.Server).Where(g => g.Count() > 1).OrderBy(g => g.Key)
            .Select(g => new Assignment(g.Key, g.First().Label, g.Select(x => x.Row).ToArray())).ToArray();
        var servers = options.Values.SelectMany(group => group).DistinctBy(o => o.Server).OrderBy(o => o.Server).ToArray();
        bool switches = _editable > 0 && servers.Length is 2 or 3;
        if (switches) ShowSwitches(servers, assignments);
        if (!switches && assignments.Length > 0) BulkServer.ItemsSource = assignments;
        else BulkPanel.Visibility = Visibility.Collapsed;

        var kind = entries.All(e => e.Kind == entries[0].Kind) ? entries[0].Kind switch
        {
            RedirectKind.Domain => "Домены", RedirectKind.Process => "Приложения", _ => "IP-адреса"
        } : "Правила";
        Rules.Columns[0].Header = $"{kind} ({entries.Length})";
        Rules.ItemsSource = _rows;
        if (editable.Length == 0)
        {
            Heading.Text = "Распределение правил";
            Explanation.Text = "Локальные списки имеют приоритет над списками из каталога.";
            Save.Visibility = Visibility.Collapsed;
            Cancel.Content = "Закрыть";
        }
        else
        {
            Heading.Text = "Выбор сервера";
            Explanation.Text = editable.Length != entries.Length
                ? "Сервер можно изменить только для правил с несколькими списками равного приоритета."
                : switches && assignments.Length > 0
                    ? "Выберите сервер в строке или назначьте его для подходящих правил кнопкой в заголовке."
                    : "Выберите сервер для каждого правила. Приоритетный список определится автоматически.";
        }
        Height = Math.Min(SystemParameters.WorkArea.Height, 220 + (assignments.Length > 0 ? 44 : 0)
            + Math.Min(12, entries.Length) * (editable.Length > 0 && !switches ? 37 : 33));
        UpdateStatus();
    }

    private void ShowSwitches(Destination[] servers, Assignment[] assignments)
    {
        Rules.Columns.Clear();
        Rules.Columns.Add(new DataGridTemplateColumn
        {
            CellTemplate = (DataTemplate)FindResource("RuleWithReset"),
            Width = new DataGridLength(1.55, DataGridLengthUnitType.Star), MinWidth = 138
        });
        foreach (var row in _rows) row.Switches = new ServerSwitch?[servers.Length];
        for (int i = 0; i < servers.Length; i++)
        {
            var server = servers[i];
            var assignment = assignments.FirstOrDefault(a => a.Server == server.Server);
            var lists = _rows.SelectMany(row => row.Options).Where(o => o.Server == server.Server)
                .All(o => o.Lists == server.Lists) ? server.Lists : "";
            foreach (var row in _rows)
                if (row.Options.FirstOrDefault(o => o.Server == server.Server) is { } option)
                    row.Switches[i] = new ServerSwitch(row, option, lists.Length == 0);
            string action = assignment == null ? "" : assignment.Rows.Length == _rows.Length
                ? "Для всех" : $"Для {assignment.Rows.Length} из {_rows.Length}";
            Rules.Columns.Add(new SwitchColumn(i, (DataTemplate)FindResource("SwitchCell"))
            {
                Header = new SwitchHeader(server.Label, lists, assignment, action),
                HeaderTemplate = (DataTemplate)FindResource("SwitchHeading"),
                HeaderStyle = (Style)FindResource("SwitchHeaderStyle"),
                Width = new DataGridLength(1, DataGridLengthUnitType.Star), MinWidth = 104
            });
        }
    }

    internal void OfferConversion(string name, Func<bool> convert)
    {
        MakeLocal.Visibility = Visibility.Visible;
        _conversionHint = $"Сделать «{name}» локальным и открыть редактор";
        System.Windows.Automation.AutomationProperties.SetName(MakeLocal, _conversionHint);
        MakeLocal.ToolTip = _conversionHint;
        MakeLocal.Click += (_, _) =>
        {
            if (!Save.IsEnabled && convert()) DialogResult = true;
        };
    }

    private void SelectionChanged(Row row, bool wasAssigned)
    {
        var key = row.Entry.Key;
        if (wasAssigned != (row.Selected != null)) _remaining += wasAssigned ? 1 : -1;
        Choices.Remove(key);
        Resets.Remove(key);
        if (row.Entry.Winner?.Server != row.Selected?.Server)
        {
            if (row.Selected == null) Resets.Add(key);
            else Choices[key] = row.Selected.Id;
        }
        UpdateStatus();
    }

    private void UpdateStatus()
    {
        Save.IsEnabled = Choices.Count > 0 || Resets.Count > 0;
        MakeLocal.IsEnabled = !Save.IsEnabled;
        MakeLocal.ToolTip = Save.IsEnabled ? "Сначала сохраните выбор серверов." : _conversionHint;
        ResetAll.IsEnabled = _editable > _remaining;
        ResetAll.Content = $"Сбросить все ({_editable - _remaining})";
        Status.Text = Save.Visibility == Visibility.Collapsed ? "" : $"Выбрано: {_rows.Length - _remaining} из {_rows.Length}";
    }

    private void BulkServer_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (BulkServer.SelectedItem is not Assignment assignment) return;
        Assign.Content = assignment.Rows.Length == _rows.Length ? "Назначить для всех" : $"Назначить для {assignment.Rows.Length} правил";
        Assign.IsEnabled = true;
    }

    private void Switch_Click(object sender, RoutedEventArgs e) => ((ServerSwitch)((RadioButton)sender).DataContext).Choose();

    private void Assign_Click(object sender, RoutedEventArgs e)
    {
        if ((((Button)sender).Tag ?? BulkServer.SelectedItem) is not Assignment assignment) return;
        foreach (var row in assignment.Rows)
            row.Selected = row.Options.First(o => o.Server == assignment.Server);
    }

    private void Reset_Click(object sender, RoutedEventArgs e) => ((Row)((Button)sender).DataContext).Reset();

    private void ResetAll_Click(object sender, RoutedEventArgs e)
    {
        foreach (var row in _rows) row.Reset();
    }

    private void Save_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
