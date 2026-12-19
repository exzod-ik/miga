using Microsoft.Win32;
using Rules = MIGA_Agent.Models.RuleList;
using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Services;
using MIGA_Agent.Views.Dialogs;

namespace MIGA_Agent.Views;

public partial class RoutingEditor : UserControl
{
    private MainViewModel? _model;
    private RedirectKind _kind;
    private IReadOnlyList<RedirectItemViewModel> _all = [];
    private RuleRow[] _visible = [];
    private bool _loading;
    private bool _editingList;
    private string? _requestedProfile;
    internal NotificationCenter Notifications { get; set; } = new();

    public System.Windows.Input.ICommand ResolveConflictsCommand { get; }

    public RoutingEditor()
    {
        ResolveConflictsCommand = new CommunityToolkit.Mvvm.Input.RelayCommand(ResolveConflicts);
        InitializeComponent();
    }

    private void Editor_DataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_model != null) _model.PropertyChanged -= ModelChanged;
        _model = e.NewValue as MainViewModel;
        if (_model != null) _model.PropertyChanged += ModelChanged;
        RefreshServers();
    }

    private void Editor_VisibilityChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (IsVisible) RefreshServers();
    }

    private void ModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (IsVisible && e.PropertyName == nameof(MainViewModel.RouteClientProfiles)) RefreshServers();
    }

    internal void ShowProfile(string profileKey)
    {
        ClearNewList();
        ManualPanel.Visibility = Visibility.Collapsed;
        ListsPanel.Visibility = Visibility.Visible;
        _requestedProfile = profileKey;
        ResetInput();
        if (IsVisible) RefreshServers();
    }

    private void RefreshServers(string? listId = null, bool keepItems = false)
    {
        if (ServerBox == null || RuleList == null || _model == null) return;
        var id = listId ?? SelectedList?.Id;
        _loading = true;
        var local = _model.RuleLists.Where(x => x.Source == null).ToArray();
        ServerBox.ItemsSource = local;
        ServerBox.SelectedItem = local.FirstOrDefault(x => x.Id == id);
        var previous = RouteServer.SelectedItem as ServerOption;
        var options = Options(true).ToArray();
        RouteServer.ItemsSource = options;
        RouteServer.SelectedItem = (_requestedProfile == null ? options.FirstOrDefault(o => o == previous)
            : options.FirstOrDefault(o => o.Server != null && MainViewModel.RuleProfileKey(o.Server.ToServerEntry(false)) == _requestedProfile))
            ?? options[0];
        _requestedProfile = null;
        _loading = false;
        if (SelectedList == null && ManualPanel.Visibility == Visibility.Visible)
        {
            ManualPanel.Visibility = Visibility.Collapsed;
            ListsPanel.Visibility = Visibility.Visible;
        }
        RefreshLists();
        if (listId != null) ResetInput();
        RefreshRules(keepItems);
    }

    private Rules? SelectedList => _newList?.List ??
        (ServerBox.SelectedItem is Rules list ? _model?.RuleLists.Find(l => l.Id == list.Id) : null);

    private static string[] Values(Rules list, RedirectKind kind) => kind switch
    {
        RedirectKind.Process => list.Apps,
        RedirectKind.Domain => list.Domains,
        _ => list.Ips
    };

    private Rules Replace(Rules list, string[] values) => _kind switch
    {
        RedirectKind.Process => list.WithApps(values),
        RedirectKind.Domain => list with { Domains = values },
        _ => list with { Ips = values }
    };

    private bool UpdateRules(Rules list, string[] values, Rules? transferSource = null)
    {
        if (values.Length > ClientConfigCodec.MaxRuleCount)
        {
            Notify("Слишком много правил.", NotificationKind.Warning);
            return false;
        }
        var updated = Replace(list, values);
        if (_newList is { } draft)
        {
            if (updated.Count == 0) return false;
            updated = updated with { Name = NewListName.Text.Trim() };
            if (updated.Name.Length == 0)
            {
                Notify("Введите название списка.", NotificationKind.Warning);
                NewListName.Focus();
                return false;
            }
            try
            {
                RulePlan.Validate(new() { RuleLists = [updated] });
                Store(updated);
            }
            catch (InvalidDataException error)
            {
                Notify(error.Message, NotificationKind.Warning);
                return false;
            }
            Bind(updated, (draft.Server.SelectedItem as ServerOption)?.Server, draft.Active.IsChecked == true);
            ClearNewList();
        }
        else Store(updated);
        if (transferSource != null) Store(transferSource);
        Changed();
        if (ServerBox.SelectedItem is not Rules current || current.Id != updated.Id) RefreshServers(updated.Id);
        else RefreshRules();
        return true;
    }

    private void ServerBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || RuleList == null) return;
        ResetInput();
        RefreshRules();
    }

    private void Category_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not RadioButton { Tag: string tag } || !Enum.TryParse(tag, out RedirectKind kind) || kind == _kind) return;
        _kind = kind;
        ResetInput();
        RefreshRules();
    }

    private void ResetInput()
    {
        FindRuleBox.Clear();
        SetListEditing(false);
        EditorStatus.Text = "";
    }

    private void RefreshRules(bool keepItems = false)
    {
        var server = SelectedList;
        if (server != null && _newList == null) ListHeader(server, EditorAssignment, EditorListActions);
        if (!keepItems || server == null)
            _all = server == null ? [] : Values(server, _kind).Select(v => new RedirectItemViewModel(v)).ToArray();
        ApplicationTab.Content = $"Приложения ({server?.Apps.Length ?? 0})";
        DomainTab.Content = $"Домены ({server?.Domains.Length ?? 0})";
        AddressTab.Content = $"IP ({server?.Ips.Length ?? 0})";
        EditorFields.IsEnabled = server != null;
        EditorStatus.Text = server is null ? "Выберите локальный список." : "";
        RuleColumnTitle.Text = _kind switch
        {
            RedirectKind.Process => "Приложение",
            RedirectKind.Domain => "Домен",
            _ => "IP-адрес или диапазон"
        };
        RefreshComposer();
        FilterRules();
    }

    private void FindRuleBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (RuleList != null) FilterRules();
    }

    private void FilterRules()
    {
        var selected = _visible.Where(row => row.Selected).Select(row => row.Item).ToHashSet();
        var list = SelectedList;
        var issues = list == null ? [] : _model!.PlanLists().Intersections.Where(x => x.Affects(list.Id)).ToArray();
        ShowEditorAlerts(list, issues);
        var matches = issues.Where(x => x.Kind == _kind)
            .SelectMany(x => x.Participants.Where(p => p.Id == list?.Id).Select(p => (p.Value, Entry: x)))
            .ToLookup(x => x.Value, x => x.Entry);
        _visible = _all.Where(item => item.Value.Contains(FindRuleBox.Text.Trim(), StringComparison.OrdinalIgnoreCase))
            .Select(item => new RuleRow(item, matches?[item.Value].ToArray() ?? []) { Selected = selected.Contains(item), ChildrenVisible = _kind == RedirectKind.Process ? Visibility.Visible : Visibility.Collapsed,
                IncludeChildren = _kind == RedirectKind.Process && list?.IncludesChildren(item.Value) == true }).ToArray();
        RuleList.ItemsSource = _visible;
        RefreshControls();
    }

    private void RefreshControls()
    {
        int selected = _visible.Count(row => row.Selected);
        bool filtered = !string.IsNullOrWhiteSpace(FindRuleBox.Text);
        SelectAllBox.IsChecked = selected == 0 ? false : selected == _visible.Length ? true : null;
        SelectAllBox.IsEnabled = _visible.Length != 0;
        ListMenuButton.IsEnabled = !_editingList && _all.Count != 0;
        DeleteButton.IsEnabled = !_editingList && selected != 0;
        SelectionActions.Visibility = selected == 0 ? Visibility.Collapsed : Visibility.Visible;
        SelectedRuleCount.Text = $"Выбрано {selected}";
        RuleCount.Text = SelectedList == null ? "" : filtered ? $"Найдено {_visible.Length} из {_all.Count}" : $"Правил {_all.Count}";
        EmptyRules.Visibility = SelectedList != null && _visible.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyRules.Text = filtered ? "Поиск ничего не нашёл" : "Правил пока нет";
        RefreshAddButton();
    }

    private string RuleInputHelp => _kind switch
    {
        RedirectKind.Process => "Одно имя процесса с расширением на строку, например browser.exe или game.pae.",
        RedirectKind.Domain => "Домен или маска поддоменов, например *.example.org.",
        _ => "IPv4/IPv6, CIDR или диапазон, по одному на строку."
    };

    private void RefreshComposer()
    {
        bool applications = _kind == RedirectKind.Process;
        ComposerTitle.Content = _editingList ? "Редактировать список" : "Новые правила";
        AddButton.Content = _editingList ? "Готово" : "Добавить правила";
        AddHelp.Text = RuleInputHelp;
        CloseEditButton.Visibility = _editingList ? Visibility.Visible : Visibility.Collapsed;
        PickButton.Visibility = _editingList ? Visibility.Collapsed : Visibility.Visible;
        PickButton.Content = applications ? "Процессы…" : "Перенести из списка…";
        PickButton.ToolTip = applications ? "Выбрать из списка приложений и процессов" : null;
        PickButton.Margin = new Thickness(0, 6, applications ? 3 : 0, 0);
        BrowseExeButton.Visibility = !_editingList && applications ? Visibility.Visible : Visibility.Collapsed;
        TransferButton.Visibility = BrowseExeButton.Visibility;
    }

    private void RefreshAddButton() =>
        AddButton.IsEnabled = SelectedList != null && (_editingList || !string.IsNullOrWhiteSpace(AddRuleBox.Text));

    private void AddRuleBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (AddButton != null) RefreshAddButton();
    }

    private void RuleSelected_Click(object sender, RoutedEventArgs e) => RefreshControls();

    private void SelectAll_Click(object sender, RoutedEventArgs e) => SetVisibleSelection(_visible.Any(row => !row.Selected));

    private void ClearSelection_Click(object sender, RoutedEventArgs e) => SetVisibleSelection(false);

    private void SetVisibleSelection(bool select)
    {
        foreach (var row in _visible) row.Selected = select;
        RuleList.Items.Refresh();
        RefreshControls();
    }

    private void ListMenu_Click(object sender, RoutedEventArgs e)
    {
        var menu = ListMenuButton.ContextMenu;
        menu.PlacementTarget = ListMenuButton;
        menu.IsOpen = true;
    }

    private void EditList_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedList is not { } server) return;
        SetListEditing(true, string.Join(Environment.NewLine, Values(server, _kind)));
        EditorStatus.Text = "";
        AddRuleBox.Focus();
    }

    private void CloseEdit_Click(object sender, RoutedEventArgs e)
    {
        SetListEditing(false);
        EditorStatus.Text = "";
        AddRuleBox.Focus();
    }

    private void SetListEditing(bool editing, string text = "")
    {
        _editingList = editing;
        AddRuleBox.Text = text;
        RefreshComposer();
        RefreshControls();
    }

    private void SaveList()
    {
        if (SelectedList is not { } server) return;
        try
        {
            var values = ReadValues(AddRuleBox.Text);
            var old = Values(server, _kind);
            var changes = old.Except(values).Select(x => "Удалить: " + x).Concat(values.Except(old).Select(x => "Добавить: " + x)).ToList();
            if (changes.Count != 0 && new IssuesDialog("Подтвердите изменение списка", server.Name, changes, "Заменить список")
                { Owner = Window.GetWindow(this) }.ShowDialog() != true) return;
            if (UpdateRules(server, values)) SetListEditing(false);
        }
        catch (InvalidDataException ex) { Notify(ex.Message, NotificationKind.Warning); }
    }

    private string[] ReadValues(string text) => RuleCatalog.Normalize(_kind, text.Split(['\r', '\n', ';', ','],
        StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    private void Delete_Click(object sender, RoutedEventArgs e) => DeleteRules(all: false);
    private void DeleteAll_Click(object sender, RoutedEventArgs e) => DeleteRules(all: true);

    private void DeleteRules(bool all)
    {
        if (_editingList || SelectedList is not { } server) return;
        var items = all ? _all : _visible.Where(row => row.Selected).Select(row => row.Item).ToArray();
        if (items.Count == 0 || !Confirm($"Удалить правил: {items.Count}. Список «{server.Name}», категория «{CategoryName()}».")) return;
        UpdateRules(server, Values(server, _kind).Except(items.Select(i => i.Value)).ToArray());
    }

    private string CategoryName() => _kind switch
    {
        RedirectKind.Process => "Приложения", RedirectKind.Domain => "Домены", _ => "IP"
    };

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        if (_editingList) SaveList();
        else AddRules([], AddRuleBox.Text);
    }

    private void BrowseExe_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Выбрать приложения Windows", Filter = "Все файлы (*.*)|*.*|Программы Windows (*.exe)|*.exe", Multiselect = true };
        if (dialog.ShowDialog(Window.GetWindow(this)) == true)
            AddRules(dialog.FileNames.Select(Path.GetFileName).OfType<string>(), string.Empty);
    }

    private void AddRules(IEnumerable<string> selected, string typed)
    {
        if (SelectedList is not { } server) return;
        var invalid = typed.Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(value => RoutingRuleInput.Normalize(_kind, value) == null).ToArray();
        if (invalid.Length != 0)
        {
            Notify($"Неверный ввод: {string.Join(", ", invalid.Take(3))}. {AddHelp.Text}", NotificationKind.Warning);
            return;
        }
        try
        {
            var values = Values(server, _kind).Union(ReadValues(typed)).Union(selected).ToArray();
            if (UpdateRules(server, values)) AddRuleBox.Clear();
        }
        catch (InvalidDataException ex) { Notify(ex.Message, NotificationKind.Warning); }
    }

    private void Pick_Click(object sender, RoutedEventArgs e) => ShowRulePicker(transferOnly: _kind != RedirectKind.Process);

    private void Transfer_Click(object sender, RoutedEventArgs e) => ShowRulePicker(transferOnly: true);

    internal static IEnumerable<RoutingAssignment> ProcessChoices(IEnumerable<Rules> lists, string currentId) =>
        lists.SelectMany(list => list.Apps, (list, process) => (list, process))
            .GroupBy(item => item.process, StringComparer.OrdinalIgnoreCase)
            .Select(group => new RoutingAssignment(group.Key, string.Join(", ", group
                .Where(item => item.list.Id != currentId)
                .Select(item => item.list.Name).Distinct(StringComparer.OrdinalIgnoreCase))));

    private void ShowRulePicker(bool transferOnly)
    {
        if (SelectedList is not { } server) return;
        Rules? from = null;
        if (transferOnly)
        {
            var options = _model!.RuleLists.Where(l => l.Id != server.Id && l.Source == null && Values(l, _kind).Length > 0).ToArray();
            if (options.Length == 0) { Notify("В других локальных списках нет правил этой категории.", NotificationKind.Warning); return; }
            if (options.Length == 1) from = options[0];
            else
            {
                var dialog = Dialog("Перенести из списка", out var panel, out var buttons);
                var choices = new ListBox { ItemsSource = options, DisplayMemberPath = "Name", SelectedIndex = 0 };
                panel.Children.Add(choices);
                buttons.Children.Add(ActionButton("Выбрать", () => dialog.DialogResult = true));
                if (dialog.ShowDialog() != true || choices.SelectedItem is not Rules source) return;
                from = source;
            }
        }
        var picker = new RoutingAssignmentsWindow(_model!, _kind, null, transferOnly,
            from == null ? ProcessChoices(_model!.RuleLists, server.Id) :
                Values(from, _kind).Select(v => new RoutingAssignment(v, from.Name)), from == null ? null : server.Name) { Owner = Window.GetWindow(this) };
        if (picker.ShowDialog() != true) return;
        if (from == null) { AddRules(picker.Picked, ""); return; }
        var values = Values(server, _kind).Union(picker.Picked).ToArray();
        if (values.Length > ClientConfigCodec.MaxRuleCount) { Notify("Слишком много правил.", NotificationKind.Warning); return; }
        if (_kind == RedirectKind.Process)
            server = server with { ChildApps = server.ChildApps.Union(picker.Picked.Where(from.IncludesChildren).Except(server.Apps)).ToArray() };
        UpdateRules(server, values, Replace(from, Values(from, _kind).Except(picker.Picked).ToArray()));
    }

    private void Notify(string message, NotificationKind kind)
    {
        if (!string.IsNullOrWhiteSpace(message)) Notifications.Show("Маршрутизация", message, kind);
    }

    private void Children_Click(object sender, RoutedEventArgs e)
    {
        if (_kind != RedirectKind.Process || SelectedList is not { Source: null } list ||
            sender is not CheckBox { DataContext: RuleRow row } box) return;
        var apps = list.ChildApps.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (box.IsChecked == true) apps.Add(row.Item.Value);
        else apps.Remove(row.Item.Value);
        UpdateRules(list with { ChildApps = list.Apps.Where(apps.Contains).ToArray() }, list.Apps);
    }

    private sealed class RuleRow(RedirectItemViewModel item, RulePlan.Intersection[] issues)
    {
        public RedirectItemViewModel Item { get; } = item;
        public string Display { get; } = item.Value + string.Concat(issues.Select(i => " · " + i.Message));
        public int Severity { get; } = issues.Any(i => i.Winner == null) ? 2 : issues.Length > 0 ? 1 : 0;
        public Visibility ChildrenVisible { get; init; }
        public bool IncludeChildren { get; init; }
        public bool Selected { get; set; }
    }
}
