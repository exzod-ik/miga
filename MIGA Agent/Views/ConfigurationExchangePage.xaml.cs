using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Views;

public partial class ConfigurationExchangePage : UserControl
{
    private const int NewImportTarget = -1;
    private sealed record TargetOption(int Index, string Label);
    private sealed record PreviewGroup(string Title, IReadOnlyList<string> Entries);
    private readonly List<(int Index, ComboBox Picker)> _targetSelectors = [];
    private readonly Dictionary<string, int> _targetChoices = new(StringComparer.Ordinal);
    private readonly List<(string Id, CheckBox Check)> _importServerChecks = [];
    private readonly List<(ImportRoute Route, CheckBox Check)> _importRouteChecks = [];
    private readonly List<(ServerEntry Server, CheckBox Check)> _serverChecks = [];
    private readonly List<(ExportRoute Route, CheckBox Check)> _routeChecks = [];
    private readonly List<(CheckBox Group, CheckBox[] Rules)> _listChecks = [];
    private readonly HashSet<CheckBox> _excludedLists = [];
    private ExchangeContext? _importContext;
    private UserPackage? _package;
    private UserPackage? _selectedPackage;
    private UserPackage? _matchedPackage;
    private ExchangeMatching? _matching;
    private ExchangePreview? _preview;
    private int _importRevision;
    private ClientConfig? _exportConfig;
    private Task? _exportRefresh;
    private bool _updatingExport;
    internal NotificationCenter Notifications { get; set; } = new();

    public ConfigurationExchangePage() => InitializeComponent();

    internal Task RefreshAsync()
    {
        if (!ExportTab.IsSelected) return Task.CompletedTask;
        return _exportRefresh is { IsCompleted: false } ? _exportRefresh : _exportRefresh = RefreshExportAsync();
    }

    private void Tabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ReferenceEquals(e.OriginalSource, ExchangeTabs) && ExportTab?.IsSelected == true && IsVisible)
            _ = RefreshAsync();
    }

    private async void ChooseImportFile_Click(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is not MainWindow owner) return;
        var picker = new OpenFileDialog { Title = "Выбрать файл для импорта", Filter = "Данные MIGA (*.miga)|*.miga" };
        if (picker.ShowDialog(owner) == true) await LoadImportAsync(picker.FileName);
    }

    internal async Task LoadImportAsync(string path)
    {
        if (DataContext is not MainViewModel model) return;
        _importRevision++;
        ChooseImportFile.IsEnabled = SaveImport.IsEnabled = false;
        ImportContent.Visibility = Visibility.Collapsed;
        ImportHint.Visibility = Visibility.Visible;
        ImportSummary.Text = "";
        ImportSelection.IsEnabled = true;
        ImportFileName.Text = Path.GetFileName(path);
        ImportMatching.Children.Clear();
        ImportChanges.ItemsSource = null;
        _targetSelectors.Clear();
        _targetChoices.Clear();
        _matching = null;
        _matchedPackage = null;
        _selectedPackage = null;
        _importContext = null;
        _package = null;
        _preview = null;
        try
        {
            _package = MigaIncomingData.Decode(await ClientFileActivation.ReadFileAsync(path));
            if (model.CanSaveFirstProfile && _package.Legacy && _package.Servers is [{ Invitation: { } invitation }] &&
                Window.GetWindow(this) is MainWindow main)
            {
                await main.ConfirmFirstAsync(model, invitation, origin: "Файл .miga");
                return;
            }
            _importContext = await model.ReadExchangeAsync();
            ShowImportOptions(_package);
            ImportContent.Visibility = Visibility.Visible;
            ImportHint.Visibility = Visibility.Collapsed;
            ImportContent.ScrollToTop();
            await RefreshImportSelectionAsync();
        }
        catch (Exception error) { Notifications.Show("Импорт .miga", error.Message, NotificationKind.Error); }
        finally { ChooseImportFile.IsEnabled = true; }
    }

    private void ShowImportOptions(UserPackage package)
    {
        _importServerChecks.Clear();
        _importRouteChecks.Clear();
        ImportServers.Children.Clear();
        ImportRoutes.Children.Clear();
        ImportSettings.Visibility = package.Settings != null ? Visibility.Visible : Visibility.Collapsed;
        ImportSettings.IsChecked = package.Settings != null;
        ImportRoutingMode.Visibility = package.Routing != null ? Visibility.Visible : Visibility.Collapsed;
        ImportRoutingMode.IsChecked = package.Routing != null;
        foreach (var server in package.Servers)
        {
            if (!server.RoutesOnly)
                _importServerChecks.Add((server.Id, AddOption(ImportServers, $"{server.Name} · {server.Host}", ImportOption_Click)));
            foreach (var route in UserPackageExchange.ListImportRoutes(server, package.Platform))
                _importRouteChecks.Add((route, AddOption(ImportRoutes, $"{route.Value} → {server.Name}", ImportOption_Click)));
        }
        ImportAllServers.Visibility = _importServerChecks.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ImportAllRoutes.Visibility = ImportRouteOptions().Any() ? Visibility.Visible : Visibility.Collapsed;
    }

    private IEnumerable<CheckBox> ImportRouteOptions() => _importRouteChecks.Select(row => row.Check)
        .Concat(ImportRoutingMode.Visibility == Visibility.Visible ? [ImportRoutingMode] : []);

    private async void ImportOption_Click(object sender, RoutedEventArgs e) => await RefreshImportSelectionAsync();

    private async void ImportSelection_Click(object sender, RoutedEventArgs e)
    {
        bool selected = sender == SelectAllImport;
        ImportSettings.IsChecked = selected && ImportSettings.Visibility == Visibility.Visible;
        foreach (var check in _importServerChecks.Select(row => row.Check).Concat(ImportRouteOptions()))
            check.IsChecked = selected;
        await RefreshImportSelectionAsync();
    }

    private async void ImportGroup_Click(object sender, RoutedEventArgs e)
    {
        var group = (CheckBox)sender;
        var checks = group == ImportAllServers ? _importServerChecks.Select(row => row.Check) : ImportRouteOptions();
        foreach (var check in checks) check.IsChecked = group.IsChecked == true;
        await RefreshImportSelectionAsync();
    }

    internal async Task RefreshImportSelectionAsync()
    {
        if (_importContext == null || _package == null || DataContext is not MainViewModel model) return;
        SetGroupState(ImportAllServers, _importServerChecks.Select(row => row.Check));
        SetGroupState(ImportAllRoutes, ImportRouteOptions());
        int revision = ++_importRevision;
        _preview = null;
        SaveImport.IsEnabled = false;
        ImportMatching.Children.Clear();
        _targetSelectors.Clear();
        ImportChanges.ItemsSource = null;
        var servers = _importServerChecks.Where(row => row.Check.IsChecked == true).Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        var routes = _importRouteChecks.Where(row => row.Check.IsChecked == true).Select(row => row.Route);
        ImportSummary.Text = $"Выбрано: серверов — {servers.Count} · правил — {routes.Count()}";
        var selected = UserPackageExchange.SelectImport(_package, servers, routes, ImportRoutingMode.IsChecked == true, ImportSettings.IsChecked == true);
        _selectedPackage = null;
        if (selected.Servers.Count == 0 && selected.Settings == null)
        {
            Notifications.Show("Импорт .miga", "Выберите данные для импорта.", NotificationKind.Information);
            return;
        }
        var progress = Notifications.ShowProgress("Предпросмотр импорта");
        try
        {
            var matching = _matching;
            if (matching == null || _matchedPackage == null || !SameMatchScope(_matchedPackage, selected))
                matching = await UserPackageExchange.MatchAsync(_importContext.Current, selected, model.ReadExchangeAccessAsync);
            if (revision != _importRevision) return;
            _selectedPackage = _matchedPackage = selected;
            _matching = matching;
            ShowUnresolvedTargets(selected, _importContext.Current, matching);
            await UpdatePreviewAsync(model);
        }
        catch (Exception error)
        {
            if (revision == _importRevision) Notifications.Show("Импорт .miga", error.Message, NotificationKind.Error);
        }
        finally { Notifications.Dismiss(progress); }
    }

    private static bool SameMatchScope(UserPackage previous, UserPackage current) =>
        previous.Servers.Select(MatchKey).SequenceEqual(current.Servers.Select(MatchKey));

    private static (string Id, string Host, int First, int Last, string? Invitation, bool RoutesOnly) MatchKey(SharedServer row) =>
        (row.Id, row.Host, row.First, row.Last, row.Invitation, row.RoutesOnly);

    private void ShowUnresolvedTargets(UserPackage package, ClientConfig current, ExchangeMatching matching)
    {
        var existing = current.Servers.Select((server, index) => new TargetOption(index,
            $"{UserPackageExchange.DisplayName(server)} · {server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End}")).ToArray();
        for (int i = 0; i < matching.Rows.Count; i++)
        {
            var row = package.Servers[i];
            if (matching.Rows[i].Target != null) continue;
            var extra = row.RoutesOnly ? new TargetOption(UserPackageExchange.SkipRouteTarget, "Пропустить маршруты")
                : new TargetOption(NewImportTarget, "Добавить как новый сервер");
            var options = existing.Append(extra).ToArray();
            var combo = new ComboBox { ItemsSource = options, DisplayMemberPath = nameof(TargetOption.Label), Margin = new Thickness(0, 0, 0, 9) };
            if (_targetChoices.TryGetValue(row.Id, out int index)) combo.SelectedItem = options.FirstOrDefault(option => option.Index == index);
            ImportMatching.Children.Add(new Label { Content = new TextBlock { Text = $"Цель для «{row.Name}» ({row.Host}:{row.First}–{row.Last})", TextWrapping = TextWrapping.Wrap }, Target = combo });
            ImportMatching.Children.Add(combo);
            _targetSelectors.Add((i, combo));
            combo.SelectionChanged += async (_, _) =>
            {
                if (combo.SelectedItem is TargetOption choice) _targetChoices[row.Id] = choice.Index;
                if (DataContext is MainViewModel model) await UpdatePreviewAsync(model);
            };
        }
    }

    private async Task UpdatePreviewAsync(MainViewModel model)
    {
        if (_matching == null || _importContext == null || _selectedPackage == null || _package == null) return;
        int revision = ++_importRevision;
        _preview = null;
        SaveImport.IsEnabled = false;
        var targets = _matching.Rows.Select(row => row.Target).ToArray();
        foreach (var (index, picker) in _targetSelectors)
        {
            int? selected = (picker.SelectedItem as TargetOption)?.Index;
            targets[index] = selected == NewImportTarget ? UserPackageExchange.NewTarget(index) : selected;
        }
        if (targets.Any(target => target == null))
        {
            ImportChanges.ItemsSource = null;
            Notifications.Show("Импорт .miga", "Выберите цели для неоднозначных записей, чтобы увидеть все изменения.", NotificationKind.Warning);
            return;
        }
        try
        {
            bool applyPendingRouting = _selectedPackage.Routing != null || _package.Routing == null &&
                _selectedPackage.Servers.Any(server => server.Invitation != null);
            var preview = await UserPackageExchange.PlanAsync(_importContext.Current, _selectedPackage, replace: false,
                applyRouting: true, model.ReadExchangeAccessAsync, targets, _matching, applyPendingRouting);
            if (revision != _importRevision) return;
            _preview = preview;
            var changes = _preview.Changes.ToList();
            var unchanged = _preview.Unchanged.ToList();
            var skipped = _preview.Skipped.ToList();
            if (_preview.Theme is { } theme)
            {
                if (theme == ThemePreference.Selected) unchanged.Add($"Тема: {ThemeLabel(theme)}");
                else changes.Add($"Тема: {ThemeLabel(ThemePreference.Selected)} → {ThemeLabel(theme)}");
            }
            int foreignApps = _package.Platform == "android" ? _package.Servers.Sum(server => server.Apps.Count) : 0;
            if (foreignApps > 0) skipped.Add($"Назначения приложений Android ({foreignApps})");
            PreviewGroup[] groups = [new("Будет импортировано", changes), new("Без изменений", unchanged), new("Будет пропущено", skipped)];
            ImportChanges.ItemsSource = groups.Where(group => group.Entries.Count > 0).ToArray();
            SaveImport.IsEnabled = changes.Count > 0;
            if (changes.Count == 0) Notifications.Show("Импорт .miga", "Изменений для импорта нет.", NotificationKind.Information);
        }
        catch (Exception error)
        {
            if (revision != _importRevision) return;
            ImportChanges.ItemsSource = null;
            Notifications.Show("Импорт .miga", error.Message, NotificationKind.Error);
        }
    }

    private async void SaveImport_Click(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is not MainWindow owner || DataContext is not MainViewModel model ||
            _preview == null || _importContext == null) return;
        ChooseImportFile.IsEnabled = SaveImport.IsEnabled = false;
        ImportMatching.IsEnabled = ImportSelection.IsEnabled = false;
        try
        {
            Notifications.Show("Импорт .miga", await owner.StagePackageAsync(model, _importContext, _preview), NotificationKind.Information);
            ImportMatching.Children.Clear();
        }
        catch (Exception error) { Notifications.Show("Импорт .miga", error.Message, NotificationKind.Error); }
        finally
        {
            _preview = null;
            _matching = null;
            _importContext = null;
            ImportMatching.IsEnabled = true;
            ChooseImportFile.IsEnabled = true;
        }
    }

    private async Task RefreshExportAsync()
    {
        if (_updatingExport || DataContext is not MainViewModel model) return;
        _updatingExport = true;
        SaveExport.IsEnabled = ExportSelectionActions.IsEnabled = false;
        try
        {
            await Task.Yield();
            await model.Initialization;
            _exportConfig = (await model.ReadExchangeAsync()).Current;
            _serverChecks.Clear();
            _routeChecks.Clear();
            _listChecks.Clear();
            _excludedLists.Clear();
            ExportLists.Children.Clear();
            ExportServers.Children.Clear();
            ExportRoutes.Children.Clear();
            foreach (var server in _exportConfig.Servers)
            {
                string name = UserPackageExchange.DisplayName(server);
                var label = name == server.ServerIp ? name : $"{name} · {server.ServerIp}";
                var suffix = server.RequiresInvitation ? " · без приглашения" : server.HiddenFromRoutes ? " · только управление" : "";
                var serverBox = AddExportOption(ExportServers, label + suffix);
                _serverChecks.Add((server, serverBox));
                var options = new Dictionary<(RedirectKind, string), CheckBox>();
                foreach (var route in UserPackageExchange.ListRoutes(server, _exportConfig))
                {
                    _routeChecks.Add((route, AddExportOption(ExportRoutes, $"{route.Value} → {name}")));
                    options[(route.Kind, route.Value)] = _routeChecks[^1].Check;
                }
                foreach (var list in _exportConfig.RuleLists.Where(item => item.Source == null && server.Binding.Lists.ContainsKey(item.Id)))
                {
                    var rules = list.Apps.Select(value => (RedirectKind.Process, value))
                        .Concat(list.Ips.Select(value => (RedirectKind.Ip, value)))
                        .Concat(list.Domains.Select(value => (RedirectKind.Domain, value)))
                        .Where(options.ContainsKey).Select(key => options[key]).Distinct().ToArray();
                    if (rules.Length == 0) continue;
                    var group = AddOption(ExportLists, $"{list.Name} → {name} ({rules.Length})");
                    group.Click += (_, _) => SelectExportList(group, rules);
                    _listChecks.Add((group, rules));
                }
            }
            ExportSettings.IsChecked = true;
            ExportRoutingMode.Visibility = UserPackageExchange.ExportPrimary(_exportConfig) != null ? Visibility.Visible : Visibility.Collapsed;
            ExportRoutingMode.IsChecked = ExportRoutingMode.Visibility == Visibility.Visible;
        }
        catch (Exception error)
        {
            _exportConfig = null;
            Notifications.Show("Экспорт .miga", error.Message, NotificationKind.Error);
        }
        finally
        {
            _updatingExport = false;
            UpdateExportControls();
        }
    }

    private CheckBox AddExportOption(Panel container, string label)
    {
        var option = AddOption(container, label);
        option.Checked += ExportOptionChanged;
        option.Unchecked += ExportOptionChanged;
        return option;
    }

    private static CheckBox AddOption(Panel container, string label, RoutedEventHandler? click = null)
    {
        var option = new CheckBox { Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap }, IsChecked = true };
        if (click != null) option.Click += click;
        container.Children.Add(option);
        return option;
    }

    private void SelectExportList(CheckBox group, CheckBox[] rules)
    {
        bool include = group.IsChecked == true;
        if (include)
        {
            var adding = rules.ToHashSet();
            foreach (var other in _listChecks.Where(row => row.Group != group && row.Group.IsChecked != true))
                if (other.Rules.All(rule => rule.IsChecked == true || adding.Contains(rule))) _excludedLists.Add(other.Group);
            _excludedLists.Remove(group);
            SetExportGroup(rules, true);
            return;
        }
        _excludedLists.Add(group);
        var shared = _listChecks.Where(row => row.Group != group && row.Group.IsChecked == true)
            .SelectMany(row => row.Rules).ToHashSet();
        SetExportGroup(rules.Where(rule => !shared.Contains(rule)), false);
    }

    private void ExportOptionChanged(object sender, RoutedEventArgs e)
    {
        if (_updatingExport) return;
        if (sender is CheckBox { IsChecked: true } rule)
            foreach (var row in _listChecks.Where(row => row.Rules.Contains(rule))) _excludedLists.Remove(row.Group);
        UpdateExportControls();
    }

    private void ExportSelection_Click(object sender, RoutedEventArgs e) =>
        SetExportGroup([ExportSettings, .. _serverChecks.Select(row => row.Check), .. RouteOptions()], sender == SelectAllExport, allRoutes: true);

    private void ExportAllServers_Click(object sender, RoutedEventArgs e) =>
        SetExportGroup(_serverChecks.Select(row => row.Check), ExportAllServers.IsChecked == true);

    private void ExportAllRoutes_Click(object sender, RoutedEventArgs e) =>
        SetExportGroup(RouteOptions(), ExportAllRoutes.IsChecked == true, allRoutes: true);

    private IEnumerable<CheckBox> RouteOptions() => _routeChecks.Select(row => row.Check)
        .Concat(ExportRoutingMode.Visibility == Visibility.Visible ? [ExportRoutingMode] : []);

    private void SetExportGroup(IEnumerable<CheckBox> group, bool value, bool allRoutes = false)
    {
        if (allRoutes) _excludedLists.Clear();
        _updatingExport = true;
        foreach (var check in group) check.IsChecked = value;
        _updatingExport = false;
        UpdateExportControls();
    }

    private void UpdateExportControls()
    {
        if (_updatingExport || ExportAllRoutes == null || ExportRoutingMode == null || ExportListsPanel == null) return;
        ExportSelectionActions.IsEnabled = _exportConfig != null;
        bool servers = SetGroupState(ExportAllServers, _serverChecks.Select(row => row.Check));
        bool routes = SetGroupState(ExportAllRoutes, RouteOptions());
        ExportListsPanel.Visibility = _listChecks.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        foreach (var (group, rules) in _listChecks)
        {
            if (_excludedLists.Contains(group)) group.IsChecked = false;
            else SetGroupState(group, rules);
        }
        SaveExport.IsEnabled = _exportConfig != null && (ExportSettings.IsChecked == true || servers || routes);
        ExportSummary.Text = $"Выбрано: серверов — {_serverChecks.Count(row => row.Check.IsChecked == true)}" +
            $" · списков — {_listChecks.Count(row => row.Group.IsChecked == true)} · правил — {_routeChecks.Count(row => row.Check.IsChecked == true)}";
    }

    private static bool SetGroupState(CheckBox group, IEnumerable<CheckBox> options)
    {
        var checks = options.ToArray();
        int selected = checks.Count(check => check.IsChecked == true);
        group.IsEnabled = checks.Length > 0;
        group.IsChecked = selected == 0 ? false : selected == checks.Length ? true : null;
        return selected > 0;
    }

    internal Task<byte[]> SelectedExportAsync()
    {
        var servers = _serverChecks.Where(row => row.Check.IsChecked == true).Select(row => row.Server).ToHashSet();
        var routes = _routeChecks.Where(row => row.Check.IsChecked == true).Select(row => row.Route);
        return UserPackageExchange.ExportSelectionAsync(_exportConfig!, servers, routes,
            ExportRoutingMode.IsChecked == true, ExportSettings.IsChecked == true, ThemePreference.Selected,
            ((MainViewModel)DataContext).ReadExchangeAccessAsync);
    }

    private async void SaveExport_Click(object sender, RoutedEventArgs e)
    {
        if (_exportConfig == null || Window.GetWindow(this) is not Window owner) return;
        var picker = new SaveFileDialog { Title = "Выгрузить настройки", FileName = "miga-settings.miga", DefaultExt = ".miga", Filter = "Данные MIGA (*.miga)|*.miga" };
        if (picker.ShowDialog(owner) != true) return;
        SaveExport.IsEnabled = ExportSelectionActions.IsEnabled = false;
        _updatingExport = true;
        try
        {
            ExportPage.IsEnabled = false;
            var data = await SelectedExportAsync();
            await UserPackageExchange.SaveFileAsync(picker.FileName, data);
            Notifications.Show("Экспорт .miga", $"Сохранён файл «{Path.GetFileName(picker.FileName)}».", NotificationKind.Success);
        }
        catch (Exception error) { Notifications.Show("Экспорт .miga", error.Message, NotificationKind.Error); }
        finally
        {
            ExportPage.IsEnabled = true;
            _updatingExport = false;
            UpdateExportControls();
        }
    }

    internal static string ThemeLabel(string theme) => theme switch
    {
        "Light" => "Светлая", "Dark" => "Тёмная", _ => "Как в системе"
    };
}
