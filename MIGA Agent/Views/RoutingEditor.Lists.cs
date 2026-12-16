using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views.Dialogs;
using Rules = MIGA_Agent.Models.RuleList;

namespace MIGA_Agent.Views;

public partial class RoutingEditor
{
    private sealed record ServerOption(string Name, ServerTabViewModel? Server = null, bool All = false)
    {
        public string Detail => Server == null ? Name : Server.SelectionLabel + (Server.Enabled ? "" : " · выключен");
    }
    private ServerTabViewModel? FilterServer => (RouteServer.SelectedItem as ServerOption)?.Server;

    private IEnumerable<ServerOption> Options(bool filter)
    {
        if (filter) yield return new("Все серверы", All: true);
        yield return new(filter ? "Без сервера" : "Не назначен");
        var servers = _model!.RouteClientProfiles.ToArray();
        var repeated = servers.GroupBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var server in servers)
            yield return new(repeated.Contains(server.DisplayName) ? server.SelectionLabel : server.DisplayName, server);
    }

    private ComboBox Picker(ServerTabViewModel? server, ServerOption[]? choices = null)
    {
        var options = choices ?? Options(false).ToArray();
        if (server != null && options.All(o => o.Server != server))
            options = [.. options, new(server.DisplayName + " · скрыт", server)];
        var picker = new ComboBox { ItemsSource = options, ItemTemplate = (DataTemplate)FindResource("ServerOptionTemplate"),
            Width = choices == null ? 174 : double.NaN, IsSynchronizedWithCurrentItem = false,
            SelectedItem = options.FirstOrDefault(x => x.Server == server) ?? options[0], VerticalAlignment = VerticalAlignment.Center };
        TextSearch.SetTextPath(picker, "Name");
        return picker;
    }

    private void Search_Changed(object sender, TextChangedEventArgs e) => RefreshLists();
    private void RouteServer_Changed(object sender, SelectionChangedEventArgs e) => RefreshLists();

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        ManualPanel.Visibility = Visibility.Collapsed;
        ListsPanel.Visibility = Visibility.Visible;
        RefreshLists();
    }

    private void OpenLocal(Rules list)
    {
        ListsPanel.Visibility = Visibility.Collapsed;
        ManualPanel.Visibility = Visibility.Visible;
        RefreshServers(list.Id);
    }

    private static Button ActionButton(string text, Action click)
    {
        var button = new Button { Content = text, Margin = new Thickness(6, 2, 0, 2), Padding = new Thickness(10, 5, 10, 5),
            VerticalAlignment = VerticalAlignment.Center };
        button.Click += (_, _) => click();
        return button;
    }

    private Button ListMenu(Rules list)
    {
        var button = new Button { Content = "⋯", ToolTip = "Действия списка", Padding = new Thickness(0), FontSize = 16,
            Height = 32, HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Center };
        System.Windows.Automation.AutomationProperties.SetName(button, "Действия · " + list.Name);
        var menu = new ContextMenu
        {
            PlacementTarget = button, Placement = PlacementMode.Custom, FontSize = FontSize,
            CustomPopupPlacementCallback = (size, target, _) =>
            [
                new(new Point(target.Width - size.Width, target.Height), PopupPrimaryAxis.Horizontal),
                new(new Point(target.Width - size.Width, -size.Height), PopupPrimaryAxis.Horizontal)
            ]
        };
        void Add(string title, Action action)
        {
            var item = new MenuItem { Header = title, FontSize = FontSize, MinHeight = 26,
                Template = (ControlTemplate)FindResource("ListActionTemplate") };
            item.Click += (_, _) => action();
            menu.Items.Add(item);
        }
        if (list.Source == null) Add("Переименовать…", () => NameList(list));
        else
        {
            Add("Обновить…", () => Catalog(list));
            Add("Сделать локальным…", () => ConvertList(list, Window.GetWindow(this)));
        }
        menu.Items.Add(new Separator());
        Add("Удалить с устройства…", () => DeleteList(list, Window.GetWindow(this)));
        button.ContextMenu = menu;
        button.Click += (_, _) => menu.IsOpen = true;
        return button;
    }

    private static TextBlock LabelText(string value, bool bold = false) => new()
    {
        Text = value, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 4, 2),
        FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal
    };

    private void Bind(Rules list, ServerTabViewModel? server, bool active)
    {
        bool pending = server == null && active;
        if (list.EnableWhenAssigned != pending) Store(list with { EnableWhenAssigned = pending });
        foreach (var tab in _model!.Servers) tab.RuleBinding.Lists.Remove(list.Id);
        if (server != null) server.RuleBinding.Lists[list.Id] = active;
        if (RouteServer.SelectedItem is ServerOption { All: false } filter && filter.Server != server)
            RouteServer.SelectedIndex = 0;
    }

    private void ResolveConflicts() =>
        Resolve(_model!.PlanLists().Intersections.Where(x => x.Winner == null).ToArray());

    private void RefreshLists()
    {
        if (_model == null || ListRows == null || _loading || !IsVisible || ListsPanel.Visibility != Visibility.Visible) return;
        ListRows.Children.Clear();
        var plan = _model.PlanLists();
        int errors = plan.Intersections.Count(x => x.Winner == null);
        ListStatus.Text = _model.IsFullRouting ? "Правила действуют в раздельном режиме." : "";
        ConflictStatus.Visibility = errors > 0 ? Visibility.Visible : Visibility.Collapsed;
        ConflictMessage.Text = errors == 0 ? "" : _model.IsFullRouting
            ? $"⊗ Конфликтов: {errors}. Выберите сервер до перехода в раздельный режим."
            : $"⊗ Конфликтов: {errors}. Чтобы применить изменения, выберите сервер для каждого правила.";
        int shown = 0;
        var choices = Options(false).ToArray();
        foreach (var list in _model.RuleLists)
        {
            if (!list.Name.Contains(ListFilter.Text.Trim(), StringComparison.OrdinalIgnoreCase)) continue;
            var owners = _model.Servers.Where(t => t.RuleBinding.Lists.ContainsKey(list.Id)).ToArray();
            if (RouteServer.SelectedItem is ServerOption { All: false } filter &&
                (filter.Server == null ? owners.Length != 0 : !owners.Contains(filter.Server))) continue;
            shown++;
            var owner = owners.FirstOrDefault(t => t.Enabled && t.RuleBinding.Lists[list.Id]) ?? owners.FirstOrDefault();
            bool active = owner?.RuleBinding.Lists[list.Id] ?? list.EnableWhenAssigned;
            if (shown > 1) ListRows.Children.Add(new Separator { Margin = new Thickness(0) });
            var row = new DockPanel { Margin = new Thickness(0, 9, 0, 9) };
            var line = new Grid();
            foreach (var column in LibraryHeader.ColumnDefinitions)
                line.ColumnDefinitions.Add(new ColumnDefinition { Width = column.Width, MinWidth = column.MinWidth, MaxWidth = column.MaxWidth });
            void Cell(int column, FrameworkElement element)
            {
                Grid.SetColumn(element, column);
                line.Children.Add(element);
            }
            var info = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 2, 0) };
            info.Children.Add(new TextBlock { Text = list.Name, ToolTip = list.Name, FontWeight = FontWeights.SemiBold,
                FontSize = 14, TextTrimming = TextTrimming.CharacterEllipsis });
            string source = list.Source == null ? "Локальный" : $"Из каталога · v{list.Version}";
            var meta = new TextBlock { Text = source, Margin = new Thickness(0, 2, 0, 0) };
            meta.SetResourceReference(TextBlock.ForegroundProperty, "TextFillColorSecondaryBrush");
            info.Children.Add(meta);
            Cell(1, info);
            Cell(2, new TextBlock { Text = list.Count.ToString(), HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center });
            var notes = new StackPanel { Margin = new Thickness(LibraryHeader.ColumnDefinitions[0].Width.Value + info.Margin.Left, 0, 0, 0) };
            if (owner?.Enabled == false) notes.Children.Add(LabelText("Сервер выключен"));
            if (owners.Length > 1)
            {
                var note = LabelText("Несколько назначений: " + string.Join(", ", owners.Select(o => o.DisplayName)) + ". Выберите одно.");
                note.SetResourceReference(TextBlock.ForegroundProperty, "SystemFillColorCautionBrush");
                notes.Children.Add(note);
            }
            var related = plan.Intersections.Where(x => x.Participants.Any(p => p.Id == list.Id)).ToArray();
            foreach (var group in related.Where(x => x.Affects(list.Id)).GroupBy(x => x.Winner == null))
            {
                var entries = group.ToArray();
                var message = entries[0].Message + (entries.Length > 1 ? $" и ещё {entries.Length - 1}" : "");
                bool conflict = group.Key;
                var note = LabelText("");
                var link = new Hyperlink(new Run((conflict ? "⊗ " : "⚠ ") + message))
                {
                    ToolTip = conflict ? "Разрешить конфликты списка" : "Посмотреть приоритет правил",
                    FontWeight = conflict ? FontWeights.SemiBold : FontWeights.Normal
                };
                link.SetResourceReference(Hyperlink.ForegroundProperty, conflict ? "MigaRuleConflictBrush" : "SystemFillColorCautionBrush");
                link.Click += (_, _) => Resolve(related, list);
                note.Inlines.Add(link);
                notes.Children.Add(note);
            }
            var picker = Picker(owner, choices);
            picker.Margin = new Thickness(10, 0, 6, 0);
            System.Windows.Automation.AutomationProperties.SetName(picker, "Сервер · " + list.Name);
            var enabled = new CheckBox { IsChecked = active, MinWidth = 0,
                VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center,
                ToolTip = owner == null ? "Список начнёт действовать после выбора сервера" : "Включить или выключить список" };
            if (owner == null && active)
            {
                enabled.Template = (ControlTemplate)FindResource("PendingListCheck");
                var hint = LabelText("Список не действует, пока не выбран сервер.");
                hint.SetResourceReference(TextBlock.ForegroundProperty, "TextFillColorSecondaryBrush");
                notes.Children.Add(hint);
                System.Windows.Automation.AutomationProperties.SetHelpText(enabled, hint.Text);
            }
            System.Windows.Automation.AutomationProperties.SetName(enabled, "Включён · " + list.Name);
            Cell(0, enabled);
            Cell(3, picker);
            void Assign(ServerTabViewModel? server, bool on)
            {
                if (owners.Length > 1 && !Confirm("Заменить все прежние назначения списка выбранным?"))
                { RefreshLists(); return; }
                Bind(list, server, on);
                Changed();
            }
            picker.SelectionChanged += (_, _) =>
            {
                if (picker.SelectedItem is ServerOption option) Assign(option.Server, active);
            };
            enabled.Click += (_, _) => Assign(owner, !active);
            var open = list.Source == null ? ActionButton("Редактировать", () => OpenLocal(list))
                : ActionButton("Просмотр", () => Inspect(list, plan));
            open.Margin = new Thickness(4, 0, 8, 0);
            open.HorizontalAlignment = HorizontalAlignment.Stretch;
            open.Height = 32;
            Cell(4, open);
            Cell(5, ListMenu(list));
            if (notes.Children.Count > 0)
            {
                DockPanel.SetDock(notes, Dock.Bottom);
                row.Children.Add(notes);
            }
            row.Children.Add(line);
            ListRows.Children.Add(row);
        }
        if (shown == 0) ListRows.Children.Add(LabelText(_model.RuleLists.Count == 0
            ? "Создайте список или импортируйте его из каталога." : "Списки не найдены."));
    }

    private bool Resolve(RulePlan.Intersection[] entries, Rules? list = null, Window? owner = null)
    {
        if (entries.Length == 0) return false;
        var parent = owner ?? Window.GetWindow(this);
        var dialog = new RulePriorityDialog(entries) { Owner = parent, Icon = parent.Icon };
        bool converted = false;
        if (list?.Source != null && entries.FirstOrDefault(e => e.Affects(list.Id)) is { } affected)
            dialog.OfferConversion(list.Name, () => converted = ConvertList(list, dialog, affected.Kind));
        if (dialog.ShowDialog() != true) return false;
        if (converted)
        {
            owner?.Close();
            return false;
        }
        foreach (var key in dialog.Resets) _model!.RuleChoices.Remove(key);
        foreach (var pair in dialog.Choices) _model!.RuleChoices[pair.Key] = pair.Value;
        Changed();
        return true;
    }

    private bool ConvertList(Rules list, Window owner, RedirectKind? category = null)
    {
        var next = list with { Source = null, RemoteId = 0, Version = 0 };
        var config = _model!.PreviewLists();
        var before = RulePlan.Create(config).Intersections.ToDictionary(x => (x.Kind, x.Value));
        config.RuleLists[config.RuleLists.IndexOf(list)] = next;
        var changes = RulePlan.Create(config).Intersections.Where(x =>
            before.GetValueOrDefault((x.Kind, x.Value))?.Winner?.Server != x.Winner?.Server)
            .Select(x => $"{x.Value}: {before.GetValueOrDefault((x.Kind, x.Value))?.Winner?.Label ?? "Конфликт"} → {x.Winner?.Label ?? "Конфликт"}").ToList();
        string message = $"«{list.Name}» откроется для редактирования. Обновления из каталога прекратятся. Сервер и состояние списка сохранятся.";
        if (changes.Count == 0 ? !MessageDialog.Confirm(owner, message, "Сделать локальным", defaultYes: false) :
            new IssuesDialog("Сделать локальным", message + " Изменения приоритета показаны ниже.", changes, "Сделать локальным")
            { Owner = owner }.ShowDialog() != true) return false;
        Store(next);
        Changed();
        _kind = category ?? (next.Apps.Length > 0 ? RedirectKind.Process : next.Domains.Length > 0 ? RedirectKind.Domain : RedirectKind.Ip);
        ApplicationTab.IsChecked = _kind == RedirectKind.Process;
        DomainTab.IsChecked = _kind == RedirectKind.Domain;
        AddressTab.IsChecked = _kind == RedirectKind.Ip;
        OpenLocal(next);
        return true;
    }

    private void Inspect(Rules list, RulePlan plan)
    {
        var parent = Window.GetWindow(this);
        var dialog = new RuleListPreviewDialog(list, plan, (owner, entries) =>
            Resolve(entries, list, owner) ? _model!.PlanLists() : null) { Owner = parent, Icon = parent.Icon };
        dialog.ShowDialog();
    }

    private bool Confirm(string text) => MessageDialog.Confirm(Window.GetWindow(this), text, "Списки правил", defaultYes: false);

    private void Changed()
    {
        _model!.ListsChanged();
        RefreshLists();
    }

    private void Create_Click(object sender, RoutedEventArgs e) => NameList(null);
    private void Browse_Click(object sender, RoutedEventArgs e) => Catalog(null);

    private Window Dialog(string title, out DockPanel panel, out StackPanel buttons)
    {
        var parent = Window.GetWindow(this);
        panel = new DockPanel { Margin = new Thickness(18) };
        buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 10, 0, 0) };
        DockPanel.SetDock(buttons, Dock.Bottom);
        panel.Children.Add(buttons);
        buttons.Children.Add(new Button { Content = "Отмена", IsCancel = true, Padding = new Thickness(10, 5, 10, 5) });
        return new Window { Title = title, Owner = parent, Icon = parent.Icon, ShowInTaskbar = false,
            Width = 560, Height = 480, MinWidth = 450, MinHeight = 340, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Content = panel };
    }

    private bool DeleteList(Rules list, Window? owner)
    {
        var message = $"Удалить список «{list.Name}» с устройства и снять его со всех серверов?";
        if (list.Source != null) message += " Публикация в каталоге сохранится.";
        if (!MessageDialog.Confirm(owner, message, "Удаление списка", defaultYes: false)) return false;
        _model!.RuleLists.Remove(list);
        foreach (var server in _model.Servers) server.RuleBinding.Lists.Remove(list.Id);
        Changed();
        return true;
    }

    private CheckBox InitialActivation(ComboBox picker, string title)
    {
        var box = new CheckBox { IsChecked = picker.SelectedIndex > 0, VerticalAlignment = VerticalAlignment.Center };
        bool edited = false;
        void Update()
        {
            bool pending = picker.SelectedIndex == 0 && box.IsChecked == true;
            box.Content = pending ? "Включить после выбора сервера" : title;
            if (pending) box.Template = (ControlTemplate)FindResource("PendingListCheck");
            else box.ClearValue(TemplateProperty);
        }
        box.Click += (_, _) => { edited = true; Update(); };
        picker.SelectionChanged += (_, _) =>
        {
            if (!edited && picker.SelectedIndex > 0) box.IsChecked = true;
            Update();
        };
        Update();
        return box;
    }

    private void NameList(Rules? before)
    {
        var dialog = Dialog(before == null ? "Создать список" : "Переименовать список", out var panel, out var buttons);
        dialog.Height = dialog.MinHeight = 270;
        var body = new StackPanel();
        panel.Children.Add(body);
        var name = new TextBox { Text = before?.Name ?? "", MaxLength = 100 };
        body.Children.Add(LabelText("Название"));
        body.Children.Add(name);
        var picker = Picker(FilterServer);
        var active = InitialActivation(picker, "Включить");
        if (before == null)
        {
            body.Children.Add(LabelText("Сервер"));
            body.Children.Add(picker);
            body.Children.Add(active);
        }
        var error = LabelText("");
        body.Children.Add(error);
        buttons.Children.Add(ActionButton("Готово", () =>
        {
            try
            {
                var list = (before ?? new Rules(Guid.NewGuid().ToString(), "", [], [], [])) with { Name = name.Text.Trim() };
                RulePlan.Validate(new() { RuleLists = [list] });
                Store(list);
                if (before == null) Bind(list, (picker.SelectedItem as ServerOption)?.Server, active.IsChecked == true);
                dialog.Close();
                ListFilter.Clear();
                Changed();
                if (before == null) OpenLocal(list);
            }
            catch (Exception ex) { error.Text = ex.Message; }
        }));
        dialog.ShowDialog();
    }

    private void Store(Rules list)
    {
        var all = _model!.RuleLists;
        int index = all.FindIndex(l => l.Id == list.Id);
        if (index < 0 && list.Source != null && RuleCatalog.LocalCopy(all, list.Source, list.RemoteId) != null)
            throw new InvalidDataException("Этот список уже добавлен.");
        if (all.Any(l => l.Id != list.Id && l.Name.Equals(list.Name, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Список с таким именем уже есть.");
        if (index < 0) all.Add(list); else all[index] = list;
    }

    private sealed record CatalogRow(RuleCatalog.Result Item, bool Available, bool Picked)
    {
        public string Name => Item.Name + (Available ? "" : " · Уже добавлен");
        public string Author => Item.Author;
        public string PlatformLabel => Item.PlatformLabel;
        public long Version => Item.Version;
    }

    private void Catalog(Rules? before)
    {
        string source;
        try { source = before?.Source ?? RuleCatalog.Source; }
        catch (Exception ex) { ListStatus.Text = ex.Message; return; }
        if (!RuleCatalog.Valid(source)) { ListStatus.Text = "Укажите источник правил в настройках."; return; }
        var dialog = Dialog(before == null ? "Каталог правил" : "Обновление списка", out var panel, out var buttons);
        dialog.Width = 730;
        dialog.Height = 570;
        var selected = new Dictionary<long, (Rules List, string? Key)>();
        var picker = Picker(FilterServer);
        var active = InitialActivation(picker, "Включить после импорта");
        active.Margin = new Thickness(12, 0, 0, 0);
        var header = new StackPanel();
        DockPanel.SetDock(header, Dock.Top);
        panel.Children.Add(header);
        header.Children.Add(LabelText(source));
        var tools = new DockPanel { Margin = new Thickness(0, 8, 0, 8) };
        if (before == null) header.Children.Add(tools);
        var search = new TextBox { MaxLength = 100 };
        System.Windows.Automation.AutomationProperties.SetName(search, "Поиск по каталогу");
        var status = LabelText("");
        header.Children.Add(status);
        var summary = LabelText("");
        if (before == null)
        {
            var defaults = new WrapPanel();
            defaults.Children.Add(LabelText("Сервер"));
            defaults.Children.Add(picker);
            defaults.Children.Add(active);
            header.Children.Add(defaults);
            header.Children.Add(summary);
        }
        var results = (DataGrid)((DataTemplate)FindResource("CatalogTable")).LoadContent();
        results.IsReadOnly = true;
        var preview = new TextBox { IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            VerticalContentAlignment = VerticalAlignment.Top, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        panel.Children.Add(results);
        int page = 1;
        Rules? pending = null;

        var accept = ActionButton(before == null ? "Импортировать" : "Обновить", () =>
        {
            try
            {
                if (before != null)
                {
                    if (pending == null) return;
                    if (_model!.RuleLists.Any(l => l.Id != before.Id && l.Name.Equals(pending.Name, StringComparison.OrdinalIgnoreCase)))
                        pending = pending with { Name = before.Name };
                    Store(pending with { EnableWhenAssigned = before.EnableWhenAssigned });
                }
                else
                {
                    if (selected.Count == 0) return;
                    var names = _model!.RuleLists.Select(l => l.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    var batch = new List<(Rules List, string? Key)>();
                    foreach (var (list, key) in selected.Values)
                    {
                        if (RuleCatalog.LocalCopy(_model.RuleLists, source, list.RemoteId) != null)
                            throw new InvalidDataException("Этот список уже добавлен.");
                        string name = list.Name;
                        for (int i = 2; !names.Add(name); i++) name = list.Name[..Math.Min(90, list.Name.Length)] + $" ({i})";
                        batch.Add((list with { Name = name }, key));
                    }
                    RulePlan.Validate(new() { RuleLists = [.. _model.RuleLists, .. batch.Select(x => x.List)] });
                    var server = (picker.SelectedItem as ServerOption)?.Server;
                    foreach (var (list, key) in batch)
                    {
                        Store(list);
                        Bind(list, server, active.IsChecked == true);
                        _model.CatalogImports.Stage(list, key);
                    }
                    ListFilter.Clear();
                }
                dialog.Close();
                Changed();
            }
            catch (Exception ex) { status.Text = ex.Message; }
        });
        buttons.Children.Add(accept);
        var view = new Button { Content = "Просмотр", Margin = new Thickness(6, 0, 0, 0) };
        void UpdateSummary()
        {
            if (before != null) return;
            summary.Text = $"Выбрано списков: {selected.Count} · Правил: {selected.Values.Sum(x => x.List.Count)}";
            accept.Content = $"Импортировать ({selected.Count})";
            accept.IsEnabled = selected.Count > 0 && tools.IsEnabled;
        }
        results.AddHandler(CheckBox.ClickEvent, new RoutedEventHandler(async (_, args) =>
        {
            if (args.OriginalSource is not CheckBox { DataContext: CatalogRow item } check || !item.Available) return;
            args.Handled = true;
            if (check.IsChecked != true) selected.Remove(item.Item.Id);
            else
            {
                results.IsEnabled = tools.IsEnabled = view.IsEnabled = accept.IsEnabled = false;
                status.Text = "Загрузка…";
                try
                {
                    var row = (await RuleCatalog.Load(source, id: item.Item.Id, importing: true)).Single();
                    if (!dialog.IsVisible) return;
                    selected[row.Id] = (row.ToList(source), row.ImportKey);
                    status.Text = $"Страница {page}";
                }
                catch (Exception ex) { status.Text = ex.Message; }
                finally { results.IsEnabled = tools.IsEnabled = view.IsEnabled = true; }
            }
            results.ItemsSource = results.ItemsSource.Cast<CatalogRow>()
                .Select(r => r with { Picked = selected.ContainsKey(r.Item.Id) }).ToArray();
            UpdateSummary();
        }));
        results.SelectionChanged += (_, _) => view.IsEnabled = tools.IsEnabled && results.SelectedItem != null;
        view.Click += (_, _) => { if (preview.IsVisible) Load(); else if (results.SelectedItem is CatalogRow r) Load(r.Item.Id); };
        results.MouseDoubleClick += (_, e) =>
        {
            if (!tools.IsEnabled || e.ChangedButton != MouseButton.Left || e.OriginalSource is not DependencyObject hit ||
                ItemsControl.ContainerFromElement(results, hit) is not DataGridRow { Item: CatalogRow row }) return;
            e.Handled = true;
            Load(row.Item.Id);
        };
        if (before == null) buttons.Children.Add(view);
        foreach (var b in new[] { ActionButton("→", () => { page++; Load(); }), ActionButton("←", () => { if (page > 1) page--; Load(); }),
            ActionButton("Найти", () => { page = 1; Load(); }) })
        {
            DockPanel.SetDock(b, Dock.Right);
            tools.Children.Add(b);
        }
        tools.Children.Add(search);
        async void Load(long id = 0)
        {
            results.IsEnabled = tools.IsEnabled = view.IsEnabled = accept.IsEnabled = false;
            pending = null;
            status.Text = "Загрузка…";
            try
            {
                var existing = before == null ? RuleCatalog.LocalCopy(_model!.RuleLists, source, id) : null;
                var rows = await RuleCatalog.Load(source, id == 0 ? search.Text : "", id, page,
                    importing: false);
                if (!dialog.IsVisible) return;
                panel.Children.Remove(results);
                panel.Children.Remove(preview);
                if (id == 0)
                {
                    panel.Children.Add(results);
                    results.ItemsSource = rows.Select(r => new CatalogRow(r,
                        RuleCatalog.LocalCopy(_model!.RuleLists, source, r.Id) == null, selected.ContainsKey(r.Id))).ToArray();
                    status.Text = $"Страница {page} · Найдено {rows.Length}";
                }
                else
                {
                    panel.Children.Add(preview);
                    var row = rows.Single();
                    var list = row.ToList(source, before?.Id);
                    if (before != null && list.Version < before.Version) throw new InvalidDataException("Источник вернул более старую версию.");
                    status.Text = $"{list.Name} · {row.PlatformLabel} · v{list.Version}";
                    static IEnumerable<string> Lines(Rules l) => l.Apps.Select(x => "Приложение · " + x)
                        .Concat(l.Domains.Select(x => "Домен · " + x)).Concat(l.Ips.Select(x => "IP · " + x));
                    var old = before == null ? [] : Lines(before).ToArray();
                    var current = Lines(list).ToArray();
                    preview.Text = string.Join(Environment.NewLine, current.Except(old).Select(x => "+ " + x)
                        .Concat(old.Except(current).Select(x => "− " + x)));
                    if (preview.Text == "") preview.Text = "Состав правил не изменился.";
                    if (existing != null)
                    {
                        status.Text = $"Список уже добавлен как «{existing.Name}». Для обновления нажмите «Обновить» в «Списках правил».";
                        return;
                    }

                    pending = list;
                    accept.IsEnabled = true;
                }
            }
            catch (System.Net.Http.HttpRequestException ex) when (ex.HttpRequestError == System.Net.Http.HttpRequestError.SecureConnectionError)
            {
                status.Text = "Не удалось установить защищённое соединение. Проверьте адрес репозитория и доверие к сертификату в Windows.";
            }
            catch (Exception ex) { status.Text = "Не удалось загрузить список. " + ex.Message; }
            finally
            {
                results.IsEnabled = tools.IsEnabled = true;
                view.Content = preview.IsVisible ? "Назад" : "Просмотр";
                view.IsEnabled = preview.IsVisible || results.SelectedItem != null;
                UpdateSummary();
            }
        }
        dialog.Loaded += (_, _) => Load(before?.RemoteId ?? 0);
        dialog.ShowDialog();
    }
}
