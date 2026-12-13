using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views.Dialogs;
using Rules = MIGA_Agent.Models.RuleList;

namespace MIGA_Agent.Views;

public partial class RoutingEditor
{
    private void Page_Click(object sender, RoutedEventArgs e) => RefreshLists();
    private void Search_Changed(object sender, TextChangedEventArgs e) => RefreshLists();

    private void RouteServer_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        ServerBox.SelectedItem = RouteServer.SelectedItem;
        RefreshLists();
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        ManualPanel.Visibility = Visibility.Collapsed;
        ListsPanel.Visibility = Visibility.Visible;
        RouteServer.SelectedItem = SelectedServer;
        RefreshLists();
    }

    private void OpenManual(ServerTabViewModel tab)
    {
        ServerBox.SelectedItem = tab;
        ListsPanel.Visibility = Visibility.Collapsed;
        ManualPanel.Visibility = Visibility.Visible;
        RefreshRules();
    }

    private static Button ActionButton(string text, Action click)
    {
        var button = new Button { Content = text, Margin = new Thickness(6, 2, 0, 2), Padding = new Thickness(10, 5, 10, 5),
            VerticalAlignment = VerticalAlignment.Center };
        button.Click += (_, _) => click();
        return button;
    }

    private const int RemoveWidth = 32;

    private static Button TrashButton(string tooltip, string accessibleName, Action click)
    {
        var remove = ActionButton("\uE74D", click);
        remove.FontFamily = new System.Windows.Media.FontFamily("Segoe MDL2 Assets");
        remove.FontSize = 16;
        remove.Width = RemoveWidth;
        remove.Height = 30;
        remove.Padding = new Thickness(0);
        remove.Cursor = Cursors.Hand;
        remove.ToolTip = tooltip;
        System.Windows.Automation.AutomationProperties.SetName(remove, accessibleName);
        return remove;
    }

    private static TextBlock LabelText(string value, bool bold = false) => new()
    {
        Text = value, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 4, 2),
        FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal
    };

    private static Rules Manual(ServerTabViewModel tab) => new("", $"Ручной список · {tab.DisplayName}",
        tab.RedirectProcesses.Select(x => x.Value).ToArray(), tab.RedirectDomains.Select(x => x.Value).ToArray(),
        tab.RedirectIps.Select(x => x.Value).ToArray());

    private void RefreshLists()
    {
        if (_model == null || ListRows == null || _loading || !IsVisible || ListsPanel.Visibility != Visibility.Visible) return;
        bool library = LibraryTab.IsChecked == true;
        LibraryTools.Visibility = library ? Visibility.Visible : Visibility.Collapsed;
        RouteTools.Visibility = library ? Visibility.Collapsed : Visibility.Visible;
        var target = RouteServer.SelectedItem as ServerTabViewModel;
        ListRows.Children.Clear();
        ListStatus.Text = "";
        var lists = _model.RuleLists;
        var servers = _model.RouteClientProfiles.ToArray();
        var manual = servers.ToDictionary(t => t, Manual);
        var all = lists.Concat(manual.Values).ToArray();
        AssignList.IsEnabled = target != null && lists.Any(l => !target.RuleBinding.Lists.ContainsKey(l.Id));
        if (!library)
        {
            if (target == null || !manual.ContainsKey(target)) { ListStatus.Text = "Сначала добавьте сервер."; return; }
            var issues = _model.PlanLists().Warnings;
            if (issues.Count > 0)
            {
                ListStatus.Text = "Ошибка маршрутов. Общие части правил пропускаются. Без других совпадений трафик пойдёт напрямую.";
                ListRows.Children.Add(ActionButton($"Показать конфликты ({issues.Count})", () =>
                    new IssuesDialog("Конфликты маршрутов", "Правила и серверы", issues, "Закрыть")
                    { Owner = Window.GetWindow(this) }.ShowDialog()));
            }
            else if (lists.Count == 0)
                ListStatus.Text = "На вкладке «Списки правил» создайте список или импортируйте его из каталога.";
            else if (target.RuleBinding.Lists.Count == 0)
                ListStatus.Text = "Нажмите «Добавить список», чтобы выбрать готовые списки правил для этого сервера.";
            else if (target.RuleBinding.Lists.ContainsValue(false))
                ListStatus.Text = "Чтобы включить список, отметьте «Активен» и нажмите «Применить изменения».";
            else if (!AssignList.IsEnabled)
                ListStatus.Text = "Все списки уже добавлены к этому серверу.";
            Add(manual[target], target);
        }
        foreach (var list in lists)
            if (library || target!.RuleBinding.Lists.ContainsKey(list.Id)) Add(list, null);
        if (library && ListRows.Children.Count == 0)
            ListStatus.Text = lists.Count == 0 ? "Создайте список или импортируйте его из каталога." : "Списки не найдены.";

        void Add(Rules item, ServerTabViewModel? owner)
        {
            if (library && !item.Name.Contains(ListFilter.Text.Trim(), StringComparison.OrdinalIgnoreCase)) return;
            var row = new DockPanel { Margin = new Thickness(4, 8, 4, 8) };
            var actions = new StackPanel { Orientation = Orientation.Horizontal };
            DockPanel.SetDock(actions, Dock.Right);
            row.Children.Add(actions);
            var info = new StackPanel();
            row.Children.Add(info);
            info.Children.Add(LabelText(item.Name, true));
            string summary = $"Правил · {item.Count}";
            if (library)
            {
                summary += item.Source == null ? "   ·   На устройстве" : $"   ·   Из каталога · v{item.Version}";
                if (item.Source != null) actions.Children.Add(ActionButton("Обновить", () => Catalog(item)));
            }
            actions.Children.Add(ActionButton("Открыть", () => { if (owner != null) OpenManual(owner); else Edit(item); }));
            if (library)
                actions.Children.Add(TrashButton("Удалить список с устройства", $"Удалить список «{item.Name}» с устройства",
                    () => DeleteList(item, Window.GetWindow(this))));
            else if (target != null)
            {
                var other = servers.FirstOrDefault(t => t != target && t.Enabled && t.RuleBinding.Lists.GetValueOrDefault(item.Id));
                bool active = owner != null ? target.RuleBinding.Manual : target.RuleBinding.Lists[item.Id];
                if (!target.Enabled) summary += "   ·   Сервер выключен";
                if (other != null) summary += $"   ·   Активен на «{other.DisplayName}»";
                var check = new CheckBox { Content = "Активен", IsChecked = active, VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(12, 0, 0, 0) };
                check.Click += (_, _) =>
                {
                    if (owner != null) target.RuleBinding = target.RuleBinding with { Manual = !active };
                    else
                    {
                        if (!active && other != null && target.Enabled)
                        {
                            if (!Confirm($"Перенести активность с «{other.DisplayName}» на «{target.DisplayName}»? Назначения сохранятся."))
                            { check.IsChecked = false; return; }
                            other.RuleBinding.Lists[item.Id] = false;
                        }
                        target.RuleBinding.Lists[item.Id] = !active;
                    }
                    Changed();
                };
                actions.Children.Add(check);
                if (owner != null) actions.Margin = new Thickness(0, 0, RemoveWidth + 6, 0);
                else actions.Children.Add(TrashButton("Убрать список с сервера", $"Убрать список «{item.Name}» с сервера", () =>
                {
                    if (!Confirm($"Убрать список «{item.Name}» с сервера «{target.DisplayName}»? Список останется на устройстве.")) return;
                    target.RuleBinding.Lists.Remove(item.Id);
                    Changed();
                }));
            }
            info.Children.Add(LabelText(summary));
            if (library)
                foreach (var peer in all)
                    if (peer != item && RulePlan.Overlap(item, peer) is { } match)
                    {
                        var warning = LabelText($"⚠ Пересечение с «{peer.Name}» · {match}");
                        warning.SetResourceReference(ForegroundProperty, "SystemFillColorCautionBrush");
                        info.Children.Add(warning);
                        break;
                    }
            ListRows.Children.Add(row);
            ListRows.Children.Add(new Separator());
        }
    }

    private bool Confirm(string text) => MessageDialog.Confirm(Window.GetWindow(this), text, "Списки правил", defaultYes: false);

    private void Changed()
    {
        _model!.ListsChanged();
        RefreshLists();
    }

    private void Create_Click(object sender, RoutedEventArgs e) => Edit(null);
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

    private void Assign_Click(object sender, RoutedEventArgs e)
    {
        if (_model == null || SelectedServer is not { } server) return;
        var dialog = Dialog("Добавить списки правил", out var panel, out var buttons);
        var heading = LabelText($"Выберите списки для сервера «{server.DisplayName}»", true);
        DockPanel.SetDock(heading, Dock.Top);
        panel.Children.Add(heading);
        var hint = LabelText(server.Enabled
            ? "Списки будут отмечены как активные. Для запуска правил нажмите «Применить изменения»."
            : "Списки будут отмечены как активные. Сервер останется выключенным.");
        DockPanel.SetDock(hint, Dock.Bottom);
        panel.Children.Add(hint);
        var options = new StackPanel();
        panel.Children.Add(new ScrollViewer { Content = options, Margin = new Thickness(0, 8, 0, 8),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var selected = new HashSet<string>();
        var add = ActionButton("Добавить", () =>
        {
            var transfers = (from other in _model.RouteClientProfiles
                             where server.Enabled && other != server && other.Enabled
                             from list in _model.RuleLists
                             where selected.Contains(list.Id) && other.RuleBinding.Lists.GetValueOrDefault(list.Id)
                             select (other, list)).ToArray();
            if (transfers.Length > 0)
            {
                var details = string.Join(Environment.NewLine, transfers.Select(t => $"«{t.list.Name}» · {t.other.DisplayName}"));
                if (!MessageDialog.Confirm(dialog, $"Перенести активность на сервер «{server.DisplayName}»?\n\n{details}\n\nНа прежних серверах списки останутся выключенными.",
                    "Перенос активности", defaultYes: false)) return;
                foreach (var (other, list) in transfers) other.RuleBinding.Lists[list.Id] = false;
            }
            foreach (var id in selected) server.RuleBinding.Lists[id] = true;
            dialog.Close();
            Changed();
        });
        add.Style = (Style)FindResource("PrimaryRuleAction");
        add.IsEnabled = false;
        buttons.Children.Add(add);
        foreach (var list in _model.RuleLists.Where(l => !server.RuleBinding.Lists.ContainsKey(l.Id)))
        {
            var option = new CheckBox { Content = LabelText($"{list.Name}   ·   Правил {list.Count}"), Margin = new Thickness(0, 4, 0, 4) };
            option.Checked += UpdateSelection;
            option.Unchecked += UpdateSelection;
            void UpdateSelection(object sender, RoutedEventArgs e)
            {
                if (option.IsChecked == true) selected.Add(list.Id);
                else selected.Remove(list.Id);
                add.IsEnabled = selected.Count > 0;
                add.Content = selected.Count == 0 ? "Добавить" : $"Добавить ({selected.Count})";
            }
            options.Children.Add(option);
        }
        dialog.ShowDialog();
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

    private void Edit(Rules? before)
    {
        var dialog = Dialog(before == null ? "Создать список" : "Изменить список", out var panel, out var buttons);
        var name = new TextBox { Text = before?.Name ?? "", MaxLength = 100, Margin = new Thickness(0, 0, 0, 10) };
        var header = new StackPanel();
        DockPanel.SetDock(header, Dock.Top);
        panel.Children.Add(header);
        header.Children.Add(LabelText("Название"));
        header.Children.Add(name);
        var error = LabelText("");
        DockPanel.SetDock(error, Dock.Bottom);
        panel.Children.Add(error);
        var tabs = new TabControl();
        panel.Children.Add(tabs);
        TextBox Category(string title, string[]? values)
        {
            var box = new TextBox { Text = string.Join(Environment.NewLine, values ?? []), AcceptsReturn = true,
                VerticalContentAlignment = VerticalAlignment.Top, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, ToolTip = "По одному правилу в строке" };
            tabs.Items.Add(new TabItem { Header = title, Content = box });
            return box;
        }
        var apps = Category("Приложения", before?.Apps);
        var domains = Category("Домены", before?.Domains);
        var ips = Category("IP", before?.Ips);
        if (before != null) buttons.Children.Add(ActionButton("Удалить список…", () =>
        {
            if (DeleteList(before, dialog)) dialog.Close();
        }));
        buttons.Children.Add(ActionButton("Готово", () =>
        {
            try
            {
                static string[] Read(TextBox box, RedirectKind kind) => RuleCatalog.Normalize(kind,
                    box.Text.Split(['\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                var result = new Rules(before?.Id ?? Guid.NewGuid().ToString(), name.Text.Trim(), Read(apps, RedirectKind.Process),
                    Read(domains, RedirectKind.Domain), Read(ips, RedirectKind.Ip), before?.Source, before?.RemoteId ?? 0, before?.Version ?? 0);
                RulePlan.Validate(new() { RuleLists = [result] });
                Store(result);
                dialog.Close();
                Changed();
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

    private void Catalog(Rules? before)
    {
        string source;
        try { source = before?.Source ?? RuleCatalog.Source; }
        catch (Exception ex) { ListStatus.Text = ex.Message; return; }
        if (!RuleCatalog.Valid(source)) { ListStatus.Text = "Укажите источник правил в настройках."; return; }
        var dialog = Dialog(before == null ? "Каталог правил" : "Обновление списка", out var panel, out var buttons);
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
        var results = (DataGrid)((DataTemplate)FindResource("CatalogTable")).LoadContent();
        var preview = new TextBox { IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            VerticalContentAlignment = VerticalAlignment.Top, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        panel.Children.Add(results);
        int page = 1;
        Rules? pending = null;
        string? importKey = null;
        var accept = ActionButton(before == null ? "Импортировать" : "Обновить", () =>
        {
            if (pending == null) return;
            try
            {
                Store(pending);
                if (before == null) _model!.CatalogImports.Stage(pending, importKey);
                dialog.Close();
                Changed();
            }
            catch (Exception ex) { status.Text = ex.Message; }
        });
        buttons.Children.Add(accept);
        var view = new Button { Content = "Просмотр", Margin = new Thickness(6, 0, 0, 0) };
        results.SelectionChanged += (_, _) => view.IsEnabled = tools.IsEnabled && results.SelectedItem != null;
        view.Click += (_, _) => { if (results.SelectedItem is RuleCatalog.Result r) Load(r.Id); };
        results.MouseDoubleClick += (_, e) =>
        {
            if (!tools.IsEnabled || e.ChangedButton != MouseButton.Left || e.OriginalSource is not DependencyObject hit ||
                ItemsControl.ContainerFromElement(results, hit) is not DataGridRow { Item: RuleCatalog.Result row }) return;
            e.Handled = true;
            Load(row.Id);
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
            tools.IsEnabled = view.IsEnabled = accept.IsEnabled = false;
            pending = null;
            status.Text = "Загрузка…";
            try
            {
                var existing = before == null ? RuleCatalog.LocalCopy(_model!.RuleLists, source, id) : null;
                var rows = await RuleCatalog.Load(source, id == 0 ? search.Text : "", id, page,
                    importing: before == null && existing == null);
                if (!dialog.IsVisible) return;
                panel.Children.Remove(results);
                panel.Children.Remove(preview);
                if (id == 0)
                {
                    panel.Children.Add(results);
                    results.ItemsSource = rows;
                    status.Text = $"Страница {page} · Найдено {rows.Length}";
                }
                else
                {
                    panel.Children.Add(preview);
                    var row = rows.Single();
                    var list = row.ToList(source, before?.Id);
                    if (before != null && list.Version < before.Version) throw new InvalidDataException("Источник вернул более старую версию.");
                    status.Text = $"{list.Name} · {row.PlatformLabel} · v{list.Version} · назначений при импорте не добавляется";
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
                    importKey = row.ImportKey;
                    pending = list;
                    accept.IsEnabled = true;
                }
            }
            catch (System.Net.Http.HttpRequestException ex) when (ex.HttpRequestError == System.Net.Http.HttpRequestError.SecureConnectionError)
            {
                status.Text = "Не удалось установить защищённое соединение. Проверьте адрес репозитория и доверие к сертификату в Windows.";
            }
            catch (Exception ex) { status.Text = "Не удалось загрузить список. " + ex.Message; }
            finally { tools.IsEnabled = true; view.IsEnabled = results.IsVisible && results.SelectedItem != null; }
        }
        dialog.Loaded += (_, _) => Load(before?.RemoteId ?? 0);
        dialog.ShowDialog();
    }
}
