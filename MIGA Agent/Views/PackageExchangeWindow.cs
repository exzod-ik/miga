using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views.Dialogs;
using QRCoder.Exceptions;

namespace MIGA_Agent.Views;

internal sealed class PackageExchangeWindow : Window
{
    private readonly StackPanel _options = new() { Margin = new Thickness(0, 10, 0, 10) };
    private readonly ListBox _details = new() { Margin = new Thickness(0, 0, 0, 10) };
    private readonly ScrollViewer _mapping = new()
    {
        Visibility = Visibility.Collapsed, MaxHeight = 115, VerticalScrollBarVisibility = ScrollBarVisibility.Auto
    };
    private readonly NotificationCenter notifications;
    private readonly Button _confirm = new() { IsEnabled = false, Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 8, 0) };
    private readonly WrapPanel _buttons = new() { HorizontalAlignment = HorizontalAlignment.Right };
    private bool _working;

    private PackageExchangeWindow(Window owner, string title, string confirm, bool showPreview = true)
    {
        Owner = owner;
        Title = title;
        Width = 740;
        MinWidth = 560;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        _confirm.Content = confirm;
        _buttons.Children.Add(_confirm);
        _buttons.Children.Add(new Button { Content = "Отмена", IsCancel = true, Padding = new Thickness(12, 6, 12, 6) });
        var footer = new StackPanel();
        footer.Children.Add(_buttons);
        var grid = new DockPanel { Margin = new Thickness(20), LastChildFill = showPreview };
        DockPanel.SetDock(_options, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        grid.Children.Add(_options);
        grid.Children.Add(footer);
        Content = grid;
        if (showPreview)
        {
            Height = 510;
            MinHeight = 390;
            var item = new FrameworkElementFactory(typeof(TextBlock));
            item.SetBinding(TextBlock.TextProperty, new Binding());
            item.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
            _details.ItemTemplate = new DataTemplate { VisualTree = item };
            ScrollViewer.SetHorizontalScrollBarVisibility(_details, ScrollBarVisibility.Disabled);
            var body = new DockPanel();
            DockPanel.SetDock(_mapping, Dock.Top);
            body.Children.Add(_mapping);
            body.Children.Add(_details);
            grid.Children.Add(body);
            notifications = NotificationHost.Attach(this);
        }
        else
        {
            SizeToContent = SizeToContent.Height;
            var host = new NotificationHost { Margin = new Thickness(0) };
            footer.Children.Add(host);
            notifications = host.Center;
        }
        Closing += (_, e) => { if (_working) e.Cancel = true; };
    }

    private sealed record TargetChoice(int Index, string Label);

    internal static ExchangePreview? PreviewImport(Window owner, MainViewModel model, ExchangeContext context, UserPackage package)
    {
        var dialog = new PackageExchangeWindow(owner, "Импорт .miga", "Импортировать");
        var mode = new ComboBox
        {
            ItemsSource = new[] { "Дополнить мои настройки", "Заменить настройки серверов из файла" },
            SelectedIndex = 0, MinWidth = 275, HorizontalAlignment = HorizontalAlignment.Left
        };
        var matchingMode = new ComboBox
        {
            ItemsSource = new[] { "Автоматически", "Вручную" }, SelectedIndex = 0, MinWidth = 155,
            HorizontalAlignment = HorizontalAlignment.Left, Name = "PackageMatchingMode"
        };
        mode.Name = "PackageApplyMode";
        var scope = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 6) };
        var routing = new CheckBox
        {
            Content = "Применить основной сервер и режим маршрутизации из файла",
            Visibility = package.Routing != null ? Visibility.Visible : Visibility.Collapsed,
            IsChecked = package.Routing != null && context.Current.Servers.Count == 0
        };
        dialog._options.Children.Add(new TextBlock { Text = $"Серверов: {package.Servers.Count} · " +
            (package.Legacy ? "персональный VPN-доступ" : $"пакет {package.Platform}") });
        var methods = new WrapPanel();
        foreach (var (label, picker) in new[] { ("Сопоставление серверов", matchingMode), ("Что сделать с настройками", mode) })
        {
            var field = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
            field.Children.Add(new Label { Content = label, Target = picker, Padding = new Thickness(0, 6, 0, 4) });
            field.Children.Add(picker);
            methods.Children.Add(field);
        }
        dialog._options.Children.Add(methods);
        dialog._options.Children.Add(scope);
        if (package.Routing is { } sourceRouting)
        {
            var sourcePrimary = package.Servers.Single(server => server.Id == sourceRouting.Primary);
            dialog._options.Children.Add(new TextBlock
            {
                Text = $"В файле: основной сервер «{sourcePrimary.Name}», режим {(sourceRouting.Split ? "раздельный" : "полный")}.",
                TextWrapping = TextWrapping.Wrap
            });
        }
        dialog._options.Children.Add(routing);
        var choices = context.Current.Servers.Select((server, index) => new TargetChoice(index,
            $"Местный · {UserPackageExchange.DisplayName(server)} · {server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End} · №{index + 1}"))
            .Concat(package.Servers.Select((row, index) => (row, index)).Where(entry => !entry.row.RoutesOnly)
                .Select(entry => new TargetChoice(UserPackageExchange.NewTarget(entry.index),
                    $"Новый · {entry.row.Name} · {entry.row.Host}:{entry.row.First}–{entry.row.Last} · строка {entry.index + 1}"))).ToArray();
        var selectors = new List<(DockPanel Line, ComboBox Picker)>();
        var mappingRows = new StackPanel();
        dialog._mapping.Content = mappingRows;
        var sourceLabels = package.Servers.Select((row, index) =>
            $"{index + 1}. {row.Name} · {row.Host}:{row.First}–{row.Last} · {(row.Invitation == null ? "Настройки" : "VPN-доступ")}").ToArray();
        for (int i = 0; i < sourceLabels.Length; i++)
        {
            string source = sourceLabels[i];
            var line = new DockPanel { Margin = new Thickness(0, 1, 6, 3) };
            var targets = package.Servers[i].RoutesOnly
                ? choices.Where(choice => choice.Index >= 0).Append(new(UserPackageExchange.SkipRouteTarget, "Пропустить маршруты")).ToArray()
                : choices;
            var picker = new ComboBox { ItemsSource = targets, DisplayMemberPath = nameof(TargetChoice.Label), Width = 250 };
            var label = new Label { Target = picker, Content = new TextBlock { Text = source, TextWrapping = TextWrapping.Wrap } };
            System.Windows.Automation.AutomationProperties.SetName(picker, $"Цель для {source}");
            DockPanel.SetDock(picker, Dock.Right);
            line.Children.Add(picker);
            line.Children.Add(label);
            mappingRows.Children.Add(line);
            selectors.Add((line, picker));
        }
        ExchangeMatching? matching = null;
        ExchangePreview? preview = null;
        bool manual = false;
        void UpdateMappingControls()
        {
            manual = matchingMode.SelectedIndex == 1;
            bool show = false;
            for (int i = 0; i < selectors.Count; i++)
            {
                var (line, picker) = selectors[i];
                bool needsChoice = manual || matching?.Rows[i] is { Target: null };
                line.Visibility = needsChoice ? Visibility.Visible : Visibility.Collapsed;
                show |= needsChoice;
                if (manual && picker.SelectedItem == null && matching?.Rows[i].Target is { } target)
                    picker.SelectedItem = ((TargetChoice[])picker.ItemsSource).Single(choice => choice.Index == target);
            }
            dialog._mapping.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        }

        bool closed = false;
        bool running = false;
        bool refreshRequested = false;

        Task<string> ReadAccessAsync(string id) => dialog.Dispatcher.InvokeAsync(() =>
            closed ? throw new OperationCanceledException() : model.ReadExchangeAccessAsync(id)).Task.Unwrap();

        void ShowPreview(ExchangePreview resultPlan)
        {
            var messages = resultPlan.Changes.ToList();
            if (resultPlan.Theme is { } theme && theme != ThemePreference.Selected)
                messages.Add($"Тема: {ConfigurationExchangePage.ThemeLabel(ThemePreference.Selected)} → {ConfigurationExchangePage.ThemeLabel(theme)}");
            messages.AddRange(resultPlan.Unchanged.Select(item => $"Без изменений: {item}"));
            messages.AddRange(resultPlan.Skipped.Select(item => $"Будет пропущено: {item}"));
            if (resultPlan.ForeignApps > 0)
                messages.Add($"Пропустить назначения приложений Android: {resultPlan.ForeignApps}. Правила приложений Windows сохраняются.");
            if (messages.Count == 0) messages.Add("Настройки уже совпадают с пакетом.");
            var result = resultPlan.Config;
            string primaryId = result.RoutingMode == "full" ? result.FullRoutingProfileId : result.PrimaryProfileId;
            var primary = result.Servers.FirstOrDefault(server => !string.IsNullOrWhiteSpace(primaryId) && server.ProfileId == primaryId);
            string primaryName = primary != null ? $"«{UserPackageExchange.DisplayName(primary)}»" : "не выбран";
            messages.Insert(0, $"После применения: основной сервер {primaryName}, режим {(result.RoutingMode == "split" ? "раздельный" : "полный")}.");
            dialog._details.ItemsSource = messages;
            preview = resultPlan;
            dialog._confirm.IsEnabled = true;
        }

        async Task CalculateAsync()
        {
            if (matching == null)
            {
                matching = await Task.Run(() => UserPackageExchange.MatchAsync(context.Current, package, ReadAccessAsync));
                if (closed) return;
                UpdateMappingControls();
                refreshRequested = false;
            }
            var targets = selectors.Select((selection, index) =>
                (!manual ? matching.Rows[index].Target : null) ?? (selection.Picker.SelectedItem as TargetChoice)?.Index).ToArray();
            if (targets.Any(target => target == null))
            {
                dialog._details.ItemsSource = sourceLabels.Select((label, index) =>
                    $"{label} · {(targets[index] == null ? "выберите цель: " + matching.Rows[index].Reason : "цель определена")}").ToArray();
                return;
            }
            bool replace = mode.SelectedIndex == 1;
            bool applyRouting = routing.IsChecked == true;
            var plan = await Task.Run(() => UserPackageExchange.PlanAsync(context.Current, package,
                replace, applyRouting, ReadAccessAsync, targets, matching));
            if (!closed && !refreshRequested) ShowPreview(plan);
        }

        async Task RefreshAsync()
        {
            running = true;
            while (refreshRequested && !closed)
            {
                await Task.Yield();
                if (closed) break;
                refreshRequested = false;
                try
                {
                    await CalculateAsync();
                }
                catch (Exception error)
                {
                    if (!closed && !refreshRequested)
                        dialog._details.ItemsSource = new[] { $"Не удалось подготовить импорт. {error.Message}" };
                }
            }
            running = false;
        }

        void RefreshPreview()
        {
            if (closed) return;
            preview = null;
            scope.Text = (package.Legacy, mode.SelectedIndex) switch
            {
                (true, _) => "Приглашение добавит VPN-доступ новому или подходящему сохранённому серверу без доступа. Сохранённые реквизиты и правила останутся.",
                (false, 1) => "Правила выбранных серверов заменятся правилами из файла. Реквизиты и остальные серверы сохранятся.",
                _ => "К выбранным серверам добавятся недостающие правила. Сохранённые правила, реквизиты и серверы останутся."
            };
            dialog._confirm.IsEnabled = false;
            dialog._details.ItemsSource = new[] { "Подготовка предпросмотра…" };
            refreshRequested = true;
            if (!running) _ = RefreshAsync();
        }

        dialog.Loaded += (_, _) => RefreshPreview();
        dialog.Closed += (_, _) => closed = true;
        matchingMode.SelectionChanged += (_, _) => { UpdateMappingControls(); RefreshPreview(); };
        mode.SelectionChanged += (_, _) => RefreshPreview();
        routing.Checked += (_, _) => RefreshPreview();
        routing.Unchecked += (_, _) => RefreshPreview();
        foreach (var (_, picker) in selectors) picker.SelectionChanged += (_, _) => RefreshPreview();
        dialog._confirm.Click += (_, _) => { if (preview != null) dialog.DialogResult = true; };
        return dialog.ShowDialog() == true ? preview : null;
    }

    internal static PackageExchangeWindow ShareAccess(Window owner, MainViewModel model, ServerEntry server, Action saved,
        Func<Task<string>>? readAccess = null)
    {
        var dialog = new PackageExchangeWindow(owner, "Поделиться текущим доступом", "Сохранить файл…", showPreview: false);
        dialog._options.Children.Add(new TextBlock
        {
            Text = $"{UserPackageExchange.DisplayName(server)} · {server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End}",
            TextWrapping = TextWrapping.Wrap
        });
        var qr = new Button { Content = "Показать QR-код", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0) };
        var copy = new Button { Content = "Скопировать приглашение", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0) };
        dialog._buttons.Children.Insert(0, qr);
        dialog._buttons.Children.Insert(1, copy);
        dialog._options.Children.Add(new TextBlock
        {
            Text = "QR, текст и файл .miga передают доступ к этому серверу. Лимит подключений и отзыв общие с исходным приглашением.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0)
        });
        bool canShare = (server.Enabled || readAccess != null) && !server.RequiresInvitation &&
            !string.IsNullOrWhiteSpace(server.ProfileId);
        qr.IsEnabled = copy.IsEnabled = dialog._confirm.IsEnabled = canShare;

        async Task SendAsync(Func<string, Task> send)
        {
            dialog.SetWorking(true);
            try
            {
                string invitation = await (readAccess?.Invoke() ?? model.ReadExchangeAccessAsync(server.ProfileId!));
                ProtocolInvitation.Parse(invitation);
                await send(invitation);
            }
            catch (DataTooLongException) { dialog.notifications.Show("Приглашение", "Приглашение слишком велико для QR-кода. Используйте текст или файл .miga.", NotificationKind.Warning); }
            catch (Exception) { dialog.notifications.Show("Приглашение", "Не удалось открыть или передать сохранённый VPN-доступ.", NotificationKind.Error); }
            finally
            {
                dialog.SetWorking(false);
                dialog._confirm.IsEnabled = canShare;
            }
        }

        qr.Click += async (_, _) => await SendAsync(invitation =>
        {
            ShowAccessQr(dialog, server, InvitationWindow.CreateQrBitmap(invitation));
            return Task.CompletedTask;
        });
        copy.Click += async (_, _) => await SendAsync(invitation =>
        {
            Clipboard.SetText(invitation);
            dialog.notifications.Show("Приглашение", "VPN-приглашение скопировано.", NotificationKind.Success);
            return Task.CompletedTask;
        });
        dialog._confirm.Click += async (_, _) =>
        {
            var picker = new SaveFileDialog
            {
                FileName = "miga-invitation.miga", DefaultExt = ".miga", AddExtension = true,
                Filter = "Приглашение MIGA (*.miga)|*.miga"
            };
            if (picker.ShowDialog(dialog) != true) return;
            bool success = false;
            await SendAsync(async invitation =>
            {
                await UserPackageExchange.SaveFileAsync(picker.FileName, UserPackageCodec.Utf8.GetBytes(invitation));
                saved();
                success = true;
            });
            if (success) dialog.DialogResult = true;
        };
        return dialog;
    }

    private static void ShowAccessQr(Window owner, ServerEntry profile, BitmapSource bitmap)
    {
        var image = new Image { Source = bitmap, Stretch = Stretch.Uniform, MaxWidth = 360, MaxHeight = 360 };
        RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.NearestNeighbor);
        var body = new StackPanel { Margin = new Thickness(16) };
        body.Children.Add(new TextBlock
        {
            Text = $"{UserPackageExchange.DisplayName(profile)} · {profile.ServerIp}:{profile.ControlPorts.Start}–{profile.ControlPorts.End}",
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap
        });
        body.Children.Add(new TextBlock
        {
            Text = "QR передаёт приглашение к этому серверу. Копия делит лимит подключений и отзыв с исходным приглашением. Показывайте QR только получателю.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 8, 0, 8)
        });
        body.Children.Add(image);
        var close = new Button { Content = "Закрыть", IsCancel = true, IsDefault = true, HorizontalAlignment = HorizontalAlignment.Right };
        var panel = new DockPanel();
        close.Margin = new Thickness(16, 4, 16, 16);
        DockPanel.SetDock(close, Dock.Bottom);
        panel.Children.Add(close);
        panel.Children.Add(new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });

        var dialog = new Window
        {
            Owner = owner,
            Title = "QR-код текущего VPN-доступа",
            Width = 470,
            MinWidth = 300,
            MaxHeight = SystemParameters.WorkArea.Height,
            SizeToContent = SizeToContent.Height,
            ShowInTaskbar = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Content = panel
        };
        try { dialog.ShowDialog(); }
        finally { image.Source = null; }
    }

    private void SetWorking(bool value)
    {
        _working = value;
        _options.IsEnabled = !value;
        _mapping.IsEnabled = !value;
        _buttons.IsEnabled = !value;
        if (value) _confirm.IsEnabled = false;
    }
}
