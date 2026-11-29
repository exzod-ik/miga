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
    private readonly ListBox _details = new() { MaxHeight = double.PositiveInfinity };
    private readonly ScrollViewer _mapping = new()
    {
        Visibility = Visibility.Collapsed, MaxHeight = 115, VerticalScrollBarVisibility = ScrollBarVisibility.Auto
    };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0) };
    private readonly Button _review = new() { Content = "Предпросмотр", Padding = new Thickness(12, 6, 12, 6) };
    private readonly Button _confirm = new() { IsEnabled = false, Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 8, 0) };
    private readonly WrapPanel _buttons = new() { HorizontalAlignment = HorizontalAlignment.Right };
    private bool _working;

    private PackageExchangeWindow(Window owner, string title, string confirm)
    {
        Owner = owner;
        Title = title;
        Width = 740;
        Height = 510;
        MinWidth = 560;
        MinHeight = 390;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        _confirm.Content = confirm;
        _buttons.Children.Add(_review);
        _buttons.Children.Add(_confirm);
        _buttons.Children.Add(new Button { Content = "Отмена", IsCancel = true, Padding = new Thickness(12, 6, 12, 6) });
        var footer = new StackPanel();
        footer.Children.Add(_status);
        footer.Children.Add(_buttons);
        var grid = new DockPanel { Margin = new Thickness(20) };
        DockPanel.SetDock(_options, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        grid.Children.Add(_options);
        grid.Children.Add(footer);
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
        Content = grid;
        Closing += (_, e) => { if (_working) e.Cancel = true; };
    }

    private sealed record TargetChoice(int Index, string Label);

    internal static ExchangePreview? PreviewImport(Window owner, MainViewModel model, ExchangeContext context, UserPackage package)
    {
        var dialog = new PackageExchangeWindow(owner, "Импорт .miga", "Применить");
        var mode = new ComboBox
        {
            ItemsSource = new[] { "Дополнить мои настройки", "Заменить настройки профилей из файла" },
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
            Content = "Применить основной профиль и режим маршрутизации из файла",
            Visibility = package.Routing != null ? Visibility.Visible : Visibility.Collapsed,
            IsChecked = package.Routing != null && context.Current.Servers.Count == 0
        };
        dialog._options.Children.Add(new TextBlock { Text = $"Профилей: {package.Servers.Count} · " +
            (package.Legacy ? "персональный VPN-доступ" : $"пакет {package.Platform}") });
        var methods = new WrapPanel();
        foreach (var (label, picker) in new[] { ("Сопоставление профилей", matchingMode), ("Что сделать с настройками", mode) })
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
                Text = $"В файле: основной профиль «{sourcePrimary.Name}», режим {(sourceRouting.Split ? "раздельный" : "полный")}.",
                TextWrapping = TextWrapping.Wrap
            });
        }
        dialog._options.Children.Add(routing);
        var choices = context.Current.Servers.Select((server, index) => new TargetChoice(index,
            $"Местный · {UserPackageExchange.DisplayName(server)} · {server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End} · №{index + 1}"))
            .Concat(package.Servers.Select((row, index) => new TargetChoice(UserPackageExchange.NewTarget(index),
                $"Новый · {row.Name} · {row.Host}:{row.First}–{row.Last} · строка {index + 1}"))).ToArray();
        var selectors = new List<(DockPanel Line, ComboBox Picker)>();
        var mappingRows = new StackPanel();
        dialog._mapping.Content = mappingRows;
        var sourceLabels = package.Servers.Select((row, index) =>
            $"{index + 1}. {row.Name} · {row.Host}:{row.First}–{row.Last} · {(row.Invitation == null ? "Настройки" : "VPN-доступ")}").ToArray();
        foreach (string source in sourceLabels)
        {
            var line = new DockPanel { Margin = new Thickness(0, 1, 6, 3) };
            var picker = new ComboBox { ItemsSource = choices, DisplayMemberPath = nameof(TargetChoice.Label), Width = 250 };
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
                    picker.SelectedItem = choices.Single(choice => choice.Index == target);
            }
            dialog._mapping.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        }

        void Invalidate()
        {
            preview = null;
            scope.Text = (package.Legacy, mode.SelectedIndex) switch
            {
                (true, _) => "Приглашение добавит VPN-доступ новому профилю или подходящему профилю без доступа. Сохранённые реквизиты и правила останутся.",
                (false, 1) => "Правила выбранных целей заменятся правилами из файла. Реквизиты целей и остальные профили сохранятся.",
                _ => "К выбранным целям добавятся недостающие правила. Сохранённые правила, реквизиты и профили останутся."
            };
            dialog._confirm.IsEnabled = false;
            dialog._details.ItemsSource = sourceLabels;
            dialog._status.Text = string.Empty;
        }

        matchingMode.SelectionChanged += (_, _) => { UpdateMappingControls(); Invalidate(); };
        mode.SelectionChanged += (_, _) => Invalidate();
        routing.Checked += (_, _) => Invalidate();
        routing.Unchecked += (_, _) => Invalidate();
        foreach (var (_, picker) in selectors) picker.SelectionChanged += (_, _) => Invalidate();
        dialog._review.Click += async (_, _) =>
        {
            dialog.SetWorking(true);
            try
            {
                matching ??= await UserPackageExchange.MatchAsync(context.Current, package, model.ReadExchangeAccessAsync);
                UpdateMappingControls();
                var targets = selectors.Select((selection, index) =>
                    (!manual ? matching.Rows[index].Target : null) ?? (selection.Picker.SelectedItem as TargetChoice)?.Index).ToArray();
                if (targets.Any(target => target == null))
                {
                    dialog._details.ItemsSource = sourceLabels.Select((label, index) =>
                        $"{label} · {(targets[index] == null ? "выберите цель: " + matching.Rows[index].Reason : "цель определена")}").ToArray();
                    dialog._status.Text = "Выберите цели для оставшихся строк и снова откройте предпросмотр.";
                    return;
                }
                preview = await UserPackageExchange.PlanAsync(context.Current, package,
                    mode.SelectedIndex == 1, routing.IsChecked == true, model.ReadExchangeAccessAsync, targets, matching);
                var messages = preview.Changes.ToList();
                if (preview.ForeignApps > 0)
                    messages.Add($"Пропустить назначения приложений Android: {preview.ForeignApps}. Правила приложений Windows сохраняются.");
                if (messages.Count == 0) messages.Add("Настройки уже совпадают с пакетом.");
                var result = preview.Config;
                string primaryId = result.RoutingMode == "full" ? result.FullRoutingProfileId : result.PrimaryProfileId;
                var primary = result.Servers.FirstOrDefault(server => !string.IsNullOrWhiteSpace(primaryId) && server.ProfileId == primaryId);
                string primaryName = primary != null ? $"«{UserPackageExchange.DisplayName(primary)}»" : "не выбран";
                messages.Insert(0, $"После применения: основной профиль {primaryName}, режим {(result.RoutingMode == "split" ? "раздельный" : "полный")}.");
                dialog._details.ItemsSource = messages;
                dialog._status.Text = context.HasDraft ? "Черновик локальных настроек будет сохранён вместе с изменениями." :
                    preview.ApplyToEmptyService ? "Если служба уже работает без профилей, она применит это приглашение после импорта." :
                    "Если служба работает, примените сохранённые настройки отдельной кнопкой.";
            }
            catch (Exception error)
            {
                preview = null;
                dialog._status.Text = error.Message;
            }
            finally
            {
                dialog.SetWorking(false);
                dialog._confirm.IsEnabled = preview != null;
            }
        };
        dialog._confirm.Click += (_, _) => dialog.DialogResult = true;
        Invalidate();
        return dialog.ShowDialog() == true ? preview : null;
    }

    internal static PackageExchangeWindow CreateExport(Window owner, MainViewModel model, ClientConfig config, bool withAccess, Action saved)
    {
        var dialog = new PackageExchangeWindow(owner,
            withAccess ? "Поделиться текущим доступом" : "Поделиться настройками", "Сохранить файл…");
        var rows = new List<(ServerEntry Server, ToggleButton Select)>();
        var choices = new StackPanel();
        foreach (var server in config.Servers)
        {
            bool canShare = server.Enabled && !server.RequiresInvitation && !string.IsNullOrWhiteSpace(server.ProfileId);
            ToggleButton selector = withAccess
                ? new RadioButton { GroupName = "ShareSingleVpnAccess", IsEnabled = canShare }
                : new CheckBox();
            selector.Content = new TextBlock
            {
                Text = $"{UserPackageExchange.DisplayName(server)} · {server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End}" +
                    (withAccess && !canShare ? " · доступ недоступен" : ""),
                TextWrapping = TextWrapping.Wrap
            };
            selector.Margin = new Thickness(0, 2, 0, 2);
            choices.Children.Add(selector);
            rows.Add((server, selector));
        }
        if (!withAccess)
        {
            var all = new Button { Content = "Выбрать все", HorizontalAlignment = HorizontalAlignment.Left };
            all.Click += (_, _) => { foreach (var row in rows) row.Select.IsChecked = true; };
            dialog._options.Children.Add(all);
        }
        dialog._options.Children.Add(new ScrollViewer { Content = choices, MaxHeight = 145, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var routing = new CheckBox { Content = "Включить основной профиль и режим, если основной профиль выбран", IsChecked = true };
        if (!withAccess) dialog._options.Children.Add(routing);
        else
        {
            dialog._review.Visibility = Visibility.Collapsed;
            var available = rows.Where(row => row.Select.IsEnabled).Take(2).ToArray();
            if (available.Length == 1) available[0].Select.IsChecked = true;
        }
        var qrButton = new Button
        {
            Content = "Показать QR-код",
            Padding = new Thickness(12, 6, 12, 6),
            Margin = new Thickness(8, 0, 0, 0)
        };
        var copyButton = new Button
        {
            Content = "Скопировать приглашение", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0)
        };
        if (withAccess)
        {
            dialog._buttons.Children.Insert(1, qrButton);
            dialog._buttons.Children.Insert(2, copyButton);
            dialog._options.Children.Add(new TextBlock
            {
                Text = "Выберите один профиль. QR, текст и файл .miga передают только его VPN-доступ. Лимит подключений и отзыв общие с исходным приглашением.",
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 6, 0, 0)
            });
        }

        ServerEntry[] Selected() => rows.Where(row => row.Select.IsChecked == true && row.Select.IsEnabled)
            .Select(row => row.Server).ToArray();

        void Invalidate()
        {
            dialog._details.ItemsSource = null;
            var selectedCount = Selected().Length;
            dialog._confirm.IsEnabled = withAccess && selectedCount == 1;
            dialog._review.IsEnabled = selectedCount > 0;
            qrButton.IsEnabled = copyButton.IsEnabled = withAccess && selectedCount == 1;
            dialog._status.Text = string.Empty;
        }
        foreach (var row in rows)
        {
            row.Select.Checked += (_, _) => Invalidate();
            row.Select.Unchecked += (_, _) => Invalidate();
        }
        routing.Checked += (_, _) => Invalidate();
        routing.Unchecked += (_, _) => Invalidate();

        async Task ShareAccessAsync(bool qr)
        {
            if (Selected() is not [{ ProfileId: { Length: > 0 } id } profile]) return;
            bool canSave = dialog._confirm.IsEnabled;
            dialog.SetWorking(true);
            try
            {
                string invitation = await model.ReadExchangeAccessAsync(id);
                if (qr) ShowAccessQr(dialog, profile, InvitationWindow.CreateQrBitmap(invitation));
                else
                {
                    ProtocolV2Invitation.Parse(invitation);
                    Clipboard.SetText(invitation);
                    dialog._status.Text = "VPN-приглашение скопировано.";
                }
            }
            catch (DataTooLongException) { dialog._status.Text = "Приглашение слишком велико для QR-кода. Используйте текст или файл .miga."; }
            catch (Exception) { dialog._status.Text = "Не удалось открыть или передать сохранённый VPN-доступ."; }
            finally
            {
                dialog.SetWorking(false);
                dialog._confirm.IsEnabled = canSave;
            }
        }
        qrButton.Click += async (_, _) => await ShareAccessAsync(qr: true);
        copyButton.Click += async (_, _) => await ShareAccessAsync(qr: false);
        ServerEntry[] selected = [];
        dialog._review.Click += async (_, _) =>
        {
            selected = Selected();
            if (selected.Length == 0) return;
            dialog.SetWorking(true);
            try
            {
                var preview = UserPackageCodec.Decode(await UserPackageExchange.ExportAsync(config, selected, [],
                    routing.IsChecked == true, model.ReadExchangeAccessAsync));
                var details = selected.Select(server => $"{UserPackageExchange.DisplayName(server)} · " +
                    "Только настройки · " +
                    $"правил: {server.RedirectProcesses.Count + server.RedirectIps.Count + server.RedirectDomains.Count}").ToList();
                if (preview.Routing is { } mode)
                    details.Add($"Основной профиль: {preview.Servers.Single(server => server.Id == mode.Primary).Name} · " +
                        $"режим {(mode.Split ? "раздельный" : "полный")}");
                dialog._details.ItemsSource = details;
                dialog._status.Text = "Файл содержит настройки. VPN-доступ потребуется отдельно.";
                dialog._confirm.IsEnabled = true;
            }
            catch (Exception error) { dialog._status.Text = error.Message; }
            finally { dialog.SetWorking(false); }
        };
        dialog._confirm.Click += async (_, _) =>
        {
            string? profileId = withAccess && Selected() is [{ } profile] ? profile.ProfileId : null;
            if (withAccess && string.IsNullOrEmpty(profileId)) return;
            var picker = new SaveFileDialog
            {
                FileName = withAccess ? "miga-invitation.miga" : "miga-profiles.miga", DefaultExt = ".miga", AddExtension = true,
                Filter = withAccess ? "Приглашение MIGA (*.miga)|*.miga" : "Пользовательский пакет MIGA (*.miga)|*.miga"
            };
            if (picker.ShowDialog(dialog) != true) return;
            dialog.SetWorking(true);
            bool success = false;
            try
            {
                byte[] bytes;
                if (profileId != null)
                {
                    string invitation = await model.ReadExchangeAccessAsync(profileId);
                    ProtocolV2Invitation.Parse(invitation);
                    bytes = UserPackageCodec.Utf8.GetBytes(invitation);
                }
                else
                {
                    bytes = await UserPackageExchange.ExportAsync(config, selected, [],
                        routing.IsChecked == true, model.ReadExchangeAccessAsync);
                }
                string temporary = picker.FileName + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    await File.WriteAllBytesAsync(temporary, bytes);
                    File.Move(temporary, picker.FileName, overwrite: true);
                }
                finally { if (File.Exists(temporary)) File.Delete(temporary); }
                success = true;
                saved();
            }
            catch (Exception error) { dialog._status.Text = error.Message; }
            finally
            {
                dialog.SetWorking(false);
                dialog._confirm.IsEnabled = true;
            }
            if (success) dialog.DialogResult = true;
        };
        Invalidate();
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
            Text = "QR передаёт только VPN-доступ. Копия делит лимит подключений и отзыв с исходным приглашением. Показывайте QR только получателю.",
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
