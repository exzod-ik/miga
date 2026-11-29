using System.IO;
using System.Windows;
using System.Windows.Controls;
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
        grid.Children.Add(_details);
        Content = grid;
        Closing += (_, e) => { if (_working) e.Cancel = true; };
    }

    internal static ExchangePreview? PreviewImport(Window owner, MainViewModel model, ExchangeContext context, UserPackage package)
    {
        var dialog = new PackageExchangeWindow(owner, "Импорт .miga", "Применить");
        var mode = new ComboBox
        {
            ItemsSource = new[] { "Дополнить мои настройки", "Заменить настройки профилей из файла" },
            SelectedIndex = 0, MinWidth = 320, HorizontalAlignment = HorizontalAlignment.Left
        };
        var scope = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 6) };
        var routing = new CheckBox
        {
            Content = "Применить основной профиль и режим маршрутизации из файла",
            Visibility = package.Routing != null ? Visibility.Visible : Visibility.Collapsed,
            IsChecked = package.Routing != null && context.Current.Servers.Count == 0
        };
        dialog._options.Children.Add(new TextBlock { Text = $"Профилей: {package.Servers.Count} · " +
            (package.Legacy ? "персональный VPN-доступ" : $"пакет {package.Platform}") });
        dialog._options.Children.Add(new Label { Content = "Что сделать с настройками", Target = mode, Padding = new Thickness(0, 6, 0, 4) });
        dialog._options.Children.Add(mode);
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
        ExchangePreview? preview = null;
        void Invalidate()
        {
            preview = null;
            scope.Text = (package.Legacy, mode.SelectedIndex) switch
            {
                (true, 1) => "Входящий VPN-доступ заменит доступ совпавшего профиля. Сохранённые правила останутся.",
                (true, _) => "Приглашение добавит VPN-доступ. Если профиль уже имеет доступ, он сохранится.",
                (false, 1) => "У профилей из файла будут заменены правила и VPN-доступ, если файл его содержит. Остальные профили сохранятся.",
                _ => "Будут добавлены профили и недостающие правила из файла. Сохранённые правила и доступы останутся."
            };
            dialog._confirm.IsEnabled = false;
            dialog._details.ItemsSource = package.Servers.Select(server =>
                $"{server.Name} · {server.Host}:{server.First}–{server.Last} · {(server.Invitation == null ? "Только настройки" : "VPN-доступ")}").ToArray();
            dialog._status.Text = string.Empty;
        }

        mode.SelectionChanged += (_, _) => Invalidate();
        routing.Checked += (_, _) => Invalidate();
        routing.Unchecked += (_, _) => Invalidate();
        dialog._review.Click += async (_, _) =>
        {
            dialog.SetWorking(true);
            try
            {
                preview = await UserPackageExchange.PlanAsync(context.Current, package,
                    mode.SelectedIndex == 1, routing.IsChecked == true, model.ReadExchangeAccessAsync);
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

    internal static PackageExchangeWindow CreateExport(Window owner, MainViewModel model, ClientConfig config, ServerEntry? anchor, bool withAccess, Action saved)
    {
        var dialog = new PackageExchangeWindow(owner, "Поделиться профилями .miga", "Сохранить файл…");
        var rows = new List<(ServerEntry Server, CheckBox Include, CheckBox Access)>();
        var choices = new StackPanel();
        foreach (var server in config.Servers)
        {
            var line = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
            var include = new CheckBox
            {
                Content = new TextBlock
                {
                    Text = $"{UserPackageExchange.DisplayName(server)} · {server.ServerIp}:{server.ControlPorts.Start}–{server.ControlPorts.End}",
                    TextWrapping = TextWrapping.Wrap
                },
                IsChecked = anchor == null || server == anchor
            };
            var access = new CheckBox { Content = "Включить VPN-доступ", Visibility = withAccess ? Visibility.Visible : Visibility.Collapsed,
                IsChecked = withAccess && include.IsChecked == true && !server.RequiresInvitation && !string.IsNullOrWhiteSpace(server.ProfileId),
                IsEnabled = withAccess && include.IsChecked == true &&
                !server.RequiresInvitation && !string.IsNullOrWhiteSpace(server.ProfileId), Margin = new Thickness(14, 0, 0, 0) };
            DockPanel.SetDock(access, Dock.Right);
            line.Children.Add(access);
            line.Children.Add(include);
            choices.Children.Add(line);
            rows.Add((server, include, access));
        }
        dialog._options.Children.Add(new ScrollViewer { Content = choices, MaxHeight = 160, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var routing = new CheckBox { Content = "Включить основной профиль и режим, если основной профиль выбран", IsChecked = true };
        dialog._options.Children.Add(routing);
        var qrButton = new Button
        {
            Content = "Показать QR-код",
            Padding = new Thickness(12, 6, 12, 6),
            Margin = new Thickness(8, 0, 0, 0)
        };
        if (withAccess)
        {
            dialog._buttons.Children.Insert(1, qrButton);
            dialog._options.Children.Add(new TextBlock
            {
                Text = "Для QR отметьте VPN-доступ ровно одного включённого профиля. QR передаёт только VPN-доступ. Правила и настройки можно передать файлом .miga.",
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 6, 0, 0)
            });
        }

        bool AccessSelected((ServerEntry Server, CheckBox Include, CheckBox Access) row) =>
            row.Include.IsChecked == true && row.Access.IsChecked == true;

        ServerEntry? QrProfile()
        {
            var selectedAccess = rows.Where(AccessSelected).Take(2).ToArray();
            return selectedAccess.Length == 1 && selectedAccess[0].Server.Enabled ? selectedAccess[0].Server : null;
        }

        void Invalidate()
        {
            foreach (var row in rows)
            {
                row.Access.IsEnabled = withAccess && row.Include.IsChecked == true && !row.Server.RequiresInvitation &&
                    !string.IsNullOrWhiteSpace(row.Server.ProfileId);
                if (!row.Access.IsEnabled && row.Access.IsChecked == true) row.Access.IsChecked = false;
            }
            dialog._details.ItemsSource = null;
            dialog._confirm.IsEnabled = false;
            dialog._review.IsEnabled = rows.Any(row => row.Include.IsChecked == true && (!withAccess || row.Access.IsChecked == true));
            qrButton.IsEnabled = QrProfile() != null;
            dialog._status.Text = string.Empty;
        }
        foreach (var row in rows)
        {
            row.Include.Checked += (_, _) => Invalidate();
            row.Include.Unchecked += (_, _) => Invalidate();
            row.Access.Checked += (_, _) => Invalidate();
            row.Access.Unchecked += (_, _) => Invalidate();
        }
        routing.Checked += (_, _) => Invalidate();
        routing.Unchecked += (_, _) => Invalidate();
        qrButton.Click += async (_, _) =>
        {
            var profile = QrProfile();
            if (profile?.ProfileId is not { Length: > 0 } profileId) return;
            bool canSave = dialog._confirm.IsEnabled;
            dialog.SetWorking(true);
            try
            {
                string invitation = await model.ReadExchangeAccessAsync(profileId);
                ShowAccessQr(dialog, profile, InvitationWindow.CreateQrBitmap(invitation));
            }
            catch (DataTooLongException)
            {
                dialog._status.Text = "Приглашение слишком велико для QR-кода. Сохраните файл .miga.";
            }
            catch (Exception)
            {
                dialog._status.Text = "Не удалось открыть сохранённый VPN-доступ для QR-кода.";
            }
            finally
            {
                dialog.SetWorking(false);
                dialog._confirm.IsEnabled = canSave;
            }
        };
        ServerEntry[] selected = [];
        HashSet<ServerEntry> accessRequested = [];
        dialog._review.Click += async (_, _) =>
        {
            selected = rows.Where(row => row.Include.IsChecked == true).Select(row => row.Server).ToArray();
            accessRequested = rows.Where(AccessSelected).Select(row => row.Server).ToHashSet();
            dialog.SetWorking(true);
            try
            {
                var preview = UserPackageCodec.Decode(await UserPackageExchange.ExportAsync(config, selected, [],
                    routing.IsChecked == true, model.ReadExchangeAccessAsync));
                var details = selected.Select(server => $"{UserPackageExchange.DisplayName(server)} · " +
                    $"{(accessRequested.Contains(server) ? "VPN-доступ и настройки" : "Только настройки")} · " +
                    $"правил: {server.RedirectProcesses.Count + server.RedirectIps.Count + server.RedirectDomains.Count}").ToList();
                if (preview.Routing is { } mode)
                    details.Add($"Основной профиль: {preview.Servers.Single(server => server.Id == mode.Primary).Name} · " +
                        $"режим {(mode.Split ? "раздельный" : "полный")}");
                dialog._details.ItemsSource = details;
                dialog._status.Text = accessRequested.Count > 0
                    ? "Файл содержит VPN-реквизиты в открытом виде. Копия делит лимит сессий и отзыв с исходным приглашением."
                    : "Файл содержит настройки. VPN-доступ потребуется отдельно.";
                dialog._confirm.IsEnabled = true;
            }
            catch (Exception error) { dialog._status.Text = error.Message; }
            finally { dialog.SetWorking(false); }
        };
        dialog._confirm.Click += async (_, _) =>
        {
            var picker = new SaveFileDialog
            {
                FileName = "miga-profiles.miga", DefaultExt = ".miga", AddExtension = true,
                Filter = "Пользовательский пакет MIGA (*.miga)|*.miga"
            };
            if (picker.ShowDialog(dialog) != true) return;
            dialog.SetWorking(true);
            bool success = false;
            try
            {
                byte[] bytes = await UserPackageExchange.ExportAsync(config, selected, accessRequested,
                    routing.IsChecked == true, model.ReadExchangeAccessAsync);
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
            finally { dialog.SetWorking(false); }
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
        _buttons.IsEnabled = !value;
        if (value) _confirm.IsEnabled = false;
    }
}
