using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

internal static class HomeRoutingTests
{
    internal static async Task RunAsync(string directory)
    {
        await ConfigurationTransactionTests.RunAsync(directory);
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        try
        {
            await CheckServerStatusesAsync(directory);
            await CheckFullStatusesAsync(directory);
            await CheckFailureDetailsAsync(directory);
            await CheckStartupSessionAsync(directory);
            await CheckCardAsync(directory, 0);
            await CheckCardAsync(directory, 1);
            await CheckSwitchAndRulesAsync(directory);
            await CheckCorruptHomeConfigAsync(directory);
        }
        finally
        {
            resources.Remove(pages);
            resources.Remove(fluent);
        }
    }

    private static async Task CheckServerStatusesAsync(string directory)
    {
        var storage = new ClientConfigService(Path.Combine(directory, "server-statuses.json"));
        var first = Profile('a', "First");
        var second = Profile('b', "Second");
        first.ServerIp = second.ServerIp = "192.0.2.10";
        var unused = new ServerEntry { ProfileId = new string('c', 32), ServerIp = "unused.example.org" };
        await storage.SaveAsync(new ClientConfig { RoutingMode = "split", PrimaryProfileId = first.ProfileId!, Servers = [first, second, unused] });
        var calls = new List<string>();
        ProfileSessionStatus? status = new("unavailable");
        var profiles = new Profiles
        {
            ReadSession = id =>
            {
                calls.Add(id);
                return id == first.ProfileId ? new("ready") { Protocol = "2.1" } : status ?? throw new IOException();
            }
        };
        var service = new SimulatedRuntime(ServiceControllerStatus.Running);
        var model = new MainViewModel(service, storage, DispatchProxy.Create<IDialogService, TestDialogs>(), profiles);
        await model.Initialization;
        var a = model.Servers.Single(server => server.ProfileId == first.ProfileId);
        var b = model.Servers.Single(server => server.ProfileId == second.ProfileId);
        Check(a.DisplayedConnectionStatus == "Подключено · Протокол 2.1" && b.DisplayedConnectionStatus == "Недоступно · Протокол —" &&
            a.ConnectionIndicator == "Ready" && b.ConnectionIndicator == "Unavailable" && model.HomeSessionText == "Часть маршрутов недоступна", "independent split profile statuses and home summary");
        Check(model.Servers.Single(server => server.ProfileId == unused.ProfileId).DisplayedConnectionStatus == "Не используется · Протокол —", "unused split profile");
        Check(calls.Count == 2 && calls.Distinct().Count() == 2, "duplicate split status reads");
        var window = new MainWindow(model, new NotificationCenter(), DispatchProxy.Create<IDialogService, TestDialogs>());
        try
        {
            window.Show();
            ((RadioButton)window.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await LayoutAsync(window);
            var table = (ScrollViewer)window.FindName("VpnTable");
            var card = (ScrollViewer)window.FindName("VpnCard");
            foreach (var server in new[] { a, b })
            {
                var color = server == a ? Colors.Green : Colors.Red;
                CheckIndicator(table, server, color);
                ServerButton(table, server).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await LayoutAsync(window);
                CheckIndicator(card, server, color);
                ((Button)window.FindName("ServersBack")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await LayoutAsync(window);
            }
        }
        finally { window.Close(); }
        foreach (var (reply, text) in new (ProfileSessionStatus?, string)[]
        {
            (new("ready") { Protocol = "2.0" }, "Подключено · Протокол 2.0"),
            (new("ready") { Protocol = "2.1", Generation = 1 }, "Подключено · Протокол 2.1"),
            (new("recovering") { Protocol = "2.1", Generation = 1 }, "Восстановление… · Протокол 2.1"),
            (new("ready") { Protocol = "3.0", Generation = 3, Stage = "ready" }, "Подключено · Протокол 3.0"),
            (new("recovering") { Protocol = "3.0", Generation = 3, Stage = "probe" }, "Восстановление… · Протокол 3.0"),
            (new("recovering") { Protocol = "3.0", Stage = "probe" }, "Восстановление… · Протокол —"),
            (new("connecting") { Protocol = "3.0", Stage = "commit" }, "Подключение… · Протокол —"),
            (new("unavailable") { Protocol = "3.0", Stage = "failed" }, "Недоступно · Протокол —"),
            (new("ready") { Protocol = "3.0", Generation = 4, Stage = "ready" }, "Подключено · Протокол 3.0"),
            (null, "Нет данных · Протокол —"),
            (new("ready") { Protocol = "2.1", Generation = 2 }, "Подключено · Протокол 2.1"),
            (new("recovering"), "Восстановление… · Протокол —")
        })
        {
            calls.Clear();
            status = reply;
            await model.RefreshHomeAsync();
            Check(a.DisplayedConnectionStatus == "Подключено · Протокол 2.1" && b.DisplayedConnectionStatus == text, text);
            Check(b.ConnectionIndicator == (reply?.State switch { "ready" => "Ready", "unavailable" => "Unavailable", _ => "Pending" }), "profile indicator " + text);
            Check(calls.Count == 2 && calls.Distinct().Count() == 2, "duplicate refresh reads");
        }
    }

    private static async Task CheckFullStatusesAsync(string directory)
    {
        var storage = new ClientConfigService(Path.Combine(directory, "full-statuses.json"));
        var first = Profile('a', "First");
        var second = Profile('b', "Second");
        var disabled = Profile('c', "Disabled");
        disabled.Enabled = false;
        var incomplete = new ServerEntry { ServerIp = "export.example.org", Enabled = false, RequiresInvitation = true };
        await storage.SaveAsync(new ClientConfig { RoutingMode = "full", FullRoutingProfileId = first.ProfileId!,
            PrimaryProfileId = first.ProfileId!, Servers = [first, second, disabled, incomplete] });
        var calls = new List<string>();
        var service = new SimulatedRuntime(ServiceControllerStatus.Running);
        var model = new MainViewModel(service, storage, DispatchProxy.Create<IDialogService, TestDialogs>(),
            new Profiles(id => { calls.Add(id); return Task.FromResult("ready"); }));
        await model.Initialization;
        var selected = model.Servers.Single(server => server.ProfileId == first.ProfileId);
        Check(selected.DisplayedConnectionStatus == "Подключено · Протокол —" && calls.SequenceEqual([first.ProfileId!]), "full routing poll");
        Check(model.Servers.Single(server => server.ProfileId == second.ProfileId).DisplayedConnectionStatus == "Не используется · Протокол —", "inactive full profile");
        Check(model.Servers.Single(server => server.ProfileId == disabled.ProfileId).DisplayedConnectionStatus == "Отключено в настройках · Протокол —", "disabled profile");
        Check(model.Servers.Single(server => server.RequiresInvitation).DisplayedConnectionStatus == "Не настроен: добавьте приглашение · Протокол —", "missing invitation");
        var window = new MainWindow(model, new NotificationCenter(), DispatchProxy.Create<IDialogService, TestDialogs>());
        try
        {
            window.Show();
            await LayoutAsync(window);
            calls.Clear();
            ((RadioButton)window.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await LayoutAsync(window);
            await WaitUntilAsync(() => calls.Count > 0);
            Check(calls.SequenceEqual([first.ProfileId!]), "opening servers must refresh one active profile");
            var table = (ScrollViewer)window.FindName("VpnTable");
            CheckIndicator(table, selected, Colors.Green);
            CheckIndicator(table, model.Servers.Single(server => server.ProfileId == second.ProfileId), Colors.Gray);
            CheckIndicator(table, model.Servers.Single(server => server.RequiresInvitation), Colors.Yellow);
            var open = ServerButton(table, selected);
            open.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await LayoutAsync(window);
            var card = (ScrollViewer)window.FindName("VpnCard");
            CheckIndicator(card, selected, Colors.Green);
            window.Resources["MigaConnectionReadyBrush"] = Brushes.Blue;
            await LayoutAsync(window);
            CheckIndicator(card, selected, Colors.Blue);
            Check(calls.Count == 1, "opening card duplicated status poll");
            service.Stop();
            await WaitUntilAsync(() => selected.DisplayedConnectionStatus == "Служба остановлена · Протокол —");
            await LayoutAsync(window);
            CheckIndicator(card, selected, Colors.Gray);
        }
        finally { window.Close(); }
        Check(selected.DisplayedConnectionStatus == "Служба остановлена · Протокол —" && calls.Count == 1, "stopped profile");
    }

    private static Button ServerButton(ScrollViewer table, ServerTabViewModel server) =>
        Visuals(table).OfType<Button>().Single(button => button.DataContext == server &&
            System.Windows.Automation.AutomationProperties.GetName(button) == server.DisplayName);

    private static void CheckIndicator(DependencyObject root, ServerTabViewModel server, Color color)
    {
        Check(Visuals(root).OfType<System.Windows.Shapes.Ellipse>().Any(dot => dot.IsVisible && dot.DataContext == server &&
            dot.ActualWidth == 10 && dot.ActualHeight == 10 && dot.Fill is SolidColorBrush fill && fill.Color == color) &&
            Visuals(root).OfType<TextBlock>().Any(block => block.IsVisible && block.DataContext == server &&
                block.Text == server.DisplayedConnectionStatus), "status indicator: " + server.DisplayedConnectionStatus);
    }

    private static async Task CheckFailureDetailsAsync(string directory)
    {
        var storage = new ClientConfigService(Path.Combine(directory, "connection-details.json"));
        var first = Profile('a', "First");
        var second = Profile('b', "Second");
        await storage.SaveAsync(new ClientConfig { RoutingMode = "split", PrimaryProfileId = first.ProfileId!, Servers = [first, second] });
        ProfileSessionStatus? reply = new("unavailable", Reason: "invitation_busy", RetryAfterMs: 1501);
        var profiles = new Profiles
        {
            ReadSession = id => id == first.ProfileId ? reply ?? throw new IOException() : new("recovering", Reason: "login_timeout")
        };
        var model = new MainViewModel(new SimulatedRuntime(ServiceControllerStatus.Running), storage,
            DispatchProxy.Create<IDialogService, TestDialogs>(), profiles);
        await model.Initialization;
        var a = model.Servers.Single(server => server.ProfileId == first.ProfileId);
        var b = model.Servers.Single(server => server.ProfileId == second.ProfileId);
        var window = new MainWindow(model, new NotificationCenter(), DispatchProxy.Create<IDialogService, TestDialogs>());
        try
        {
            window.Show();
            ((RadioButton)window.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await LayoutAsync(window);
            var table = (ScrollViewer)window.FindName("VpnTable");
            var open = ServerButton(table, a);
            Check(!Visuals(table).OfType<TextBlock>().Any(block => block.IsVisible && block.Text.Contains("Повтор через")), "retry leaked into server list");
            const string details = "Достигнут лимит одновременных подключений по приглашению. Повтор через 2 с.";
            var tip = open.ToolTip as ToolTip ?? new ToolTip { Content = open.ToolTip };
            tip.PlacementTarget = open;
            tip.IsOpen = true;
            try
            {
                await LayoutAsync(window);
                bool TipShows(string text) => Visuals(tip).OfType<TextBlock>().Any(block => block.IsVisible && block.Text == text);
                Check(TipShows(details), "missing retry in row tooltip");
                reply = reply with { RetryAfterMs = 1000 };
                await model.RefreshHomeAsync();
                Check(TipShows("Достигнут лимит одновременных подключений по приглашению. Повтор через 1 с."), "open tooltip did not refresh");
                reply = reply with { RetryAfterMs = 1501 };
                await model.RefreshHomeAsync();
            }
            finally { tip.IsOpen = false; }
            open.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await LayoutAsync(window);
            var card = (ScrollViewer)window.FindName("VpnCard");
            bool CardShows(string text) => Visuals(card).OfType<TextBlock>().Any(block => block.IsVisible && block.Text == text);
            Check(CardShows(details), "missing invitation retry in card");
            var explanation = Visuals(card).OfType<TextBlock>().Single(block => block.Text == details);
            foreach (var (width, height) in new[] { (1000d, 570d), (window.MinWidth, window.MinHeight) })
            {
                window.Width = width;
                window.Height = height;
                await LayoutAsync(window);
                var bottom = explanation.TranslatePoint(new Point(0, explanation.ActualHeight), card).Y;
                Check(bottom <= card.ViewportHeight, $"failure details below viewport {bottom} > {card.ViewportHeight}");
            }
            var toggle = Visuals(card).OfType<ToggleButton>().Single(button =>
                System.Windows.Automation.AutomationProperties.GetName(button) == "Активный сервер");
            var position = toggle.TranslatePoint(new Point(), card);
            reply = new("unavailable");
            await model.RefreshHomeAsync();
            await LayoutAsync(window);
            Check(toggle.TranslatePoint(new Point(), card) == position, "failure details moved server toggle");
            var home = model.HomeSessionText;
            foreach (var (reason, expected) in new[]
            {
                ("encode", "Не удалось сформировать запрос на подключение."),
                ("invalid_identity", "Не удалось сформировать данные для идентификации клиента."),
                ("noise_start", "Не удалось начать защищённое соединение."),
                ("noise_reply", "Не удалось проверить ответ сервера при установке защищённого соединения."),
                ("resume_mismatch", "Параметры восстановленного соединения не совпадают с прежними."),
                ("unrecognized_failure", null)
            })
            {
                reply = ProfileService.ParseSessionStatus(System.Text.Json.JsonSerializer.SerializeToElement(
                    new { ok = true, state = "unavailable", protocol = "3.0", reason }));
                await model.RefreshHomeAsync();
                Check(a.ConnectionDetails == expected && (expected == null || CardShows(expected)) &&
                    model.HomeSessionText == home, reason);
            }
            Check(b.ConnectionDetails == "Сервер не ответил вовремя при входе.", "independent login timeout without retry");
            foreach (var (reason, expected) in new[]
            {
                ("invitation_limit", "Достигнут лимит одновременных подключений по приглашению."),
                ("server_limit", "Достигнут лимит подключений к серверу."),
                ("server_busy", "Достигнут лимит подключений к серверу."),
                ("allocate_denied", "Сервер отказал в выделении ресурсов для подключения."),
                ("binding_denied", "Сервер отклонил привязку канала."),
                ("probe_timeout", "Сервер не ответил вовремя при проверке связи."),
                ("commit_unknown", "Не удалось подтвердить установку соединения."),
                ("commit_expired", "Истёк срок подтверждения соединения."),
                ("channel_expired", "Истёк срок действия канала."),
                ("allocation_expired", "Истёк срок выделения ресурсов для подключения."),
                ("renewal_timeout", "Сервер не ответил вовремя при продлении соединения.")
            })
            {
                reply = new("connecting", Reason: reason);
                await model.RefreshHomeAsync();
                Check(a.ConnectionDetails == expected && CardShows(expected), reason);
            }
            foreach (ProfileSessionStatus? next in new ProfileSessionStatus?[] { new("unavailable"), null, new("ready") })
            {
                reply = new("unavailable", Reason: "invitation_busy", RetryAfterMs: 1501);
                await model.RefreshHomeAsync();
                Check(CardShows(details), "retry did not return");
                reply = next;
                await model.RefreshHomeAsync();
                Check(a.ConnectionDetails == null && !CardShows(details), "stale or invented failure details");
            }
        }
        finally { window.Close(); }
    }

    private static async Task CheckStartupSessionAsync(string directory)
    {
        var storage = new ClientConfigService(Path.Combine(directory, "home-startup.json"));
        var profile = Profile('a', "First");
        await storage.SaveAsync(new ClientConfig { PrimaryProfileId = profile.ProfileId!, Servers = [profile] });
        var query = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var reply = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        string state = "ready";
        var profiles = new Profiles(id =>
        {
            if (query.TrySetResult(id)) return reply.Task;
            return Task.FromResult(state);
        });
        var service = new SimulatedRuntime(ServiceControllerStatus.Running);
        var alerts = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(service, storage, alerts, profiles);
        try
        {
            Check(await query.Task.WaitAsync(TimeSpan.FromSeconds(5)) == profile.ProfileId,
                "startup did not query the active profile without a window timer");
            Check(model.HomeDisplaySessionText == "Проверка состояния…" && !model.HomeSessionConfirmed,
                "pending startup query did not show status checking");
        }
        finally { reply.TrySetResult("ready"); }
        await model.Initialization;
        Check(model.HomeSessionConfirmed && model.HomeDisplaySessionText.StartsWith("Подключено", StringComparison.Ordinal),
            "startup did not display the existing ready session");

        foreach (var reason in new[] { "Missing", "Conflict", "Incompatible", "SetupFailed", "ReaderStopped", "Lost" })
        {
            service.Capture = LocalServiceManager.ParseTunnelStatus("42:8:4:0:" + reason, 42).Capture;
            await model.RefreshHomeAsync();
            Check(!model.HomeSessionConfirmed && model.HomeIndicator == "Red" &&
                model.HomeDisplaySessionText.Contains("Ошибка драйвера") && model.HomeDisplaySessionText.Contains("напрямую"),
                "a ready VPS masked a capture failure");
        }
        await model.RefreshHomeAsync();
        Check(((TestDialogs)alerts).Warnings.Count == 1, "repeated warnings during one outage");
        service.Capture = CaptureState.WaitingNetwork;
        await model.RefreshHomeAsync();
        Check(model.HomeIndicator == "Yellow" && model.HomeDisplaySessionText == "Ожидание сети", "missing network");
        service.Capture = CaptureState.Healthy;
        await model.RefreshHomeAsync();
        Check(model.HomeSessionConfirmed && model.HomeIndicator == "Green", "capture did not recover");
        state = "connecting";
        await model.RefreshHomeAsync();
        Check(model.HomeDisplaySessionText == "Подключение…" && model.HomeIndicator == "Yellow", "connecting");
        await model.HomeToggleCommand.ExecuteAsync(null);
        Check(model.HomeIndicator == "White" && model.HomeDisplaySessionText == "Отключено пользователем", "disconnect");
    }

    private static async Task CheckCorruptHomeConfigAsync(string directory)
    {
        string path = Path.Combine(directory, "home-corrupt.json");
        var storage = new ClientConfigService(path);
        await storage.SaveAsync(new ClientConfig { Servers = [Profile('a', "First"), Profile('b', "Second")] });
        var dialogs = DispatchProxy.Create<IDialogService, global::TestDialogs>();
        var errors = ((global::TestDialogs)(object)dialogs).Errors;
        var model = new MainViewModel(new SimulatedRuntime(ServiceControllerStatus.Stopped), storage, dialogs, new Profiles());
        await model.Initialization;
        await File.WriteAllTextAsync(path, "{ invalid config");
        await model.HomeToggleCommand.ExecuteAsync(null);
        Check(await model.ChooseHomeProfileAsync(model.HomeProfiles.Last()), "editing a profile unexpectedly accessed the disk");
        Check(!await model.SaveAndApplyConfigurationAsync() && errors.Count == 2 &&
            errors.All(error => error.Contains("некорректный JSON")) &&
            (await File.ReadAllTextAsync(path)) == "{ invalid config", "Home overwrote a corrupt config");
        var beforeReload = LocalServiceManager.ParseTunnelStatus("42:8:4:13", 42);
        LocalServiceManager.CheckReloadStatus(beforeReload, beforeReload);
        LocalServiceManager.CheckReloadStatus(beforeReload, LocalServiceManager.ParseTunnelStatus("42:9:4:0", 42));
        foreach (var failure in new[] { "42:9:4:13", "42:9:4:29", "42:9:1:0" })
        {
            bool rejected = false;
            try { LocalServiceManager.CheckReloadStatus(beforeReload, LocalServiceManager.ParseTunnelStatus(failure, 42)); }
            catch (InvalidOperationException) { rejected = true; }
            Check(rejected, "failed reload must be reported before timing out");
        }
        Check(LocalServiceManager.ParseTunnelStatus("42:7:1:0", 42).State == ServiceControllerStatus.Stopped &&
            LocalServiceManager.ParseTunnelStatus("42:8:2:0", 42).State == ServiceControllerStatus.StartPending &&
            LocalServiceManager.ParseTunnelStatus("42:9:4:0", 42).State == ServiceControllerStatus.Running &&
            LocalServiceManager.ParseTunnelStatus("42:10:3:0", 42).State == ServiceControllerStatus.StopPending &&
            LocalServiceManager.ParseTunnelStatus("42:11:1:13", 42).Error == 13, "tunnel state mapping");
        foreach (var stale in new[] { "41:1:4:0", "42:0:4:0", "42:2:99:0", "42:2:4", null })
        {
            try { LocalServiceManager.ParseTunnelStatus(stale, 42); }
            catch (InvalidOperationException) { continue; }
            throw new Exception("Invalid tunnel status accepted");
        }
        Check(LocalServiceManager.MatchesReceipt("abcd\n42:3", "ABCD", 42) &&
            !LocalServiceManager.MatchesReceipt("abcd\n41:3", "ABCD", 42) &&
            !LocalServiceManager.MatchesReceipt("abcd\n42:0", "ABCD", 42),
            "service receipts are not scoped to the active process and application attempt");
    }

    private static ServerEntry Profile(char id, string name) => new()
    {
        ProfileId = new string(id, 32), ServerIp = $"{name.ToLowerInvariant()}.example.org", ConnectionName = name,
        RedirectProcesses = [$"{name}.exe"], RedirectDomains = [$"{name.ToLowerInvariant()}.example.org"],
        RedirectIps = [id == 'a' ? "192.0.2.1" : "192.0.2.2"]
    };

    private static async Task CheckCardAsync(string directory, int count)
    {
        var storage = new ClientConfigService(Path.Combine(directory, $"home-card-{count}.json"));
        var first = new ServerEntry { ProfileId = new string('a', 32), ServerIp = "first.example.org", ConnectionName = "First" };
        await storage.SaveAsync(count == 0 ? new ClientConfig() : new ClientConfig
        {
            Servers = [first], RoutingMode = "full", FullRoutingProfileId = first.ProfileId!, PrimaryProfileId = first.ProfileId!
        });
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var service = new SimulatedRuntime(count == 0 ? ServiceControllerStatus.Running : ServiceControllerStatus.Stopped);
        var model = new MainViewModel(service, storage, dialogs, new Profiles());
        await model.Initialization;
        var admin = new AdminConfigService(Path.Combine(directory, $"home-admin-{count}.json"));
        await admin.SaveAsync([]);
        var window = new MainWindow(model, new NotificationCenter(), dialogs, admin);
        try
        {
            window.Show();
            window.Activate();
            await LayoutAsync(window);
            if (count == 0)
            {
                foreach (var text in new[] { "Файл .miga", "Из буфера", "QR-код", "У меня есть VPS", "Где взять сервер?" })
                {
                    var choice = FindButton(window, text);
                    Check(choice.Focusable && Keyboard.Focus(choice) == choice &&
                        HitWithin(window, choice, new Point(choice.ActualWidth / 2, choice.ActualHeight / 2)), $"inaccessible start action {text}");
                }
                var tiles = new[] { "Файл .miga", "Из буфера", "QR-код" }.Select(text => FindButton(window, text)).ToArray();
                Check(tiles.All(tile => Math.Abs(tile.ActualWidth - tiles[0].ActualWidth) <= 1 &&
                    tile.TranslatePoint(new Point(), window).Y == tiles[0].TranslatePoint(new Point(), window).Y),
                    "invitation sources must be an equal-width row");
            }
            else
            {
                var circle = FindButton(window, "Подключиться");
                Check(circle.Cursor == Cursors.Hand && circle.Focusable, "circle is not interactive");
                foreach (var point in new[] { new Point(104, 28), new(28, 104), new(176, 104), new(104, 176) })
                    Check(HitWithin(window, circle, point), "circle only responds near its label");
                Check(Keyboard.Focus(circle) == circle, "circle cannot receive keyboard focus");
                await LayoutAsync(window);
                Check(circle.Template.FindName("ActionFocus", circle) is null &&
                    ReferenceEquals(circle.FocusVisualStyle, window.FindResource("KeyboardFocusMarker")),
                    "circle should use the shared focus marker without adding a focus ring");
            }
            var card = (ComboBox)window.FindName("HomeProfileBox");
            if (count == 0) Check(!card.IsVisible, "empty home has a profile card");
            else
            {
                Check(card.IsVisible && !card.Focusable && !((FrameworkElement)card.Template.FindName("CardArrow", card)).IsVisible,
                    "single profile shows an actionable disclosure");
                Check(Visuals(card).OfType<TextBlock>().Any(text => text.IsVisible && text.Text == "First"), "single profile has no name");
            }
            Capture(window, count == 0 ? "home-empty.png" : "home-single.png");
            if (count == 1)
            {
                var toggle = (ToggleButton)window.FindName("HomeSplitSwitch");
                var messages = (TestDialogs)(object)dialogs;
                var routes = (RoutingEditor)window.FindName("RoutesPanel");
                Check(toggle.IsEnabled && toggle.IsChecked == false, "No way to add the first rule from the split switch");
                async Task Choose(string label)
                {
                    Task? catalog = null;
                    var choice = window.Dispatcher.InvokeAsync(() =>
                    {
                        var dialog = window.OwnedWindows.OfType<Window>().Single(w => w.IsVisible);
                        try
                        {
                            dialog.UpdateLayout();
                            var buttons = Visuals(dialog).OfType<Button>().Where(b => b.IsVisible).ToArray();
                            Check(buttons.Select(b => b.Content).SequenceEqual(new[] { "Создать список", "Загрузить из каталога", "Отмена" }),
                                "Unexpected first rule choices");
                            Capture(dialog, "first-rule-choice.png");
                            if (label == "Загрузить из каталога")
                                catalog = window.Dispatcher.InvokeAsync(() =>
                                {
                                    var browser = window.OwnedWindows.OfType<Window>().Single(w => w.IsVisible);
                                    try
                                    {
                                        browser.UpdateLayout();
                                        Check(browser.Title == "Каталог правил" &&
                                            Visuals(browser).OfType<ComboBox>().Any(b => b.IsVisible && b.SelectedIndex > 0),
                                            "Catalog did not open directly for the selected server");
                                    }
                                    finally { browser.Close(); }
                                }, DispatcherPriority.ApplicationIdle).Task;
                            var selected = buttons.Single(b => Equals(b.Content, label));
                            if (label == "Отмена") Check(selected.IsCancel, "Escape must cancel the choice");
                            Click(selected);
                        }
                        finally { if (dialog.IsVisible) dialog.Close(); }
                    }, DispatcherPriority.ApplicationIdle);
                    ClickToggle(toggle, true);
                    await choice;
                    if (catalog != null) await catalog;
                    await LayoutAsync(window);
                }

                await Choose("Отмена");
                Check(toggle.IsVisible && toggle.IsChecked == false && !model.HasUnsavedChanges && !model.SplitOnFirstRule,
                    "Declining first rule changed the mode or left the tunnel");
                window.Width = 855;
                window.Height = 570;
                await Choose("Создать список");
                var name = (TextBox)routes.FindName("NewListName");
                var input = (TextBox)routes.FindName("AddRuleBox");
                var add = (Button)routes.FindName("AddButton");
                Check(name.IsVisible && input.IsVisible && !model.HomeSplitEnabled && !model.HasUnsavedChanges &&
                    ((ComboBox)routes.FindName("RouteServer")).SelectedIndex > 0, "Missing first rule editor for the primary server");
                Capture(window, "first-rule-editor.png");
                Click((Button)routes.FindName("BackToLists"));
                Check(model.RuleLists.Count == 0 && !model.HasUnsavedChanges, "Abandoned editor created an empty list");
                window.ShowTunnel();
                await LayoutAsync(window);
                await Choose("Создать список");
                name.Text = " ";
                input.Text = "first.exe";
                Click(add);
                Check(!model.HomeSplitEnabled && model.RuleLists.Count == 0, "Invalid name created a list");
                name.Text = "First";
                Click(add);
                await LayoutAsync(window);
                var list = model.RuleLists.Single();
                Check(list.Name == "First" && list.Apps.SequenceEqual(["first.exe"]) && model.HomePrimary!.RuleBinding.Lists[list.Id] &&
                    !name.IsVisible && messages.Questions == 0 && model.HomeSplitEnabled && (await storage.LoadAsync()).RoutingMode == "full",
                    "First active rule did not stage split exactly once");
                Check(await model.SaveAndApplyConfigurationAsync(), "Could not apply first rule");
                model.RuleLists.Clear();
                model.HomePrimary!.RuleBinding.Lists.Remove(list.Id);
                model.ListsChanged();
                window.ShowTunnel();
                await LayoutAsync(window);
                var previousLoader = RuleCatalog.UseWebView(_ => Task.FromResult("""{"lists":[]}"""));
                try { await Choose("Загрузить из каталога"); }
                finally { RuleCatalog.UseWebView(previousLoader); }
                Check(routes.IsVisible && !model.HomeSplitEnabled && model.RuleLists.Count == 0,
                    "Closing the catalog changed the mode or created a list");
                window.ShowTunnel();
                Click((RadioButton)window.FindName("NavRoutes"));
                model.RuleLists.Add(list with { Domains = ["first.example"] });
                model.HomePrimary!.RuleBinding.Lists[list.Id] = true;
                messages.Accept = false;
                model.ListsChanged();
                Check(messages.Questions == 1 && !model.HomeSplitEnabled, "Abandoned split request changed a later edit");
                Check(await model.SaveAndApplyConfigurationAsync(), "Could not save the full mode");
            }
            if (count == 0)
            {
                var applying = typeof(MainViewModel).GetField("_applyingConfiguration", BindingFlags.NonPublic | BindingFlags.Instance)!;
                var notify = typeof(MainViewModel).GetMethod("NotifyHomeStatus", BindingFlags.NonPublic | BindingFlags.Instance)!;
                var progress = (TextBlock)window.FindName("StartProgress");
                foreach (bool busy in new[] { true, false })
                {
                    applying.SetValue(model, busy);
                    notify.Invoke(model, null);
                    await LayoutAsync(window);
                    Check(progress.IsVisible == busy && (!busy || progress.Text == "Применяем изменения…"),
                        "empty tunnel page lost apply status");
                }
                FindButton(window, "Где взять сервер?").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await LayoutAsync(window);
                Capture(window, "help.png");
                var details = Visuals(window).OfType<Button>().Single(button => button.IsVisible &&
                    Visuals(button).OfType<TextBlock>().Any(text => text.Text == "Арендовать свой VPS"));
                details.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await LayoutAsync(window);
                Check(FindButton(window, "У меня есть VPS").IsEnabled, "VPS requirements have no setup action");
                Capture(window, "details.png");
                var choices = (MIGA_Agent.Views.ConnectionChoices)window.FindName("StartChoices");
                Program.CheckHeaderBack(choices.BackButton, "Туннель");
                choices.BackButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await LayoutAsync(window);
                Check(choices.Help.IsVisible, "Back from VPS details skipped the guide");
                Program.CheckHeaderBack(choices.BackButton, "Туннель");
                choices.BackButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await LayoutAsync(window);
                Check(choices.Sources.IsVisible && !choices.BackButton.IsVisible, "Back from guide did not restore sources");
            }
        }
        finally { window.Close(); }
    }

    private static async Task CheckSwitchAndRulesAsync(string directory)
    {
        var storage = new ClientConfigService(Path.Combine(directory, "home-hot.json"));
        var first = Profile('a', "First");
        var second = Profile('b', "Second");
        await storage.SaveAsync(new ClientConfig
        {
            PrimaryProfileId = first.ProfileId!,
            Servers = [first, second, new ServerEntry { ServerIp = "export.example.org", ConnectionName = "Только настройки", Enabled = false, RequiresInvitation = true }]
        });
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var messages = (TestDialogs)(object)dialogs;
        var service = new SimulatedRuntime(ServiceControllerStatus.Running);
        var model = new MainViewModel(service, storage, dialogs, new Profiles());
        await model.Initialization;
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            window.Show();
            window.Activate();
            await model.RefreshHomeAsync();
            await LayoutAsync(window);
            var card = (ComboBox)window.FindName("HomeProfileBox");
            var target = (ToggleButton)card.Template.FindName("CardTarget", card);
            Check(card.Items.Count == 2 && card.Focusable && target.IsVisible, "home dropdown includes non-VPN rows or is unavailable");
            Check(HitWithin(window, target, new(12, 12)) && HitWithin(window, target, new(250, 32)), $"only part of the card can be clicked ({target.ActualWidth}×{target.ActualHeight}, {card.ActualWidth}×{card.ActualHeight})");
            target.SetCurrentValue(ToggleButton.IsCheckedProperty, true);
            await LayoutAsync(window);
            Check(card.IsDropDownOpen, "card did not open profile choices");
            card.SetCurrentValue(ComboBox.SelectedIndexProperty, 1);
            card.IsDropDownOpen = false;
            await WaitUntilAsync(() => model.HomePrimary?.ProfileId == second.ProfileId && model.CanInteractWithConfiguration);
            var choice = await storage.LoadAsync();
            Check(choice.PrimaryProfileId == first.ProfileId && choice.RoutingMode == "split" && service.Requests.Count == 0,
                "profile selection updated the running configuration");

            var toggle = (ToggleButton)window.FindName("HomeSplitSwitch");
            var allow = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            service.NextReceipt = allow;
            ClickToggle(toggle, false);
            Check(toggle.IsChecked == false && service.Requests.Count == 0 && model.HomeSelectionPending,
                "switching the mode did not stage the change");
            var apply = model.SaveAndApplyConfigurationAsync();
            await WaitUntilAsync(() => service.Requests.Count == 1);
            Check(!model.HomeSessionConfirmed && model.HomeSessionText.Contains("Применяем", StringComparison.Ordinal),
                "pending apply presented a confirmed session before receipt");
            Check(messages.Questions == 0, "switching asked for a redundant confirmation");
            allow.TrySetResult();
            Check(await apply, "the running service did not accept full routing");
            var full = await storage.LoadAsync();
            Check(toggle.IsChecked == false && full.RoutingMode == "full" && full.FullRoutingProfileId == second.ProfileId &&
                full.RuleLists[0].Ips.SequenceEqual(first.RedirectIps) && full.RuleLists[1].Apps.SequenceEqual(second.RedirectProcesses, StringComparer.OrdinalIgnoreCase),
                "full mode did not route through the selected profile or overwrote rules");
            Capture(window, "home-full.png");

            service.FailNext = true;
            ClickToggle(toggle, true);
            Check(!await model.SaveAndApplyConfigurationAsync() && service.Requests.Count == 3, "reload failure was not surfaced");
            var restored = await storage.LoadAsync();
            Check(toggle.IsChecked == true && model.HasUnsavedChanges && !model.ExchangeNeedsReload && restored.RoutingMode == "full" &&
                service.Requests[1] == "split" && service.Requests[2] == "full" && messages.Warnings.Count != 0 &&
                messages.Errors.SequenceEqual(["Локальная служба не подтвердила загруженную конфигурацию."]),
                "failed apply did not restore the previous disk and runtime mode");

            Check(await model.SaveAndApplyConfigurationAsync() && service.Requests.Count == 4, "the retained split edit was not retried");
            var split = await storage.LoadAsync();
            var reopened = new MainViewModel(service, storage, dialogs, new Profiles());
            await reopened.Initialization;
            Check(toggle.IsChecked == true && !reopened.IsFullRouting && split.FullRoutingProfileId == "" &&
                reopened.HomePrimary?.ProfileId == second.ProfileId && split.RuleLists[0].Domains.SequenceEqual(first.RedirectDomains),
                "split mode or saved primary did not survive reopening");
            Capture(window, "home-split.png");

        }
        finally { window.Close(); }
        Console.WriteLine("Home routing: 0/1/2 VPN profiles, circular hit area and focus, full/split receipt, rollback and routing lists passed");
    }

    private static void Click(ButtonBase button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    private static void ClickToggle(ToggleButton toggle, bool value)
    {
        toggle.SetCurrentValue(ToggleButton.IsCheckedProperty, value);
        Click(toggle);
    }

    private static bool HitWithin(Window window, FrameworkElement element, Point atElement)
    {
        var position = element.TranslatePoint(atElement, window);
        for (var node = window.InputHitTest(position) as DependencyObject; node is Visual; node = VisualTreeHelper.GetParent(node))
            if (node == element) return true;
        return false;
    }

    private static Button FindButton(Window window, string text) =>
        Visuals(window).OfType<Button>().SingleOrDefault(button => button.IsVisible && Equals(button.Content, text))
            ?? throw new InvalidOperationException($"Missing home button: {text}");

    private static IEnumerable<DependencyObject> Visuals(DependencyObject item)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(item); i++)
        {
            var child = VisualTreeHelper.GetChild(item, i);
            yield return child;
            foreach (var next in Visuals(child)) yield return next;
        }
    }

    private static Task LayoutAsync(Window window) => window.Dispatcher.InvokeAsync(window.UpdateLayout, DispatcherPriority.ApplicationIdle).Task;

    private static async Task WaitUntilAsync(Func<bool> predicate)
    {
        var deadline = DateTime.UtcNow.AddSeconds(4);
        while (!predicate() && DateTime.UtcNow < deadline) await Task.Delay(12);
        Check(predicate(), "WPF did not complete an asynchronous action");
    }

    private static void Capture(Window window, string name)
    {
        string? directory = Environment.GetEnvironmentVariable("MIGA_133_SNAPSHOTS");
        if (string.IsNullOrEmpty(directory)) return;
        var frame = window.FindName("ShellFrame") as FrameworkElement ?? window;
        var dpi = VisualTreeHelper.GetDpi(frame);
        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(frame.ActualWidth * dpi.DpiScaleX),
            (int)Math.Ceiling(frame.ActualHeight * dpi.DpiScaleY), dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        var drawing = new DrawingVisual();
        var bounds = new Rect(frame.RenderSize);
        using (var render = drawing.RenderOpen())
        {
            render.DrawRectangle(Brushes.White, null, bounds);
            render.DrawRectangle(new VisualBrush(frame), null, bounds);
        }
        bitmap.Render(drawing);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(Path.Combine(directory, name));
        encoder.Save(stream);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    public class TestDialogs : DispatchProxy
    {
        public List<string> Warnings { get; } = [];
        public List<string> Errors { get; } = [];
        public int Questions { get; private set; }
        public bool Accept { get; set; } = true;
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowError)) Errors.Add((string)args![0]!);
            if (method?.Name == nameof(IDialogService.ShowWarning)) Warnings.Add((string)args![0]!);
            if (method?.Name == nameof(IDialogService.ShowYesNo))
            {
                Questions++;
                return Accept;
            }
            return method?.ReturnType == typeof(bool) ? true : null;
        }
    }

    private sealed class SimulatedRuntime(ServiceControllerStatus status) : ILocalServiceManager
    {
        public List<string> Requests { get; } = [];
        public TaskCompletionSource? NextReceipt { get; set; }
        public bool FailNext { get; set; }
        public CaptureState Capture { get; set; }
        public ServiceControllerStatus? GetStatus() => status;
        public void Start() => status = ServiceControllerStatus.Running;
        public void Stop() => status = ServiceControllerStatus.Stopped;
        public void ReloadConfig() => throw new InvalidOperationException("reload did not request revision confirmation");

        public async Task<bool> HasAppliedConfigurationAsync(string configPath, string revision)
        {
            try
            {
                await AwaitReceiptAsync(configPath, revision, CancellationToken.None);
                return status == ServiceControllerStatus.Running;
            }
            catch (OperationCanceledException) { return false; }
        }

        public Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token) =>
            AwaitReceiptAsync(configPath, revision, token);

        private async Task AwaitReceiptAsync(string configPath, string revision, CancellationToken token)
        {
            var snapshot = await new ClientConfigService(configPath).ReadSnapshotAsync();
            Check(snapshot.Revision == revision, "requested revision does not match the saved bytes");
            Requests.Add(snapshot.Config.RoutingMode);
            if (FailNext)
            {
                FailNext = false;
                throw new OperationCanceledException("simulated receipt timeout");
            }
            var receipt = NextReceipt;
            NextReceipt = null;
            if (receipt != null) await receipt.Task.WaitAsync(token);
        }
    }

    private sealed class Profiles(Func<string, Task<string>>? readStatus = null) : IClientProfileAccess
    {
        public Func<string, ProfileSessionStatus>? ReadSession { get; init; }
        public async Task<ProfileSessionStatus> GetSessionStatusAsync(string profileId) =>
            ReadSession?.Invoke(profileId) ?? new(await GetStatusAsync(profileId));
        public Task<string> GetStatusAsync(string profileId) => readStatus?.Invoke(profileId) ?? Task.FromResult("ready");
        public Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles) => throw new InvalidOperationException();
    }
}
