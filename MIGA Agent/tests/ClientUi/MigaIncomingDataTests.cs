using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;
using MIGA_Agent.Views.Dialogs;
using QRCoder;

internal static class MigaIncomingDataTests
{
    internal static async Task RunAsync(string dir)
    {
        const string key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const string id = "AAAAAAAAAAAAAAAAAAAAAA";
        string vpnJson = $$"""{"v":2,"host":"8.8.8.8","ports":[12000,12005],"server_key":"{{key}}","server_secret":"{{key}}","client_id":"{{id}}","client_secret":"{{key}}"}""";
        string vpn = "miga2:" + Convert.ToBase64String(UserPackageCodec.Utf8.GetBytes(vpnJson)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string settings = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "user-package-v1.json"));
        var config = new ClientConfigService(Path.Combine(dir, "incoming-data-client.json"));
        var adminConfig = new AdminConfigService(Path.Combine(dir, "incoming-data-admin.json"));
        var dialogs = DispatchProxy.Create<IDialogService, MockDialogs>();
        var access = new AdministrativeImportAccess(new('a', 32), new('b', 32));
        var model = new MainViewModel(new Offline(), config, dialogs, access);
        await model.Initialization;

        var window = new MainWindow(model, new NotificationCenter(), dialogs, adminConfig);
        window.Show();
        try
        {
            async Task VerifyFirstAsync(Func<Task<bool>> open)
            {
                var prompts = ((MockDialogs)(object)dialogs).Prompts;
                Check(!await open() && ((MockDialogs)(object)dialogs).Prompts == prompts + 1 &&
                    model.ShowGettingStarted, "first invitation did not ask for confirmation or cancellation changed data");
            }

            async Task VerifyPreviewAsync(Func<Task<bool>> open, string expectedTitle)
            {
                Exception? failure = null;
                _ = window.Dispatcher.InvokeAsync(async () =>
                {
                    Window? preview = null;
                    try
                    {
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        while (preview == null && DateTime.UtcNow < deadline)
                        {
                            preview = window.OwnedWindows.Cast<Window>().FirstOrDefault(child => child.IsVisible);
                            if (preview == null) await Task.Delay(10);
                        }
                        Check(preview?.Title == expectedTitle, "wrong preview for incoming MIGA data");
                    }
                    catch (Exception error) { failure = error; }
                    finally { preview?.Close(); }
                }, DispatcherPriority.Background);
                Check(!await open(), "closing a preview applied incoming data");
                if (failure != null) throw failure;
            }

            foreach (var (name, value, title) in new[]
            {
                ("settings", settings, "Импорт .miga"), ("vpn", vpn, "Импорт .miga")
            })
            {
                string path = Path.Combine(dir, name + ".miga");
                await File.WriteAllTextAsync(path, value);
                string payload = await ClientFileActivation.ReadFileAsync(path);
                if (name == "vpn") await VerifyFirstAsync(() => window.OpenUserPackageAsync(payload));
                else await VerifyPreviewAsync(() => window.OpenUserPackageAsync(payload), title);
            }

            await VerifyFirstAsync(() => ForwardFromSecondProcessAsync(window, Path.Combine(dir, "vpn.miga"), vpn));
            Console.WriteLine("A second process opened a .miga file in the running WPF window");

            foreach (var (name, value, title) in new[]
            {
                ("vpn", vpn, "Импорт .miga")
            })
            {
                string path = Path.Combine(dir, name + ".png");
                using var generator = new QRCodeGenerator();
                using var data = generator.CreateQrCode(value, QRCodeGenerator.ECCLevel.M);
                using var qr = new PngByteQRCode(data);
                await File.WriteAllBytesAsync(path, qr.GetGraphic(6));
                string decoded = MigaQrScanWindow.ReadInvitationImage(path);
                Check(decoded == value, "QR image changed the original invitation");
                await VerifyFirstAsync(() => window.OpenUserPackageAsync(decoded));
            }

            var png = Path.Combine(dir, "vpn.png");
            var bitmap = BitmapDecoder.Create(new Uri(png), BitmapCreateOptions.None, BitmapCacheOption.OnLoad).Frames[0];
            var gray = new FormatConvertedBitmap(bitmap, PixelFormats.Gray8, null, 0);
            byte[] pixels = new byte[gray.PixelWidth * gray.PixelHeight];
            gray.CopyPixels(pixels, gray.PixelWidth, 0);
            Check(InvitationQrReader.ReadFrame(pixels, gray.PixelWidth, gray.PixelHeight) == vpn,
                "scanner could not read the synthetic camera frame");

            var blank = Path.Combine(dir, "without-qr.png");
            var white = BitmapSource.Create(32, 32, 96, 96, PixelFormats.Gray8, null, Enumerable.Repeat((byte)255, 1024).ToArray(), 32);
            var pngEncoder = new PngBitmapEncoder();
            pngEncoder.Frames.Add(BitmapFrame.Create(white));
            using (var stream = File.Create(blank)) pngEncoder.Save(stream);

            async Task DriveAddAsync(string? file, string? expected, string? errorText = null, bool administration = false)
            {
                int picks = 0;
                var add = new MigaAddServerWindow(window, _ => { picks++; return file; }, administration);
                Exception? failure = null;
                _ = add.Dispatcher.InvokeAsync(async () =>
                {
                    try
                    {
                        Button ButtonNamed(string label) => Elements(add).OfType<Button>()
                            .Single(button => Equals(button.Content, label));
                        Check(ButtonNamed("QR-код").IsVisible, "the QR input is missing");
                        Check(Elements(add).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "У меня есть VPS")) != administration,
                            "the administration import should only offer invitation inputs");
                        var fileButton = ButtonNamed("Файл .miga");
                        fileButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        if (expected == null)
                        {
                            var deadline = DateTime.UtcNow.AddSeconds(3);
                            while (!fileButton.IsEnabled && DateTime.UtcNow < deadline)
                                await Task.Delay(10);
                            Check(add.IsVisible && fileButton.IsEnabled, "add dialog did not return after failure");
                            if (errorText != null)
                                Check(Elements(add).OfType<TextBlock>().Any(text => text.Text == errorText), "incorrect non-QR feedback");
                            add.Close();
                        }
                    }
                    catch (Exception error) { failure = error; add.Close(); }
                }, DispatcherPriority.Background);
                string? result = add.Read()?.Payload;
                if (failure != null) throw failure;
                Check(result == expected && picks == 1, "add entry picked a file again or misread input");
                if (result != null && administration)
                    Check(MigaIncomingData.DecodeInvitation(result).Invitation == vpn, "administration input changed the invitation");
                else if (result == vpn) await VerifyFirstAsync(() => window.OpenUserPackageAsync(result));
                else if (result != null)
                    await VerifyPreviewAsync(() => window.OpenUserPackageAsync(result), "Импорт .miga");
            }

            await DriveAddAsync(Path.Combine(dir, "vpn.miga"), vpn);
            await DriveAddAsync(Path.Combine(dir, "vpn.png"), vpn);
            await DriveAddAsync(Path.Combine(dir, "vpn.miga"), vpn, administration: true);
            await DriveAddAsync(Path.Combine(dir, "vpn.png"), vpn, administration: true);
            await DriveAddAsync(blank, null, "QR-код не найден.");
            await DriveAddAsync(null, null);

            var addByQr = new MigaAddServerWindow(window);
            Exception? scannerFailure = null;
            var openScanner = addByQr.Dispatcher.InvokeAsync(() =>
            {
                var qrButton = Elements(addByQr).OfType<Button>().Single(button => Equals(button.Content, "QR-код"));
                _ = addByQr.Dispatcher.InvokeAsync(() =>
                {
                    var scanner = addByQr.OwnedWindows.OfType<MigaQrScanWindow>().SingleOrDefault();
                    try
                    {
                        Check(scanner != null && Elements(scanner).OfType<Button>().Any(button =>
                            Equals(button.Content, "Открыть изображение…") && button.IsEnabled),
                            "QR image input is unavailable when opening the scanner from Add Server");
                    }
                    catch (Exception error) { scannerFailure = error; }
                    finally { scanner?.Close(); }
                }, DispatcherPriority.Background);
                try { qrButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent)); }
                finally { addByQr.Close(); }
            }, DispatcherPriority.Background);
            Check(addByQr.Read() == null, "closing the QR scanner imported data");
            await openScanner;
            if (scannerFailure != null) throw scannerFailure;

            Check(Elements(window).OfType<Button>().Where(button => button.IsVisible && button.ClickMode == ClickMode.Release)
                .Select(button => button.Content).OfType<string>().Intersect(["Файл .miga", "Из буфера", "QR-код",
                    "У меня есть VPS", "Где взять сервер?"]).Count() == 5, "missing start actions");
            var chooseSource = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = window.OwnedWindows.OfType<MigaAddServerWindow>().Single();
                try
                {
                    var choices = Elements(dialog).OfType<Button>().Where(button => button.IsVisible).ToArray();
                    Check(choices.Select(button => button.Content).SequenceEqual(new[] { "Файл .miga", "Из буфера", "QR-код", "У меня есть VPS", "Где взять сервер?" }),
                        "unexpected source actions");
                    var positions = choices.Select(button => button.TranslatePoint(new Point(), dialog)).ToArray();
                    Check(positions[0].X < positions[1].X && positions[1].X < positions[2].X &&
                          positions[0].Y == positions[1].Y && positions[1].Y == positions[2].Y &&
                          positions[2].Y < positions[3].Y && positions[3].Y < positions[4].Y &&
                          choices.Take(3).All(button => Math.Abs(button.ActualWidth - choices[0].ActualWidth) <= 1) &&
                          choices[3].ActualWidth >= 2.9 * choices[0].ActualWidth, "source tiles or VPS row misaligned");
                    choices[4].RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    dialog.UpdateLayout();
                    var guide = Elements(dialog).OfType<ConnectionChoices>().Single();
                    Program.CheckHeaderBack(guide.BackButton, "Где взять сервер?");
                    guide.BackButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    dialog.UpdateLayout();
                    Check(!guide.BackButton.IsVisible && choices.All(button => button.IsVisible), "Back lost add server choices");
                }
                finally { dialog.Close(); }
            }, DispatcherPriority.Background);
            ((Button)window.FindName("HomeAddServerButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await chooseSource;

            try
            {
                MigaIncomingData.ValidateQr(settings);
                throw new InvalidOperationException("settings accepted from a QR");
            }
            catch (InvalidDataException) { }
            Check((await config.LoadAsync()).Servers.Count == 0 && !File.Exists(adminConfig.FilePath),
                "reading or cancelling a preview saved a profile or grant");
            var prompts = (MockDialogs)(object)dialogs;
            prompts.Confirm = true;
            int before = prompts.Prompts;
            await ((ConfigurationExchangePage)window.FindName("SharePanel")).LoadImportAsync(Path.Combine(dir, "vpn.miga"));
            var saved = await config.LoadAsync();
            Check(prompts.Prompts == before + 1 && saved.Servers.Single().ProfileId == saved.FullRoutingProfileId &&
                saved.RoutingMode == "full" && !model.HasUnsavedChanges && access.Imports == 1 && !model.ShowGettingStarted,
                "accepting the first invitation through Import did not immediately persist just the profile");
        }
        finally { window.Close(); }
        await VerifyAdministrativeImportAsync(dir, vpn);
        Console.WriteLine("MIGA inputs: settings/VPN .miga, VPN PNG QR, correct WPF previews, Add Server file and QR choices, non-QR and cancellation passed");
    }

    private static async Task VerifyAdministrativeImportAsync(string directory, string invitation)
    {
        const string route = "Existing route";
        string routeId = new('a', 32);
        string importedId = new('b', 32);
        var config = new ClientConfigService(Path.Combine(directory, "administrative-import.json"));
        var admin = new AdminConfigService(Path.Combine(directory, "administrative-import-ssh.json"));
        var access = new AdministrativeImportAccess(routeId, importedId);
        var dialogs = DispatchProxy.Create<IDialogService, MockDialogs>();
        var messages = (MockDialogs)(object)dialogs;
        var before = new ClientConfig
        {
            PrimaryProfileId = routeId,
            Servers = [new() { ProfileId = routeId, ConnectionName = route, ServerIp = "192.0.2.11",
                RedirectDomains = ["keep.example"] }]
        };
        await config.SaveAsync(before);
        var model = new MainViewModel(new Offline(), config, dialogs, access);
        await model.Initialization;
        var window = new MainWindow(model, new NotificationCenter(), dialogs, admin);
        window.Show();
        try
        {
            OpenSection("NavServers");
            OpenSection("ManagedServersTab");
            var panel = (AdminPanel)((ContentControl)window.FindName("ManagedServersPane")).Content;
            var table = (ListView)panel.FindName("VpsTable");
            var button = (Button)panel.FindName("ImportAdminInvitation");
            await WaitAsync(() => panel.RecordsLoaded && table.Items.Count == 1);

            await ImportAsync("vpn.miga", confirmed: false);
            Check((await config.LoadAsync()).Servers.Count == 1 && access.Imports == 0,
                "cancelling the administrative confirmation saved an invitation");
            await ImportAsync("settings.miga", confirmed: false, invalid: true);
            Check((await config.LoadAsync()).Servers.Count == 1 && access.Imports == 0,
                "the administrative entry imported a settings package");
            await ImportAsync("vpn.miga", confirmed: true);
            await WaitAsync(() => table.Items.Cast<ServerAdministrationCard>()
                .Any(card => card.Profiles.Any(row => row.Id == importedId)));
            await ImportAsync("vpn.png", confirmed: true);

            var settings = await config.LoadAsync();
            var hidden = settings.Servers.Single(entry => entry.ProfileId == importedId);
            var knownRoute = settings.Servers.Single(entry => entry.ProfileId == routeId);
            Check(settings.Servers.Count == 2 && hidden.HiddenFromRoutes && !hidden.Enabled &&
                settings.PrimaryProfileId == routeId && knownRoute.Enabled &&
                RulePlan.Create(settings).Routes[settings.Servers.IndexOf(knownRoute)].RedirectDomains.SequenceEqual(["keep.example"]) &&
                access.Imports == 1 && access.Values[importedId] == invitation && !File.Exists(admin.FilePath),
                "import changed routing, replaced an SSH record or duplicated a hidden invitation");
            OpenSection("VpnServersTab");
            window.UpdateLayout();
            var routes = (Grid)window.FindName("VpnServersPane");
            Check(Elements(routes).OfType<TextBlock>().Any(text => text.IsVisible && text.Text == route) &&
                Elements(routes).OfType<TextBlock>().All(text => !text.IsVisible || text.Text != hidden.ConnectionName),
                "the imported administration card appeared in My Servers");

            OpenSection("NavShare");
            var exchange = (ConfigurationExchangePage)window.FindName("SharePanel");
            ((TabControl)exchange.FindName("ExchangeTabs")).SelectedIndex = 1;
            await exchange.RefreshAsync();
            var group = ((StackPanel)exchange.FindName("ExportLists")).Children.OfType<CheckBox>().Single();
            var rule = ((StackPanel)exchange.FindName("ExportRoutes")).Children.OfType<CheckBox>().Single();
            Check(group.IsChecked == true && rule.IsChecked == true, "local export group should include its rules");
            group.IsChecked = false;
            group.RaiseEvent(new RoutedEventArgs(CheckBox.ClickEvent));
            Check(rule.IsChecked == false && ((CheckBox)exchange.FindName("ExportAllServers")).IsChecked == true,
                "clearing an export list should deselect only its rules");
            rule.IsChecked = true;
            Check(group.IsChecked == true, "individual export selection did not update the list");
            var all = UserPackageCodec.Decode(await exchange.SelectedExportAsync());
            Check(exchange.FindName("OpenDevice") == null && all.Servers.Count == 2 &&
                all.Servers.Any(s => s.Invitation == invitation) && all.Servers.Any(s => s.Invitation == access.Values[routeId]),
                "server export must include both selected invitations without a second device page");
            var profile = model.RouteClientProfiles.Single();
            var extra = new RuleList(Guid.NewGuid().ToString(), "Дополнительный", [], ["keep.example", "extra.example"], []);
            model.RuleLists.Add(extra);
            profile.RuleBinding.Lists.Add(extra.Id, true);
            model.ListsChanged();
            await exchange.RefreshAsync();
            var groups = ((StackPanel)exchange.FindName("ExportLists")).Children.OfType<CheckBox>().ToArray();
            Check(groups.Length == 2, "missing overlapping export group");
            async Task ToggleList(int index, bool include, params string[] expected)
            {
                groups[index].IsChecked = include;
                groups[index].RaiseEvent(new RoutedEventArgs(CheckBox.ClickEvent));
                if (!((Button)exchange.FindName("SaveExport")).IsEnabled)
                {
                    Check(expected.Length == 0 && groups.All(g => g.IsChecked == false), "unexpected disabled export");
                    return;
                }
                var exported = UserPackageCodec.Decode(await exchange.SelectedExportAsync());
                Check(groups[index].IsChecked == include && exported.Servers.SelectMany(s => s.Domains).Order().SequenceEqual(expected.Order()),
                    "overlapping lists did not preserve the selected routes in the exported file");
            }
            await ToggleList(1, false, "keep.example");
            await ToggleList(1, true, "keep.example", "extra.example");
            await ToggleList(0, false, "keep.example", "extra.example");
            await ToggleList(1, false);
            var clear = (Button)exchange.FindName("ClearAllExport");
            clear.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await ToggleList(1, true, "keep.example", "extra.example");
            Check(groups[0].IsChecked == false, "a subset list was selected implicitly");
            await ToggleList(1, false);
            await ToggleList(0, true, "keep.example");
            profile.RuleBinding.Lists.Remove(extra.Id);
            model.RuleLists.Remove(extra);
            model.ListsChanged();

            var onlyRules = UserPackageCodec.Decode(await exchange.SelectedExportAsync());
            Check(onlyRules.Servers.Single() is { RoutesOnly: true, Invitation: null },
                "a list exported without its server included an invitation");

            void OpenSection(string id) => ((RadioButton)window.FindName(id)).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

            async Task ImportAsync(string file, bool confirmed, bool invalid = false)
            {
                int prompts = messages.Prompts, successes = messages.Successes, warnings = messages.Warnings;
                messages.Confirm = confirmed;
                panel.PickAdministrativeInvitationFile = _ => Path.Combine(directory, file);
                var choose = window.Dispatcher.InvokeAsync(() =>
                {
                    var dialog = window.OwnedWindows.OfType<MigaAddServerWindow>().Single(child => child.IsVisible);
                    var input = Elements(dialog).OfType<Button>().Single(item => Equals(item.Content, "Файл .miga"));
                    input.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                }, DispatcherPriority.Background);
                button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                await choose;
                await WaitAsync(() => invalid ? messages.Warnings > warnings :
                    confirmed ? messages.Successes > successes : messages.Prompts > prompts);
            }
        }
        finally { window.Close(); }

        var reopened = new MainViewModel(new Offline(), config, dialogs, access);
        await reopened.Initialization;
        Check((await reopened.ReadAdminCardProfilesAsync()).Any(row => row.Id == importedId) &&
            reopened.RouteClientProfiles.Select(profile => profile.ProfileId).SequenceEqual([routeId]),
            "reopening MIGA lost the administration card or exposed it in routing");

        var firstConfig = new ClientConfigService(Path.Combine(directory, "first-hidden.json"));
        await firstConfig.SaveAsync(new ClientConfig
        {
            Servers = [(await config.LoadAsync()).Servers.Single(row => row.ProfileId == importedId)]
        });
        var first = new MainViewModel(new Offline(), firstConfig, dialogs, access);
        await first.Initialization;
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        resources.Add(fluent);
        var firstWindow = new MainWindow(first, new NotificationCenter(), dialogs, admin);
        try
        {
            firstWindow.Show();
            var choices = (ConnectionChoices)firstWindow.FindName("StartChoices");
            var saved = (ItemsControl)choices.FindName("SavedServers");
            await WaitAsync(() => saved.Items.Count == 1 && Elements(saved).OfType<Button>().Any());
            firstWindow.UpdateLayout();
            UnifiedServersTests.Capture(firstWindow, "tunnel-activate.png");
            var removed = importedId.ToUpperInvariant();
            await ReloadChoicesAsync([new("Other VPS", "192.0.2.140", "root")], [removed]);
            Check(saved.Items.Count == 1 && Elements(saved).OfType<TextBlock>().Any(text => text.Text == "Other VPS"),
                "Tunnel offered a removed invitation alongside the remaining SSH server");
            await ReloadChoicesAsync([], [removed]);
            Check(!choices.SavedSection.IsVisible && saved.Items.Count == 0 && Equals(choices.VpsChoice.Content, "У меня есть VPS"),
                "Tunnel still offered a saved server after removing the last server and invitation");
            await ReloadChoicesAsync([], []);
            await WaitAsync(() => saved.Items.Count == 1 && Elements(saved).OfType<Button>().Any());

            async Task ReloadChoicesAsync(ManagedServerEntry[] entries, string[] removedIds)
            {
                var previous = saved.ItemsSource;
                firstWindow.NavServers.RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
                await admin.SaveAsync(entries, removedIds);
                firstWindow.ShowTunnel();
                await WaitAsync(() => saved.ItemsSource != null && saved.ItemsSource != previous);
                firstWindow.UpdateLayout();
            }

            Elements(saved).OfType<Button>().Single().RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitAsync(() => !first.ShowGettingStarted && !first.HasUnsavedChanges);
        }
        finally
        {
            firstWindow.Close();
            resources.Remove(fluent);
        }
        var restored = await firstConfig.LoadAsync();
        Check(restored.Servers.Single() is { Enabled: true, HiddenFromRoutes: false } && restored.RoutingMode == "full" &&
            restored.FullRoutingProfileId == importedId && !first.HasUnsavedChanges && access.Imports == 1,
            "first device connection duplicated the invitation or still requires Apply");

        static async Task WaitAsync(Func<bool> ready)
        {
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (!ready() && DateTime.UtcNow < deadline) await Task.Delay(15);
            Check(ready(), "administrative import did not reach the expected screen");
        }
    }

    private static async Task<bool> ForwardFromSecondProcessAsync(MainWindow window, string path, string expectedPayload)
    {
        using var stopping = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var pipeName = $"MigaClientActivation-test-{Guid.NewGuid():N}";
        var preview = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var listener = ClientFileActivation.ListenAsync(async payload =>
        {
            try
            {
                Check(payload == expectedPayload, "the second process forwarded a different .miga payload");
                preview.SetResult(await window.OpenUserPackageAsync(payload));
            }
            catch (Exception error) { preview.SetException(error); }
        }, stopping.Token, pipeName);
        try
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true
            };
            start.ArgumentList.Add("--forward-miga");
            start.ArgumentList.Add(path);
            start.ArgumentList.Add(pipeName);
            using var child = Process.Start(start) ?? throw new InvalidOperationException("could not launch the second process");
            var diagnostic = child.StandardError.ReadToEndAsync(stopping.Token);
            try
            {
                await child.WaitForExitAsync(stopping.Token);
                if (child.ExitCode != 0)
                    throw new InvalidOperationException($"the second process did not receive an acknowledgement ({child.ExitCode})\n{await diagnostic}");
                return await preview.Task.WaitAsync(stopping.Token);
            }
            finally
            {
                if (!child.HasExited)
                {
                    child.Kill();
                    await child.WaitForExitAsync();
                }
            }
        }
        finally
        {
            stopping.Cancel();
            await listener;
        }
    }

    private static IEnumerable<DependencyObject> Elements(DependencyObject root)
    {
        yield return root;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
            foreach (var child in Elements(VisualTreeHelper.GetChild(root, i))) yield return child;
    }

    private static void Check(bool passed, string error)
    {
        if (!passed) throw new InvalidOperationException(error);
    }

    private sealed class Offline : ILocalServiceManager
    {
        public System.ServiceProcess.ServiceControllerStatus? GetStatus() => System.ServiceProcess.ServiceControllerStatus.Stopped;
        public void Start() => throw new InvalidOperationException();
        public void Stop() => throw new InvalidOperationException();
        public void ReloadConfig() => throw new InvalidOperationException();
        public Task ReloadAndWaitForAppliedConfigurationAsync(string path, string revision, CancellationToken cancellationToken) =>
            throw new InvalidOperationException();
    }

    public class MockDialogs : DispatchProxy
    {
        internal bool Confirm { get; set; }
        internal int Prompts { get; private set; }
        internal int Successes { get; private set; }
        internal int Warnings { get; private set; }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowError)) throw new InvalidOperationException((string?)args?[0]);
            if (method?.Name == nameof(IDialogService.ShowYesNo)) { Prompts++; return Confirm; }
            if (method?.Name == nameof(IDialogService.ShowInfo)) Successes++;
            if (method?.Name == nameof(IDialogService.ShowWarning)) Warnings++;
            return method?.ReturnType == typeof(bool) ? false : null;
        }
    }

    private sealed class AdministrativeImportAccess(string routeId, string importedId) : IClientProfileAccess
    {
        internal Dictionary<string, string> Values { get; } = new()
        {
            [routeId] = QuickVpsTests.MakeInvitation("192.0.2.11", 5, 1, 10000, 15000)
        };
        internal int Imports { get; private set; }
        public Task<string> ExportAccessAsync(string profileId) => Task.FromResult(Values[profileId]);
        public Task<string> GetStatusAsync(string profileId) => throw new InvalidOperationException("The tunnel should stay disconnected");
        public Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles)
        {
            Values.Add(importedId, invitation);
            Imports++;
            return Task.FromResult(importedId);
        }
        public Task RemoveUnreferencedAccessAsync(string profileId) => throw new InvalidOperationException("Import removed an invitation");
    }
}
