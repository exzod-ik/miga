using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using MIGA_Agent.Views;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/MIGA;component/Views/TabPages.xaml")
        });
        app.Startup += async (_, _) =>
        {
            DirectoryInfo? directory = null;
            try
            {
                if (args is [var check, var package, var uploaded] &&
                    check is "--server-admin-package" or "--server-admin-package-reject")
                {
                    await ServerAdminPackageTests.CheckAsync(package, uploaded, check == "--server-admin-package-reject");
                    app.Shutdown();
                    return;
                }
                if (args is ["--admin-grant-key", var keyPath])
                {
                    AdminGrantClientTests.PrintPublicKey(keyPath);
                    app.Shutdown();
                    return;
                }
                if (args is ["--admin-grant-wire", var endpoint, var pin, var owner, var ownerKeyPath])
                {
                    await AdminGrantClientTests.RunWireAsync(endpoint, pin, owner, ownerKeyPath);
                    app.Shutdown();
                    return;
                }
                if (args is ["--home-and-service"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-client-home-test-");
                    await CheckClientAsync(directory.FullName);
                    await CheckHomeAsync(directory.FullName);
                    await HomeRoutingTests.RunAsync(directory.FullName);
                    Console.WriteLine("Windows Home, service transitions, bad config and receipt checks passed");
                    app.Shutdown();
                    return;
                }
                AdminGrantClientTests.CheckInvitationEnvelope();
                await BoundVpsSshTests.RunAsync();
                if (args is ["--bound-vps-ssh"])
                {
                    app.Shutdown();
                    return;
                }
                await CheckPortUpdateAsync();
                Console.WriteLine("Port update: the selected profile was written without saving the unrelated draft");
                if (args is ["--port-update"])
                {
                    app.Shutdown();
                    return;
                }
                directory = Directory.CreateTempSubdirectory("miga-client-ui-test-");
                await CheckClientAsync(directory.FullName);
                await CheckHomeAsync(directory.FullName);
                await CheckLegacyLoginChoiceAsync(directory.FullName);
                await UserPackageTests.RunAsync();
                await MigaIncomingDataTests.RunAsync(directory.FullName);
                await DraftRoutingTests.RunAsync(directory.FullName);
                await OptionDraftTests.RunAsync(directory.FullName);
                await ProfileRemovalTests.RunAsync(directory.FullName);
                await UnifiedServersTests.RunAsync(directory.FullName);
                await LegacyVpsBindingTests.RunAsync(directory.FullName);
                await QuickVpsTests.RunAsync(directory.FullName);
                await HomeRoutingTests.RunAsync(directory.FullName);
                await CheckWindowsThemeAsync(directory.FullName);
                await CheckShellVisualAsync(directory.FullName);
                Console.WriteLine("Home: .miga, duplicate handling, multiserver split, and automatic session transition passed");
                await CheckRoutingAssignmentsAsync(directory.FullName);
                Console.WriteLine("Routing assignments: transfer confirmation, CIDR/IP/IDN, deduplication, narrowing, clearing and save/reopen passed");
                Console.WriteLine("Client UI: draft validation, server activation, save/reopen, responsive service start and timeout passed");
                app.Shutdown();
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error);
                app.Shutdown(1);
            }
            finally { directory?.Delete(true); }
        };
        return app.Run();
    }

    private static async Task CheckClientAsync(string directory)
    {
        var config = new ClientConfigService(Path.Combine(directory, "config.json"));
        var local = new DelayedService();
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var messages = (TestDialogs)(object)dialogs;
        var model = new MainViewModel(local, config, dialogs);
        await model.Initialization;

        model.AddServerCommand.Execute(null);
        var draft = model.SelectedServer!;
        draft.ConnectionName = "Draft";
        draft.RedirectProcesses.Add(new("demo.exe"));
        if (await model.ConfirmClosingAsync() || !model.HasUnsavedChanges || model.SelectedServer != draft ||
            !messages.Errors.Any(error => error.Contains("Draft")) || (await config.LoadAsync()).Servers.Count != 0)
            throw new Exception("saving an unconfigured draft did not preserve the edited tab");

        draft.ProfileId = "fake-profile";
        draft.ServerIp = "example.test";
        if (!await model.ConfirmClosingAsync() || model.HasUnsavedChanges)
            throw new Exception("configured tab did not save");
        var reopened = new MainViewModel(local, config, dialogs);
        await reopened.Initialization;
        if (reopened.Servers.Single().RedirectProcesses.Single().Value != "demo.exe")
            throw new Exception("rule was not recovered after reopening");

        var first = reopened.Servers.Single();
        reopened.AddServerCommand.Execute(null);
        var second = reopened.SelectedServer!;
        second.ConnectionName = first.ConnectionName;
        second.ProfileId = "second-profile";
        second.ServerIp = "second.test";
        second.RedirectProcesses.Add(new("demo.exe"));
        if (!first.RedirectProcesses.Single().IsConflicting || !second.RedirectProcesses.Single().IsConflicting ||
            !await reopened.ConfirmClosingAsync() || messages.ConflictConfirmations != 1)
            throw new Exception("same-name active tabs did not report their overlapping rules");
        second.Enabled = false;
        if (!reopened.HasUnsavedChanges || second.CanUseForFullRouting ||
            !second.TabTitle.EndsWith(" · отключён") ||
            first.RedirectProcesses.Single().IsConflicting || second.RedirectProcesses.Single().IsConflicting ||
            !await reopened.ConfirmClosingAsync() || messages.ConflictConfirmations != 1)
            throw new Exception("disabled tab did not update validation, title or dirty state");
        var restored = new MainViewModel(local, config, dialogs);
        await restored.Initialization;
        second = restored.Servers[1];
        var diskAfterClosing = await config.LoadAsync();
        if (second.Enabled || second.RedirectProcesses.Single().Value != "demo.exe" || !restored.HasUnsavedChanges ||
            restored.NeedsCloseConfirmation || diskAfterClosing.Servers[1].Enabled || diskAfterClosing.Servers[1].RedirectProcesses.Count != 0)
            throw new Exception("disabled profile metadata and its separate draft were not restored");
        if (!await restored.SaveAndApplyConfigurationAsync() || !((await config.LoadAsync()).Servers[1].RedirectProcesses.Contains("demo.exe")) || restored.HasUnsavedChanges)
            throw new Exception("explicit settings commit did not apply the disabled profile draft");
        restored.RoutingMode = "full";
        restored.FullRoutingServer = second;
        if (await restored.ConfirmClosingAsync())
            throw new Exception("disabled tab was accepted for full routing");
        restored.FullRoutingServer = restored.Servers[0];
        if (!await restored.ConfirmClosingAsync())
            throw new Exception("active full routing profile did not save with a disabled tab");
        restored.RoutingMode = "split";
        restored.Servers[0].Enabled = false;
        if (!await restored.ConfirmClosingAsync() || (await config.LoadAsync()).Servers.Any(tab => tab.Enabled))
            throw new Exception("split routing did not save with all tabs disabled");
        second.Enabled = true;
        restored.Servers[0].Enabled = true;
        if (!second.RedirectProcesses.Single().IsConflicting)
            throw new Exception("reenabling tabs did not restore conflict warnings");

        var start = model.StartLocalServiceCommand.ExecuteAsync(null);
        await local.StartEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));
        if (start.IsCompleted || model.ServiceStatus != "Запускается…" ||
            model.StartLocalServiceCommand.CanExecute(null) || model.StopLocalServiceCommand.CanExecute(null) ||
            model.RefreshServiceStatusCommand.CanExecute(null))
            throw new Exception("start was not pending with service commands disabled");
        local.AllowStart.SetResult();
        await start;
        if (model.ServiceStatus != "Работает" || !model.StopLocalServiceCommand.CanExecute(null))
            throw new Exception("service state after delayed start was not refreshed");

        var stop = model.StopLocalServiceCommand.ExecuteAsync(null);
        await local.StopEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));
        if (stop.IsCompleted || model.ServiceStatus != "Останавливается…")
            throw new Exception("stop was not pending");
        local.AllowStop.SetResult();
        await stop;
        if (model.ServiceStatus != "Работает" || !model.StopLocalServiceCommand.CanExecute(null) ||
            !messages.Errors.Any(error => error.Contains("synthetic timeout")))
            throw new Exception("service state after timeout was not refreshed");
    }

    private static async Task CheckPortUpdateAsync()
    {
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var local = new DelayedService();
        int saves = 0;
        Task<bool> PersistConfig()
        {
            saves++;
            return Task.FromResult(true);
        }

        const string targetId = "0123456789abcdef0123456789abcdef";
        var target = new ServerTabViewModel(local, dialogs, () => throw new InvalidOperationException("Unexpected reload"), PersistConfig)
        {
            ConnectionName = "Target",
            ProfileId = targetId,
            ServerIp = "target.test",
            RequiresInvitation = false
        };
        target.MarkClean();
        var other = new ServerTabViewModel(local, dialogs, () => throw new InvalidOperationException("Unexpected reload"), PersistConfig);
        other.RedirectProcesses.Add(new("draft.exe"));

        var update = typeof(ServerTabViewModel).GetMethod("ApplyControlPortUpdateAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        string? written = null;
        Func<string, JsonElement, Task> writeProfile = (profile, file) =>
        {
            written = profile;
            if (file.GetProperty("new_ports")[0].GetInt32() != 16000)
                throw new Exception("the target range was not passed to the service");
            return Task.CompletedTask;
        };
        var file = JsonSerializer.Serialize(new { version = 2, host = "target.test", server_key = "key",
            old_ports = new[] { 10000, 15000 }, new_ports = new[] { 16000, 16001 }, proof = "delegated-to-service" });
        await (Task)update.Invoke(target, [file, writeProfile])!;
        if (written != targetId || target.ControlPortsStart != 16000 || target.ControlPortsEnd != 16001 || target.IsDirty ||
            !other.IsDirty || other.RedirectProcesses.Single().Value != "draft.exe" || saves != 0)
            throw new Exception("the port import saved or lost a separate draft, or changed the wrong profile");
    }

    private static async Task CheckRoutingAssignmentsAsync(string directory)
    {
        var config = new ClientConfigService(Path.Combine(directory, "routing.json"));
        var local = new DelayedService();
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var messages = (TestDialogs)(object)dialogs;
        var model = new MainViewModel(local, config, dialogs);
        await model.Initialization;

        var first = model.Servers.Single();
        first.ConnectionName = "Server";
        first.ProfileId = "first";
        first.ServerIp = "first.test";
        first.RedirectProcesses.Add(new("Existing.EXE"));
        first.RedirectIps.Add(new("192.0.2.0-192.0.2.255"));
        first.RedirectDomains.Add(new("example.org"));
        model.AddServerCommand.Execute(null);
        var second = model.SelectedServer!;
        second.ConnectionName = first.ConnectionName;
        second.ProfileId = "second";
        second.ServerIp = "second.test";
        second.RedirectProcesses.Add(new("existing.exe"));
        model.TunnelMaxMss = "1300";
        model.DnsResolverEnabled = false;
        await model.ApplyConfigurationCommand.ExecuteAsync(null);

        var before = await File.ReadAllTextAsync(config.ConfigFilePath);
        bool Confirm(string destination, IReadOnlyList<string> rules) =>
            destination.Contains("second.test") && rules.Count == 1 && rules[0].Contains("first.test");

        if (model.AssignRoutingRules(RedirectKind.Process, second, ["existing.exe"],
                "BROWSER.EXE\r\nbrowser.exe\nbad/path.exe", (_, _) => false, out _) ||
            model.HasUnsavedChanges || first.RedirectProcesses.Count != 1 || second.RedirectProcesses.Count != 1 ||
            await File.ReadAllTextAsync(config.ConfigFilePath) != before)
            throw new Exception("cancelling transfer changed the draft or saved configuration");

        if (!model.AssignRoutingRules(RedirectKind.Process, second, ["existing.exe"],
                "BROWSER.EXE\r\nbrowser.exe\nbad/path.exe", Confirm, out var report) ||
            first.RedirectProcesses.Count != 0 || !second.RedirectProcesses.Select(rule => rule.Value)
                .SequenceEqual(["existing.exe", "browser.exe"]) ||
            !report.Contains("Повторы: 1") || !report.Contains("Некорректные строки: 1"))
            throw new Exception($"process assignment or transfer was incorrect: {report}");

        bool RejectUnexpectedTransfer(string _, IReadOnlyList<string> __) =>
            throw new InvalidOperationException("network paste unexpectedly asked to transfer an existing rule");
        if (!model.AssignRoutingRules(RedirectKind.Ip, second, [],
                "192.0.2.25/24\n198.51.100.5/26\n198.51.100.0-198.51.100.63\n203.0.113.1/32\n300.1.1.1",
                RejectUnexpectedTransfer, out report) ||
            !second.RedirectIps.Select(rule => rule.Value).SequenceEqual(["198.51.100.0-198.51.100.63", "203.0.113.1"]) ||
            first.RedirectIps.Count != 1 || !report.Contains("Прежние назначения сохранены: 1") || !report.Contains("Повторы: 1") ||
            !report.Contains("Некорректные строки: 1"))
            throw new Exception($"CIDR conversion, deduplication or preservation failed: {report}");

        if (!model.AssignRoutingRules(RedirectKind.Ip, second, ["192.0.2.17/24"], "", Confirm, out report) ||
            first.RedirectIps.Count != 0 || !second.RedirectIps.Any(rule => rule.Value == "192.0.2.0-192.0.2.255"))
            throw new Exception($"explicit IP transfer failed: {report}");

        const string narrower = "198.51.100.0-198.51.100.63\n203.0.113.1\n192.0.2.177/25\n192.0.2.128-192.0.2.255";
        var unchangedIps = second.RedirectIps.Select(rule => rule.Value).ToArray();
        if (model.ReplaceRoutingRules(RedirectKind.Ip, second, narrower + "\n192.0.2.0/99",
                (_, _) => throw new Exception("invalid replacement reached confirmation"), out report) ||
            !report.Contains("строки: 5") || !second.RedirectIps.Select(rule => rule.Value).SequenceEqual(unchangedIps))
            throw new Exception("an invalid replacement changed IP rules or did not identify the bad line");

        bool confirmedNarrowing = false;
        if (model.ReplaceRoutingRules(RedirectKind.Ip, second, narrower, (_, _) => false, out _) ||
            !second.RedirectIps.Select(rule => rule.Value).SequenceEqual(unchangedIps) ||
            !model.ReplaceRoutingRules(RedirectKind.Ip, second, narrower, (action, preview) =>
            {
                confirmedNarrowing = action == "Заменить список" &&
                    preview.Contains("Удалить: 192.0.2.0-192.0.2.255") &&
                    preview.Contains("Добавить: 192.0.2.128-192.0.2.255");
                return confirmedNarrowing;
            }, out report) || !confirmedNarrowing ||
            !second.RedirectIps.Select(rule => rule.Value)
                .SequenceEqual(["198.51.100.0-198.51.100.63", "203.0.113.1", "192.0.2.128-192.0.2.255"]))
            throw new Exception($"narrowing did not explicitly replace the original range: {report}");

        if (!model.AssignRoutingRules(RedirectKind.Ip, first, [], "203.0.113.50", RejectUnexpectedTransfer, out _) ||
            model.ReplaceRoutingRules(RedirectKind.Ip, first, "", (_, _) => false, out _) ||
            first.RedirectIps.Count != 1 ||
            !model.ReplaceRoutingRules(RedirectKind.Ip, first, "", (action, preview) =>
                action == "Удалить все правила" && preview.SequenceEqual(["Удалить: 203.0.113.50"]), out report) ||
            first.RedirectIps.Count != 0 || second.RedirectIps.Count != 3)
            throw new Exception($"clearing did not affect only the selected list: {report}");


        if (!model.AssignRoutingRules(RedirectKind.Domain, second, [],
                "EXAMPLE.ORG.\r\n*.ПРИМЕР.РФ.\r*.xn--e1afmkfd.xn--p1ai\nhttps://example.com\n1.2.3.4\nx..test",
                RejectUnexpectedTransfer, out report) ||
            first.RedirectDomains.Single().Value != "example.org" ||
            second.RedirectDomains.Single().Value != "*.xn--e1afmkfd.xn--p1ai" ||
            !report.Contains("Повторы: 1") || !report.Contains("Некорректные строки: 3"))
            throw new Exception($"domain normalization or preservation failed: {report}");

        if (await File.ReadAllTextAsync(config.ConfigFilePath) != before || !model.HasUnsavedChanges)
            throw new Exception("batch assignment did not respect the normal apply workflow");
        await model.ApplyConfigurationCommand.ExecuteAsync(null);
        var reopened = new MainViewModel(local, config, dialogs);
        await reopened.Initialization;
        var saved = reopened.Servers[1];
        if (reopened.HasUnsavedChanges || reopened.TunnelMaxMss != "1300" || reopened.DnsResolverEnabled ||
            reopened.Servers[0].RedirectDomains.Single().Value != "example.org" ||
            saved.RedirectProcesses.Count != 2 || saved.RedirectIps.Count != 3 || saved.RedirectDomains.Count != 1 ||
            saved.RedirectIps.Any(rule => rule.Value == "192.0.2.0-192.0.2.255") ||
            !saved.RedirectIps.Any(rule => rule.Value == "192.0.2.128-192.0.2.255") ||
            messages.Errors.Count != 0)
            throw new Exception("reopening lost routing assignments or unrelated settings");

        CheckRoutingWindow(reopened, dialogs, messages);

        reopened.RoutingMode = "full";
        if (!reopened.AssignRoutingRules(RedirectKind.Domain, saved, [], "new.example", Confirm, out _) ||
            (await config.LoadAsync()).Servers.Any(server => server.RedirectDomains.Contains("new.example")))
            throw new Exception("full routing draft changed the applied configuration");
    }


    private static void CheckRoutingWindow(MainViewModel model, IDialogService dialogs, TestDialogs messages)
    {
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary
        {
            Source = new Uri("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml")
        };
        var pages = new ResourceDictionary { Source = new Uri("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var main = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            main.Show();
            main.UpdateLayout();
            foreach (var (nav, panel) in new[] { ("NavServers", "ServersPanel"), ("NavShare", "SharePanel"),
                         ("NavRoutes", "RoutesPanel"), ("NavTunnel", "HomePanel") })
            {
                ((RadioButton)main.FindName(nav)).RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
                main.UpdateLayout();
                if (!((FrameworkElement)main.FindName(panel)).IsVisible)
                    throw new Exception($"navigation did not show {panel}");
            }
            var share = (RadioButton)main.FindName("NavShare");
            var settings = (RadioButton)main.FindName("GearButton");
            share.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            settings.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            main.UpdateLayout();
            if (!((FrameworkElement)main.FindName("PreferencesPanel")).IsVisible ||
                settings.IsChecked != true || share.IsChecked != false)
                throw new Exception("preferences should select Settings and clear the previous page");

            foreach (var (section, panel) in new[] { ("Dns", "DnsPanel"), ("Diagnostics", "DiagnosticsPanel") })
            {
                VisualDescendants(main).OfType<Button>().Single(button => button.IsVisible && Equals(button.Tag, section))
                    .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                main.UpdateLayout();
                if (!((FrameworkElement)main.FindName(panel)).IsVisible || settings.IsChecked != true || share.IsChecked != false)
                    throw new Exception($"{section} should remain under the selected Settings section");
                settings.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                main.UpdateLayout();
            }
            ((RadioButton)main.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
            main.UpdateLayout();
            VisualDescendants(main).OfType<Button>().Single(button => button.IsVisible && Equals(button.Content, "Параметры подключения"))
                .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            main.UpdateLayout();
            if (!((FrameworkElement)main.FindName("ConnectionPanel")).IsVisible)
                throw new Exception("common TCP MSS did not open from the VPN profiles page");
            ((RadioButton)main.FindName("NavRoutes")).RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
            main.UpdateLayout();
            var router = (RoutingEditor)main.FindName("RoutesPanel");
            var entry = (Button)router.FindName("PickButton");
            var edit = (Button)router.FindName("EditListButton");
            bool openedEditor = false;
            messages.OnEditList = args => { openedEditor = (string)args[3]! == "Проверить замену"; return null; };
            edit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!openedEditor || !entry.IsEnabled) throw new Exception("routing editor did not retain replacement and app selection");

            bool checkedDialog = false;
            Exception? error = null;
            _ = main.Dispatcher.BeginInvoke(new Action(() =>
            {
                var window = Application.Current.Windows.OfType<RoutingAssignmentsWindow>().SingleOrDefault();
                if (window == null) return;
                try
                {
                    var target = (ComboBox)window.FindName("TargetBox");
                    var assign = (Button)window.FindName("AssignButton");
                    var choices = (ListBox)window.FindName("ChoicesList");
                    var search = (TextBox)window.FindName("SearchBox");
                    var selectFound = (Button)window.FindName("SelectFoundButton");
                    search.Text = "browser.exe";
                    if (target.Items.Count != 2 || target.SelectedIndex != 0 || target.IsEnabled || assign.IsEnabled || choices.Items.Count != 1)
                        throw new Exception("routing window did not load its servers and search results");
                    selectFound.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    search.Text = "no-such-app-53138";
                    if (!assign.IsEnabled || choices.Items.Count != 0 || selectFound.IsEnabled)
                        throw new Exception("changing search lost the batch selection");
                    checkedDialog = true;
                }
                catch (Exception failure) { error = failure; }
                finally { window.DialogResult = false; }
            }));
            entry.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (error != null) throw new Exception("routing window smoke failed", error);
            if (!checkedDialog || model.HasUnsavedChanges)
                throw new Exception("routing entry did not open an isolated, cancellable picker");
        }
        finally
        {
            main.Close();
            resources.Remove(pages);
            resources.Remove(fluent);
        }
    }

    private static IEnumerable<DependencyObject> VisualDescendants(DependencyObject owner)
    {
        for (int index = 0; index < VisualTreeHelper.GetChildrenCount(owner); index++)
        {
            var child = VisualTreeHelper.GetChild(owner, index);
            yield return child;
            foreach (var descendant in VisualDescendants(child)) yield return descendant;
        }
    }


    private static async Task CheckLegacyLoginChoiceAsync(string directory)
    {
        const string before = """
            {"protocol":2,"servers":[
                {"protocol":2,"profile_id":"first","server_ip":"8.8.8.8","redirect_processes":["demo.exe"]},
                {"protocol":2,"profile_id":"second","server_ip":"8.8.4.4"}
            ]}
            """;
        var store = new ClientConfigService(Path.Combine(directory, "clockless-profile-choice.json"));
        await store.SaveAsync(ClientConfigCodec.Decode(before, out _));
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var service = new DelayedService();
        service.AllowStart.SetResult();
        service.Start();
        var access = new CompatibilityTestAccess();
        var model = new MainViewModel(service, store, dialogs, access);
        await model.Initialization;
        await model.RefreshHomeAsync();
        if (model.HomeShowCompatibility) throw new Exception("compatibility shown without a service offer");
        access.Status = new("unavailable", "try_legacy");
        await model.RefreshHomeAsync();
        if (!model.HomeShowCompatibility || !model.HomeCompatibilityCommand.CanExecute(null))
            throw new Exception("explicit compatibility action is missing on the tunnel screen");
        var previous = await File.ReadAllTextAsync(store.ConfigFilePath);
        await model.HomeCompatibilityCommand.ExecuteAsync(null);
        if (access.Requested != ("first", "try_legacy") || model.HomeShowCompatibility ||
            await File.ReadAllTextAsync(store.ConfigFilePath) != previous)
            throw new Exception("explicit compatibility changed configuration or targeted the wrong profile");
        access.Status = new("ready", "reset_challenge");
        await model.RefreshHomeAsync();
        if (!model.HomeShowCompatibility || !model.HomeCompatibilityText.Contains("защищённый"))
            throw new Exception("remembered legacy could not be reset from the tunnel");
        await model.HomeCompatibilityCommand.ExecuteAsync(null);
        if (access.Requested != ("first", "reset_challenge")) throw new Exception("wrong reset action");
        access.Status = new("unavailable");
        await model.RefreshHomeAsync();
        if (model.HomeShowCompatibility) throw new Exception("unanswered confirmed profile bypassed the service decision");
        var saved = await store.LoadAsync();
        var package = await UserPackageExchange.ExportAsync(saved, saved.Servers, [], false,
            _ => throw new Exception("settings-only export read access"));
        if (System.Text.Encoding.UTF8.GetString(package).Contains("legacy_utc_login", StringComparison.Ordinal))
            throw new Exception("local login compatibility escaped into a portable package");
        Console.WriteLine("Clockless VPN: tunnel actions target the active profile, preserve config and follow service decisions");
    }

    private sealed class CompatibilityTestAccess : IClientProfileAccess
    {
        public ProfileSessionStatus Status { get; set; } = new("connecting");
        public (string Profile, string Action) Requested { get; private set; }
        public Task<string> GetStatusAsync(string profileId) => Task.FromResult(Status.State);
        public Task<ProfileSessionStatus> GetSessionStatusAsync(string profileId) => Task.FromResult(Status);
        public Task<bool> RequestCompatibilityAsync(string profileId, string action)
        {
            Requested = (profileId, action);
            return Task.FromResult(true);
        }
        public Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles) => throw new InvalidOperationException();
    }

    private static async Task CheckHomeAsync(string directory)
    {
        var config = new ClientConfigService(Path.Combine(directory, "home.json"));
        var local = new DelayedService();
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var messages = (TestDialogs)(object)dialogs;
        var profiles = new HomeProfileAccess();
        var model = new MainViewModel(local, config, dialogs, profiles);
        await model.Initialization;
        if (!model.HomeNeedsProfile || model.HomeToggleCommand.CanExecute(null) || model.HomePrimary != null)
            throw new Exception("empty home did not prompt for a profile");
        const string secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const string clientId = "AAAAAAAAAAAAAAAAAAAAAA";
        string BuildInvitation(string host) => "miga2:" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(
            $$"""{"v":2,"host":"{{host}}","ports":[10000,15000],"server_key":"{{secret}}","server_secret":"{{secret}}","client_id":"{{clientId}}","client_secret":"{{secret}}"}"""))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        string file = Path.Combine(directory, "invite.miga");
        await File.WriteAllTextAsync(file, BuildInvitation("one.example") + Environment.NewLine, new System.Text.UTF8Encoding(true));
        var read = typeof(MainViewModel).Assembly.GetType("MIGA_Agent.Services.ClientFileActivation")!
            .GetMethod("ReadFileAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        var value = await (Task<string>)read.Invoke(null, [file])!;
        await model.AddInvitationAsync(value);
        var firstImport = await config.LoadAsync();
        if (firstImport.RoutingMode != "full" || firstImport.FullRoutingProfileId != firstImport.Servers.Single().ProfileId ||
            firstImport.PrimaryProfileId != firstImport.FullRoutingProfileId || model.HomeSplitEnabled || model.HomeSelectionPending)
            throw new Exception("direct first invitation did not select the first profile in full mode");
        await model.AddInvitationAsync(value);
        await model.AddInvitationAsync(BuildInvitation("two.example"));
        await model.AddInvitationAsync(BuildInvitation("two.example"));
        if (model.Servers.Count(server => server.CanUseForFullRouting) != 2 || model.HomeNeedsProfile ||
            !model.HomeToggleCommand.CanExecute(null) || local.StartEntered.Task.IsCompleted)
            throw new Exception("import did not add two profiles without starting the stopped service");
        var first = model.HomeProfiles.First();
        var second = model.HomeProfiles.Last();
        if (model.HomePrimary != first || model.HomeSplitEnabled || !await model.SetHomeSplitAsync(true))
            throw new Exception("subsequent direct import changed the primary profile or full mode");
        first.RedirectProcesses.Add(new("one.exe"));
        second.RedirectProcesses.Add(new("two.exe"));
        model.HomePrimary = second;
        if (!model.HomeSelectionPending || model.RoutingMode != "split") throw new Exception("split selection affected routing mode");
        await model.ApplyConfigurationCommand.ExecuteAsync(null);
        var saved = await config.LoadAsync();
        if (saved.PrimaryProfileId != second.ProfileId || saved.RoutingMode != "split" ||
            saved.Servers.Count(server => server.Enabled && server.RedirectProcesses.Count == 1) != 2 ||
            saved.FullRoutingProfileId != "")
            throw new Exception("saving a primary profile changed split assignments");

        var restored = new MainViewModel(local, config, dialogs, profiles);
        await restored.Initialization;
        if (restored.HomePrimary?.ProfileId != second.ProfileId || restored.HomeSelectionPending)
            throw new Exception("split primary profile was not restored");
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new Uri("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new Uri("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var main = new MainWindow(restored, new NotificationCenter(), dialogs);
        try
        {
            main.Show();
            main.UpdateLayout();
            if (!((Grid)main.FindName("HomePanel")).IsVisible ||
                ((Grid)main.FindName("SettingsPanel")).IsVisible ||
                !VisualDescendants(main).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "Подключиться")))
                throw new Exception("home is not the first visible screen");

            var connect = restored.HomeToggleCommand.ExecuteAsync(null);
            await local.StartEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));
            if (restored.HomeSessionText != "Запускается…") throw new Exception("pending service reported a confirmed session");
            local.AllowStart.SetResult();
            await connect;
            if (restored.ServiceStatus != "Работает" || restored.HomeActionText != "Отключиться" ||
                restored.HomeSessionText != "Ожидаем ответа сервера")
                throw new Exception("first unregistered profile response did not show waiting");
            await profiles.ReadyQuery.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await Task.Yield();
            if (restored.HomeSessionText != "Сессия подтверждена сервером")
                throw new Exception("automatic polling did not confirm the session without a manual refresh");
            profiles.ReturnError = true;
            await profiles.ErrorQuery.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await Task.Yield();
            if (restored.HomeSessionText != "Не удалось проверить сессию" ||
                restored.HomeActionText != "Отключиться" || messages.Errors.Count != 0)
                throw new Exception("session error was confused with the service stopping");
        }
        finally
        {
            main.Close();
            resources.Remove(pages);
            resources.Remove(fluent);
        }
    }

    private sealed class HomeProfileAccess : IClientProfileAccess
    {
        private int queries;
        public bool ReturnError { get; set; }
        public TaskCompletionSource ReadyQuery { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ErrorQuery { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles)
        {
            var host = MIGA_Agent.Models.ProtocolV2Invitation.Parse(invitation).Host;
            string id = host == "one.example" ? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" : "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            return Task.FromResult(id);
        }

        public Task<string> GetStatusAsync(string profileId)
        {
            if (profileId == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                return ReturnError ? Task.FromException<string>(new IOException("synthetic permanent status error")) : Task.FromResult("ready");
            if (profileId != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") throw new Exception("wrong profile queried");
            if (ReturnError)
            {
                ErrorQuery.TrySetResult();
                return Task.FromException<string>(new IOException("synthetic permanent status error"));
            }
            if (++queries == 1) return Task.FromException<string>(new ProfileNotPublishedException());
            ReadyQuery.TrySetResult();
            return Task.FromResult("ready");
        }
    }


    private static async Task CheckWindowsThemeAsync(string directory)
    {
        var preference = Path.Combine(directory, "ui-theme");
        if (ThemePreference.Read(preference) != "System") throw new Exception("missing preference does not select the system theme");
        var config = new ClientConfigService(Path.Combine(directory, "theme-config.json"));
        await config.SaveAsync(new ClientConfig
        {
            Servers = [new ServerEntry { ProfileId = "theme-test", ServerIp = "theme.example.org", ConnectionName = "Тестовый профиль" }]
        });
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(new DelayedService(), config, dialogs);
        await model.Initialization;

        var application = Application.Current;
        ThemePreference.Apply(application, "Light");
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            window.Show();
            var frame = (Border)window.FindName("ShellFrame");
            var caption = (Image)window.FindName("CaptionIcon");
            var split = (System.Windows.Controls.Primitives.ToggleButton)window.FindName("HomeSplitSwitch");
            var brand = Color.FromRgb(0, 140, 255);
            var colors = new Dictionary<string, Color>();
            var expectedBrushes = new[]
            {
                "SolidBackgroundFillColorBaseBrush", "SolidBackgroundFillColorSecondaryBrush",
                "SolidBackgroundFillColorTertiaryBrush", "CardBackgroundFillColorDefaultBrush",
                "ControlFillColorDefaultBrush", "ControlStrokeColorDefaultBrush", "CardStrokeColorDefaultBrush",
                "ControlStrongStrokeColorDefaultBrush", "DividerStrokeColorDefaultBrush", "FocusStrokeColorOuterBrush",
                "TextFillColorPrimaryBrush", "TextFillColorSecondaryBrush"
            };

            foreach (var theme in new[] { "Light", "Dark", "System" })
            {
                ThemePreference.Save(preference, theme);
                var restored = ThemePreference.Read(preference);
                if (restored != theme) throw new Exception($"{theme} did not persist");
                ThemePreference.Apply(application, restored);
                await window.Dispatcher.InvokeAsync(window.UpdateLayout, System.Windows.Threading.DispatcherPriority.Render);
                foreach (var brush in expectedBrushes)
                    if (window.TryFindResource(brush) is not Brush) throw new Exception($"Fluent resource missing: {brush} ({theme})");
                foreach (var (enabled, active) in new[] { (true, false), (true, true), (false, true) })
                {
                    split.IsEnabled = enabled;
                    split.SetCurrentValue(System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty, active);
                    window.UpdateLayout();
                    var label = VisualDescendants(split).OfType<TextBlock>().Single();
                    var role = enabled ? "TextFillColorPrimaryBrush" : "TextFillColorDisabledBrush";
                    if (!split.IsVisible || label.Foreground is not SolidColorBrush actual ||
                        split.FindResource(role) is not SolidColorBrush expected || actual.Color != expected.Color)
                        throw new Exception($"split label did not use {role} in {theme}");
                }
                split.IsEnabled = true;

                if (frame.Background is not SolidColorBrush background) throw new Exception($"main surface missing for {theme}");
                colors.Add(theme, background.Color);
            }

            if (!SystemParameters.HighContrast && (colors["Light"] == colors["Dark"] ||
                colors["System"] != colors["Light"] && colors["System"] != colors["Dark"]))
                throw new Exception("the window did not use the selected theme");
            if (caption.Source != window.Icon || caption.Source is null)
                throw new Exception("the visible title bar does not display the MIGA icon");

            var tunnel = (RadioButton)window.FindName("NavTunnel");
            var servers = (RadioButton)window.FindName("NavServers");
            static Border Underline(RadioButton item) => (Border)item.Template.FindName("Underline", item);
            if (Underline(tunnel).Visibility != Visibility.Visible ||
                Underline(tunnel).Background is not SolidColorBrush current || current.Color != brand)
                throw new Exception("the selected navigation item has no brand indicator");

            servers.IsChecked = true;
            servers.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (Underline(tunnel).Visibility == Visibility.Visible || Underline(servers).Visibility != Visibility.Visible)
                throw new Exception("navigation indicator did not move");

            var routes = (RadioButton)window.FindName("NavRoutes");
            routes.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout, System.Windows.Threading.DispatcherPriority.Render);
            var editor = (RoutingEditor)window.FindName("RoutesPanel");
            var applications = (RadioButton)editor.FindName("ApplicationTab");
            var domains = (RadioButton)editor.FindName("DomainTab");
            domains.IsChecked = true;
            domains.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (Underline(applications).Visibility == Visibility.Visible || Underline(domains).Visibility != Visibility.Visible)
                throw new Exception("routing tab indicator did not move");
            Console.WriteLine("WPF theme: Light/Dark/System, Fluent roles, title icon and selection indicators passed");
        }
        finally
        {
            window.Close();
            ThemePreference.Apply(application, "System");
        }
    }

    private static async Task CheckShellVisualAsync(string directory)
    {
        string? output = Environment.GetEnvironmentVariable("MIGA_HOME_SNAPSHOT_PATH");
        if (string.IsNullOrWhiteSpace(output)) return;
        var config = new ClientConfigService(Path.Combine(directory, "visual.json"));
        var first = new MIGA_Agent.Models.ServerEntry { ProfileId = new string('a', 32), ServerIp = "8.8.8.8", ConnectionName = "Стокгольм" };
        var second = new MIGA_Agent.Models.ServerEntry { ProfileId = new string('b', 32), ServerIp = "8.8.4.4", ConnectionName = "Хельсинки" };
        await config.SaveAsync(new MIGA_Agent.Models.ClientConfig
        {
            RoutingMode = "full", FullRoutingProfileId = first.ProfileId,
            Servers = [first, second, new() { ServerIp = "9.9.9.9", ConnectionName = "Хельсинки · только настройки", Enabled = false, RequiresInvitation = true }]
        });
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(new DelayedService(), config, dialogs);
        await model.Initialization;
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new Uri("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new Uri("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            window.Show();
            await window.Dispatcher.InvokeAsync(window.UpdateLayout, System.Windows.Threading.DispatcherPriority.Render);
            var frame = (FrameworkElement)window.FindName("ShellFrame");
            void Capture(string path)
            {
                window.UpdateLayout();
                var bitmap = new RenderTargetBitmap((int)Math.Ceiling(frame.ActualWidth), (int)Math.Ceiling(frame.ActualHeight),
                    96, 96, PixelFormats.Pbgra32);
                bitmap.Render(frame);
                var encoder = new PngBitmapEncoder();
                encoder.Frames.Add(BitmapFrame.Create(bitmap));
                using var target = File.Create(path);
                encoder.Save(target);
                Console.WriteLine($"WPF screenshot: {path} ({bitmap.PixelWidth}×{bitmap.PixelHeight})");
            }
            string At(string name) => Path.Combine(Path.GetDirectoryName(output)!, name);
            void Click(string name) => ((System.Windows.Controls.Primitives.ButtonBase)window.FindName(name))
                .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Capture(output);

            Click("NavShare");
            window.UpdateLayout();
            if (!((Button)window.FindName("ShareAccessButton")).IsVisible)
                throw new Exception("copy access action hidden for a configured profile");
            Capture(At("wpf-share.png"));
            if (window.FindName("ShareProfileBox") != null || !((Button)window.FindName("ShareSettingsButton")).IsVisible)
                throw new Exception("sharing settings requires a preliminary profile selection");
            var exchange = (StackPanel)window.FindName("SharePanel");
            string[] actions = ["LoadMigaDataButton", "ReadMigaQrButton", "ShareAccessButton", "ShareSettingsButton"];
            var positions = actions.Select(name => ((Button)window.FindName(name)).TranslatePoint(new Point(), exchange)).ToArray();
            if (((TextBlock)window.FindName("ExchangeTitle")).Text != "Обмен" ||
                positions[0].Y != positions[1].Y || positions[0].X >= positions[1].X ||
                positions[1].Y >= positions[2].Y || positions[2].Y >= positions[3].Y)
                throw new Exception("Exchange controls do not follow the approved order");

            Click("NavServers");
            Capture(At("wpf-server-profiles.png"));
            var row = VisualDescendants(window).OfType<Button>().First(button => button.IsVisible && Equals(button.Content, "⋯"));
            row.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var details = (MenuItem)row.ContextMenu.Items[0];
            details.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            row.ContextMenu.IsOpen = false;
            if (!((FrameworkElement)window.FindName("SettingsPanel")).IsVisible ||
                VisualDescendants(window).OfType<Button>().Any(button => button.IsVisible &&
                    (Equals(button.Content, "Поделиться") || Equals(button.Content, "Диагностика подключения"))))
                throw new Exception("duplicate client actions remain in VPN profile details");
            Capture(At("wpf-server-settings.png"));
            Click("GearButton");
            Capture(At("wpf-preferences.png"));
            VisualDescendants(window).OfType<Button>().Single(button => button.IsVisible && Equals(button.Tag, "Diagnostics"))
                .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Capture(At("wpf-diagnostics.png"));
        }
        finally
        {
            window.Close();
            resources.Remove(pages);
            resources.Remove(fluent);
        }
    }


    private sealed class DelayedService : ILocalServiceManager
    {
        public TaskCompletionSource StartEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource StopEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource AllowStart { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource AllowStop { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private ServiceControllerStatus status = ServiceControllerStatus.Stopped;

        public ServiceControllerStatus? GetStatus() => status;
        public Task<bool> HasAppliedConfigurationAsync(string path, string revision) =>
            Task.FromResult(status == ServiceControllerStatus.Running);
        public Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token) { ReloadConfig(); return Task.CompletedTask; }

        public void ReloadConfig() => throw new NotSupportedException();

        public void Start()
        {
            StartEntered.SetResult();
            AllowStart.Task.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
            status = ServiceControllerStatus.Running;
        }

        public void Stop()
        {
            StopEntered.SetResult();
            AllowStop.Task.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
            throw new System.TimeoutException("synthetic timeout");
        }
    }
}

public class TestDialogs : DispatchProxy
{
    public Func<object?[], string?>? OnEditList { get; set; }
    public List<string> Errors { get; } = [];
    public int ConflictConfirmations { get; private set; }

    protected override object? Invoke(MethodInfo? method, object?[]? args)
    {
        switch (method!.Name)
        {
            case "ShowUnsavedChangesDialog": return UnsavedChangesDecision.Save;
            case "ShowYesNo": return true;
            case "ShowIssuesConfirmation":
                ConflictConfirmations++;
                return true;
            case "ShowInfo": return null;
            case "ShowMultiLineInputDialog": return OnEditList?.Invoke(args!);
            case "ShowError":
                Errors.Add((string)args![0]!);
                return null;
            default: throw new NotSupportedException(method.Name);
        }
    }
}
