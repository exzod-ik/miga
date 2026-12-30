using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent.Views;
using MIGA_Agent.Views.Dialogs;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

internal static class Program
{
    internal static void CheckHeaderBack(Button back, string title)
    {
        if (!back.IsVisible || !back.IsEnabled || System.Windows.Automation.AutomationProperties.GetName(back) != "Назад" ||
            back.Parent is not DockPanel header || header.Children.OfType<TextBlock>().SingleOrDefault(t => t.Text == title) is not { } label ||
            !label.IsVisible || back.TranslatePoint(new Point(back.ActualWidth, 0), label).X > 0 ||
            Math.Abs(back.TranslatePoint(new Point(0, back.ActualHeight / 2), label).Y - label.ActualHeight / 2) > 1)
            throw new InvalidOperationException($"Missing or misplaced header back button: {title}");
    }

    [STAThread]
    private static int Main(string[] args)
    {
        if (args is ["--client-updates"])
        {
            UpdateTests.Run();
            return 0;
        }
        if (args is ["--rule-lists"])
        {
            RuleListTests.Run();
            return 0;
        }
        if (args is ["--udp-probe"])
        {
            ServerControlPortsTests.RunAsync().GetAwaiter().GetResult();
            return 0;
        }
        if (args is ["--forward-miga", var path, var pipeName])
        {
            ForwardMigaFileAsync(path, pipeName).GetAwaiter().GetResult();
            return 0;
        }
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
                if (args is ["--invitation-protocol"])
                {
                    await QuickVpsTests.CheckInvitationProtocolAsync();
                    app.Shutdown();
                    return;
                }
                if (args is ["--miga-file-activation"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-activation-test-");
                    await MigaIncomingDataTests.RunAsync(directory.FullName);
                    app.Shutdown();
                    return;
                }
                if (args is ["--configuration-exchange"])
                {
                    await UserPackageTests.CheckSelectiveExportAsync();
                    app.Shutdown();
                    return;
                }
                if (args is ["--quick-vps"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-quick-vps-test-");
                    await QuickVpsTests.RunAsync(directory.FullName);
                    app.Shutdown();
                    return;
                }
                if (args is ["--admin-cards"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-admin-card-test-");
                    await AdministrationCardTests.RunAsync(directory.FullName);
                    app.Shutdown();
                    return;
                }
                if (args is ["--unified-servers"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-unified-servers-");
                    await UnifiedServersTests.RunAsync(directory.FullName);
                    app.Shutdown();
                    return;
                }
                if (args is ["--routing-layout"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-routing-layout-");
                    await CheckShellVisualAsync(directory.FullName, rulesOnly: true);
                    app.Shutdown();
                    return;
                }
                if (args is ["--routing-editor"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-routing-editor-");
                    await RoutingEditTests.RunAsync(directory.FullName);
                    await CheckRoutingAssignmentsAsync(directory.FullName);
                    app.Shutdown();
                    return;
                }
                if (args is ["--pass-integration"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-kernel-rules-");
                    var export = Directory.CreateDirectory(Path.Combine("Build", "tests", "runtime"));
                    await PendingOptionTests.CheckKernelRulesAsync(directory.FullName, export.FullName);
                    app.Shutdown();
                    return;
                }
                if (args is ["--pending-edits"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-client-edits-test-");
                    await PendingOptionTests.RunAsync(directory.FullName);
                    app.Shutdown();
                    return;
                }
                if (args is ["--configuration-policy"])
                {
                    directory = Directory.CreateTempSubdirectory("miga-config-policy-");
                    await UserPackageTests.CheckConfigurationPolicyAsync();
                    await PendingOptionTests.RunAsync(directory.FullName);
                    await CheckPortUpdateAsync();
                    app.Shutdown();
                    return;
                }
                if (args is ["--message-dialog-theme"])
                {
                    await CheckMessageDialogThemeAsync();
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
                await BoundVpsSshTests.RunAsync();
                await CheckAdministrationRetryAsync();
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
                await RoutingEditTests.RunAsync(directory.FullName);
                await PendingOptionTests.RunAsync(directory.FullName);
                await ProfileRemovalTests.RunAsync(directory.FullName);
                await UnifiedServersTests.RunAsync(directory.FullName);
                await LegacyVpsBindingTests.RunAsync(directory.FullName);
                await QuickVpsTests.RunAsync(directory.FullName);
                await AdministrationCardTests.RunAsync(directory.FullName);
                await HomeRoutingTests.RunAsync(directory.FullName);
                await CheckMessageDialogThemeAsync();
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

    private static async Task CheckAdministrationRetryAsync()
    {
        await ReplayAsync("admin_timeout", "session_not_ready", "profile_not_configured",
            "admin_busy", "database_unavailable", "operation_outcome_unknown", null, null);
        foreach (var failure in new[] { "admin_payload_too_large", "admin_path_mtu_too_small", "session_admin_unsupported" })
            await ReplayAsync("admin_timeout", failure, null, null);
        foreach (var failure in new[] { "response_too_large", "permission_denied", "config_sync_failed", "unrecognized_result" })
            await ReplayAsync("admin_timeout", failure, null, null);
        foreach (var failure in new[] { "revision_conflict", "settings_update_busy", "probe_expired" })
            if (!ServerAdministration.IsDefiniteMutationRejection(new SshCommandFailure(
                System.Text.Json.JsonSerializer.Serialize(new { error = failure }), 1)))
                throw new Exception($"terminal administration rejection did not release its operation ID: {failure}");
        Console.WriteLine("Administration mutations keep their IDs across ambiguous replies, small response budgets and local send errors");

        static async Task ReplayAsync(params string?[] replies)
        {
            var outcomes = new Queue<string?>(replies);
            var seen = new List<Guid>();
            var request = ServerAdministration.WithMutationRetries((id, _, _, _) =>
            {
                seen.Add(id);
                var error = outcomes.Dequeue();
                return error is null
                    ? Task.FromResult(System.Text.Json.JsonSerializer.SerializeToElement(new { ok = true }))
                    : Task.FromException<System.Text.Json.JsonElement>(new SshCommandFailure(
                        System.Text.Json.JsonSerializer.Serialize(new { error }), 1));
            });
            foreach (var error in replies)
            {
                try
                {
                    await request(Guid.NewGuid(), "client", "add", null);
                    if (error != null) throw new Exception("the fake transport failure was ignored");
                }
                catch (SshCommandFailure failure) when (failure.ServerErrorCode == error) { }
            }
            if (seen.Count != replies.Length || seen.Take(seen.Count - 1).Distinct().Count() != 1 || seen[^2] == seen[^1])
                throw new Exception("ambiguous replies lost the original administration operation ID");
        }
    }

    private static async Task ForwardMigaFileAsync(string path, string pipeName)
    {
        await ClientFileActivation.ForwardAsync(await ClientFileActivation.ReadFileAsync(path), pipeName);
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
        if (reopened.RuleLists.Single().Apps.Single() != "demo.exe")
            throw new Exception("rule was not recovered after reopening");

        var first = reopened.Servers.Single();
        reopened.AddServerCommand.Execute(null);
        var second = reopened.SelectedServer!;
        second.ConnectionName = first.ConnectionName;
        second.ProfileId = "second-profile";
        second.ServerIp = "second.test";
        second.RedirectProcesses.Add(new("demo.exe"));
        if (reopened.PlanLists().Warnings.Count != 1 || await reopened.ConfirmClosingAsync() ||
            messages.ConflictConfirmations != 0)
            throw new Exception("same-name active tabs did not report their overlapping rules");
        second.Enabled = false;
        if (!reopened.HasUnsavedChanges || second.CanUseForFullRouting ||
            !second.TabTitle.EndsWith(" · отключён") ||
            reopened.PlanLists().Warnings.Count != 0 ||
            !await reopened.ConfirmClosingAsync() || messages.ConflictConfirmations != 0)
            throw new Exception("disabled tab did not update validation, title or dirty state");
        var restored = new MainViewModel(local, config, dialogs);
        await restored.Initialization;
        second = restored.Servers[1];
        var diskAfterClosing = await config.LoadAsync();
        if (second.Enabled || restored.RuleLists[1].Apps.Single() != "demo.exe" || restored.HasUnsavedChanges ||
            restored.NeedsCloseConfirmation || diskAfterClosing.Servers[1].Enabled || !diskAfterClosing.RuleLists[1].Apps.SequenceEqual(["demo.exe"]))
            throw new Exception("save on close did not commit disabled profile metadata and rules together");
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
        if (restored.PlanLists().Warnings.Count != 1)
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
        string? staged = null;
        void StageUpdate(string profile, JsonElement file)
        {
            staged = profile;
            if (file.GetProperty("new_ports")[0].GetInt32() != 16000)
                throw new Exception("the new port range was not staged");
        }

        const string targetId = "0123456789abcdef0123456789abcdef";
        var target = new ServerTabViewModel(dialogs, (_, _) => Task.CompletedTask, _ => Task.CompletedTask, StageUpdate)
        {
            ConnectionName = "Target",
            ProfileId = targetId,
            ServerIp = "target.test",
            RequiresInvitation = false
        };
        target.MarkClean();
        var other = new ServerTabViewModel(dialogs, (_, _) => Task.CompletedTask, _ => Task.CompletedTask, StageUpdate);
        other.RedirectProcesses.Add(new("draft.exe"));

        var file = JsonSerializer.Serialize(new { version = 2, host = "target.test", server_key = "key",
            old_ports = new[] { 10000, 15000 }, new_ports = new[] { 16000, 16001 }, proof = "delegated-to-service" });
        await target.StageControlPortUpdateAsync(file);
        if (target.DisplayedConnectionStatus != "Новый диапазон ожидает применения изменений. · Протокол —" || target.ConnectionIndicator != "Pending")
            throw new Exception("pending ports explanation missing");
        if (staged != targetId || target.ControlPortsStart != 16000 || target.ControlPortsEnd != 16001 || !target.IsDirty ||
            !other.IsDirty || other.RedirectProcesses.Single().Value != "draft.exe")
            throw new Exception("port import did not stage the expected profile edits");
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

        model.AddServerCommand.Execute(null);
        var second = model.SelectedServer!;
        second.ConnectionName = first.ConnectionName;
        second.ProfileId = "second";
        second.ServerIp = "second.test";

        model.TunnelMaxMss = "1300";
        model.DnsResolverEnabled = false;
        await model.ApplyConfigurationCommand.ExecuteAsync(null);

        first.RedirectProcesses.Add(new("Existing.EXE"));
        first.RedirectIps.Add(new("192.0.2.0-192.0.2.255"));
        first.RedirectDomains.Add(new("example.org"));
        var before = await File.ReadAllTextAsync(config.ConfigFilePath);
        bool Confirm(string destination, IReadOnlyList<string> rules) =>
            destination.Contains("second.test") && rules.Count == 1 && rules[0].Contains("first.test");

        if (model.AssignRoutingRules(RedirectKind.Process, second, ["existing.exe"],
                "BROWSER.EXE\r\nbrowser.exe\nbad/path.exe", (_, _) => false, out _) ||
            !model.HasUnsavedChanges || first.RedirectProcesses.Count != 1 || second.RedirectProcesses.Count != 0 ||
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
            reopened.RuleLists[0].Domains.Single() != "example.org" ||
            reopened.RuleLists[1].Apps.Length != 2 || reopened.RuleLists[1].Ips.Length != 3 || reopened.RuleLists[1].Domains.Length != 1 ||
            reopened.RuleLists[1].Ips.Any(rule => rule == "192.0.2.0-192.0.2.255") ||
            !reopened.RuleLists[1].Ips.Any(rule => rule == "192.0.2.128-192.0.2.255") ||
            messages.Errors.Count != 0)
            throw new Exception("reopening lost routing assignments or unrelated settings");

        await CheckRoutingWindowAsync(reopened, dialogs, messages);

        reopened.RoutingMode = "full";
        if (!reopened.AssignRoutingRules(RedirectKind.Domain, saved, [], "new.example", Confirm, out _) ||
            (await config.LoadAsync()).Servers.Any(server => server.RedirectDomains.Contains("new.example")))
            throw new Exception("full routing draft changed the applied configuration");
    }


    private static void OpenLocalRules(RoutingEditor editor)
    {
        editor.UpdateLayout();
        VisualDescendants((StackPanel)editor.FindName("ListRows")).OfType<Button>()
            .First(button => Equals(button.Content, "Редактировать")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        editor.UpdateLayout();
    }

    private static async Task CheckLogCopyAsync(MainWindow window, Button button, string source)
    {
        string destination = Path.Combine(Path.GetDirectoryName(source)!, "Копия журнала.txt");
        bool picked = false;
        window.PickLogDestination = _ => { picked = true; return null; };
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if (picked) throw new Exception("missing log opened the destination picker");

        var data = new byte[131073];
        new Random(7).NextBytes(data);
        using var writer = new FileStream(source, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite);
        writer.Write(data);
        writer.Flush();
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if (!picked || !button.IsEnabled) throw new Exception("cancelled log copy did not return to settings");

        File.WriteAllText(destination, "previous file");
        window.PickLogDestination = _ => destination;
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        for (int i = 0; i < 200 && !button.IsEnabled; i++) await Task.Delay(25);
        if (!button.IsEnabled || !File.ReadAllBytes(destination).SequenceEqual(data))
            throw new Exception("copying an active session log failed");
        try
        {
            ClientLog.Copy(source, source.ToUpperInvariant());
            throw new Exception("log copy accepted the source as its destination");
        }
        catch (InvalidDataException) { }
        using var locked = new FileStream(destination, FileMode.Open, FileAccess.Read, FileShare.Read);
        writer.WriteByte(42);
        writer.Flush();
        try
        {
            ClientLog.Copy(source, destination);
            throw new Exception("log copy replaced a locked destination");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        if (!File.ReadAllBytes(destination).SequenceEqual(data) || writer.Length != data.Length + 1)
            throw new Exception("failed log copy changed the original or destination");
        Console.WriteLine("Log copy: missing log, cancellation, live writer, replacement, same file and locked destination passed");
    }

    private static async Task CheckRoutingWindowAsync(MainViewModel model, IDialogService dialogs, TestDialogs messages)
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
            var settings = (RadioButton)main.FindName("NavPreferences");
            var navigation = (StackPanel)settings.Parent;
            if (navigation.Children[^1] != settings || navigation.Children[^2] != share || navigation.Children[^3] != main.FindName("NavRoutes"))
                throw new Exception("Import / Export should be between Routing and Settings");
            var projectLink = (System.Windows.Documents.Hyperlink)main.FindName("ProjectLink");
            var projectLinkText = (TextBlock)projectLink.Parent;
            var footer = (StackPanel)projectLinkText.Parent;
            if (projectLink.NavigateUri != new Uri("https://github.com/exzod-ik/miga") || !projectLinkText.IsVisible ||
                footer.Parent != navigation.Parent || Grid.GetRow(footer) <= Grid.GetRow(navigation))
                throw new Exception("the GitHub link should be visible in the sidebar footer");
            share.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            settings.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            main.UpdateLayout();
            if (!((FrameworkElement)main.FindName("PreferencesPanel")).IsVisible ||
                settings.IsChecked != true || share.IsChecked != false)
                throw new Exception("preferences should select Settings and clear the previous page");
            var kernelRules = (CheckBox)main.FindName("KernelRulesCheckBox");
            if (!kernelRules.IsVisible || kernelRules.IsChecked != model.KernelRules)
                throw new Exception("preferences must expose the current kernel rules setting");

            var portal = (Hyperlink)main.FindName("PortalLink");
            var address = (TextBox)main.FindName("RulesUrl");
            var original = address.Text;
            address.Text = "  https://example.org/catalog/  ";
            if (portal.Parent is not TextBlock { IsVisible: true, ActualWidth: > 0 } ||
                !portal.IsEnabled || portal.NavigateUri != new Uri("https://example.org/catalog/"))
                throw new Exception("the portal link must follow the edited address without saving");
            foreach (var invalid in new[] { "file:///C:/test", "http://example.org", "https://example.org/?q=1" })
            {
                address.Text = invalid;
                if (portal.IsEnabled || portal.NavigateUri != null)
                    throw new Exception("an invalid portal address left a usable link");
            }
            address.Clear();
            if (!portal.IsEnabled || portal.NavigateUri != new Uri(RuleCatalog.ResolveSource("")))
                throw new Exception("empty portal address must open the default portal");
            address.Text = original;

            foreach (var control in new[] { "ThemeSelection", "ConnectionMssBox", "DnsResolverCheckBox", "DiagnosticsLogBox" })
                if (!((FrameworkElement)main.FindName(control)).IsVisible)
                    throw new Exception($"{control} should be visible directly on Settings");
            var primary = model.HomePrimary!;
            var openDiagnostics = VisualDescendants(main).OfType<Button>().Single(button => Equals(button.Content, "Проверить туннель и трафик"));
            openDiagnostics.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var diagnostics = Application.Current.Windows.OfType<DiagnosticsWindow>().Single();
            try
            {
                diagnostics.Width = diagnostics.MinWidth;
                diagnostics.Height = diagnostics.MinHeight;
                diagnostics.UpdateLayout();
                var picker = VisualDescendants(diagnostics).OfType<ComboBox>()
                    .Single(box => box.DisplayMemberPath == nameof(ServerTabViewModel.SelectionLabel));
                if (!picker.IsVisible || picker.ActualWidth <= 0 || picker.Items.Count != 2 || picker.SelectedItem != primary)
                    throw new Exception("diagnostics must default to the primary server and show both connections");
                var other = model.HomeProfiles.Single(server => server != primary);
                picker.SelectedItem = other;
                if (diagnostics.Title != $"Диагностика MIGA — {other.ServerIp}" || model.HomePrimary != primary || model.HasUnsavedChanges)
                    throw new Exception("changing the diagnostic target changed the tunnel settings");
            }
            finally { diagnostics.Close(); }
            await main.Dispatcher.InvokeAsync(main.UpdateLayout, DispatcherPriority.Loaded);
            var refreshStatus = (Button)main.FindName("RefreshDiagnosticsStatusButton");
            var openLog = (Button)main.FindName("OpenDiagnosticsLogButton");
            var logLevel = (ComboBox)main.FindName("DiagnosticsLogBox");
            var serviceStatus = (TextBlock)main.FindName("DiagnosticsServiceStatus");
            var refreshIcon = VisualDescendants(refreshStatus).OfType<Viewbox>().Single(frame => frame.Name == "RefreshIconFrame");
            var copyLog = (Button)main.FindName("CopyDiagnosticsLogButton");
            ((ScrollViewer)main.FindName("PreferencesPanel")).ScrollToEnd();
            await main.Dispatcher.InvokeAsync(main.UpdateLayout, DispatcherPriority.Loaded);
            var copyPosition = copyLog.TranslatePoint(new Point(), openLog);
            if (refreshStatus.Parent != serviceStatus.Parent || !openLog.IsVisible || !copyLog.IsVisible ||
                Math.Abs(copyPosition.Y) > 1 || Math.Abs(openLog.ActualWidth - copyLog.ActualWidth) > 1 ||
                Math.Abs(copyPosition.X - openLog.ActualWidth - 8) > 1 ||
                Math.Abs(logLevel.TranslatePoint(new Point(), copyLog).X) > 1 ||
                Math.Abs(logLevel.ActualWidth - copyLog.ActualWidth) > 1 ||
                Math.Abs(openDiagnostics.TranslatePoint(new Point(), copyLog).X) > 1 ||
                Math.Abs(openDiagnostics.ActualWidth - copyLog.ActualWidth) > 1 ||
                refreshStatus.TranslatePoint(new Point(refreshStatus.ActualWidth, 0), openDiagnostics).X > 0)
                throw new Exception("diagnostics controls are not aligned or overlap");
            UnifiedServersTests.Capture(main, "settings-diagnostics.png");
            await CheckLogCopyAsync(main, copyLog, model.ClientLogPath);
            if (Math.Abs(refreshIcon.ActualWidth - 16) > .1 || Math.Abs(refreshIcon.ActualHeight - 16) > .1)
                throw new Exception($"the refresh icon measured {refreshIcon.ActualWidth} by {refreshIcon.ActualHeight} instead of 16 by 16");
            if (refreshStatus.Command != model.RefreshServiceStatusCommand)
                throw new Exception("the status icon is not wired to the refresh command");
            foreach (var (buttonName, popupName) in new[] { ("MssHelpButton", "MssHelpPopup"), ("DnsHelpButton", "DnsHelpPopup") })
            {
                var helpButton = (ToggleButton)main.FindName(buttonName);
                var helpPopup = (Popup)main.FindName(popupName);
                if (!helpButton.IsVisible || helpPopup.IsOpen || helpPopup.StaysOpen || helpPopup.PlacementTarget != helpButton)
                    throw new Exception($"{popupName} should stay closed until requested and dismiss on an outside click");
                helpButton.SetCurrentValue(ToggleButton.IsCheckedProperty, true);
                await main.Dispatcher.InvokeAsync(main.UpdateLayout, DispatcherPriority.Loaded);
                if (!helpPopup.IsOpen)
                    throw new Exception($"{buttonName} did not open its help popup");
                helpPopup.SetCurrentValue(Popup.IsOpenProperty, false);
                await main.Dispatcher.InvokeAsync(main.UpdateLayout, DispatcherPriority.Loaded);
                if (helpButton.IsChecked != false)
                    throw new Exception($"{buttonName} stayed selected after the popup closed");
            }
            ((RadioButton)main.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
            main.UpdateLayout();
            if (VisualDescendants(main).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "Параметры подключения")))
                throw new Exception("the VPN profiles page still has a separate connection settings action");
            var editableServer = model.HomeProfiles.Single(server => server != primary);
            Button FindServerRowMenu()
            {
                main.UpdateLayout();
                return VisualDescendants(main).OfType<Button>().Single(button =>
                    button.IsVisible && Equals(button.Content, "⋯") && ReferenceEquals(button.DataContext, editableServer));
            }
            var rowMenuButton = FindServerRowMenu();
            var serverRow = (Grid)rowMenuButton.Parent;
            var openCard = serverRow.Children.OfType<Button>().Single(button =>
                button.IsVisible && Grid.GetColumn(button) == 0 && Grid.GetColumnSpan(button) == serverRow.ColumnDefinitions.Count);
            openCard.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            main.UpdateLayout();
            var card = (ScrollViewer)main.FindName("VpnCard");
            if (!card.IsVisible || card.DataContext != editableServer || ((Grid)main.FindName("HomePanel")).IsVisible)
                throw new Exception("single click did not open the selected VPN card");
            ((Button)main.FindName("ServersBack")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            rowMenuButton = FindServerRowMenu();
            var active = ((Grid)rowMenuButton.Parent).Children.OfType<CheckBox>().Single();
            if (!active.IsVisible || Grid.GetColumn(active) != 0 || active.IsChecked != true)
                throw new Exception("the active checkbox must be the first cell in the server row");
            active.SetCurrentValue(CheckBox.IsCheckedProperty, false);
            if (editableServer.Enabled || !model.HasUnsavedChanges)
                throw new Exception("changing the active checkbox did not stage the configuration");
            ((Grid)FindServerRowMenu().Parent).Children.OfType<CheckBox>().Single()
                .SetCurrentValue(CheckBox.IsCheckedProperty, true);
            rowMenuButton = FindServerRowMenu();
            rowMenuButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var actions = (rowMenuButton.ContextMenu ?? throw new Exception("the server row menu did not open"))
                .Items.OfType<MenuItem>().ToArray();
            rowMenuButton.ContextMenu.IsOpen = false;
            if (!actions.Select(action => action.Header).SequenceEqual(
                ["Переименовать…", "Изменить приглашение…", "Посмотреть правила маршрутизации",
                    "Открыть управление сервером", "Удалить подключение с этого устройства"]))
                throw new Exception("the server row has the wrong actions");
            if (actions[3].IsEnabled != (!editableServer.RequiresInvitation && editableServer.ProfileId is { Length: 32 }))
                throw new Exception("the administration card action must target a profile with a saved invitation reference");
            string originalName = editableServer.ConnectionName;
            messages.OnInput = args => Equals(args[2], originalName) && Equals(args[3], "Переименовать")
                ? "  Новое имя  " : throw new Exception("the rename dialog must select the current name");
            actions[0].RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            if (editableServer.ConnectionName != "Новое имя" || !model.HasUnsavedChanges)
                throw new Exception("renaming did not stage the server name");
            editableServer.ConnectionName = originalName;
            messages.OnInput = null;
            bool checkedSources = false;
            var pickerProbe = main.Dispatcher.BeginInvoke(new Action(() =>
            {
                var dialog = main.OwnedWindows.OfType<InvitationSourceWindow>().SingleOrDefault();
                if (dialog == null) return;
                try
                {
                    dialog.UpdateLayout();
                    var buttons = ((StackPanel)dialog.Content).Children.OfType<Button>().ToArray();
                    checkedSources = buttons.Select(button => button.Content)
                        .SequenceEqual(["Открыть файл…", "Вставить текст…", "Изображение QR…"]) &&
                        buttons.All(button => button.ActualWidth > 0 && Math.Abs(button.ActualWidth - buttons[0].ActualWidth) <= 1 &&
                            button.HorizontalContentAlignment == HorizontalAlignment.Center);
                }
                finally { dialog.DialogResult = false; }
            }));
            actions[1].RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            pickerProbe.Abort();
            if (!checkedSources || model.HasUnsavedChanges || !((FrameworkElement)main.FindName("VpnServersPane")).IsVisible)
                throw new Exception("the invitation source chooser changed the current page or configuration");
            ((RadioButton)main.FindName("NavRoutes")).RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
            main.UpdateLayout();
            var router = (RoutingEditor)main.FindName("RoutesPanel");
            OpenLocalRules(router);
            var entry = (Button)router.FindName("PickButton");
            var menu = ((Button)router.FindName("ListMenuButton")).ContextMenu;
            ((MenuItem)menu.Items[0]).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            if (!Equals(((Button)router.FindName("AddButton")).Content, "Готово") || entry.Visibility != Visibility.Collapsed)
                throw new Exception("the routing list did not open in the side editor");
            ((Button)router.FindName("CloseEditButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!entry.IsEnabled || entry.Visibility != Visibility.Visible)
                throw new Exception("the routing editor did not restore app selection");

            var serverBox = (ComboBox)router.FindName("ServerBox");
            foreach (var (tabName, buttonName, rule, targetIndex, transfer) in new[]
            {
                ("ApplicationTab", "PickButton", "browser.exe", 0, false),
                ("ApplicationTab", "TransferButton", "browser.exe", 0, true),
                ("DomainTab", "PickButton", "example.org", 1, true),
                ("AddressTab", "PickButton", "203.0.113.1", 0, true)
            })
            {
                serverBox.SelectedIndex = targetIndex;
                var tab = (RadioButton)router.FindName(tabName);
                tab.IsChecked = true;
                tab.RaiseEvent(new RoutedEventArgs(RadioButton.ClickEvent));
                string destination = ((RuleList)serverBox.SelectedItem).Name;
                bool checkedDialog = false;
                Exception? error = null;
                _ = main.Dispatcher.BeginInvoke(new Action(() =>
                {
                    var window = Application.Current.Windows.OfType<RoutingAssignmentsWindow>().SingleOrDefault();
                    if (window == null) return;
                    try
                    {
                        var assign = (Button)window.FindName("AssignButton");
                        var choices = (ListBox)window.FindName("ChoicesList");
                        var search = (TextBox)window.FindName("SearchBox");
                        var selectFound = (Button)window.FindName("SelectFoundButton");
                        window.Width = window.MinWidth;
                        window.UpdateLayout();
                        search.Text = rule;
                        if (window.FindName("TargetBox") != null || window.FindName("PasteBox") != null ||
                            choices.ActualWidth < ((Grid)window.Content).ActualWidth - 1 || assign.IsEnabled || choices.Items.Count != 1)
                            throw new Exception("the picker layout must use the full width");
                        selectFound.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        search.Text = "no-such-rule-53138";
                        if (!assign.IsEnabled || choices.Items.Count != 0 || selectFound.IsEnabled)
                            throw new Exception("changing search lost the batch selection");
                        if (transfer)
                        {
                            if (!Equals(assign.Content, "Перенести") || ((Button)window.FindName("BrowseButton")).IsVisible)
                                throw new Exception("the transfer picker must only offer rules from other servers");
                            bool confirmedTarget = false;
                            var confirmation = window.Dispatcher.BeginInvoke(new Action(() =>
                            {
                                var dialog = Application.Current.Windows.OfType<IssuesDialog>().SingleOrDefault();
                                if (dialog == null) return;
                                try
                                {
                                    var prompt = (TextBlock)dialog.FindName("MessageTextBlock");
                                    confirmedTarget = prompt.Text.Contains(destination, StringComparison.Ordinal);
                                }
                                finally { dialog.DialogResult = false; }
                            }));
                            assign.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                            confirmation.Abort();
                            if (!confirmedTarget) throw new Exception("transfer confirmation used the wrong destination");
                        }
                        checkedDialog = true;
                    }
                    catch (Exception failure) { error = failure; }
                    finally { window.DialogResult = false; }
                }));
                ((Button)router.FindName(buttonName)).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                if (error != null) throw new Exception($"routing picker failed on {tabName}", error);
                if (!checkedDialog || model.HasUnsavedChanges)
                    throw new Exception($"routing entry did not open an isolated, cancellable picker on {tabName}");
            }
        }
        finally
        {
            main.Close();
            resources.Remove(pages);
            resources.Remove(fluent);
        }
    }

    internal static IEnumerable<DependencyObject> VisualDescendants(DependencyObject owner)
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
        if (model.HomeShowCompatibility || model.HomeCompatibilityCommand.CanExecute(null))
            throw new Exception("a stale protected login action was offered for a connected profile");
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
            $$"""{"v":2,"host":"{{host}}","ports":[10000,15000],"server_key":"{{secret}}","server_secret":"{{secret}}","client_id":"{{(host == "one.example" ? clientId : "AQAAAAAAAAAAAAAAAAAAAA")}}","client_secret":"{{secret}}"}"""))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        string file = Path.Combine(directory, "invite.miga");
        await File.WriteAllTextAsync(file, BuildInvitation("one.example") + Environment.NewLine, new System.Text.UTF8Encoding(true));
        var read = typeof(MainViewModel).Assembly.GetType("MIGA_Agent.Services.ClientFileActivation")!
            .GetMethod("ReadFileAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        var value = await (Task<string>)read.Invoke(null, [file])!;
        var defaultLog = model.LogLevel;
        model.LogLevel = "debug";
        await model.AddInvitationAsync(value);
        if (model.ShowGettingStarted || local.StartEntered.Task.IsCompleted)
            throw new Exception("first invitation did not leave the start screen or started the tunnel");
        var firstImport = await config.LoadAsync();
        if (firstImport.LogLevel != defaultLog || model.LogLevel != "debug" || !model.HasUnsavedChanges)
            throw new Exception("saving the first invitation changed the unrelated draft");
        model.LogLevel = defaultLog;
        if (model.HasUnsavedChanges) throw new Exception("first invitation still requires Apply");
        if (firstImport.RoutingMode != "full" || firstImport.FullRoutingProfileId != firstImport.Servers.Single().ProfileId ||
            firstImport.PrimaryProfileId != firstImport.FullRoutingProfileId || model.HomeSplitEnabled || model.HomeSelectionPending)
            throw new Exception("direct first invitation did not select the first profile in full mode");
        await model.AddInvitationAsync(value);
        await model.AddInvitationAsync(BuildInvitation("two.example"));
        await model.AddInvitationAsync(BuildInvitation("two.example"));
        if ((await config.LoadAsync()).Servers.Count != 1) throw new Exception("subsequent invitation bypassed Apply");
        if (model.Servers.Count(server => server.CanUseForFullRouting) != 2 || model.HomeNeedsProfile ||
            !model.HomeToggleCommand.CanExecute(null) || local.StartEntered.Task.IsCompleted)
            throw new Exception("import did not add two profiles without starting the stopped service");
        var first = model.HomeProfiles.First();
        var second = model.HomeProfiles.Last();
        await model.RefreshHomeAsync();
        if (second.DisplayedConnectionStatus != "Приглашение будет добавлено после применения изменений. · Протокол —" || second.ConnectionIndicator != "Pending")
            throw new Exception("pending invitation explanation missing after refresh");
        if (model.HomePrimary != first || model.HomeSplitEnabled || await model.SetHomeSplitAsync(true))
            throw new Exception("subsequent direct import changed the primary profile or allowed split mode without rules");
        first.RedirectProcesses.Add(new("one.exe"));
        second.RedirectProcesses.Add(new("two.exe"));
        model.HomePrimary = second;
        if (!model.HomeSelectionPending || model.RoutingMode != "split") throw new Exception("split selection affected routing mode");
        await model.ApplyConfigurationCommand.ExecuteAsync(null);
        var saved = await config.LoadAsync();
        if (saved.PrimaryProfileId != second.ProfileId || saved.RoutingMode != "split" ||
            saved.Servers.Count(server => server.Enabled && server.Binding.Lists.ContainsValue(true)) != 2 ||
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
                ((Grid)main.FindName("ServersPanel")).IsVisible ||
                !VisualDescendants(main).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "Подключиться")))
                throw new Exception("home is not the first visible screen");

            var connect = restored.HomeToggleCommand.ExecuteAsync(null);
            await local.StartEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));
            if (restored.HomeDisplaySessionText != "Подключение…") throw new Exception("pending service did not show connecting");
            local.AllowStart.SetResult();
            await connect;
            if (restored.ServiceStatus != "Работает" || restored.HomeActionText != "Отключиться" ||
                restored.HomeDisplaySessionText != "Проверка состояния…")
                throw new Exception("first unregistered profile response did not show status checking");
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
        private readonly Dictionary<string, string> invitations = new(StringComparer.Ordinal);
        public Task<string> ExportAccessAsync(string id) => Task.FromResult(invitations[id]);
        public bool ReturnError { get; set; }
        public TaskCompletionSource ReadyQuery { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ErrorQuery { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles)
        {
            var host = MIGA_Agent.Models.ProtocolInvitation.Parse(invitation).Host;
            string id = host == "one.example" ? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" : "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            invitations[id] = invitation;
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


    private static async Task CheckMessageDialogThemeAsync()
    {
        var application = Application.Current;
        var previousTheme = ThemePreference.Selected;
        var previousMainWindow = application.MainWindow;
        try
        {
            foreach (var (theme, accept) in new[] { ("Dark", false), ("Light", true) })
            {
                ThemePreference.Apply(application, theme);
                var inspect = application.Dispatcher.InvokeAsync(() =>
                {
                    var dialog = application.Windows.OfType<MessageDialog>().Single();
                    try
                    {
                        var message = (TextBlock)dialog.FindName("MessageTextBlock");
                        var yes = (Button)dialog.FindName("AcceptButton");
                        var no = (Button)dialog.FindName("DeclineButton");
                        if (!Equals(dialog.Background, dialog.FindResource("SolidBackgroundFillColorBaseBrush")) ||
                            !Equals(message.Foreground, dialog.FindResource("TextFillColorPrimaryBrush")) || dialog.Icon is null)
                            throw new Exception($"Message dialog did not use the {theme} appearance");
                        var handle = new WindowInteropHelper(dialog).Handle;
                        if (DwmGetWindowAttribute(handle, 20, out int darkFrame, sizeof(int)) == 0 &&
                            (darkFrame != 0) != (theme == "Dark" && !SystemParameters.HighContrast))
                            throw new Exception($"Message dialog title bar did not use the {theme} theme");
                        if (yes.IsDefault || !no.IsDefault || !no.IsCancel || !Equals(yes.Content, "Да") || !Equals(no.Content, "Нет"))
                            throw new Exception("Delete confirmation did not default to No");
                        var button = new System.Windows.Automation.Peers.ButtonAutomationPeer(accept ? yes : no);
                        ((System.Windows.Automation.Provider.IInvokeProvider)button).Invoke();
                    }
                    catch
                    {
                        dialog.Close();
                        throw;
                    }
                }, DispatcherPriority.Background);
                bool result = MessageDialog.Confirm(null, "Удалить правил: 1.", "Удалить правила", defaultYes: false);
                await inspect.Task;
                if (result != accept) throw new Exception("Delete confirmation returned the wrong decision");
            }
        }
        finally
        {
            application.MainWindow = previousMainWindow;
            ThemePreference.Apply(application, previousTheme);
        }
        Console.WriteLine("Message dialog: Light/Dark, native title bar and Yes/No decisions passed");
    }

    private static async Task CheckWindowsThemeAsync(string directory)
    {
        var preference = Path.Combine(directory, "ui-theme");
        if (ThemePreference.Read(preference) != "System") throw new Exception("missing preference does not select the system theme");
        var config = new ClientConfigService(Path.Combine(directory, "theme-config.json"));
        await config.SaveAsync(new ClientConfig
        {
            Servers = [new ServerEntry { ProfileId = "theme-test", ServerIp = "theme.example.org", ConnectionName = "Тестовый профиль",
                RedirectDomains = ["theme.example.org"] }]
        });
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(new DelayedService(), config, dialogs);
        await model.Initialization;

        var application = Application.Current;
        var previousMainWindow = application.MainWindow;
        var resources = application.Resources.MergedDictionaries;
        var fallback = resources.SingleOrDefault(item => item.Source?.OriginalString ==
            "pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml");
        if (fallback != null) resources.Remove(fallback);
        ThemePreference.Apply(application, "Light");
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            application.MainWindow = window;
            window.Show();
            new Window { Owner = window, Title = "Test dialog", Width = 240, Height = 120 }.Show();
            var frame = (Border)window.FindName("ShellFrame");
            var split = (System.Windows.Controls.Primitives.ToggleButton)window.FindName("HomeSplitSwitch");
            var tunnel = (RadioButton)window.FindName("NavTunnel");
            var servers = (RadioButton)window.FindName("NavServers");
            static Border Surface(RadioButton item) => (Border)item.Template.FindName("PageSurface", item);
            static bool HasSelectionFill(RadioButton item) => Surface(item).Background is SolidColorBrush fill &&
                item.FindResource("MigaNavigationSelectionBrush") is SolidColorBrush selection && fill.Color == selection.Color;
            var colors = new Dictionary<string, Color>();
            var expectedBrushes = new[]
            {
                "SolidBackgroundFillColorBaseBrush", "SolidBackgroundFillColorSecondaryBrush",
                "SolidBackgroundFillColorTertiaryBrush", "CardBackgroundFillColorDefaultBrush",
                "ControlFillColorDefaultBrush", "ControlStrokeColorDefaultBrush", "CardStrokeColorDefaultBrush",
                "ControlStrongStrokeColorDefaultBrush", "DividerStrokeColorDefaultBrush", "FocusStrokeColorOuterBrush",
                "TextFillColorPrimaryBrush", "TextFillColorSecondaryBrush", "SystemFillColorCautionBrush", "SystemFillColorCriticalBrush"
            };

            foreach (var theme in new[] { "Light", "Dark", "System" })
            {
                ThemePreference.Save(preference, theme);
                var restored = ThemePreference.Read(preference);
                if (restored != theme) throw new Exception($"{theme} did not persist");
                ThemePreference.Apply(application, restored);
                if (theme == "Dark") new MigaAddServerWindow(window).Show();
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

                var navLabel = VisualDescendants(tunnel).OfType<TextBlock>().Single();
                var navIcon = VisualDescendants(tunnel).OfType<System.Windows.Shapes.Path>().Single();
                var selectedText = (SolidColorBrush)tunnel.FindResource("MigaNavigationSelectionTextBrush");
                if (!HasSelectionFill(tunnel) || HasSelectionFill(servers) || tunnel.Template.FindName("Underline", tunnel) is not null ||
                    navLabel.Foreground is not SolidColorBrush labelColor || labelColor.Color != selectedText.Color ||
                    navIcon.Stroke is not SolidColorBrush iconColor || iconColor.Color != selectedText.Color || navLabel.FontWeight != FontWeights.Bold)
                    throw new Exception($"the sidebar selection did not use the theme selection fill with a bold label and the selected text color in {theme}");

                if (frame.Background is not SolidColorBrush background) throw new Exception($"main surface missing for {theme}");
                colors.Add(theme, background.Color);
                bool expectDark = !SystemParameters.HighContrast &&
                    (theme == "Dark" || theme == "System" && background.Color == colors["Dark"]);
                foreach (var themedWindow in window.OwnedWindows.OfType<Window>().Prepend(window))
                {
                    var handle = new WindowInteropHelper(themedWindow).Handle;
                    if (DwmGetWindowAttribute(handle, 20, out int darkFrame, sizeof(int)) == 0 && (darkFrame != 0) != expectDark)
                        throw new Exception($"the title bar of {themedWindow.Title} did not match the {theme} theme");
                }
            }

            if (!SystemParameters.HighContrast && (colors["Light"] == colors["Dark"] ||
                colors["System"] != colors["Light"] && colors["System"] != colors["Dark"]))
                throw new Exception("the window did not use the selected theme");
            if (window.WindowStyle != WindowStyle.SingleBorderWindow || window.Icon is null ||
                System.Windows.Shell.WindowChrome.GetWindowChrome(window) is not null)
                throw new Exception("the window should use the native title bar with the MIGA icon");

            servers.IsChecked = true;
            servers.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (HasSelectionFill(tunnel) || !HasSelectionFill(servers))
                throw new Exception("sidebar selection fill did not move");

            var routes = (RadioButton)window.FindName("NavRoutes");
            routes.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout, System.Windows.Threading.DispatcherPriority.Render);
            var editor = (RoutingEditor)window.FindName("RoutesPanel");
            OpenLocalRules(editor);
            var applications = (RadioButton)editor.FindName("ApplicationTab");
            var domains = (RadioButton)editor.FindName("DomainTab");
            domains.IsChecked = true;
            domains.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            static Border Underline(RadioButton item) => (Border)item.Template.FindName("Underline", item);
            if (Underline(applications).Visibility == Visibility.Visible || Underline(domains).Visibility != Visibility.Visible)
                throw new Exception("routing tab indicator did not move");
            Console.WriteLine("WPF theme: Light/Dark/System, Fluent roles, title icon and selection indicators passed");
        }
        finally
        {
            window.Close();
            application.MainWindow = previousMainWindow;
            ThemePreference.Apply(application, "System");
            if (fallback != null) resources.Add(fallback);
        }
    }

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    private static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out int value, int size);

    private static async Task CheckShellVisualAsync(string directory, bool rulesOnly = false)
    {
        string? output = Environment.GetEnvironmentVariable("MIGA_HOME_SNAPSHOT_PATH");
        if (string.IsNullOrWhiteSpace(output)) return;
        var config = new ClientConfigService(Path.Combine(directory, "visual.json"));
        var first = new MIGA_Agent.Models.ServerEntry { ProfileId = new string('a', 32), ServerIp = "8.8.8.8", ConnectionName = "Стокгольм" };
        var second = new MIGA_Agent.Models.ServerEntry { ProfileId = new string('b', 32), ServerIp = "8.8.4.4", ConnectionName = "Хельсинки" };
        var lists = new List<RuleList>();
        if (rulesOnly)
        {
            first.ConnectionName = "USA 2";
            second.ConnectionName = "Finland";
            first.RedirectDomains = Enumerable.Range(1, 21).Select(i => $"site{i}.example").ToList();
            second.RedirectProcesses = Enumerable.Range(1, 36).Select(i => $"client{i}.exe").ToList();
            lists.Add(new(Guid.NewGuid().ToString(), "YouTube - domains", [],
                Enumerable.Range(1, 11).Select(i => $"video{i}.example").ToArray(), [], "https://example.org", 1, 1)
                { EnableWhenAssigned = true });
            lists.Add(new(Guid.NewGuid().ToString(), "Codex - apps",
                Enumerable.Range(1, 20).Select(i => $"editor{i}.exe").ToArray(), [], [], "https://example.org", 2, 1));
        }
        await config.SaveAsync(new MIGA_Agent.Models.ClientConfig
        {
            RoutingMode = rulesOnly ? "split" : "full", FullRoutingProfileId = rulesOnly ? "" : first.ProfileId,
            RuleLists = lists,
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
            if (rulesOnly)
            {
                Click("NavRoutes");
                foreach (var theme in new[] { "Dark", "Light" })
                {
                    ThemePreference.Apply(Application.Current, theme);
                    foreach (var width in new[] { 1000d, window.MinWidth })
                    {
                        window.Width = width;
                        await window.Dispatcher.InvokeAsync(window.UpdateLayout, DispatcherPriority.ApplicationIdle);
                        Capture(At($"rules-{theme}-{width}.png"));
                    }
                }
                return;
            }
            Capture(output);

            Click("NavShare");
            window.UpdateLayout();
            Capture(At("wpf-share.png"));
            var exchange = (ConfigurationExchangePage)window.FindName("SharePanel");
            var exchangeTabs = (TabControl)exchange.FindName("ExchangeTabs");
            if (!exchangeTabs.Items.OfType<TabItem>().Select(tab => tab.Header).SequenceEqual(["Импорт", "Экспорт"]) ||
                !((Button)exchange.FindName("ChooseImportFile")).IsVisible || ((Button)exchange.FindName("SaveImport")).IsEnabled)
                throw new Exception("exchange page does not initially offer the import tab");
            exchangeTabs.SelectedIndex = 1;
            await exchange.RefreshAsync();
            if (((CheckBox)exchange.FindName("ExportSettings")).IsChecked != true ||
                ((CheckBox)exchange.FindName("ExportAllServers")).IsChecked != true ||
                ((CheckBox)exchange.FindName("ExportAllRoutes")).IsChecked != true)
                throw new Exception("export sections were not selected by default");

            Click("NavServers");
            Capture(At("wpf-server-profiles.png"));
            var row = VisualDescendants(window).OfType<Button>().First(button => button.IsVisible && Equals(button.Content, "⋯"));
            var share = ((Grid)row.Parent).Children.OfType<Button>().Single(button => Equals(button.Content, "Поделиться"));
            if (!share.IsVisible || !share.IsEnabled || Grid.GetColumn(share) >= Grid.GetColumn(row) || !ReferenceEquals(share.DataContext, row.DataContext))
                throw new Exception("server row is missing its share action");
            Click("NavPreferences");
            Capture(At("wpf-preferences.png"));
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
    public List<string> Errors { get; } = [];
    public List<string> Questions { get; } = [];
    public bool AcceptQuestions { get; set; } = true;
    public int ConflictConfirmations { get; private set; }
    public Func<object?[], string?>? OnInput { get; set; }

    protected override object? Invoke(MethodInfo? method, object?[]? args)
    {
        switch (method!.Name)
        {
            case "ShowUnsavedChangesDialog": return UnsavedChangesDecision.Save;
            case "ShowInputDialog": return OnInput?.Invoke(args!);
            case "ShowYesNo":
                Questions.Add((string)args![0]!);
                return AcceptQuestions;
            case "ShowIssuesConfirmation":
                ConflictConfirmations++;
                return true;
            case "ShowInfo": return null;
            case "ShowWarning": return null;
            case "ShowError":
                Errors.Add((string)args![0]!);
                return null;
            default: throw new NotSupportedException(method.Name);
        }
    }
}
