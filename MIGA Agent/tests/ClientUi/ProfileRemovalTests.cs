using System.IO;
using System.Reflection;
using System.Security.AccessControl;
using System.ServiceProcess;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

internal static class ProfileRemovalTests
{
    internal static async Task RunAsync(string directory)
    {
        await CheckAtomicConfigWriteAsync(directory);
        await CheckManagementIdentityAsync(directory);
        await CheckSavedRowBindingAsync(directory);
        await CheckLocalRemovalAsync(directory, full: false);
        await CheckLocalRemovalAsync(directory, full: true);
        await CheckHiddenRemovalAsync(directory, pending: true);
        await CheckHiddenRemovalAsync(directory, pending: false);
        Console.WriteLine("Profile removal: stable row routing, exact VPS identity, mixed roles, cancellation and split/full scope passed");
    }

    private static async Task CheckAtomicConfigWriteAsync(string directory)
    {
        var config = new ClientConfigService(Path.Combine(directory, "replace-locked.json"));
        await config.SaveAsync(new ClientConfig());
        var file = new FileInfo(config.ConfigFilePath);
        var acl = file.GetAccessControl(AccessControlSections.Access);
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
        file.SetAccessControl(acl);
        string security = file.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        var initial = await config.ReadSnapshotAsync();
        using (var reader = file.Open(FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            try
            {
                await config.TrySaveAsync(new ClientConfig { TunnelMaxMss = 1300 }, initial);
                throw new InvalidOperationException("replaced a file whose reader denied delete sharing");
            }
            catch (IOException error) when (error.InnerException is IOException)
            {
                Check(error.Message.Contains("Не удалось заменить файл конфигурации"), "config lock gave an unclear error");
            }
            Check((await config.ReadSnapshotAsync()).Revision == initial.Revision, "persistent lock changed the live configuration");
        }

        using (var reader = file.Open(FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var saving = config.TrySaveAsync(new ClientConfig { TunnelMaxMss = 1300 }, initial);
            await Task.Delay(220);
            Check(!saving.IsCompleted, "temporary lock was not retried");
            reader.Dispose();
            Check(await saving, "write did not recover after a temporary lock");
        }
        Check((await config.ReadSnapshotAsync()).Config.TunnelMaxMss == 1300 &&
            file.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorSddlForm(AccessControlSections.Access) == security,
            "atomic replacement did not preserve the file's access rules");
        Check(!await config.TrySaveAsync(new ClientConfig { TunnelMaxMss = 1200 }, initial) &&
            !Directory.EnumerateFiles(directory, "replace-locked.json.*.tmp").Any(),
            "stale revision overwrote the file or left a temporary file");
        Console.WriteLine("Config replacement: transient and persistent reader locks, revision check and ACL preservation passed");
    }

    private static async Task CheckManagementIdentityAsync(string directory)
    {
        string vpn = new('A', 64);
        string pin = new('B', 64);
        var evidence = new VerifiedVpsManagement("vpn.example", vpn, "ssh.example", 22, "root", pin);
        var row = new ManagedServerEntry("Managed", "ssh.example", "root", evidence);
        bool Trust(string host, int port, string fingerprint) => host == "ssh.example" && port == 22 && fingerprint == pin;
        Check(await AdminConfigService.MatchesManagementAsync([row], "VPN.EXAMPLE.", () => Task.FromResult<string?>(vpn), Trust), "matching VPS failed without a live SSH session");
        Check(!await AdminConfigService.MatchesManagementAsync([row], "vpn.example", () => Task.FromResult<string?>(new string('C', 64)), Trust),
            "a reused VPN hostname inherited management from a different server key");
        Check(!await AdminConfigService.MatchesManagementAsync([row], "foreign.example", () => Task.FromResult<string?>(vpn), Trust),
            "a separate VPS inherited management rights");
        Check(!await AdminConfigService.MatchesManagementAsync([row], "vpn.example", () => Task.FromResult<string?>(vpn), (_, _, _) => false),
            "changed SSH host key was accepted");
        Check(!await AdminConfigService.MatchesManagementAsync([row with { User = "other" }], "vpn.example", () => Task.FromResult<string?>(vpn), Trust),
            "changed SSH account kept evidence");
        Check(!await AdminConfigService.MatchesManagementAsync([row with { VerifiedManagement = evidence with { SshPort = 2222 } }], "vpn.example",
            () => Task.FromResult<string?>(vpn), Trust), "different SSH port kept evidence");
        var admin = new AdminConfigService(Path.Combine(directory, "admin-proof.json"));
        await admin.SaveAsync([row]);
        Check(await admin.HasVerifiedManagementAsync("vpn.example", () => Task.FromResult<string?>(vpn), Trust), "management evidence wasn't retained across reopening");
    }

    private static async Task CheckSavedRowBindingAsync(string directory)
    {
        var config = new ClientConfigService(Path.Combine(directory, "remove-row-binding.json"));
        string sharedAccess = new('e', 32);
        string draftAccess = new('f', 32);
        await config.SaveAsync(new ClientConfig
        {
            PrimaryProfileId = sharedAccess,
            Servers =
            [
                new() { RequiresInvitation = true, Enabled = false, ServerIp = "old.example", ConnectionName = "Old" },
                new() { ProfileId = sharedAccess, ServerIp = "peer.example", ConnectionName = "Keep", RedirectDomains = ["keep.example"] },
                new() { ProfileId = sharedAccess, ServerIp = "peer.example", ConnectionName = "Disabled", Enabled = false }
            ]
        });
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var runtime = new Runtime(config);
        var access = new Profiles();
        var model = new MainViewModel(runtime, config, dialogs, access);
        await model.Initialization;
        var old = model.Servers[0];
        var keep = model.Servers[1];
        var disabled = model.Servers[2];
        old.ConnectionName = "Renamed in editor";
        Check(await model.RemoveLocalProfileAsync(old, false), "renamed legacy row could not be removed");
        Check(await model.RemoveLocalProfileAsync(disabled, false), "disabled row with shared access could not be removed");
        model.AddServerCommand.Execute(null);
        var draft = model.SelectedServer!;
        draft.ProfileId = draftAccess;
        draft.ServerIp = "draft.example";
        draft.ConnectionName = "Imported draft";
        var before = await config.ReadSnapshotAsync();
        int reloads = runtime.Reloads;
        Check(await model.RemoveLocalProfileAsync(draft, false), "uncommitted imported row could not be discarded");
        var after = await config.ReadSnapshotAsync();
        Check(after.Revision == before.Revision && runtime.Reloads == reloads && runtime.Stops == 0 &&
            after.Config.Servers.Count == 3 && ReferenceEquals(model.Servers.Single(), keep) && access.Removed.Count == 0,
            "staging removal changed the active configuration or the shared credential");
        Check(await model.SaveAndApplyConfigurationAsync() && (await config.LoadAsync()).Servers.Single().ConnectionName == "Keep",
            "explicit apply did not remove the selected rows");
        before = await config.ReadSnapshotAsync();
        model.AddServerCommand.Execute(null);
        var duplicateDraft = model.SelectedServer!;
        duplicateDraft.ProfileId = sharedAccess;
        duplicateDraft.ServerIp = keep.ServerIp;
        duplicateDraft.ConnectionName = keep.ConnectionName;
        Check(await model.RemoveLocalProfileAsync(duplicateDraft, false) && ReferenceEquals(model.Servers.Single(), keep) &&
            (await config.ReadSnapshotAsync()).Revision == before.Revision && access.Removed.Count == 0,
            "unsaved row with another profile's credential removed the saved row or its key");
        Console.WriteLine("Profile removal: renamed legacy row, disabled shared credential and unsaved import passed");
    }

    private static async Task CheckLocalRemovalAsync(string directory, bool full)
    {
        string primary = new('a', 32), secondary = new('b', 32), unused = new('c', 32);
        var config = new ClientConfigService(Path.Combine(directory, full ? "remove-full.json" : "remove-split.json"));
        await config.SaveAsync(new ClientConfig
        {
            RoutingMode = full ? "full" : "split", FullRoutingProfileId = full ? primary : "", PrimaryProfileId = primary,
            Servers =
            [
                new ServerEntry { ProfileId = primary, ConnectionName = "Same", ServerIp = "primary.example", RedirectProcesses = ["primary.exe"] },
                new ServerEntry { ProfileId = secondary, ConnectionName = "Secondary", ServerIp = "secondary.example", RedirectDomains = ["active.example"] },
                new ServerEntry { ProfileId = unused, ConnectionName = "Same", ServerIp = "unused.example" }
            ]
        });
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var checks = (Decisions)(object)dialogs;
        var runtime = new Runtime(config);
        var profiles = new Profiles();
        var model = new MainViewModel(runtime, config, dialogs, profiles);
        await model.Initialization;
        var first = model.Servers[0]; var second = model.Servers[1]; var third = model.Servers[2];
        var retained = model.RuleLists.Single(list => first.RuleBinding.Lists.ContainsKey(list.Id));
        model.RuleLists[model.RuleLists.IndexOf(retained)] = retained with { Apps = ["primary.exe", "keep-draft.exe"] };
        var draft = new RuleList(Guid.NewGuid().ToString(), "Draft", ["remove-draft.exe"], [], []);
        third.RuleBinding.Lists[draft.Id] = true;
        model.RuleLists.Add(draft);
        model.ListsChanged();
        if (!full)
        {
            await CheckRoutingMenuAsync(directory, model, dialogs, third, config);
            Check(runtime.Stops == 0 && runtime.LastApplied is null && profiles.Removed.Count == 0 && checks.Confirmations.Count == 0,
                "damaged VPS data triggered a service, access or confirmation side effect");
        }
        Check(await model.RemoveLocalProfileAsync(third, hasManagement: false) && checks.Confirmations.Count == 0 &&
            runtime.Stops == 0 && runtime.LastApplied is null && profiles.Removed.Count == 0 && !model.Servers.Contains(third),
            "ordinary removal was not staged");
        var disk = await config.LoadAsync();
        Check(disk.Servers.Count == 3 && RulePlan.Create(disk).Routes[0].RedirectProcesses.SequenceEqual(["primary.exe"]) &&
            model.RuleLists.Any(list => list.Id == retained.Id && list.Apps.Contains("keep-draft.exe")) &&
            !File.Exists(config.ConfigFilePath + ".draft.json"), "local deletion altered the active configuration");
        Check(await model.SaveAndApplyConfigurationAsync() && profiles.Removed.SequenceEqual([unused]),
            "apply did not remove the selected profile");

        var affected = full ? first : second;
        checks.Accept = false;
        var baseline = await File.ReadAllTextAsync(config.ConfigFilePath);
        Check(!await model.RemoveLocalProfileAsync(affected, hasManagement: true) && checks.Confirmations.Count == 1 &&
            checks.Confirmations[0].Contains(affected.DisplayName) && checks.Confirmations[0].Contains("Текущий туннель изменится") &&
            checks.Confirmations[0].Contains("данные SSH сохранятся") && runtime.Stops == 0 &&
            baseline == await File.ReadAllTextAsync(config.ConfigFilePath), "admin cancellation changed live state or didn't explain interruption");
        checks.Accept = true;
        Check(await model.RemoveLocalProfileAsync(affected, hasManagement: true) && runtime.Stops == 0 &&
            model.Servers.Contains(affected) && affected.HiddenFromRoutes && !affected.Enabled &&
            baseline == await File.ReadAllTextAsync(config.ConfigFilePath),
            "confirmed removal did not stage hiding while preserving the live tunnel");
        Check(await model.SaveAndApplyConfigurationAsync(), "explicit apply did not hide the active profile");
        disk = await config.LoadAsync();
        var hidden = disk.Servers.Single(row => row.ProfileId == (full ? primary : secondary));
        Check(hidden.HiddenFromRoutes && !hidden.Enabled && profiles.Removed.SequenceEqual([unused]) &&
            disk.RuleLists.Any(list => hidden.Binding.Lists.ContainsKey(list.Id) &&
                (full ? list.Apps.Contains("primary.exe") : list.Domains.Contains("active.example"))),
            "hiding did not preserve the saved profile, credentials, and rules");
        Check(disk.RoutingMode == (full ? "full" : "split") && disk.PrimaryProfileId == (full ? secondary : primary),
            "active deletion left invalid primary or mode");
        if (!full)
            Check(await model.RemoveLocalProfileAsync(first, hasManagement: false) && await model.SaveAndApplyConfigurationAsync() &&
                (await config.LoadAsync()).Servers.Single().HiddenFromRoutes && model.HomeNeedsProfile,
                "last profile can't be removed or empty tunnel didn't offer add");

        var before = await config.LoadAsync();
        var deleted = await model.RemoveAdministrationInvitationsAsync(
            [new(affected, hidden.ProfileId!, "fingerprint", "client", hidden.ServerIp)]);
        var after = await config.LoadAsync();
        Check(deleted.SetEquals([hidden.ProfileId!]) && profiles.Removed.Contains(hidden.StoredCredentialId!) &&
            !model.Servers.Contains(affected) && after.Servers.All(row => row.ProfileId != hidden.ProfileId) &&
            after.Servers.Count == before.Servers.Count - 1 && !model.HasUnsavedChanges,
            "removing both the route and its server retained the profile or its access");
        Check(JsonSerializer.Serialize(before.RuleLists) == JsonSerializer.Serialize(after.RuleLists) &&
            after.Servers.All(row => !row.Binding.Lists.Keys.Intersect(hidden.Binding.Lists.Keys).Any()),
            "removing a server lost its lists or assigned them to another profile");
    }

    private static async Task CheckHiddenRemovalAsync(string directory, bool pending)
    {
        var config = new ClientConfigService(Path.Combine(directory, $"hidden-removal-{pending}.json"));
        var admin = new AdminConfigService(Path.Combine(directory, $"hidden-admin-{pending}.json"));
        string id = new('b', 32), other = new('c', 32), credential = new('f', 32);
        var shared = Guid.NewGuid().ToString();
        var list = new RuleList(Guid.NewGuid().ToString(), "Retained", ["browser.exe"], ["example.org"], ["9.9.9.4-9.9.9.6"]);
        await config.SaveAsync(new ClientConfig
        {
            Servers =
            [
                new ServerEntry { ProfileId = id, CredentialId = credential, SharedId = shared, ConnectionName = "Removed", ServerIp = "server.example",
                    HiddenFromRoutes = !pending, Enabled = pending, Binding = new(true, new() { [list.Id] = false }) },
                new ServerEntry { ProfileId = other, ConnectionName = "Other", ServerIp = "server.example", Enabled = false, HiddenFromRoutes = true }
            ],
            RuleLists = [list],
            PendingPackageRouting = pending ? null : new() { Primary = shared }
        });
        if (!pending) await admin.SaveAsync([], [id.ToUpperInvariant()]);
        var access = new Profiles();
        var runtime = new Runtime(config);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var model = new MainViewModel(runtime, config, dialogs, access, admin);
        await model.Initialization;
        if (pending)
        {
            var tab = model.Servers.Single(row => row.ProfileId == id);
            Check(await model.RemoveLocalProfileAsync(tab, true), "could not stage route removal");
            var deleted = await model.RemoveAdministrationInvitationsAsync([new(tab, id, "key", "client", tab.ServerIp)]);
            Check(deleted.Count == 0 && !model.Servers.Contains(tab) && (await config.LoadAsync()).Servers.Count == 2 &&
                access.Removed.Count == 0 && runtime.Stops == 0, "pending deletion affected the active configuration");
            Check(await model.SaveAndApplyConfigurationAsync() && runtime.Stops == 1, "last route removal did not stop the tunnel");
        }
        var saved = await config.LoadAsync();
        Check(saved.Servers.Single().ProfileId == other && saved.Servers.Single().Binding.Lists.Count == 0 &&
            saved.RuleLists.Single().Id == list.Id && saved.PendingPackageRouting == null && access.Removed.SequenceEqual([credential]) &&
            !model.HasUnsavedChanges && model.SavedClientProfiles.Single().ProfileId == other,
            "pending or legacy removal left access behind, lost a rule list or removed a neighbor");
        if (!pending) Check((await admin.ReadDirectoryAsync())!.RemovedProfileIds.Length == 0, "obsolete removal marker survived cleanup");
    }

    private static async Task CheckRoutingMenuAsync(string directory, MainViewModel model, IDialogService dialogs,
        ServerTabViewModel selected, ClientConfigService config)
    {
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var admin = new AdminConfigService(Path.Combine(directory, "corrupt-admin-servers.json"));
        var window = new MainWindow(model, new NotificationCenter(), dialogs, admin);
        var checks = (Decisions)(object)dialogs;
        try
        {
            window.Show();
            ((RadioButton)window.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout);
            string clientBefore = await File.ReadAllTextAsync(config.ConfigFilePath);
            await CheckBlockedRemovalAsync("null");
            await CheckBlockedRemovalAsync("[null]");
            await CheckBlockedRemovalAsync("[");

            await admin.SaveAsync([new("Managed", "other.example", "root")]);
            ((RadioButton)window.FindName("ManagedServersTab")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            var panel = (AdminPanel)((ContentControl)window.FindName("ManagedServersPane")).Content;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (panel.IsBusy) await Task.Delay(10, timeout.Token);
            Check(panel.RecordsLoaded, "VPS editor did not load the valid list");
            ((RadioButton)window.FindName("VpnServersTab")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout);
            await CheckBlockedRemovalAsync("[{\"Name\":\"No host\",\"User\":\"root\"}]");
            Console.WriteLine("Damaged VPS settings: null, null row, malformed JSON and missing host preserved the open WPF window, access, rules and files");

            RaiseRowAction("Посмотреть правила маршрутизации");

            async Task CheckBlockedRemovalAsync(string invalidAdmin)
            {
                await File.WriteAllTextAsync(admin.FilePath, invalidAdmin);
                checks.ExpectedError = new(TaskCreationOptions.RunContinuationsAsynchronously);
                try
                {
                    RaiseRowAction("Удалить подключение с этого устройства");
                    string message = await checks.ExpectedError.Task.WaitAsync(TimeSpan.FromSeconds(5));
                    Check(message.Contains("список администрируемых серверов") && message.Contains("Подключение и правила маршрутизации сохранены") &&
                        window.IsVisible && model.Servers.Contains(selected) &&
                        model.RuleLists.Any(l => selected.RuleBinding.Lists.ContainsKey(l.Id) && l.Apps.Contains("remove-draft.exe")) &&
                        clientBefore == await File.ReadAllTextAsync(config.ConfigFilePath) && !File.Exists(config.ConfigFilePath + ".draft.json") &&
                        invalidAdmin == await File.ReadAllTextAsync(admin.FilePath), "damaged VPS data closed WPF, changed state or gave an unclear error");
                }
                finally { checks.ExpectedError = null; }
            }

            void RaiseRowAction(string header)
            {
                var button = Visuals(window).OfType<Button>().Single(button => button.IsVisible && Equals(button.Content, "⋯") && ReferenceEquals(button.DataContext, selected));
                button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                var menu = button.ContextMenu;
                menu.Items.OfType<MenuItem>().Single(item => Equals(item.Header, header)).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
                menu.IsOpen = false;
            }
            var editor = (RoutingEditor)window.FindName("RoutesPanel");
            var filter = (ComboBox)editor.FindName("RouteServer");
            Check(editor.IsVisible && filter.SelectedIndex == model.RouteClientProfiles.ToList().IndexOf(selected) + 2 &&
                ((StackPanel)editor.FindName("ListRows")).Children.OfType<DockPanel>().Count() == 1 && model.HomePrimary == model.Servers[0],
                "routing menu used a same-name row, changed primary or didn't show assigned list");
        }
        finally { window.Close(); resources.Remove(pages); resources.Remove(fluent); }
    }

    private static IEnumerable<DependencyObject> Visuals(DependencyObject parent)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (var entry in Visuals(child)) yield return entry;
        }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    public class Decisions : DispatchProxy
    {
        public bool Accept { get; set; } = true;
        public List<string> Confirmations { get; } = [];
        public TaskCompletionSource<string>? ExpectedError { get; set; }
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowYesNo)) { Confirmations.Add((string)args![0]!); return Accept; }
            if (method?.Name == nameof(IDialogService.ShowError))
            {
                string message = (string)args![0]!;
                if (ExpectedError is null || !ExpectedError.TrySetResult(message)) throw new InvalidOperationException(message);
            }
            if (method?.Name == nameof(IDialogService.ShowUnsavedChangesDialog)) return UnsavedChangesDecision.Discard;
            return method?.ReturnType == typeof(bool) ? true : null;
        }
    }

    private sealed class Runtime(ClientConfigService config) : ILocalServiceManager
    {
        public int Stops { get; private set; }
        public int Reloads { get; private set; }
        public ClientConfig? LastApplied { get; private set; }
        public ServiceControllerStatus? GetStatus() => Stops == 0 ? ServiceControllerStatus.Running : ServiceControllerStatus.Stopped;
        public void Start() => throw new InvalidOperationException();
        public void Stop() => Stops++;
        public void ReloadConfig() => throw new InvalidOperationException();
        public async Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            var snapshot = await config.ReadSnapshotAsync();
            Check(snapshot.Revision == revision, "delete sent wrong revision");
            Reloads++;
            LastApplied = snapshot.Config;
        }
    }

    private sealed class Profiles : IClientProfileAccess
    {
        public List<string> Removed { get; } = [];
        public Task<string> GetStatusAsync(string id) => Task.FromResult("ready");
        public Task<string> ImportNewAsync(string value, IReadOnlyList<string> known) => throw new InvalidOperationException();
        public Task RemoveUnreferencedAccessAsync(string id) { Removed.Add(id); return Task.CompletedTask; }
    }
}
