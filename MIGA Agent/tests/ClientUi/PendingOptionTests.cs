using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows.Controls;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

internal static class PendingOptionTests
{
    internal static async Task RunAsync(string directory)
    {
        await CheckApplyAsync(directory);
        await CheckStartAsync(directory);
        await CheckClosingAsync(directory);
        await CheckFirstRuleDoesNotReconnectAsync(directory);
        await CheckInvitationReplacementAsync(directory);
        await CheckReconnectOnApplyAsync(directory);
        await CheckSshSettingsCommitAsync(directory);
        Console.WriteLine("Pending changes: apply and start, MSS/log conflicts, independent fields, DNS convergence, save on close, discard and cancellation passed");
    }

    private static async Task CheckInvitationReplacementAsync(string directory)
    {
        var store = await CreateAsync(directory, "replace-invitation");
        var original = await store.LoadAsync();
        var id = original.FullRoutingProfileId;
        original.Servers[0].ServerIp = "test.example";
        original.Servers[0].ControlPorts = new PortRange { Start = 41000, End = 41010 };
        original.Servers[0].RedirectDomains.Add("rule.example");
        await store.SaveAsync(original);
        var runtime = new Runtime(store, ServiceControllerStatus.Running);
        var access = new Profiles();
        var model = new MainViewModel(runtime, store, DispatchProxy.Create<IDialogService, Decisions>(), access);
        await model.Initialization;
        var tab = model.Servers.Single();
        var invitation = QuickVpsTests.MakeInvitation("test.example", 1, 2);
        await tab.ApplyInvitationAsync(invitation);
        Check(tab.ProfileId == id && model.HasUnsavedChanges && !model.ReconnectRequired,
            "replacing access with the same settings did not retain the profile and stage the change");

        runtime.FailNextReload = true;
        Check(!await model.SaveAndApplyConfigurationAsync() &&
            (await store.LoadAsync()).Servers.Single().CredentialId == null && model.HasUnsavedChanges &&
            access.Removed.SequenceEqual([new string('b', 32)]), "failed reload did not restore the previous credential");

        Check(await model.SaveAndApplyConfigurationAsync(), "invitation replacement failed");
        var saved = await store.LoadAsync();
        Check(saved.FullRoutingProfileId == id && saved.PrimaryProfileId == id && saved.Servers.Single().ProfileId == id &&
            saved.Servers.Single().CredentialId == new string('c', 32) &&
            saved.Servers.Single().RedirectDomains.SequenceEqual(["rule.example"]) && tab.ProfileId == id &&
            !model.HasUnsavedChanges && runtime.Starts == 0 && runtime.Stops == 0 &&
            access.Removed.SequenceEqual([new string('b', 32), id]) &&
            await model.ReadExchangeAccessAsync(id) == invitation, "replacement lost rules, selection, access or agent state");
        await model.RefreshHomeAsync();
        Check(model.HomeSessionConfirmed && access.LastStatusId == id, "session status stopped using the stable profile ID");
    }

    private static async Task CheckFirstRuleDoesNotReconnectAsync(string directory)
    {
        var config = await CreateAsync(directory, "first-rule-status");
        var previous = await config.ReadSnapshotAsync();
        var runtime = new Runtime(config, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var model = await OpenAsync(runtime, config, dialogs);
        await model.RefreshHomeAsync();
        Check(model.HomeSessionConfirmed, "the initial tunnel session was not confirmed");

        var statuses = new List<string>();
        model.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.HomeDisplaySessionText)) statuses.Add(model.HomeDisplaySessionText);
        };
        Check(model.AssignRoutingRules(RedirectKind.Domain, model.Servers.Single(), [], "first.example", (_, _) => true, out _) &&
            model.HomeSplitEnabled && model.ReconnectRequired, "accepting the first rule did not stage split routing");
        await model.RefreshHomeAsync();
        Check(await model.SetHomeSplitAsync(false) && !model.ReconnectRequired && model.HomeSessionConfirmed &&
            model.HomeDisplaySessionText.StartsWith("Подключено", StringComparison.Ordinal), "returning to the active mode lost the confirmed session");
        await model.RefreshHomeAsync();
        Check(!statuses.Contains("Подключение…") && runtime.Starts == 0 && runtime.Stops == 0 && runtime.Applied == 0 &&
            model.HasUnsavedChanges && (await config.ReadSnapshotAsync()).Revision == previous.Revision,
            "editing the first route showed a reconnect or changed the running configuration");
    }

    private static async Task CheckReconnectOnApplyAsync(string directory)
    {
        var config = await CreateAsync(directory, "options-reconnect");
        var full = await config.LoadAsync();
        full.Servers[0].RedirectDomains.Add("rule.example");
        await config.SaveAsync(full);
        var runtime = new Runtime(config, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var model = await OpenAsync(runtime, config, dialogs);

        Check(await model.SetHomeSplitAsync(true) && model.ReconnectRequired && runtime.Stops == 0 &&
            runtime.Starts == 0 && (await config.LoadAsync()).RoutingMode == "full", "changing modes reconnected or wrote the configuration");
        Check(await model.SetHomeSplitAsync(false) && !model.ReconnectRequired, "reverting the toggle left a reconnect pending");
        Check(await model.SetHomeSplitAsync(true) && await model.SaveAndApplyConfigurationAsync() &&
            !model.ReconnectRequired && runtime.Stops == 1 && runtime.Starts == 1 && runtime.Applied == 0 &&
            runtime.Started?.RoutingMode == "split", "Apply did not reconnect with the new routing mode");

        runtime.FailNextStart = true;
        Check(await model.SetHomeSplitAsync(false) && !await model.SaveAndApplyConfigurationAsync() && model.ReconnectRequired &&
            (await config.LoadAsync()).RoutingMode == "split" && runtime.Started?.RoutingMode == "split" &&
            runtime.GetStatus() == ServiceControllerStatus.Running, "failed reconnect lost the previous tunnel or the pending edit");
        Check(await model.SaveAndApplyConfigurationAsync() && !model.ReconnectRequired &&
            runtime.Started?.RoutingMode == "full", "retry did not apply the retained mode");

        ((Decisions)(object)dialogs).CloseDecision = UnsavedChangesDecision.Save;
        Check(await model.SetHomeSplitAsync(true) && await model.ConfirmClosingAsync() &&
            (await config.LoadAsync()).RoutingMode == "split" && runtime.Started?.RoutingMode == "full",
            "saving on close retriggered the active tunnel");
        model = await OpenAsync(runtime, config, dialogs);
        Check(!model.HasUnsavedChanges && model.ReconnectRequired && model.ApplyConfigurationCommand.CanExecute(null) &&
            await model.SaveAndApplyConfigurationAsync() && !model.ReconnectRequired && runtime.Started?.RoutingMode == "split",
            "reopening dropped the saved mode's pending reconnect");
    }

    private static async Task CheckSshSettingsCommitAsync(string directory)
    {
        var config = await CreateAsync(directory, "admin-only-vpn");
        var ssh = new AdminConfigService(Path.Combine(directory, "staged-ssh.json"));
        await ssh.SaveAsync([new("Initial", "test.example", "root")]);
        var runtime = new Runtime(config, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        using var panel = new AdminPanel(dialogs, new NotificationCenter(), _ => Task.FromResult(false), ssh);
        await panel.ActivateAsync();
        var model = await OpenAsync(runtime, config, dialogs);
        Check(!model.HasUnsavedChanges && !model.ApplyConfigurationCommand.CanExecute(null), "opening the SSH list marked unchanged records as edited");
        var row = ((ListView)panel.FindName("VpsTable")).Items.Cast<ManagedServerViewModel>().Single();
        row.ConnectionName = "Edited";
        Check(!model.NeedsCloseConfirmation && !model.ApplyConfigurationCommand.CanExecute(null) &&
            (await ssh.LoadAsync()).Single().Name == "Initial", "an unconfirmed SSH edit affected the VPN Apply button or was written");
        var revision = (await config.ReadSnapshotAsync()).Revision;
        model.TunnelMaxMss = "1300";
        Check(await panel.ConfirmServerAsync(row) && (await ssh.LoadAsync()).Single().Name == "Edited" &&
            model.HasUnsavedChanges && model.TunnelMaxMss == "1300" && (await config.ReadSnapshotAsync()).Revision == revision &&
            runtime.Starts == 0 && runtime.Stops == 0 && runtime.Applied == 0,
            "saving the SSH card changed the VPN configuration or session");
        row.ConnectionName = "Unconfirmed";
        Check(await model.SaveAndApplyConfigurationAsync() && (await ssh.LoadAsync()).Single().Name == "Edited",
            "applying VPN changes saved an unconfirmed SSH edit");
    }

    private static async Task CheckApplyAsync(string directory)
    {
        var store = await CreateAsync(directory, "options-apply");
        var runtime = new Runtime(store, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var decisions = (Decisions)(object)dialogs;
        var model = await OpenAsync(runtime, store, dialogs);
        var themes = new List<string>();
        model.SaveThemePreference = themes.Add;
        string originalTheme = ThemePreference.Selected;
        string selectedTheme = originalTheme == "Dark" ? "Light" : "Dark";
        var revision = (await store.ReadSnapshotAsync()).Revision;
        model.SaveThemeImmediately(selectedTheme);
        Check(themes.SequenceEqual([selectedTheme]) && !model.NeedsCloseConfirmation &&
            !model.ApplyConfigurationCommand.CanExecute(null) && (await store.ReadSnapshotAsync()).Revision == revision &&
            runtime.Starts == 0 && runtime.Stops == 0 && runtime.Applied == 0,
            "saving the theme changed the VPN configuration or required Apply");
        model.TunnelMaxMss = "1300";
        model.SaveThemeImmediately(originalTheme);
        Check(themes.SequenceEqual([selectedTheme, originalTheme]) && model.NeedsCloseConfirmation &&
            model.TunnelMaxMss == "1300" && (await store.ReadSnapshotAsync()).Revision == revision,
            "saving the theme wrote or discarded the pending MSS edit");
        model.LogLevel = "warning";
        model.DnsResolverEnabled = false;
        string draftFile = store.ConfigFilePath + ".draft.json";
        var current = await store.LoadAsync();
        current.TunnelMaxMss = 1200;
        current.LogLevel = "debug";
        current.DnsResolverEnabled = false;
        await store.SaveAsync(current);
        string before = await File.ReadAllTextAsync(store.ConfigFilePath);

        Check(!File.Exists(draftFile) && model.TunnelMaxMss == "1300" && model.LogLevel == "warning" && !model.DnsResolverEnabled,
            "pending settings were written to a separate file or dropped");
        Check(!await model.SaveAndApplyConfigurationAsync(), "conflict was accepted without confirmation");
        Check(decisions.Requests.Count == 1 && decisions.Requests[0].Count == 2 &&
            decisions.Requests[0][0].Contains("1200") && decisions.Requests[0][0].Contains("1300") && decisions.Requests[0][0].Contains("1400") &&
            decisions.Requests[0][1].Contains("Уровень журнала") && !decisions.Requests[0].Any(line => line.Contains("DNS")),
            "preview did not show exactly the divergent fields");
        Check(before == await File.ReadAllTextAsync(store.ConfigFilePath) && !File.Exists(draftFile) && runtime.Applied == 0 &&
            model.LogLevel == "warning" && model.TunnelMaxMss == "1300", "cancel changed live settings or lost pending changes");

        decisions.Accept = true;
        Check(await model.SaveAndApplyConfigurationAsync(), "explicit conflict resolution didn't apply");
        current = await store.LoadAsync();
        Check(current.TunnelMaxMss == 1300 && current.LogLevel == "warning" && !current.DnsResolverEnabled && runtime.Applied == 1 && !File.Exists(draftFile),
            "confirmed apply did not commit the chosen fields");

        model.TunnelMaxMss = "1250";
        current.LogLevel = "info";
        current.DnsResolverEnabled = true;
        await store.SaveAsync(current);
        int count = decisions.Requests.Count;
        Check(await model.SaveAndApplyConfigurationAsync(), "independent changes while the editor was open did not merge");
        current = await store.LoadAsync();
        Check(decisions.Requests.Count == count && current.TunnelMaxMss == 1250 && current.LogLevel == "info" && current.DnsResolverEnabled,
            "applying a local MSS draft overwrote independently edited log or DNS");
    }

    private static async Task CheckStartAsync(string directory)
    {
        var store = await CreateAsync(directory, "options-start");
        var runtime = new Runtime(store, ServiceControllerStatus.Stopped);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var decisions = (Decisions)(object)dialogs;
        var model = await OpenAsync(runtime, store, dialogs);
        model.TunnelMaxMss = "1300";
        var current = await store.LoadAsync();
        current.TunnelMaxMss = 1200;
        current.LogLevel = "info";
        await store.SaveAsync(current);
        await model.HomeToggleCommand.ExecuteAsync(null);
        Check(runtime.Starts == 0 && decisions.Requests.Count == 0 && (await store.LoadAsync()).TunnelMaxMss == 1200 &&
            model.TunnelMaxMss == "1300" && !File.Exists(store.ConfigFilePath + ".draft.json"), "Connect applied pending edits");
        Check(!await model.SaveAndApplyConfigurationAsync(), "conflicting settings were saved without confirmation");
        decisions.Accept = true;
        Check(await model.SaveAndApplyConfigurationAsync(), "explicit apply did not save confirmed settings");
        await model.HomeToggleCommand.ExecuteAsync(null);
        Check(runtime.Starts == 1 && runtime.Started is { TunnelMaxMss: 1300, LogLevel: "info" },
            "start did not read the explicitly applied settings");
    }

    private static async Task CheckClosingAsync(string directory)
    {
        var store = await CreateAsync(directory, "options-closing");
        string formerDraft = store.ConfigFilePath + ".draft.json";
        await File.WriteAllTextAsync(formerDraft, """{"Rules":[],"Mss":"1300","Log":"info","Dns":false}""");
        var runtime = new Runtime(store, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var decisions = (Decisions)(object)dialogs;
        var model = await OpenAsync(runtime, store, dialogs);
        Check(!model.HasUnsavedChanges && model.TunnelMaxMss == "1400" && model.LogLevel == "none" && model.DnsResolverEnabled,
            "legacy file restored edits into a new session");
        File.Delete(formerDraft);

        model.AssignRoutingRules(RedirectKind.Process, model.Servers[0], ["session.exe"], "", (_, _) => false, out _);
        Check(model.NeedsCloseConfirmation, "route changes alone did not require a close decision");
        model.TunnelMaxMss = "1280";
        decisions.CloseDecision = UnsavedChangesDecision.Cancel;
        Check(!await model.ConfirmClosingAsync() && model.TunnelMaxMss == "1280" &&
            model.Servers[0].RedirectProcesses.Any(rule => rule.Value == "session.exe"), "cancel discarded the open edits");
        decisions.CloseDecision = UnsavedChangesDecision.Discard;
        Check(await model.ConfirmClosingAsync(), "discard prevented closing the editor");
        model = await OpenAsync(runtime, store, dialogs);
        Check(!model.HasUnsavedChanges && model.TunnelMaxMss == "1400" && model.Servers[0].RedirectProcesses.Count == 0 && !File.Exists(formerDraft),
            "discarded options or routes returned after reopening");

        model.AssignRoutingRules(RedirectKind.Process, model.Servers[0], ["keep.exe"], "", (_, _) => false, out _);
        model.LogLevel = "warning";
        decisions.CloseDecision = UnsavedChangesDecision.Save;
        Check(await model.ConfirmClosingAsync(), "explicit save did not allow closing");
        var saved = await store.LoadAsync();
        Check(saved.LogLevel == "warning" && saved.Servers[0].RedirectProcesses.SequenceEqual(["keep.exe"]) &&
            !File.Exists(formerDraft) && runtime.Applied == 0, "explicit save missed edits, wrote a sidecar, or reloaded the service");

        var stopped = new Runtime(store, ServiceControllerStatus.Stopped);
        model = await OpenAsync(stopped, store, dialogs);
        Check(!model.ApplyConfigurationCommand.CanExecute(null), "Apply accepted a clean configuration");
        model.DnsResolverEnabled = false;
        Check(model.ApplyConfigurationCommand.CanExecute(null), "Apply cannot save edits while the service is stopped");
        await model.ApplyConfigurationCommand.ExecuteAsync(null);
        Check(!(await store.LoadAsync()).DnsResolverEnabled && stopped.Starts == 0 && !model.ApplyConfigurationCommand.CanExecute(null),
            "Apply did not save edits while stopped or stayed enabled after saving");
    }

    private static async Task<ClientConfigService> CreateAsync(string directory, string name)
    {
        var store = new ClientConfigService(Path.Combine(directory, name + ".json"));
        string id = new('a', 32);
        await store.SaveAsync(new ClientConfig
        {
            RoutingMode = "full", FullRoutingProfileId = id, PrimaryProfileId = id,
            Servers = [new ServerEntry { ProfileId = id, ServerIp = "test.example" }]
        });
        return store;
    }

    private static async Task<MainViewModel> OpenAsync(Runtime runtime, ClientConfigService config, IDialogService dialogs)
    {
        var model = new MainViewModel(runtime, config, dialogs, new Profiles());
        await model.Initialization;
        return model;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    public class Decisions : DispatchProxy
    {
        public bool Accept { get; set; }
        public UnsavedChangesDecision CloseDecision { get; set; }
        public List<IReadOnlyList<string>> Requests { get; } = [];
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowUnsavedChangesDialog)) return CloseDecision;
            if (method?.Name == nameof(IDialogService.ShowIssuesConfirmation) && (string)args![0]! == "Общие настройки требуют подтверждения")
            {
                Requests.Add(((IEnumerable<string>)args[2]!).ToArray());
                return Accept;
            }
            return method?.ReturnType == typeof(bool) ? true : null;
        }
    }

    private sealed class Runtime(ClientConfigService config, ServiceControllerStatus startingStatus) : ILocalServiceManager
    {
        private ServiceControllerStatus _status = startingStatus;
        public int Applied { get; private set; }
        public int Starts { get; private set; }
        public int Stops { get; private set; }
        public bool FailNextStart { get; set; }
        public bool FailNextReload { get; set; }
        public async Task<bool> HasAppliedConfigurationAsync(string path, string revision) =>
            _status == ServiceControllerStatus.Running && (await config.ReadSnapshotAsync()).Revision == revision;
        public Task<string?> ReadAppliedRoutingModeAsync(string path) => Task.FromResult(Started?.RoutingMode);
        public ClientConfig? Started { get; private set; }
        public ServiceControllerStatus? GetStatus() => _status;
        public void Start()
        {
            if (FailNextStart)
            {
                FailNextStart = false;
                throw new IOException("synthetic reconnect failure");
            }
            Started = config.ReadSnapshotAsync().GetAwaiter().GetResult().Config;
            Starts++;
            _status = ServiceControllerStatus.Running;
        }
        public void Stop() { Stops++; _status = ServiceControllerStatus.Stopped; }
        public void ReloadConfig() => throw new InvalidOperationException();
        public async Task ReloadAndWaitForAppliedConfigurationAsync(string path, string revision, CancellationToken token)
        {
            Check((await config.ReadSnapshotAsync()).Revision == revision, "service received the wrong config revision");
            if (FailNextReload)
            {
                FailNextReload = false;
                throw new IOException("synthetic reload failure");
            }
            Applied++;
        }
    }

    private sealed class Profiles : IClientProfileAccess
    {
        private readonly Dictionary<string, string> _invitations = [];
        private char _nextId = 'b';
        public List<string> Removed { get; } = [];
        public string? LastStatusId { get; private set; }
        public Task<string> GetStatusAsync(string id)
        {
            LastStatusId = id;
            return Task.FromResult("ready");
        }
        public Task<string> ImportNewAsync(string value, IReadOnlyList<string> known)
        {
            var id = new string(_nextId++, 32);
            _invitations.Add(id, value);
            return Task.FromResult(id);
        }
        public Task<string> ExportAccessAsync(string id) => Task.FromResult(_invitations[id]);
        public Task RemoveUnreferencedAccessAsync(string id)
        {
            Removed.Add(id);
            _invitations.Remove(id);
            return Task.CompletedTask;
        }
    }
}
