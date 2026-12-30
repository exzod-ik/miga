using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows.Controls;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

internal static class PendingOptionTests
{
    internal static async Task RunAsync(string directory)
    {
        await CheckKernelRulesAsync(directory);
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
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var model = new MainViewModel(runtime, store, dialogs, access);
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
            saved.RuleLists.Single().Domains.SequenceEqual(["rule.example"]) && tab.ProfileId == id &&
            !model.HasUnsavedChanges && runtime.Starts == 0 && runtime.Stops == 0 &&
            access.Removed.SequenceEqual([new string('b', 32), id]) &&
            await model.ReadExchangeAccessAsync(id) == invitation, "replacement lost rules, selection, access or agent state");
        await model.RefreshHomeAsync();
        Check(model.HomeSessionConfirmed && access.LastStatusId == id, "session status stopped using the stable profile ID");
        await CheckOnlinePortUpdateAsync(store, runtime, model, access, dialogs, id, saved.Servers.Single().CredentialId!);
    }

    private static async Task CheckOnlinePortUpdateAsync(ClientConfigService store, Runtime runtime, MainViewModel model,
        Profiles access, IDialogService dialogs, string id, string credential)
    {
        const string host = "test.example";
        var ab = PortPackage(41000, 41010, 42000, 42009);
        var bc = PortPackage(42000, 42009, 43000, 43009);
        var cd = PortPackage(43000, 43009, 44000, 44009);
        var tab = model.Servers.Single();
        tab.ConnectionName = "Local draft";
        tab.RedirectDomains.Add(new("local-draft.example"));
        model.TunnelMaxMss = "1300";
        model.AddServerCommand.Execute(null);
        var other = model.SelectedServer!;
        string otherInvitation = QuickVpsTests.MakeInvitation("other.example", 2, 3);
        await other.ApplyInvitationAsync(otherInvitation);
        string otherId = other.ProfileId!;
        int reloads = runtime.Applied;
        var previous = await store.ReadSnapshotAsync();

        access.ActiveCredential = id;
        await Rejected(() => model.CheckOnlineControlPortsTargetAsync(id, host));
        access.ActiveCredential = credential;
        await model.CheckOnlineControlPortsTargetAsync(id, host);
        access.FailNextPortWrite = true;
        await Rejected(() => model.ApplyOnlineControlPortsAsync(id, host, ab));
        Check((await store.ReadSnapshotAsync()).Revision == previous.Revision && tab.ControlPortsStart == 41000 &&
            (await ReadStored()).FirstPort == 41000, "failed protected write changed a port range");

        await RejectWithLockedConfig(ab);
        Check((await store.ReadSnapshotAsync()).Revision == previous.Revision && tab.ControlPortsStart == 41000 &&
            (await ReadStored()).FirstPort == 42000 && access.ActivePorts == (42000, 42009),
            "failed config write missed runtime convergence or advanced the saved baseline");

        await model.ApplyOnlineControlPortsAsync(id, host, ab);
        var after = await store.ReadSnapshotAsync();
        var saved = after.Config.Servers.Single();
        Check(saved.ProfileId == id && saved.CredentialId == credential && saved.ControlPorts.Start == 42000 &&
            saved.ControlPorts.End == 42009 && saved.ConnectionName != tab.ConnectionName &&
            after.Config.RuleLists.Single().Domains.SequenceEqual(["rule.example"]) && after.Config.TunnelMaxMss == previous.Config.TunnelMaxMss &&
            tab.ControlPortsStart == 42000 && tab.ControlPortsEnd == 42009 && model.HasUnsavedChanges &&
            tab.RedirectDomains.Any(rule => rule.Value == "local-draft.example") && model.TunnelMaxMss == "1300" &&
            model.SelectedServer == other && await model.ReadExchangeAccessAsync(otherId) == otherInvitation && runtime.Applied == reloads,
            "online update changed profile identity, saved a draft, or failed to synchronize known ports");
        await model.ApplyOnlineControlPortsAsync(id, host, ab);
        Check((await store.ReadSnapshotAsync()).Revision == after.Revision && model.HasUnsavedChanges &&
            access.ActivePorts == (42000, 42009), "replaying the same package changed the saved revision or cleared other edits");

        await RejectWithLockedConfig(bc);
        Check((await store.ReadSnapshotAsync()).Revision == after.Revision && tab.ControlPortsStart == 42000 &&
            (await ReadStored()).FirstPort == 43000 && access.ActivePorts == (43000, 43009) && model.HasUnsavedChanges,
            "the restart fixture did not stop between the protected write and the config commit");

        ((Decisions)(object)dialogs).CloseDecision = UnsavedChangesDecision.Discard;
        var interruptedWindow = new MainWindow(model, new NotificationCenter(), dialogs);
        var closed = new TaskCompletionSource();
        interruptedWindow.Closed += (_, _) => closed.TrySetResult();
        interruptedWindow.Show();
        interruptedWindow.Close();
        await closed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var reopened = new MainViewModel(runtime, store, DispatchProxy.Create<IDialogService, Decisions>(), access);
        await reopened.Initialization;
        var restored = reopened.Servers.Single();
        Check(restored.ProfileId == id && restored.StoredCredentialId == credential && restored.ControlPortsStart == 42000 &&
            !reopened.HasUnsavedChanges && (await ReadStored()).FirstPort == 43000, "the reopened model did not retain the split state fixture");
        reopened.TunnelMaxMss = "1300";
        restored.RedirectDomains.Add(new("reopened-draft.example"));
        access.BeforeNextExport = () => throw new IOException("simulated protected read failure");
        await Rejected(() => restored.StageControlPortUpdateAsync(cd.GetRawText()));
        Check((await store.ReadSnapshotAsync()).Revision == after.Revision && restored.ControlPortsStart == 42000 &&
            reopened.HasUnsavedChanges, "failed protected read changed the saved range or cleared the draft");

        access.BeforeNextExport = async () =>
        {
            var external = await store.LoadAsync();
            external.LogLevel = "warning";
            await store.SaveAsync(external);
        };
        await Rejected(() => restored.StageControlPortUpdateAsync(cd.GetRawText()));
        Check((await store.LoadAsync()).LogLevel == "warning" && restored.ControlPortsStart == 42000 &&
            restored.RedirectDomains.Any(rule => rule.Value == "reopened-draft.example"),
            "recovery overwrote a racing config or changed the draft on conflict");

        await restored.StageControlPortUpdateAsync(cd.GetRawText());
        var reconciled = await store.LoadAsync();
        Check(reconciled.Servers.Single().ControlPorts.Start == 43000 && reconciled.Servers.Single().ControlPorts.End == 43009 &&
            reconciled.LogLevel == "warning" && reopened.LogLevel == "warning" && reopened.TunnelMaxMss == "1300" &&
            reconciled.TunnelMaxMss == previous.Config.TunnelMaxMss && reconciled.RuleLists.Single().Domains.SequenceEqual(["rule.example"]) &&
            restored.ControlPortsStart == 44000 && reopened.HasUnsavedChanges && access.ActivePorts == (43000, 43009),
            "import did not repair the persisted baseline and keep the next range and rules staged");

        runtime.AfterReload = access.ActivateAsync;
        Check(await reopened.SaveAndApplyConfigurationAsync(), "subsequent .miga-ports import did not apply after recovery");
        var applied = await store.LoadAsync();
        var next = applied.Servers.Single();
        var stored = ProtocolInvitation.Parse(await reopened.ReadExchangeAccessAsync(id));
        Check(next.ProfileId == id && next.CredentialId != credential && next.ControlPorts.Start == 44000 &&
            next.ControlPorts.End == 44009 && stored.FirstPort == 44000 && stored.LastPort == 44009 &&
            access.ActivePorts == (44000, 44009) && applied.RuleLists.Any(l => l.Domains.Contains("reopened-draft.example")) && !reopened.HasUnsavedChanges,
            "ordinary import did not reload the new ports with the same logical ID and saved draft");
        Console.WriteLine("Online port update: credential binding, write failures, replay, reopen before config commit, conflict and next import passed");

        async Task RejectWithLockedConfig(JsonElement update)
        {
            using var writeLock = new FileStream(store.ConfigFilePath + ".write-lock", FileMode.CreateNew, FileAccess.ReadWrite,
                FileShare.None, 1, FileOptions.DeleteOnClose);
            await Rejected(() => model.ApplyOnlineControlPortsAsync(id, host, update));
        }
        async Task<ProtocolInvitation> ReadStored() => ProtocolInvitation.Parse(await access.ExportAccessAsync(credential));
        JsonElement PortPackage(int first, int last, int nextFirst, int nextLast) => JsonSerializer.SerializeToElement(new
        {
            version = 2, host, server_key = "key", old_ports = new[] { first, last },
            new_ports = new[] { nextFirst, nextLast }, proof = "delegated-to-service"
        });
        static async Task Rejected(Func<Task> operation)
        {
            try { await operation(); }
            catch (ControlPortsProfileException) { return; }
            throw new Exception("the injected failure was not reported");
        }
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
        using var panel = new AdminPanel(dialogs, _ => Task.FromResult(false), ssh);
        await panel.ActivateAsync();
        var model = await OpenAsync(runtime, config, dialogs);
        Check(!model.HasUnsavedChanges && !model.ApplyConfigurationCommand.CanExecute(null), "opening the SSH list marked unchanged records as edited");
        var card = ((ListView)panel.FindName("VpsTable")).Items.Cast<ServerAdministrationCard>().Single();
        var row = card.Ssh ?? throw new InvalidOperationException("SSH card lost its saved record.");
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

    internal static async Task CheckKernelRulesAsync(string directory, string? export = null)
    {
        const string key = "experimental_kernel_rules";
        Check(new ClientConfig().KernelRules, "new configs must enable kernel rules");
        var store = await CreateAsync(directory, "kernel-rules");
        var config = await store.LoadAsync();
        config.RoutingMode = "split";
        config.FullRoutingProfileId = "";
        config.Servers.Single().RedirectDomains.Add("rule.example");
        await store.SaveAsync(config);
        var legacy = JsonNode.Parse(await File.ReadAllTextAsync(store.ConfigFilePath))!.AsObject();
        legacy.Remove(key);
        await File.WriteAllTextAsync(store.ConfigFilePath, legacy.ToJsonString());
        if (export != null) File.Copy(store.ConfigFilePath, Path.Combine(export, "pass-legacy.json"));
        var runtime = new Runtime(store, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var model = await OpenAsync(runtime, store, dialogs);
        Check(model.KernelRules, "missing kernel rules key must default to on");
        Check(model.RoutingMode == "split" && !model.NeedsCloseConfirmation, "loading default must not create edits");
        foreach (bool enabled in new[] { false, true })
        {
            int applied = runtime.Applied;
            model.KernelRules = enabled;
            Check(model.NeedsCloseConfirmation && model.ApplyConfigurationCommand.CanExecute(null) &&
                !model.ReconnectRequired, "kernel rules should be a pending live edit");
            Check(await model.SaveAndApplyConfigurationAsync() && runtime.Applied == applied + 1 &&
                runtime.Starts == 0 && runtime.Stops == 0 && !model.NeedsCloseConfirmation &&
                (await store.LoadAsync()).KernelRules == enabled, "kernel rules did not reload in place");
            var saved = JsonNode.Parse(await File.ReadAllTextAsync(store.ConfigFilePath))!;
            Check(saved[key]?.GetValue<bool>() == enabled, "explicit kernel rules choice missing from config");
            if (export != null) File.Copy(store.ConfigFilePath, Path.Combine(export, enabled ? "pass-on.json" : "pass-off.json"));
        }
        Console.WriteLine("Kernel rules toggled twice without restarting the mock service");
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
        model.MaxProtocolVersion = "2.1";
        Check(model.HasUnsavedChanges && model.NeedsCloseConfirmation, "protocol limit edit not marked as pending");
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
        Check(current.MaxProtocolVersion == "2.1" && current.TunnelMaxMss == 1300 && current.LogLevel == "warning" && !current.DnsResolverEnabled && runtime.Applied == 1 && !File.Exists(draftFile),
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
        Check(saved.LogLevel == "warning" && saved.RuleLists.Single().Apps.SequenceEqual(["keep.exe"]) &&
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
        public Func<ServerEntry, Task>? AfterReload { get; set; }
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
            var snapshot = await config.ReadSnapshotAsync();
            Check(snapshot.Revision == revision, "service received the wrong config revision");
            if (FailNextReload)
            {
                FailNextReload = false;
                throw new IOException("synthetic reload failure");
            }
            Applied++;
            if (AfterReload != null) await AfterReload(snapshot.Config.Servers.Single());
        }
    }

    private sealed class Profiles : IClientProfileAccess
    {
        private readonly Dictionary<string, string> _invitations = [];
        private char _nextId = 'b';
        public List<string> Removed { get; } = [];
        public string? LastStatusId { get; private set; }
        public string? ActiveCredential { get; set; }
        public bool FailNextPortWrite { get; set; }
        public (int, int) ActivePorts { get; private set; }
        public Func<Task>? BeforeNextExport { get; set; }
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
        public async Task<string> ExportAccessAsync(string id)
        {
            var before = BeforeNextExport;
            BeforeNextExport = null;
            if (before != null) await before();
            return _invitations[id];
        }
        public async Task ActivateAsync(ServerEntry row)
        {
            ActiveCredential = row.StoredCredentialId;
            var invitation = ProtocolInvitation.Parse(await ExportAccessAsync(ActiveCredential!));
            ActivePorts = (invitation.FirstPort, invitation.LastPort);
        }
        public Task CheckOnlineControlPortsTargetAsync(string id, string credential, string host)
        {
            if (id != new string('a', 32) || credential != ActiveCredential ||
                ProtocolInvitation.Parse(_invitations[credential]).Host != host)
                throw new ControlPortsProfileException("simulated session binding mismatch");
            return Task.CompletedTask;
        }
        public async Task UpdateOnlineControlPortsAsync(string id, string credential, string host, JsonElement update)
        {
            await CheckOnlineControlPortsTargetAsync(id, credential, host);
            if (FailNextPortWrite)
            {
                FailNextPortWrite = false;
                throw new ControlPortsProfileException("simulated protected profile write failure");
            }
            ActivePorts = ApplyPortPackage(credential, update, allowCurrent: true);
        }
        public Task UpdateControlPortsAsync(string id, JsonElement update)
        {
            ApplyPortPackage(id, update, allowCurrent: false);
            return Task.CompletedTask;
        }
        private (int, int) ApplyPortPackage(string id, JsonElement update, bool allowCurrent)
        {
            string encoded = _invitations[id][6..].Replace('-', '+').Replace('_', '/');
            byte[] json = Convert.FromBase64String(encoded.PadRight((encoded.Length + 3) / 4 * 4, '='));
            JsonNode invitation = JsonNode.Parse(json)!;
            var previous = (invitation["ports"]![0]!.GetValue<int>(), invitation["ports"]![1]!.GetValue<int>());
            var (oldPorts, newPorts) = ServerTabViewModel.ReadControlPortUpdate(update, invitation["host"]!.GetValue<string>());
            Check(previous == oldPorts || allowCurrent && previous == newPorts, "port package was sent to the wrong credential or range");
            invitation["ports"] = new JsonArray(newPorts.Start, newPorts.End);
            _invitations[id] = "miga2:" + Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(invitation))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
            return newPorts;
        }
        public Task RemoveUnreferencedAccessAsync(string id)
        {
            Removed.Add(id);
            _invitations.Remove(id);
            return Task.CompletedTask;
        }
    }
}
