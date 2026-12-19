using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Threading;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

internal static class QuickVpsTests
{
    private const string Host = "a.example";
    private const string OtherHost = "b.example";
    private static readonly string Key = Convert.ToHexString(SHA256.HashData(new byte[32]));
    private static readonly string Pin = new('B', 64);

    internal static async Task CheckInvitationProtocolAsync()
    {
        string legacy = MakeInvitation(Host, 1, 2);
        var payload = System.Text.Json.Nodes.JsonNode.Parse(
            Convert.FromBase64String(legacy[6..].Replace('-', '+').Replace('_', '/') + new string('=', (4 - (legacy.Length - 6) % 4) % 4)))!;
        var before = new ClientConfig();
        Task<string> ReadAccess(string _) => throw new InvalidOperationException("no saved access expected");
        foreach (var (value, expected) in new[] { ("2.0", ServerProtocol.V20), ("2.1", ServerProtocol.V21) })
        {
            payload["protocol"] = value;
            string versioned = "miga2:" + Base64Url(JsonSerializer.SerializeToUtf8Bytes(payload));
            using var response = JsonDocument.Parse(JsonSerializer.Serialize(new { invitation = legacy, versioned_invitation = versioned }));
            var selected = ProtocolInvitation.ReadIssuedInvitation(response.RootElement);
            var quick = await UserPackageExchange.PlanDeviceInvitationAsync(before, selected, "Server", ReadAccess);
            var manual = await UserPackageExchange.PlanAsync(before, MigaIncomingData.Decode(selected), false, false, ReadAccess);
            Check(quick?.Config.Servers.Single().Protocol == expected && manual.Config.Servers.Single().Protocol == expected,
                "issued protocol was not selected for both import paths");
            var output = ClientConfigCodec.Decode(JsonSerializer.Serialize(manual.Config), out _);
            Check(output.Servers.Single().Protocol == expected, "imported protocol was not persisted");
        }
        var old = await UserPackageExchange.PlanDeviceInvitationAsync(before, legacy, "Server", ReadAccess);
        Check(old?.Config.Servers.Single().Protocol == ServerProtocol.Auto, "legacy invitation lost compatibility selection");
        Console.WriteLine("Invitation protocol: Windows quick and manual import preserve 2.0, 2.1 and legacy compatibility");
    }

    internal static async Task RunAsync(string root)
    {
        await CheckFirstDeviceAsync(root, false);
        await CheckFirstDeviceAsync(root, true);
        await CheckIssueAsync(root, loseReply: true);
        await CheckIssueAsync(root, loseReply: false);
        await CheckIssueAsync(root, loseReply: false, revokePrior: true);
        await CheckIssueAsync(root, loseReply: true, revokePrior: true);
        await CheckIssueAsync(root, loseReply: false, wrongId: Convert.ToBase64String(new byte[15]).TrimEnd('='));
        await CheckIssueAsync(root, loseReply: false, wrongId: Convert.ToBase64String(new byte[16]).TrimEnd('='));
        string? fixture = Environment.GetEnvironmentVariable("MIGA_R8_ELF_ISSUE_RESPONSE");
        if (!string.IsNullOrWhiteSpace(fixture))
        {
            var remoteResponse = await File.ReadAllTextAsync(fixture);
            await CheckIssueAsync(root, loseReply: true, realResponse: remoteResponse);
            await CheckIssueAsync(root, loseReply: false, realResponse: remoteResponse);
            Console.WriteLine("VPS r8 CLI: actual offline ELF response passed Windows issuance and import retries");
        }
        await CheckResumedImportRemovalAsync(root);
        await CheckHiddenAdministrationProfileAsync(root);
        await CheckAdministrativeInvitationImportAsync(root);
        await CheckSupersededInstallationAsync(root);
        await CheckRouteVisibilityOnCloseAsync(root);
        await CheckNavigationAsync(root, split: false);
        await CheckNavigationAsync(root, split: true);
        Console.WriteLine("VPS issuance resumes with the original request ID and WPF navigation preserves the live profile");
    }

    private static async Task CheckAdministrativeInvitationImportAsync(string root)
    {
        string id = new('a', 32);
        string value = MakeInvitation(Host, 3, 1);
        var source = MigaIncomingData.DecodeInvitation("\uFEFF " + value + "\r\n");
        var config = new ClientConfigService(Path.Combine(root, "admin-invitation-import", "client.json"));
        await config.SaveAsync(new ClientConfig());
        var access = new Profiles { ImportedId = id };
        var dialogs = DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>();
        var model = new MainViewModel(new RunningService(), config, dialogs, access);
        await model.Initialization;
        Check(await model.SaveHiddenAdminInvitationAsync(source.Invitation!, source.Name, replaceObsolete: false) &&
            await model.SaveHiddenAdminInvitationAsync(source.Invitation!, source.Name, replaceObsolete: false),
            "administrative invitation could not be imported");
        var settings = await config.LoadAsync();
        var profile = settings.Servers.Single();
        Check(profile.ProfileId == id && profile.HiddenFromRoutes && !profile.Enabled && access.Imports == 1 &&
            settings.PrimaryProfileId.Length == 0 && settings.FullRoutingProfileId.Length == 0 &&
            !model.RouteClientProfiles.Any() && (await model.ReadAdminCardProfilesAsync()).Single().Id == id,
            "administrative import created a route or duplicated the saved profile");
    }

    private static async Task CheckSupersededInstallationAsync(string root)
    {
        string oldAdmin = new('a', 32);
        string route = new('b', 32);
        string hiddenWithRules = new('c', 32);
        string edited = new('d', 32);
        string differentPort = new('e', 32);
        string newAdmin = new('f', 32);
        var config = new ClientConfigService(Path.Combine(root, "replacement-installation", "client.json"));
        var old = new ClientConfig
        {
            PrimaryProfileId = route,
            Servers = [
                Hidden(oldAdmin),
                new() { ProfileId = route, ServerIp = Host, RedirectDomains = ["route.example"],
                    ControlPorts = new() { Start = 41000, End = 41010 } },
                Hidden(hiddenWithRules), Hidden(edited), Hidden(differentPort, 42000, 42010)
            ]
        };
        old.Servers[2].RedirectIps.Add("192.0.2.10");
        await config.SaveAsync(old);
        var access = new Profiles { ImportedId = newAdmin };
        for (int index = 0; index < old.Servers.Count; index++)
        {
            var row = old.Servers[index];
            access.Values[row.ProfileId!] = MakeInvitation(Host, 4, (byte)index, row.ControlPorts.Start, row.ControlPorts.End);
        }
        var dialogs = DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>();
        var model = new MainViewModel(new RunningService(), config, dialogs, access);
        await model.Initialization;
        var editedProfile = model.SavedClientProfiles.Single(row => row.ProfileId == edited);
        editedProfile.RedirectDomains.Add(new("draft.example"));
        string current = MakeInvitation(Host, 5, 1);
        Check(await model.SaveHiddenAdminInvitationAsync(current, "Replacement", replaceObsolete: false) && access.Removed.Count == 0,
            "a regular admin issuance removed an older installation profile without a successful installation receipt");
        Check(await model.SaveHiddenAdminInvitationAsync(current, "Replacement", replaceObsolete: true),
            "an already-saved current invitation prevented cleanup after completed installation");
        var after = await config.LoadAsync();
        RulePlan.Migrate(old);
        var expected = old.Servers.Where(row => row.ProfileId != oldAdmin).ToArray();
        Check(after.PrimaryProfileId == route && after.Servers.Count == 5 && access.Imports == 1 && access.Removed.SequenceEqual([oldAdmin]) &&
            JsonSerializer.Serialize(after.RuleLists) == JsonSerializer.Serialize(old.RuleLists) &&
            JsonSerializer.Serialize(after.Servers.Where(row => row.ProfileId != newAdmin).ToArray()) == JsonSerializer.Serialize(expected) &&
            model.Servers.Contains(editedProfile) && editedProfile.RedirectDomains.Single().Value == "draft.example",
            "superseded invitation cleanup changed routing settings, a different endpoint, or a draft");

        static ServerEntry Hidden(string id, int first = 41000, int last = 41010) => new()
        {
            ProfileId = id, ServerIp = Host, HiddenFromRoutes = true, Enabled = false,
            ControlPorts = new() { Start = first, End = last }
        };
    }

    private static async Task CheckHiddenAdministrationProfileAsync(string root)
    {
        string directory = Path.Combine(root, "hidden-admin");
        var config = new ClientConfigService(Path.Combine(directory, "client.json"));
        var normalId = new string('a', 32);
        var adminId = new string('b', 32);
        await config.SaveAsync(new ClientConfig
        {
            RoutingMode = "full", FullRoutingProfileId = normalId, PrimaryProfileId = normalId,
            Servers = [new() { ProfileId = normalId, ServerIp = OtherHost, ConnectionName = "Regular", RedirectDomains = ["normal.example"] }]
        });
        var access = new Profiles { ImportedId = adminId };
        access.Values[normalId] = MakeInvitation(OtherHost, 2, 3);
        var runtime = new RunningService { StopChangesStatus = true };
        var dialogs = DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>();
        var model = new MainViewModel(runtime, config, dialogs, access);
        await model.Initialization;
        var normal = model.HomePrimary!;
        normal.ConnectionName = "Pending";
        var remote = new Remote { Supports = true, LoseNextReply = true, AdminIssue = true, LoseInstallReply = true };
        var transport = DispatchProxy.Create<ISshManager, TestSsh>();
        ((TestSsh)(object)transport).Remote = remote;
        var server = CreateServer(transport);
        await server.ToggleSshCommand.ExecuteAsync(null);
        string request = server.BeginInstallAdminIssue(Host);
        string journal = Directory.GetFiles(Path.Combine(directory, "device-issues"), "*.install.json").Single();
        try
        {
            await ServerLifecycle.ExecuteInstallAsync(transport, request, "synthetic install", "synthetic cleanup");
            throw new InvalidOperationException("remote install fixture did not sever SSH");
        }
        catch (IOException) { }
        Check(File.Exists(journal) && remote.InstallRequestId == request && remote.Requests.Count == 0,
            "SSH loss before recover lost the installation journal");
        remote.ObservedFingerprint = new string('c', 64);
        var changed = CreateNewServer();
        await changed.ToggleSshCommand.ExecuteAsync(null);
        Check(remote.Requests.Count == 0, "replacement installation received the original admin request");
        changed.DisconnectSsh();
        remote.ObservedFingerprint = null;
        remote.ReplaceBeforeAdminIssue = true;
        var swapped = CreateNewServer();
        await swapped.ToggleSshCommand.ExecuteAsync(null);
        Check(File.Exists(journal) && remote.Requests.Count == 0 && access.Imports == 0,
            "replacement while waiting for the lock received an admin invitation");
        swapped.DisconnectSsh();
        var reopened = CreateNewServer();
        await reopened.ToggleSshCommand.ExecuteAsync(null);
        Check(File.Exists(journal) && access.Imports == 0 && remote.Requests.SequenceEqual([request]),
            "lost issuance reply cleared the installation journal");
        reopened.DisconnectSsh();
        reopened = CreateNewServer();
        await reopened.ToggleSshCommand.ExecuteAsync(null);
        Check(remote.Requests.SequenceEqual([request, request]) && remote.Created.Count == 1 &&
            access.Imports == 1 && !File.Exists(journal), "retry duplicated admin issuance or left a pending journal");
        reopened.DisconnectSsh();

        ManagedServerViewModel CreateServer(ISshManager ssh)
        {
            var vm = new ManagedServerViewModel(dialogs, ssh, _ => Task.FromResult(false))
            {
                ServerIp = "ssh.example", ServerSshUser = "root", ServerSshPassword = "synthetic",
                VerifyCardPin = (_, _, _) => true, SaveHiddenAdminInvitation = model.SaveHiddenAdminInvitationAsync
            };
            vm.ConfigureQuickDevice(Path.Combine(directory, "admin.json"), null);
            return vm;
        }

        ManagedServerViewModel CreateNewServer()
        {
            var ssh = DispatchProxy.Create<ISshManager, TestSsh>();
            ((TestSsh)(object)ssh).Remote = remote;
            return CreateServer(ssh);
        }
        var saved = (await config.ReadSnapshotAsync()).Config;
        var admin = (await model.ReadAdminCardProfilesAsync()).Single(row => row.Id == adminId);
        Check(saved.Servers.Single(row => row.ProfileId == adminId) is { HiddenFromRoutes: true, Enabled: false } &&
            saved.Servers.Single(row => row.ProfileId == normalId).ConnectionName == "Regular" &&
            normal.ConnectionName == "Pending" && model.RouteClientProfiles.SequenceEqual([normal]) &&
            model.HomePrimary == normal && runtime.Changes == 0, "admin import changed the draft or active tunnel");
        Check(model.StageRouteVisibility(admin, false) && model.RouteClientProfiles.Contains(admin.Profile), "local restoration failed");
        var local = new RuleList(Guid.NewGuid().ToString(), "Admin routes", [], ["admin.example"], []);
        model.RuleLists.Add(local);
        admin.Profile.RuleBinding.Lists[local.Id] = true;
        model.ListsChanged();
        Check(await model.ChooseHomeProfileAsync(admin.Profile), "could not choose restored profile as primary");
        Check(await model.SaveAndApplyConfigurationAsync(), "could not apply restored profile: " + model.ApplyPreparedError);
        Check(model.StageRouteVisibility(admin, true) && model.HomePrimary == normal && !model.RouteClientProfiles.Contains(admin.Profile),
            "hiding a profile changed the incorrect primary");
        Check(await model.SaveAndApplyConfigurationAsync(), "could not apply profile hiding");
        var hidden = (await config.ReadSnapshotAsync()).Config;
        var hiddenServer = hidden.Servers.Single(row => row.ProfileId == adminId);
        Check(hidden.RuleLists.Any(l => hiddenServer.Binding.Lists.ContainsKey(l.Id) && l.Domains.SequenceEqual(["admin.example"])),
            "hiding removed the profile's domain rule");
        var normalCard = (await model.ReadAdminCardProfilesAsync()).Single(row => row.Id == normalId);
        Check(model.StageRouteVisibility(normalCard, true) && await model.SaveAndApplyConfigurationAsync() &&
            runtime.GetStatus() == ServiceControllerStatus.Stopped && !model.HomeProfiles.Any(),
            "hiding the last route left the local capture running");
        Check(model.StageRouteVisibility(admin, false) && await model.SaveAndApplyConfigurationAsync() &&
            access.Imports == 1 && admin.Profile.StoredCredentialId == adminId &&
            admin.Profile.RuleBinding.Lists[local.Id] && model.RuleLists.Contains(local), "restoring replaced profile access or rules");
    }

    private static async Task CheckRouteVisibilityOnCloseAsync(string root)
    {
        foreach (string scenario in new[] { "split", "full", "ip", "domain", "disabled" })
        {
            bool sole = scenario == "full";
            var config = new ClientConfigService(Path.Combine(root, "hide-close-" + scenario, "client.json"));
            var first = new string('a', 32);
            var second = new string('b', 32);
            var owner = new ServerEntry { ProfileId = first, ServerIp = Host };
            if (scenario == "ip") owner.RedirectIps.Add("198.51.100.1");
            else owner.RedirectDomains.Add("original.example");
            var candidate = new ServerEntry { ProfileId = second, ServerIp = OtherHost };
            if (scenario == "split") candidate.RedirectProcesses.Add("fallback.exe");
            var third = new string('c', 32);
            var disabled = new ServerEntry { ProfileId = third, ServerIp = "disabled.example", Enabled = false, RedirectIps = ["198.51.100.4"] };
            await config.SaveAsync(new ClientConfig
            {
                RoutingMode = sole ? "full" : "split", FullRoutingProfileId = sole ? first : "", PrimaryProfileId = first,
                Servers = sole ? [owner] : scenario == "disabled" ? [owner, candidate, disabled] : [owner, candidate]
            });
            var access = new Profiles();
            access.Values[first] = MakeInvitation(Host, 1, 2);
            access.Values[second] = MakeInvitation(OtherHost, 2, 3);
            access.Values[third] = MakeInvitation("disabled.example", 3, 4);
            var runtime = new RunningService { StopChangesStatus = true, AcceptAnyRevision = true };
            var model = new MainViewModel(runtime, config, DispatchProxy.Create<IDialogService, TestDialogs>(), access);
            await model.Initialization;
            var profile = (await model.ReadAdminCardProfilesAsync()).Single(row => row.Id == first);
            Check(model.StageRouteVisibility(profile, true), "could not stage route hiding " + scenario);
            Check(await model.ConfirmClosingAsync(), "close could not apply route hiding " + scenario);
            var saved = (await config.ReadSnapshotAsync()).Config;
            Check(saved.Servers.Single(row => row.ProfileId == first) is { Enabled: false, HiddenFromRoutes: true },
                "close did not save the hidden profile " + scenario);
            if (sole)
                Check(runtime.GetStatus() == ServiceControllerStatus.Stopped && runtime.Stops == 1 && runtime.Reloads == 0,
                    "closing while hiding the only profile left capture running");
            else if (scenario == "split")
                Check(saved.RoutingMode == "split" && saved.PrimaryProfileId == second && runtime.Reloads == 1 && runtime.Stops == 0,
                    "closing with another split route did not reload the applied rules");
            else
                Check(saved.RoutingMode == "full" && saved.FullRoutingProfileId == second && runtime.Stops == 1 && runtime.Starts == 1,
                    "a hidden sole " + scenario + " rule prevented full mode on the remaining route");
        }
    }

    private static async Task CheckIssueAsync(string root, bool loseReply, string? wrongId = null, string? realResponse = null, bool revokePrior = false)
    {
        var remote = new Remote { LoseNextReply = loseReply, Supports = false, WrongId = wrongId, Response = realResponse };
        string directory = Path.Combine(root, "issue-" + Guid.NewGuid().ToString("N"));
        string path = Path.Combine(directory, "admin.json");
        int imported = 0;
        int importAttempts = 0;
        var profiles = new List<VpsQuickProfile>();
        var vm = await OpenAsync(_ => throw new InvalidOperationException("unsupported VPS attempted import"));
        await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
        Check(remote.Requests.Count == 0 && !Directory.Exists(Path.Combine(Path.GetDirectoryName(path)!, "device-issues")),
            "legacy VPS could issue or recorded a bogus operation");
        vm.DisconnectSsh();
        remote.Supports = true;
        vm = await OpenAsync(_ => { importAttempts++; return Task.FromResult(false); });
        Check(vm.ShowConnectThisDevice, "ready VPS without a saved profile did not expose creation");
        await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
        Check(remote.Requests.Count == 1 && profiles.Count == 0 && vm.ShowConnectThisDevice,
            "interrupted operation changed profile state or hid the connection action");
        string journalDirectory = Path.Combine(directory, "device-issues");
        string journal = Path.Combine(journalDirectory, remote.Fingerprint.ToLowerInvariant() + ".json");
        string stored = await File.ReadAllTextAsync(journal);
        using (var document = JsonDocument.Parse(stored))
        {
            var issuedClient = document.RootElement.GetProperty("ClientId").GetString();
            Check(document.RootElement.GetProperty("RequestId").GetString() == remote.Requests[0] &&
                (loseReply || wrongId != null ? issuedClient == null : !string.IsNullOrEmpty(issuedClient)) &&
                !stored.Contains("miga2:"), "issuance did not keep its original request ID or stored an invitation secret");
        }
        vm.DisconnectSsh();
        Check(importAttempts == (loseReply || wrongId != null ? 0 : 1), "wrong CLI id reached import or valid response was rejected");
        if (wrongId != null) return;

        if (revokePrior) remote.RevokedRequest = remote.Requests.Single();

        vm = await OpenAsync(invitation =>
        {
            imported++;
            profiles.Add(new("Imported", ProtocolInvitation.Parse(invitation).ClientId, () => { }));
            return Task.FromResult(true);
        });
        if (revokePrior)
        {
            await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
            Check(imported == 0 && !File.Exists(journal) && vm.ShowConnectThisDevice &&
                remote.Requests.Count == 2 && remote.Created.Count == 1,
                "a revoked invitation should retire its pending request without issuing or importing another");
        }
        await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
        int expectedRequests = revokePrior ? 3 : 2;
        int expectedClients = revokePrior ? 2 : 1;
        Check(imported == 1 && remote.Requests.Count == expectedRequests &&
            remote.Requests.Distinct().Count() == expectedClients && remote.Created.Count == expectedClients &&
            !vm.ShowConnectThisDevice && !File.Exists(journal), "retry did not finish issuance with the expected request");
        await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
        Check(imported == 1 && remote.Requests.Count == expectedRequests, "already imported profile allowed another issuance");
        vm.DisconnectSsh();
        Check(vm.QuickProfiles.Count == 1 && !vm.ShowConnectThisDevice, "closing SSH lost the imported quick action context");

        async Task<ManagedServerViewModel> OpenAsync(Func<string, Task<bool>> import)
        {
            var transport = DispatchProxy.Create<ISshManager, TestSsh>();
            ((TestSsh)(object)transport).Remote = remote;
            var server = new ManagedServerViewModel(DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>(), transport, import)
                { ServerIp = remote.Host, ServerSshUser = "root", ServerSshPassword = "synthetic" };
            server.ConfigureQuickDevice(path, () => Task.FromResult<IReadOnlyList<VpsQuickProfile>?>(profiles.ToArray()));
            await server.ToggleSshCommand.ExecuteAsync(null);
            await server.RefreshQuickProfilesAsync();
            Check(server.CanIssueDevice, "SSH fixture did not restore management");
            return server;
        }
    }

    private static async Task CheckFirstDeviceAsync(string root, bool loseReply)
    {
        string directory = Path.Combine(root, $"first-device-{loseReply}");
        var config = new ClientConfigService(Path.Combine(directory, "client.json"));
        var admin = new AdminConfigService(Path.Combine(directory, "admin.json"));
        await config.SaveAsync(new ClientConfig());
        await admin.SaveAsync([]);
        var access = new Profiles { ImportedId = new string('b', 32) };
        var dialogs = DispatchProxy.Create<IDialogService, ProfileRemovalTests.Decisions>();
        var decisions = (ProfileRemovalTests.Decisions)(object)dialogs;
        var model = new MainViewModel(new RunningService(), config, dialogs, access);
        await model.Initialization;
        var window = new MainWindow(model, new NotificationCenter(), dialogs, admin);
        var remote = new Remote { Supports = true, LoseNextReply = loseReply };
        var ssh = DispatchProxy.Create<ISshManager, TestSsh>();
        ((TestSsh)(object)ssh).Remote = remote;
        var server = new ManagedServerViewModel(dialogs, ssh, _ => throw new InvalidOperationException("unexpected external import"))
        {
            ConnectionName = "Saved VPS", ServerIp = Host, ServerSshUser = "root", ServerSshPassword = "synthetic"
        };
        server.ConfigureQuickDevice(admin.FilePath, async () =>
        {
            var profiles = await model.ReadAdminCardProfilesAsync();
            return profiles.Select(row => new VpsQuickProfile(row.Profile.DisplayName, row.ClientId, () => { })).ToArray();
        }, window.ImportDeviceInvitationAsync);
        try
        {
            window.Show();
            await server.ToggleSshCommand.ExecuteAsync(null);
            await server.RefreshQuickProfilesAsync();
            Check(server.ShowConnectThisDevice, "first device action unavailable");
            decisions.Confirmations.Clear();
            await server.ConnectThisDeviceCommand.ExecuteAsync(null);
            if (loseReply)
            {
                Check(access.Imports == 0 && model.ShowGettingStarted, "lost reply changed the local profile");
                await server.ConnectThisDeviceCommand.ExecuteAsync(null);
            }
            Check(decisions.Confirmations.Count == 0, $"device connection asked {decisions.Confirmations.Count} redundant questions");
            var saved = await config.LoadAsync();
            Check(remote.Created.Count == 1 && access.Imports == 1 && saved.Servers.Single().ConnectionName == "Saved VPS" &&
                saved.FullRoutingProfileId == access.ImportedId && !model.HasUnsavedChanges && !server.ShowConnectThisDevice,
                "device connection should persist one profile without Apply or a repeated request");
        }
        finally { server.DisconnectSsh(); window.Close(); }
    }

    private static async Task CheckResumedImportRemovalAsync(string root)
    {
        string directory = Path.Combine(root, "quick-import-removal");
        string existingId = new('a', 32), importedId = new('b', 32), replacementId = new('c', 32);
        var config = new ClientConfigService(Path.Combine(directory, "client.json"));
        var admin = new AdminConfigService(Path.Combine(directory, "admin.json"));
        await admin.SaveAsync([]);
        await config.SaveAsync(new ClientConfig
        {
            PrimaryProfileId = existingId,
            Servers = [new() { ProfileId = existingId, ConnectionName = "Adjacent", ServerIp = OtherHost,
                RedirectDomains = ["preserve.example"] }]
        });
        var runtime = new RunningService { AppliedRevision = (await config.ReadSnapshotAsync()).Revision };
        var access = new Profiles { ImportedId = importedId };
        access.Values[existingId] = MakeInvitation(OtherHost, 2, 8);
        var dialogs = DispatchProxy.Create<IDialogService, ProfileRemovalTests.Decisions>();
        var model = new MainViewModel(runtime, config, dialogs, access);
        await model.Initialization;
        Check(model.AssignRoutingRules(RedirectKind.Process, model.Servers.Single(), ["keep-draft.exe"], "", (_, _) => false, out _),
            "could not prepare neighboring draft");
        var remote = new Remote { Supports = true };
        var window = new MainWindow(model, new NotificationCenter(), dialogs, admin) { Width = 1000, Height = 570 };
        try
        {
            window.Show();
            var original = await OpenVpsAsync("NewYork", cancelImport: true);
            await original.ConnectThisDeviceCommand.ExecuteAsync(null);
            Check(remote.Requests.Count == 1 && access.Imports == 0 && model.Servers.Count == 1,
                "canceling the first import created a local profile");
            original.DisconnectSsh();

            var reopened = await OpenVpsAsync("Renamed VPS");
            bool importWindowOpened = false;
            var importWindowCheck = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(30) };
            importWindowCheck.Tick += (_, _) =>
            {
                foreach (var popup in window.OwnedWindows.OfType<Window>().Where(item => item.IsVisible).ToArray())
                {
                    importWindowOpened = true;
                    popup.Close();
                }
            };
            importWindowCheck.Start();
            try { await reopened.ConnectThisDeviceCommand.ExecuteAsync(null); }
            finally { importWindowCheck.Stop(); }
            Check(!importWindowOpened, "connecting this device opened a separate import dialog");
            Check(remote.Requests.Count == 2 && remote.Requests.Distinct().Count() == 1 && remote.Created.Count == 1 &&
                access.Imports == 0 && model.Servers.Count == 2 && model.HasUnsavedChanges && runtime.Changes == 0 &&
                !reopened.ShowConnectThisDevice, "retry duplicated the issue/profile or changed the active VPN");
            Check(await model.SaveAndApplyConfigurationAsync() && access.Imports == 1 && runtime.Changes == 1,
                "explicit apply did not save the issued access");
            var binding = new VerifiedVpsManagement(Host, Key, Host, 22, "root", Pin);
            var managedEntry = new ManagedServerEntry("Renamed VPS", Host, "root", binding);
            var initialRow = model.Servers.Single(tab => tab.ProfileId == importedId);
            Check(model.AssignRoutingRules(RedirectKind.Domain, initialRow, ["preserve-after-revoke.example"], "", (_, _) => false, out _),
                "could not prepare routing rule on the imported server");
            string clientId = ProtocolInvitation.Parse(access.Values[importedId]).ClientId!;
            await model.SyncVpsInvitationsAsync(managedEntry, new HashSet<string> { clientId }, (_, _, _) => true);
            await reopened.RefreshQuickProfilesAsync();
            Check(!reopened.ShowConnectThisDevice && ReferenceEquals(initialRow, model.Servers.Single(tab => tab.ProfileId == importedId)),
                "an active invitation allowed a second issuance");

            await model.SyncVpsInvitationsAsync(managedEntry, new HashSet<string>(), (_, _, _) => true);
            await reopened.RefreshQuickProfilesAsync();
            var revoked = model.Servers.Single(tab => tab.DisplayName == "NewYork");
            Check(reopened.ShowConnectThisDevice && revoked.RequiresInvitation && revoked.ProfileId == null &&
                model.RuleLists.Any(l => revoked.RuleBinding.Lists.ContainsKey(l.Id) && l.Domains.Contains("preserve-after-revoke.example")) &&
                access.Removed.Count == 0, "revocation did not restore the local connection action and preserve the server");

            ((RadioButton)window.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            ((RadioButton)window.FindName("VpnServersTab")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout);
            var revokedTexts = Visuals(window).OfType<TextBlock>().Where(block => ReferenceEquals(block.DataContext, revoked)).ToArray();
            Check(revokedTexts.Any(block => block.IsVisible && block.Text == revoked.DisplayName),
                "the revoked server row disappeared");
            Check(!revoked.Enabled && revokedTexts.Any(block => block.IsVisible && block.Text == revoked.DisplayedConnectionStatus),
                "the revoked server row did not show its disabled status");

            access.ImportedId = replacementId;
            await reopened.ConnectThisDeviceCommand.ExecuteAsync(null);
            Check(!reopened.ShowConnectThisDevice && remote.Created.Count == 2 && access.Imports == 1 &&
                model.Servers.Count == 2 && runtime.Changes == 1 &&
                model.RuleLists.Any(l => model.Servers.Single(tab => tab.DisplayName == "NewYork").RuleBinding.Lists.ContainsKey(l.Id) &&
                    l.Domains.Contains("preserve-after-revoke.example")),
                "reissuing access duplicated the server, lost its rules, or changed the active VPN");
            Check(await model.SaveAndApplyConfigurationAsync() && access.Imports == 2 && runtime.Changes == 2,
                "explicit apply did not replace the revoked invitation");
            reopened.DisconnectSsh();

            var saved = await config.LoadAsync();
            Check(saved.Servers.Single(row => row.ProfileId == replacementId).ConnectionName == "NewYork",
                "configured VPS name did not survive saving");
            ((RadioButton)window.FindName("NavShare")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            ((RadioButton)window.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            ((RadioButton)window.FindName("VpnServersTab")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout);
            var selected = model.Servers.Single(tab => tab.ProfileId == replacementId);
            Check(selected.DisplayName == "NewYork", "reopening VPN profiles lost the label");
            var rowMenu = Visuals(window).OfType<Button>().Single(button => button.IsVisible && Equals(button.Content, "⋯") &&
                ReferenceEquals(button.DataContext, selected));
            rowMenu.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            rowMenu.ContextMenu.Items.OfType<MenuItem>().Single(item => Equals(item.Header, "Удалить подключение с этого устройства"))
                .RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            rowMenu.ContextMenu.IsOpen = false;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (model.Servers.Contains(selected) || !model.CanInteractWithConfiguration) await Task.Delay(10, timeout.Token);
            Check(runtime.Changes == 2 && (await config.LoadAsync()).Servers.Count == 2 && await model.SaveAndApplyConfigurationAsync(),
                "local removal did not wait for Apply");
            var final = await config.LoadAsync();
            var rebuilt = new MainViewModel(runtime, config, dialogs, access);
            await rebuilt.Initialization;
            Check(final.Servers.Single().ProfileId == existingId && final.Servers[0].ConnectionName == "Adjacent" &&
                final.PrimaryProfileId == existingId && RulePlan.Create(final).Routes[0].RedirectDomains.SequenceEqual(["preserve.example"]) &&
                rebuilt.PlanLists().Routes.Single().RedirectProcesses.Contains("keep-draft.exe") &&
                access.Removed.SequenceEqual([importedId, replacementId]) && runtime.Changes == 3 && !model.ExchangeNeedsReload,
                "local removal deleted the wrong row, lost the neighboring draft or changed live VPN");
        }
        finally { window.Close(); }
        Console.WriteLine("Quick VPS: revocation restores local connect, reissue preserves the server and its rules, and removal preserves the neighbor and live VPN");

        async Task<ManagedServerViewModel> OpenVpsAsync(string name, bool cancelImport = false)
        {
            var ssh = DispatchProxy.Create<ISshManager, TestSsh>();
            ((TestSsh)(object)ssh).Remote = remote;
            var vm = new ManagedServerViewModel(dialogs, ssh, _ => throw new InvalidOperationException("quick import lost the VPS label"))
            {
                ConnectionName = name, ServerIp = Host, ServerSshUser = "root", ServerSshPassword = "synthetic"
            };
            vm.ConfigureQuickDevice(admin.FilePath, async () =>
            {
                var binding = new VerifiedVpsManagement(Host, Key, Host, 22, "root", Pin);
                var profiles = await model.FindVpsProfilesAsync(new(name, Host, "root", binding), (_, _, _) => true);
                return profiles?.Select(row => new VpsQuickProfile(row.Profile.DisplayName, row.ClientId, () => { })).ToArray();
            }, cancelImport ? (_, _) => Task.FromResult(false) : window.ImportDeviceInvitationAsync);
            await vm.ToggleSshCommand.ExecuteAsync(null);
            return vm;
        }
    }

    private static IEnumerable<DependencyObject> Visuals(DependencyObject root)
    {
        for (int index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
        {
            var child = VisualTreeHelper.GetChild(root, index);
            yield return child;
            foreach (var item in Visuals(child)) yield return item;
        }
    }

    private static async Task CheckNavigationAsync(string root, bool split)
    {
        string aid = new('a', 32), bid = new('b', 32), secondAid = new('c', 32);
        var config = new ClientConfigService(Path.Combine(root, split ? "r8-nav-split.json" : "r8-nav-full.json"));
        await config.SaveAsync(new ClientConfig
        {
            RoutingMode = split ? "split" : "full", PrimaryProfileId = bid, FullRoutingProfileId = split ? "" : bid,
            Servers =
            [
                new ServerEntry { ProfileId = aid, ConnectionName = "A", ServerIp = Host, RedirectDomains = ["route.example"] },
                new ServerEntry { ProfileId = bid, ConnectionName = "B", ServerIp = OtherHost },
                new ServerEntry { ProfileId = secondAid, ConnectionName = "A second", ServerIp = Host }
            ]
        });
        var access = new Profiles();
        access.Values[aid] = MakeInvitation(Host, 1, 7);
        access.Values[bid] = MakeInvitation(OtherHost, 2, 8);
        access.Values[secondAid] = MakeInvitation(Host, 1, 9);
        var runtime = new RunningService();
        var dialogs = DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>();
        var model = new MainViewModel(runtime, config, dialogs, access);
        await model.Initialization;
        await model.RefreshHomeAsync();
        Check(model.HomeDisplaySessionText == (split ? "Подключено · Трафик по правилам" : "Подключено · B"),
            "confirmed status did not reflect the applied mode");
        access.States[aid] = "unavailable";
        await model.RefreshHomeAsync();
        Check(model.HomeDisplaySessionText == (split ? "Часть маршрутов недоступна" : "Подключено · B"),
            "status did not distinguish a partial applied split failure from an unused full-mode profile");
        access.States[aid] = "connecting";
        await model.RefreshHomeAsync();
        if (split) Check(model.HomeDisplaySessionText == "Подключение…", "waiting was shown as confirmed");
        access.States.Clear();
        await model.RefreshHomeAsync();
        var evidence = new VerifiedVpsManagement(Host, Convert.ToHexString(SHA256.HashData(Enumerable.Repeat((byte)1, 32).ToArray())),
            Host, 22, "root", Pin);
        var record = new ManagedServerEntry("B", Host, "root", evidence);
        var found = await model.FindVpsProfilesAsync(record, (_, _, _) => true);
        Check(found?.Select(x => x.Profile.ProfileId).SequenceEqual([aid, secondAid]) == true, "imported or multiple VPS matches were not filtered by identity");
        Check(await model.FindVpsProfilesAsync(record, (_, _, _) => false) is null, "changed SSH pin granted VPS association");
        Check(model.AssignRoutingRules(RedirectKind.Process, model.Servers[0], ["keep.exe"], "", (_, _) => false, out _), "could not edit rules");
        string before = await File.ReadAllTextAsync(config.ConfigFilePath);
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var window = new MainWindow(model, new NotificationCenter(), dialogs) { Width = 1000, Height = 570 };
        try
        {
            window.Show();
            window.OpenInTunnel(model, MainViewModel.RuleProfileKey(model.Servers[0].ToServerEntry()));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout);
            var opened = (TextBlock)window.FindName("OpenedTunnelProfile");
            Check(opened.IsVisible && opened.Text == "Открыто подключение: A" && model.HomePrimary?.ProfileId == bid,
                "opened A was not shown separately from the current B");
            UnifiedServersTests.Capture(window, split ? "r8-tunnel-context-split-wpf.png" : "r8-tunnel-context-full-wpf.png");
            window.OpenInTunnel(model, MainViewModel.RuleProfileKey(model.Servers[1].ToServerEntry()));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout);
            UnifiedServersTests.Capture(window, split ? "r8-tunnel-same-split-wpf.png" : "r8-tunnel-same-full-wpf.png");
            Check(opened.Visibility == Visibility.Collapsed && model.HomePrimary?.ProfileId == bid && runtime.Changes == 0 &&
                before == await File.ReadAllTextAsync(config.ConfigFilePath) && !File.Exists(config.ConfigFilePath + ".draft.json") &&
                model.Servers[0].RedirectProcesses.Any(rule => rule.Value == "keep.exe"),
                "quick navigation wrote configuration, changed live route, or repeated the current label");
        }
        finally { window.Close(); resources.Remove(pages); resources.Remove(fluent); }
    }

    internal static string MakeInvitation(string host, byte key, byte client, int first = 41000, int last = 41010)
    {
        return "miga2:" + Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            v = 2, host, ports = new[] { first, last },
            server_key = Base64Url(Enumerable.Repeat(key, 32).ToArray()), server_secret = Base64Url(new byte[32]),
            client_id = Base64Url(Enumerable.Repeat(client, 16).ToArray()), client_secret = Base64Url(new byte[32])
        }));
    }

    private static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal sealed class Remote
    {
        public bool Supports { get; set; }
        public bool LoseNextReply { get; set; }
        public bool AdminIssue { get; init; }
        public bool LoseInstallReply { get; init; }
        public string? InstallRequestId { get; set; }
        public string? ObservedFingerprint { get; set; }
        public bool ReplaceBeforeAdminIssue { get; set; }
        public string? RevokedRequest { get; set; }
        public List<string> Requests { get; } = [];
        public HashSet<string> Created { get; } = [];
        public string? WrongId { get; init; }
        public string? Response { get; init; }
        public ProtocolInvitation? ActualInvitation
        {
            get
            {
                if (Response is null) return null;
                using var json = JsonDocument.Parse(Response);
                return ProtocolInvitation.Parse(json.RootElement.GetProperty("invitation").GetString()!);
            }
        }
        public string Host => ActualInvitation?.Host ?? QuickVpsTests.Host;
        public string Fingerprint => ActualInvitation?.ServerKeyFingerprint ?? Key;
    }

    public class TestSsh : DispatchProxy
    {
        internal Remote Remote { get; set; } = null!;
        private bool connected;
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            switch (method?.Name)
            {
                case "get_IsConnected": return connected;
                case "get_ConnectedHostFingerprint": return Pin;
                case nameof(ISshManager.ConnectAsync): connected = true; return Task.CompletedTask;
                case nameof(ISshManager.Disconnect):
                case nameof(ISshManager.Dispose): connected = false; return null;
                case nameof(ISshManager.ExecuteCheckedAsync) when args is [string command, ..]:
                    if (command.Contains("python3 - run-install") || command.Contains("python3 - recover-install"))
                    {
                        var match = Regex.Match(command, "lifecycle\\(\"(?:run|recover)\", \"([0-9a-f]{32})\"");
                        Check(Remote.AdminIssue && match.Success, "install receipt was not requested");
                        string request = match.Groups[1].Value;
                        if (command.Contains("python3 - run-install"))
                        {
                            Check(Remote.InstallRequestId == null, "installation was dispatched twice");
                            Remote.InstallRequestId = request;
                            if (Remote.LoseInstallReply)
                            {
                                connected = false;
                                return Task.FromException<string>(new IOException("simulated SSH loss before recover"));
                            }
                        }
                        Check(request == Remote.InstallRequestId, "installation recovery changed the durable request ID");
                        return Task.FromResult(JsonSerializer.Serialize(new { receipt = "succeeded",
                            vpn_identity = new { host = Remote.Host, key = Remote.Fingerprint.ToLowerInvariant() } }));
                    }
                    if (Remote.AdminIssue && Remote.LoseInstallReply && Remote.InstallRequestId == null && command.Contains("python3 - inspect"))
                        return Task.FromResult("""{"status":"clean"}""");
                    if (command.Contains("python3 - inspect") || command.Contains("python3 - recover"))
                        return Task.FromResult(JsonSerializer.Serialize(new { status = "installed", host = Remote.Host,
                            server_fingerprint = Remote.ObservedFingerprint ?? Remote.Fingerprint,
                            version = "1.3.0.1", active = true, ports = new[] { 41000, 41010 }, invitations = 0 }));
                    if (command.Contains("client capabilities"))
                        return Task.FromResult(JsonSerializer.Serialize(new { add_request_id = Remote.Supports, client_roles = Remote.AdminIssue }));
                    if (Remote.AdminIssue && command.Contains("client list"))
                        return Task.FromResult(JsonSerializer.Serialize(new { clients = new[] { new { id = Base64Url(Enumerable.Repeat((byte)255, 16).ToArray()), role = "admin" } }, next = (string?)null }));
                    bool admin = command.Contains("python3 - issue-admin");
                    if (admin || command.Contains("client add"))
                    {
                        string request;
                        if (admin)
                        {
                            var match = Regex.Match(command, """result = issue_bound_invitation\(\*json.loads\(base64.b64decode\("([A-Za-z0-9+/=]+)"\)\), True\)""");
                            Check(Remote.AdminIssue && match.Success && command.Contains("/run/miga-update.lock"),
                                "wrong administrative command or missing installation lock");
                            var values = JsonSerializer.Deserialize<string[]>(Convert.FromBase64String(match.Groups[1].Value))!;
                            Check(values.Length == 3 && values[0] == Remote.Host &&
                                values[1] == Remote.Fingerprint.ToLowerInvariant(), "issuance lost the original installation key");
                            request = values[2];
                            if (Remote.ReplaceBeforeAdminIssue)
                            {
                                Remote.ReplaceBeforeAdminIssue = false;
                                return Task.FromException<string>(new SshCommandFailure("""{"error":"identity_changed"}""", 1));
                            }
                        }
                        else
                        {
                            var match = Regex.Match(command, "--request-id ([0-9a-f]{32}) ");
                            if (!Remote.Supports || !match.Success) throw new InvalidOperationException("unsafe creation");
                            request = match.Groups[1].Value;
                        }
                        Remote.Requests.Add(request);
                        if (string.Equals(Remote.RevokedRequest, request, StringComparison.Ordinal))
                            return Task.FromException<string>(new SshCommandFailure("""{"error":"client_revoked"}""", 1));
                        Remote.Created.Add(request);
                        if (Remote.LoseNextReply)
                        {
                            Remote.LoseNextReply = false;
                            return Task.FromException<string>(new IOException("simulated lost reply"));
                        }
                        byte client = (byte)(255 - Remote.Requests.IndexOf(request));
                        return Task.FromResult(Remote.Response ?? JsonSerializer.Serialize(new
                        {
                            id = Remote.WrongId ?? Base64Url(Enumerable.Repeat(client, 16).ToArray()),
                            invitation = MakeInvitation(Host, 0, client)
                        }));
                    }
                    break;
            }
            throw new InvalidOperationException("Unexpected SSH action " + method?.Name);
        }
    }

    private sealed class Profiles : IClientProfileAccess
    {
        public Dictionary<string, string> Values { get; } = [];
        public Dictionary<string, string> States { get; } = [];
        public Task<string> GetStatusAsync(string id) => Task.FromResult(States.GetValueOrDefault(id, "ready"));
        public Task<string> ExportAccessAsync(string id) => Task.FromResult(Values[id]);
        public string? ImportedId { get; set; }
        public int Imports { get; private set; }
        public List<string> Removed { get; } = [];
        public Task<string> ImportNewAsync(string value, IReadOnlyList<string> known)
        {
            if (ImportedId is null || !Values.TryAdd(ImportedId, value)) throw new InvalidOperationException("duplicate or unexpected import");
            Imports++;
            return Task.FromResult(ImportedId);
        }
        public Task RemoveUnreferencedAccessAsync(string id)
        {
            if (!Values.Remove(id)) throw new InvalidOperationException("unexpected access removal");
            Removed.Add(id);
            return Task.CompletedTask;
        }
    }

    private sealed class RunningService : ILocalServiceManager
    {
        public int Changes { get; private set; }
        public bool StopChangesStatus { get; init; }
        public bool AcceptAnyRevision { get; init; }
        public int Starts { get; private set; }
        public int Stops { get; private set; }
        public int Reloads { get; private set; }
        private bool stopped;
        public string? AppliedRevision { get; init; }
        public Task<bool> HasAppliedConfigurationAsync(string path, string revision) => Task.FromResult(AcceptAnyRevision || AppliedRevision == revision);
        public ServiceControllerStatus? GetStatus() => stopped ? ServiceControllerStatus.Stopped : ServiceControllerStatus.Running;
        public void Start() { Changes++; Starts++; stopped = false; }
        public void Stop() { Changes++; Stops++; stopped = StopChangesStatus; }
        public void ReloadConfig() => Changes++;
        public Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            Changes++;
            Reloads++;
            return Task.CompletedTask;
        }
    }

    private static void Check(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
}
