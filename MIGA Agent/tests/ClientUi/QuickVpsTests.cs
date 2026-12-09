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
            var selected = ProtocolV2Invitation.ReadIssuedInvitation(response.RootElement);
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
        await CheckNavigationAsync(root, split: false);
        await CheckNavigationAsync(root, split: true);
        Console.WriteLine("VPS r8: confirmed issuance resumes, unknown results are discarded, and WPF navigation preserves the live profile");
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
        if (loseReply || wrongId != null)
        {
            Check(!Directory.Exists(journalDirectory), "unconfirmed issuance wrote a record");
        }
        else
        {
            string stored = await File.ReadAllTextAsync(journal);
            using var document = JsonDocument.Parse(stored);
            Check(document.RootElement.GetProperty("RequestId").GetString() == remote.Requests[0] &&
                !string.IsNullOrEmpty(document.RootElement.GetProperty("ClientId").GetString()) && !stored.Contains("miga2:"),
                "confirmed issuance did not record its identities or stored an invitation secret");
        }
        vm.DisconnectSsh();
        Check(importAttempts == (loseReply || wrongId != null ? 0 : 1), "wrong CLI id reached import or valid response was rejected");
        if (wrongId != null) return;

        if (revokePrior)
        {
            remote.RevokedRequest = remote.Requests.Single();
            if (loseReply)
            {
                Directory.CreateDirectory(journalDirectory);
                await File.WriteAllTextAsync(journal, JsonSerializer.Serialize(new
                {
                    RequestId = remote.RevokedRequest,
                    Name = "Synthetic device"
                }));
            }
        }

        vm = await OpenAsync(invitation =>
        {
            imported++;
            profiles.Add(new("Imported", ProtocolV2Invitation.Parse(invitation).ClientId, () => { }, () => Task.CompletedTask));
            return Task.FromResult(true);
        });
        if (revokePrior && !loseReply)
        {
            await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
            Check(imported == 0 && !File.Exists(journal) && vm.ShowConnectThisDevice &&
                remote.Requests.Count == 2 && remote.Created.Count == 1,
                "a revoked invitation should retire its pending request without issuing or importing another");
        }
        await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
        int expectedRequests = revokePrior && !loseReply ? 3 : 2;
        int expectedClients = loseReply || revokePrior ? 2 : 1;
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
            await server.DynamicDemoCommand.ExecuteAsync(null);
            await server.RefreshQuickProfilesAsync();
            Check(server.CanIssueDevice, "SSH fixture did not restore management");
            return server;
        }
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
            string clientId = ProtocolV2Invitation.Parse(access.Values[importedId]).ClientId!;
            await model.SyncVpsInvitationsAsync(managedEntry, new HashSet<string> { clientId }, (_, _, _) => true);
            await reopened.RefreshQuickProfilesAsync();
            Check(!reopened.ShowConnectThisDevice && ReferenceEquals(initialRow, model.Servers.Single(tab => tab.ProfileId == importedId)),
                "an active invitation allowed a second issuance");

            await model.SyncVpsInvitationsAsync(managedEntry, new HashSet<string>(), (_, _, _) => true);
            await reopened.RefreshQuickProfilesAsync();
            var revoked = model.Servers.Single(tab => tab.DisplayName == "NewYork");
            Check(reopened.ShowConnectThisDevice && revoked.RequiresInvitation && revoked.ProfileId == null &&
                revoked.RedirectDomains.Any(rule => rule.Value == "preserve-after-revoke.example") &&
                access.Removed.Count == 0, "revocation did not restore the local connection action and preserve the server");

            ((RadioButton)window.FindName("NavServers")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            ((RadioButton)window.FindName("VpnServersTab")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await window.Dispatcher.InvokeAsync(window.UpdateLayout);
            var revokedTexts = Visuals(window).OfType<TextBlock>().Where(block => ReferenceEquals(block.DataContext, revoked)).ToArray();
            Check(revokedTexts.Any(block => block.IsVisible && block.Text == revoked.SelectionLabel),
                "the revoked server row disappeared");
            Check(revokedTexts.Single(block => block.Text == revoked.DisplayedConnectionStatus).Visibility == Visibility.Collapsed,
                "the revoked server row still showed an invitation status");

            access.ImportedId = replacementId;
            await reopened.ConnectThisDeviceCommand.ExecuteAsync(null);
            Check(!reopened.ShowConnectThisDevice && remote.Created.Count == 2 && access.Imports == 1 &&
                model.Servers.Count == 2 && runtime.Changes == 1 &&
                model.Servers.Single(tab => tab.DisplayName == "NewYork").RedirectDomains.Any(rule => rule.Value == "preserve-after-revoke.example"),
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
                final.PrimaryProfileId == existingId && final.Servers[0].RedirectDomains.SequenceEqual(["preserve.example"]) &&
                rebuilt.Servers.Single().RedirectProcesses.Any(rule => rule.Value == "keep-draft.exe") &&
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
                return profiles?.Select(row => new VpsQuickProfile(row.Profile.DisplayName, row.ClientId, () => { }, () => Task.CompletedTask)).ToArray();
            }, cancelImport ? (_, _) => Task.FromResult(false) : window.ImportDeviceInvitationAsync);
            await vm.ToggleSshCommand.ExecuteAsync(null);
            await vm.DynamicDemoCommand.ExecuteAsync(null);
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

    internal static string MakeInvitation(string host, byte key, byte client)
    {
        return "miga2:" + Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            v = 2, host, ports = new[] { 41000, 41010 },
            server_key = Base64Url(Enumerable.Repeat(key, 32).ToArray()), server_secret = Base64Url(new byte[32]),
            client_id = Base64Url(Enumerable.Repeat(client, 16).ToArray()), client_secret = Base64Url(new byte[32])
        }));
    }

    private static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal sealed class Remote
    {
        public bool Supports { get; set; }
        public bool LoseNextReply { get; set; }
        public string? RevokedRequest { get; set; }
        public List<string> Requests { get; } = [];
        public HashSet<string> Created { get; } = [];
        public string? WrongId { get; init; }
        public string? Response { get; init; }
        public ProtocolV2Invitation? ActualInvitation
        {
            get
            {
                if (Response is null) return null;
                using var json = JsonDocument.Parse(Response);
                return ProtocolV2Invitation.Parse(json.RootElement.GetProperty("invitation").GetString()!);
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
                    if (command.Contains("python3 - inspect") || command.Contains("python3 - recover"))
                        return Task.FromResult(JsonSerializer.Serialize(new { status = "installed", host = Remote.Host, server_fingerprint = Remote.Fingerprint,
                            version = "1.3.0.1", active = true, ports = new[] { 41000, 41010 }, invitations = 0 }));
                    if (command.Contains("client capabilities"))
                        return Task.FromResult(JsonSerializer.Serialize(new { add_request_id = Remote.Supports }));
                    if (command.Contains("client add"))
                    {
                        var match = Regex.Match(command, "--request-id ([0-9a-f]{32}) ");
                        if (!Remote.Supports || !match.Success) throw new InvalidOperationException("unsafe creation");
                        string request = match.Groups[1].Value;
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
        public string? AppliedRevision { get; init; }
        public Task<bool> HasAppliedConfigurationAsync(string path, string revision) => Task.FromResult(AppliedRevision == revision);
        public ServiceControllerStatus? GetStatus() => ServiceControllerStatus.Running;
        public void Start() => Changes++;
        public void Stop() => Changes++;
        public void ReloadConfig() => Changes++;
        public Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            Changes++;
            return Task.CompletedTask;
        }
    }

    private static void Check(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
}
