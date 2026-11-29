using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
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

    internal static async Task RunAsync(string root)
    {
        await CheckIssueAsync(root, loseReply: true);
        await CheckIssueAsync(root, loseReply: false);
        await CheckIssueAsync(root, loseReply: false, wrongId: Convert.ToBase64String(new byte[15]).TrimEnd('='));
        await CheckIssueAsync(root, loseReply: false, wrongId: Convert.ToBase64String(new byte[16]).TrimEnd('='));
        string? fixture = Environment.GetEnvironmentVariable("MIGA_R8_ELF_ISSUE_RESPONSE");
        if (!string.IsNullOrWhiteSpace(fixture))
        {
            var remoteResponse = await File.ReadAllTextAsync(fixture);
            await CheckIssueAsync(root, loseReply: true, realResponse: remoteResponse);
            await CheckIssueAsync(root, loseReply: false, realResponse: remoteResponse);
            Console.WriteLine("VPS r8 CLI: actual offline ELF response passed both Windows resume paths");
        }
        await CheckNavigationAsync(root, split: false);
        await CheckNavigationAsync(root, split: true);
        Console.WriteLine("VPS r8: both persisted issue resumes, legacy refusal, identity, and WPF navigation preserving the live profile passed");
    }

    private static async Task CheckIssueAsync(string root, bool loseReply, string? wrongId = null, string? realResponse = null)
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
        Check(remote.Requests.Count == 1 && profiles.Count == 0 && vm.ShowConnectThisDevice &&
            vm.QuickDeviceActionText == "Продолжить добавление", "interrupted operation changed profile state");
        var journal = Directory.GetFiles(Path.Combine(Path.GetDirectoryName(path)!, "device-issues")).Single();
        string stored = await File.ReadAllTextAsync(journal);
        Check(stored.Contains(remote.Requests[0]) && !stored.Contains("miga2:"), "request identity was not durable or saved an invitation secret");
        vm.DisconnectSsh();
        Check(importAttempts == (loseReply || wrongId != null ? 0 : 1), "wrong CLI id reached import or valid response was rejected");
        if (wrongId != null) return;

        vm = await OpenAsync(invitation =>
        {
            imported++;
            profiles.Add(new("Imported", ProtocolV2Invitation.Parse(invitation).ClientId, () => { }, () => Task.CompletedTask));
            return Task.FromResult(true);
        });
        await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
        Check(imported == 1 && remote.Requests.Count == 2 && remote.Requests.Distinct().Count() == 1 &&
            remote.Created.Count == 1 && !vm.ShowConnectThisDevice && !File.Exists(journal), "retry did not reuse the persisted issuance or hide creation");
        await vm.ConnectThisDeviceCommand.ExecuteAsync(null);
        Check(imported == 1 && remote.Requests.Count == 2, "already imported profile allowed another issuance");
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
        Check(model.AssignRoutingRules(RedirectKind.Process, model.Servers[0], ["keep.exe"], "", (_, _) => false, out _), "could not write draft");
        string before = await File.ReadAllTextAsync(config.ConfigFilePath);
        string draft = await File.ReadAllTextAsync(config.ConfigFilePath + ".draft.json");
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
                before == await File.ReadAllTextAsync(config.ConfigFilePath) && draft == await File.ReadAllTextAsync(config.ConfigFilePath + ".draft.json"),
                "quick navigation wrote configuration, changed live route, or repeated the current label");
        }
        finally { window.Close(); resources.Remove(pages); resources.Remove(fluent); }
    }

    private static string MakeInvitation(string host, byte key, byte client)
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
                        Remote.Created.Add(request);
                        if (Remote.LoseNextReply)
                        {
                            Remote.LoseNextReply = false;
                            return Task.FromException<string>(new IOException("simulated lost reply"));
                        }
                        return Task.FromResult(Remote.Response ?? JsonSerializer.Serialize(new
                        {
                            id = Remote.WrongId ?? Base64Url(Enumerable.Repeat((byte)255, 16).ToArray()),
                            invitation = MakeInvitation(Host, 0, 255)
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
        public Task<string> ImportNewAsync(string value, IReadOnlyList<string> known) => throw new InvalidOperationException();
    }

    private sealed class RunningService : ILocalServiceManager
    {
        public int Changes { get; private set; }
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
