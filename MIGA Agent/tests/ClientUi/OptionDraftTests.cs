using System.IO;
using System.Reflection;
using System.ServiceProcess;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

internal static class OptionDraftTests
{
    internal static async Task RunAsync(string directory)
    {
        await CheckApplyAsync(directory);
        await CheckStartAsync(directory);
        await CheckLegacyAsync(directory);
        Console.WriteLine("Common settings draft: Apply and start, MSS/log conflicts, independent fields, DNS convergence, cancellation and 1.3.4 migration passed");
    }

    private static async Task CheckApplyAsync(string directory)
    {
        var store = await CreateAsync(directory, "options-apply");
        var runtime = new Runtime(store, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var decisions = (Decisions)(object)dialogs;
        var model = await OpenAsync(runtime, store, dialogs);
        model.TunnelMaxMss = "1300";
        model.LogLevel = "warning";
        model.DnsResolverEnabled = false;
        string draftFile = store.ConfigFilePath + ".draft.json";
        var current = await store.LoadAsync();
        current.TunnelMaxMss = 1200;
        current.LogLevel = "debug";
        current.DnsResolverEnabled = false;
        await store.SaveAsync(current);
        string before = await File.ReadAllTextAsync(store.ConfigFilePath);

        model = await OpenAsync(runtime, store, dialogs);
        Check(model.TunnelMaxMss == "1300" && model.LogLevel == "warning" && !model.DnsResolverEnabled, "reopen dropped a setting");
        using (var stored = System.Text.Json.JsonDocument.Parse(await File.ReadAllTextAsync(draftFile)))
            Check(stored.RootElement.GetProperty("Dns").ValueKind == System.Text.Json.JsonValueKind.Null, "converged DNS was left in the saved draft");
        Check(!await model.SaveAndApplyConfigurationAsync(), "conflict was accepted without confirmation");
        Check(decisions.Requests.Count == 1 && decisions.Requests[0].Count == 2 &&
            decisions.Requests[0][0].Contains("1200") && decisions.Requests[0][0].Contains("1300") && decisions.Requests[0][0].Contains("1400") &&
            decisions.Requests[0][1].Contains("Уровень журнала") && !decisions.Requests[0].Any(line => line.Contains("DNS")),
            "preview did not show exactly the divergent fields");
        Check(before == await File.ReadAllTextAsync(store.ConfigFilePath) && File.Exists(draftFile) && runtime.Applied == 0,
            "cancel changed live settings or deleted the draft");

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
        model = await OpenAsync(runtime, store, dialogs);
        await model.HomeToggleCommand.ExecuteAsync(null);
        Check(runtime.Starts == 0 && decisions.Requests.Count == 1 && (await store.LoadAsync()).TunnelMaxMss == 1200 &&
            model.TunnelMaxMss == "1300" && File.Exists(store.ConfigFilePath + ".draft.json"), "cancelled start replaced configuration or started VPN");
        decisions.Accept = true;
        await model.HomeToggleCommand.ExecuteAsync(null);
        Check(runtime.Starts == 1 && runtime.Started is { TunnelMaxMss: 1300, LogLevel: "info" },
            "start didn't combine explicitly accepted MSS with independently changed log level");
    }

    private static async Task CheckLegacyAsync(string directory)
    {
        var store = await CreateAsync(directory, "options-legacy");
        var current = await store.LoadAsync();
        current.TunnelMaxMss = 1200;
        await store.SaveAsync(current);
        await File.WriteAllTextAsync(store.ConfigFilePath + ".draft.json", """{"Rules":[],"Mss":"1300","Log":null,"Dns":false}""");
        var runtime = new Runtime(store, ServiceControllerStatus.Running);
        var dialogs = DispatchProxy.Create<IDialogService, Decisions>();
        var decisions = (Decisions)(object)dialogs;
        var model = await OpenAsync(runtime, store, dialogs);
        model.LogLevel = "debug";
        model = await OpenAsync(runtime, store, dialogs);
        Check(!await model.SaveAndApplyConfigurationAsync() && decisions.Requests.Count == 1 && decisions.Requests[0].Count == 2 &&
            decisions.Requests[0].All(line => line.Contains("не сохранено")), "legacy draft acquired a false baseline after another edit");
        Check((await store.LoadAsync()) is { TunnelMaxMss: 1200, LogLevel: "none", DnsResolverEnabled: true },
            "legacy conflict cancellation rewrote settings");
        model.TunnelMaxMss = "1200";
        model.DnsResolverEnabled = true;
        model.TunnelMaxMss = "1250";
        Check(await model.SaveAndApplyConfigurationAsync() && decisions.Requests.Count == 1 &&
            (await store.LoadAsync()) is { TunnelMaxMss: 1250, LogLevel: "debug", DnsResolverEnabled: true },
            "reverting a legacy edit failed to establish a new baseline");
    }

    private static async Task<ClientConfigService> CreateAsync(string directory, string name)
    {
        var store = new ClientConfigService(Path.Combine(directory, name + ".json"));
        await store.SaveAsync(new ClientConfig { Servers = [new ServerEntry { ProfileId = new string('a', 32), ServerIp = "test.example" }] });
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
        public List<IReadOnlyList<string>> Requests { get; } = [];
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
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
        public async Task<bool> HasAppliedConfigurationAsync(string path, string revision) =>
            _status == ServiceControllerStatus.Running && (await config.ReadSnapshotAsync()).Revision == revision;
        public ClientConfig? Started { get; private set; }
        public ServiceControllerStatus? GetStatus() => _status;
        public void Start() { Started = config.ReadSnapshotAsync().GetAwaiter().GetResult().Config; Starts++; _status = ServiceControllerStatus.Running; }
        public void Stop() => _status = ServiceControllerStatus.Stopped;
        public void ReloadConfig() => throw new InvalidOperationException();
        public async Task ReloadAndWaitForAppliedConfigurationAsync(string path, string revision, CancellationToken token)
        {
            Check((await config.ReadSnapshotAsync()).Revision == revision, "service received the wrong config revision");
            Applied++;
        }
    }

    private sealed class Profiles : IClientProfileAccess
    {
        public Task<string> GetStatusAsync(string id) => Task.FromResult("ready");
        public Task<string> ImportNewAsync(string value, IReadOnlyList<string> known) => throw new InvalidOperationException();
    }
}
