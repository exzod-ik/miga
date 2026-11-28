using System.IO;
using System.Reflection;
using MIGA_Agent.ViewModels;
using System.Text;
using System.Text.Json.Nodes;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

internal static class UserPackageTests
{
    internal static async Task RunAsync()
    {
        byte[] fixture = await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "user-package-v1.json"));
        var package = UserPackageCodec.Decode(fixture);
        Assert(package.Platform == "android" && package.Servers[0].Ipv4.SequenceEqual(["9.9.9.0-9.9.9.255"]),
            "Android fixture, CIDR conversion");
        var first = new ServerEntry
        {
            ProfileId = new string('a', 32), ConnectionName = "Локальное имя", ServerIp = "8.8.8.8",
            ControlPorts = new() { Start = 12000, End = 12005 }, RedirectProcesses = ["local.exe"],
            RedirectIps = ["1.1.1.1"], RedirectDomains = ["local.test"]
        };
        var outside = new ServerEntry
        {
            ProfileId = new string('b', 32), ConnectionName = "Вне области", ServerIp = "8.8.4.4",
            RedirectProcesses = ["outside.exe"], RedirectIps = ["1.1.2.3"]
        };
        var original = new ClientConfig { Servers = [first, outside], PrimaryProfileId = outside.ProfileId };
        int secretReads = 0;
        Task<string> ReadSecret(string _) { secretReads++; return Task.FromResult(Invitation()); }
        var merged = await UserPackageExchange.PlanAsync(original, package, false, false, ReadSecret);
        Assert(merged.Config.Servers.Count == 2 && merged.ForeignApps == 1 &&
            merged.Config.Servers[0].ConnectionName == first.ConnectionName &&
            merged.Config.PrimaryProfileId == original.PrimaryProfileId &&
            merged.Config.Servers[0].RedirectIps.SequenceEqual(["1.1.1.1", "9.9.9.0-9.9.9.255"]) &&
            original.Servers[0].RedirectIps.Count == 1 && secretReads == 0 && merged.Access.Count == 0,
            "merge preserves name, routing, scope and credential");
        var replaced = await UserPackageExchange.PlanAsync(original, package, true, true, ReadSecret);
        Assert(replaced.Config.Servers[0].RedirectProcesses.SequenceEqual(["local.exe"]) &&
            replaced.Config.Servers[0].RedirectIps.SequenceEqual(["9.9.9.0-9.9.9.255"]) &&
            replaced.Config.Servers[1].RedirectProcesses.SequenceEqual(["outside.exe"]) &&
            replaced.Changes.Any(change => change.Contains("Удалить 1.1.1.1")) &&
            replaced.Config.PrimaryProfileId == first.ProfileId && secretReads == 0,
            "cross-platform replace is scoped and preserves Windows app routes");

        var export = UserPackageCodec.Decode(await UserPackageExchange.ExportAsync(replaced.Config,
            [replaced.Config.Servers[0]], [], true, ReadSecret));
        Assert(export.Platform == "windows" && export.Servers[0].Apps.SequenceEqual(["local.exe"]) &&
            export.Servers[0].Ipv4.SequenceEqual(package.Servers[0].Ipv4) &&
            export.Servers[0].Domains.SequenceEqual(package.Servers[0].Domains) && export.Routing != null &&
            export.Servers[0].Invitation == null && secretReads == 0, "portable Windows round-trip without secret lookup");
        var accessFile = await UserPackageExchange.ExportAsync(replaced.Config,
            [replaced.Config.Servers[0]], [replaced.Config.Servers[0]], true, ReadSecret);
        var content = Encoding.UTF8.GetString(accessFile);
        Assert(UserPackageCodec.Decode(accessFile).Servers[0].Invitation == Invitation() && secretReads == 1 &&
            !content.Contains("profile_id") && !content.Contains(first.ProfileId) &&
            !content.Contains("ssh") && !content.Contains("admin"), "explicit access exports only supported client invitation");

        outside.RedirectIps.Add("9.9.9.128-9.9.9.255");
        var collision = await UserPackageExchange.PlanAsync(original, package, false, false, ReadSecret);
        Assert(!collision.Config.Servers[0].RedirectIps.Contains("9.9.9.0-9.9.9.255") &&
            collision.Changes.Any(change => change.Contains("Сохранить локальный маршрут")), "merge keeps outside route on range overlap");
        await Reject(() => UserPackageExchange.PlanAsync(original, package, true, false, ReadSecret),
            "replace cannot move a route from outside package");
        outside.RedirectIps.RemoveAt(1);
        var wrongUuid = package with { Servers = [package.Servers[0] with { Id = UserPackageExchange.ExchangeId(outside) }] };
        await Reject(() => UserPackageExchange.PlanAsync(original, wrongUuid, false, false, ReadSecret),
            "same UUID with different endpoint rejected");

        var pendingFirst = new ServerEntry
        {
            Enabled = false, RequiresInvitation = true, ServerIp = "8.8.8.8", ConnectionName = "Старый A",
            ControlPorts = new() { Start = 12000, End = 12005 }
        };
        var pendingSecond = new ServerEntry
        {
            Enabled = false, RequiresInvitation = true, ServerIp = "8.8.8.8", ConnectionName = "Старый B",
            ControlPorts = new() { Start = 12000, End = 12005 }
        };
        var ambiguousUuid = package with { Servers = [package.Servers[0] with { Id = UserPackageExchange.ExchangeId(pendingFirst) }] };
        await Reject(() => UserPackageExchange.PlanAsync(new ClientConfig { Servers = [pendingFirst, pendingSecond] },
            ambiguousUuid, false, false, ReadSecret), "duplicate computed UUID is an ambiguous local match");

        var full = package with { Routing = package.Routing! with { Split = false } };
        var deferred = await UserPackageExchange.PlanAsync(new ClientConfig { Servers = [outside] }, full, false, true, ReadSecret);
        var placeholder = deferred.Config.Servers.Last();
        Assert(deferred.Config.RoutingMode == "split" && deferred.Config.PendingPackageRouting?.Primary == placeholder.SharedId &&
            !placeholder.Enabled && placeholder.RequiresInvitation && deferred.Access.Count == 0,
            "settings-only primary keeps active configuration");
        var legacy = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(Invitation()));
        var activated = await UserPackageExchange.PlanAsync(deferred.Config, legacy, true, false, ReadSecret);
        Assert(activated.Access.Count == 1 && activated.Config.RoutingMode == "full" &&
            activated.Config.PendingPackageRouting == null && activated.Config.Servers.Count == 2 &&
            activated.Config.Servers.Last().RedirectDomains.SequenceEqual(placeholder.RedirectDomains) &&
            activated.Config.FullRoutingProfileId == activated.Config.Servers.Last().ProfileId,
            "later invitation promotes confirmed primary without discarding its rules");
        var single = await UserPackageExchange.PlanAsync(original, legacy, true, false, ReadSecret);
        Assert(single.Access.Count == 0 && single.Config.Servers[0].ConnectionName == first.ConnectionName &&
            single.Config.Servers[0].RedirectIps.SequenceEqual(first.RedirectIps), "same legacy credential does not rewrite or remove settings");

        var fixtureText = Encoding.UTF8.GetString(fixture);
        foreach (string bad in new[]
        {
            fixtureText.Replace("\"version\": 1", "\"version\": 1, \"admin\": {}"),
            fixtureText.Replace("\"name\": \"Основной\"", "\"name\": \"Основной\", \"ssh_password\":\"x\""),
            fixtureText.Replace("\"version\": 1", "\"version\": 1, \"version\": 1"),
            fixtureText.Replace("\"version\": 1", "\"version\": 2"),
            fixtureText.Replace("\"9.9.9.0/24\"", "\"9.9.9.0/24\", \"9.9.9.0-9.9.9.255\""),
            fixtureText.Replace("\"9.9.9.0/24\"", "\"10.0.0.0/24\""),
            fixtureText + "{}"
        }) await Reject(() => { UserPackageCodec.Decode(Encoding.UTF8.GetBytes(bad)); return Task.CompletedTask; }, "strict wire input");

        var root = JsonNode.Parse(fixture)!;
        var list = root["servers"]!.AsArray();
        var other = list[0]!.DeepClone();
        other["id"] = "22222222-2222-4222-8222-222222222222";
        other["host"] = "8.8.4.4";
        other["apps"] = new JsonArray();
        other["ipv4"] = new JsonArray(JsonValue.Create("9.9.9.128/25"));
        other["domains"] = new JsonArray();
        list.Add(other);
        await Reject(() => { UserPackageCodec.Decode(Encoding.UTF8.GetBytes(root.ToJsonString())); return Task.CompletedTask; },
            "incoming ranges cannot overlap across profiles");
        await CheckApplyAsync(package);
        Console.WriteLine("User package: Android fixture, selective access, scoped replacement, dedup, deferred routing, strict schema passed");
    }

    private static async Task CheckApplyAsync(UserPackage package)
    {
        using var temp = new TemporaryConfig();
        var config = temp.Config;
        var service = new OfflineService();
        var profiles = new TestAccess();
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(service, config, dialogs, profiles);
        await model.Initialization;
        model.AddServerCommand.Execute(null);
        var draft = model.SelectedServer!;
        draft.ConnectionName = "Незавершённая настройка";
        var context = await model.ReadExchangeAsync();
        var plan = await UserPackageExchange.PlanAsync(context.Current, package, false, true, profiles.ExportAccessAsync);
        Assert(await model.ApplyExchangeAsync(context, plan) && model.Servers.Contains(draft) &&
            model.SelectedServer == draft && model.HasUnsavedChanges && (await config.LoadAsync()).Servers.Count == 1,
            "exchange keeps incomplete local draft in the editor");
        var legacy = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(Invitation()));
        context = await model.ReadExchangeAsync();
        plan = await UserPackageExchange.PlanAsync(context.Current, legacy, false, false, profiles.ExportAccessAsync);
        profiles.AfterImport = async () =>
        {
            var newer = await config.LoadAsync();
            newer.LogLevel = "debug";
            await config.SaveAsync(newer);
        };
        try
        {
            await model.ApplyExchangeAsync(context, plan);
            throw new Exception("stale disk write passed");
        }
        catch (IOException) { }
        var current = await config.LoadAsync();
        Assert(current.LogLevel == "debug" && current.Servers.Single().RequiresInvitation &&
            profiles.ImportCount == 1 && profiles.Removed.SequenceEqual([new string('c', 32)]) && service.ReloadCount == 0,
            "stale apply removes only newly staged secret and preserves newer disk state");
    }

    private sealed class TemporaryConfig : IDisposable
    {
        private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("miga-exchange-ui-");
        public ClientConfigService Config => new(Path.Combine(_directory.FullName, "config.json"));
        public void Dispose() => _directory.Delete(true);
    }

    private sealed class OfflineService : ILocalServiceManager
    {
        public int ReloadCount { get; private set; }
        public System.ServiceProcess.ServiceControllerStatus? GetStatus() => System.ServiceProcess.ServiceControllerStatus.Stopped;
        public void Start() => throw new InvalidOperationException("profile exchange attempted to start a service");
        public void Stop() => throw new InvalidOperationException("profile exchange attempted to stop a service");
        public Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token) { ReloadConfig(); return Task.CompletedTask; }

        public void ReloadConfig() { ReloadCount++; }
    }

    private sealed class TestAccess : IClientProfileAccess
    {
        public Func<Task>? AfterImport { get; set; }
        public int ImportCount { get; private set; }
        public List<string> Removed { get; } = [];
        public Task<string> GetStatusAsync(string profileId) => throw new InvalidOperationException();
        public async Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles)
        {
            ImportCount++;
            if (AfterImport != null) await AfterImport();
            return new string('c', 32);
        }
        public Task<string> ExportAccessAsync(string profileId) => throw new InvalidOperationException("unexpected access export");
        public Task RemoveUnreferencedAccessAsync(string profileId)
        {
            Removed.Add(profileId);
            return Task.CompletedTask;
        }
    }


    private static async Task Reject(Func<Task> action, string message)
    {
        try { await action(); }
        catch (InvalidDataException) { return; }
        throw new Exception(message);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static string Invitation()
    {
        const string secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const string client = "AAAAAAAAAAAAAAAAAAAAAA";
        var json = $$"""{"v":2,"host":"8.8.8.8","ports":[12000,12005],"server_key":"{{secret}}","server_secret":"{{secret}}","client_id":"{{client}}","client_secret":"{{secret}}"}""";
        return "miga2:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+','-').Replace('/','_');
    }
}
