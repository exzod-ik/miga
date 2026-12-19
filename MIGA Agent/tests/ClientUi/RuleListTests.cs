using System.IO;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

internal static class RuleListTests
{
    private static void DomainPriorities()
    {
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "domain-priority.tsv")).Skip(1))
        {
            var row = line.Split('\t');
            var config = new ClientConfig();
            for (int i = 0; i < 3; i++)
            {
                var id = Guid.NewGuid().ToString();
                var profile = new ServerEntry { ProfileId = Guid.NewGuid().ToString() };
                profile.Binding.Lists.Add(id, true);
                config.Servers.Add(profile);
                var source = i == 0 && row[3] == "remote" ? "https://example.org" : null;
                config.RuleLists.Add(new RuleList(id, id, [], [row[i]], [], source));
            }
            RulePlan.Intersection Resolve() => RulePlan.Create(config).Intersections.Single(x => x.Value == row[2]);
            config.RuleChoices[Resolve().Key] = config.RuleLists[int.Parse(row[4])].Id;
            foreach (var enabled in new[] { true, false, true })
            {
                config.Servers[0].Enabled = enabled;
                Check((Resolve().Winner?.Server ?? -1) == int.Parse(row[enabled ? 5 : 6]));
            }
        }
    }

    internal static void Run()
    {
        DomainPriorities();
        var processes = RuleCatalog.Normalize(RedirectKind.Process,
            ["BlackDesertLauncher.exe", "BlackDesertPatcher32.pae", "BLACKDESERTPATCHER32.PAE", "a.b", "app.v2.custom"]);
        Check(processes.SequenceEqual(["blackdesertlauncher.exe", "blackdesertpatcher32.pae", "a.b", "app.v2.custom"]));
        foreach (string invalid in new[] { "", "app", ".pae", "app.", @"dir\app.pae", "*.pae", "a:b.c", "a\nb.c", new string('x', 254) + ".a" })
            Check(RoutingRuleInput.Normalize(RedirectKind.Process, invalid) == null);

        Check(RuleCatalog.ResolveSource(null) == "https://miga.exzod.dev");
        Check(RuleCatalog.ResolveSource("") == "https://miga.exzod.dev");
        Check(RuleCatalog.ResolveSource("  ") == "https://miga.exzod.dev");
        Check(RuleCatalog.ResolveSource(" https://example.org/rules ") == "https://example.org/rules");
        Check(!RuleCatalog.Valid(RuleCatalog.ResolveSource("http://example.org")));

        Check(Ipv6Range.TryParse("2001:db8::7/126", out var prefix) && prefix.ToString() == "2001:db8::4-2001:db8::7");
        Check(!Ipv6Range.TryParse("2001:db8::1/129", out _) && !Ipv6Range.TryParse("2001:db8::2-2001:db8::1", out _));
        Check(!Ipv6Range.TryParse("2001:db8::1-8.8.8.8", out _));
        var dual = RulePlan.Create(new ClientConfig { Servers = [
            new ServerEntry { RedirectIps = ["2001:db8::/126", "8.8.8.8"] },
            new ServerEntry { RedirectIps = ["2001:db8::2-2001:db8::5"] }
        ] });
        Check(dual.Routes[0].RedirectIps.SequenceEqual(["8.8.8.8", "2001:db8::-2001:db8::1"]));
        Check(dual.Routes[1].RedirectIps.SequenceEqual(["2001:db8::4-2001:db8::5"]));

        var a = new ServerEntry { ProfileId = "a", ServerIp = "example.org", ConnectionName = "A",
            RedirectIps = ["1.1.1.1-1.1.1.10"], RedirectProcesses = ["one.exe", "two.exe"], RedirectDomains = ["*.example.org"] };
        var b = new ServerEntry { ProfileId = "b", ServerIp = "example.net", ConnectionName = "B" };
        var config = new ClientConfig { Servers = [a, b] };
        var legacy = JsonSerializer.SerializeToNode(config)!;
        legacy.AsObject().Remove("rule_lists");
        foreach (var server in legacy["servers"]!.AsArray()) server!.AsObject().Remove("rule_binding");
        var migrated = ClientConfigCodec.Decode(legacy.ToJsonString(), out _);
        Check(migrated.Servers[0].Binding.Manual && migrated.Servers[0].RedirectProcesses.Count == 2);
        var list = new RuleCatalog.Result(1, "Test", 2, "windows", "Author", ["ONE.EXE"], ["chat.example.org"],
            ["1.1.1.4-1.1.1.6"]).ToList("https://example.org");
        foreach (var ext in new[] { "exe", "pae" })
        {
            var upper = $"Игра.{ext}";
            var lower = $"игра.{ext}";
            var pair = new RuleCatalog.Result(8, "Unicode", 1, "windows", "Author", [upper, lower], [], []);
            Check(pair.ToList("https://example.org").Apps.Single() == lower);
            Check((pair with { ChildApps = [upper, lower] }).ToList("https://example.org").IncludesChildren(lower));
            foreach (var apps in new[] { new[] { upper, lower }, new[] { lower, upper } })
            {
                try
                {
                    (pair with { Apps = apps, ChildApps = [lower] }).ToList("https://example.org");
                    Check(false);
                }
                catch (InvalidDataException) { }
            }
        }
        var childList = new RuleCatalog.Result(7, "Children", 1, "windows", "Author",
            ["Launcher.exe", "plain.exe"], [], [], ChildApps: ["Launcher.exe"]).ToList("https://example.org");
        var flags = new ClientConfig { Servers = [new ServerEntry { ServerIp = "example.org" }], RuleLists = [childList] };
        flags.Servers[0].Binding.Lists[childList.Id] = true;
        Check(RulePlan.Create(flags).Routes.Single().ChildProcesses.SequenceEqual(["launcher.exe"]));
        Check(!childList.WithApps(["plain.exe"]).IncludesChildren("launcher.exe"));
        flags.RuleLists[0] = childList with { Version = 2, ChildApps = [] };
        Check(RulePlan.Create(flags).Routes.Single().ChildProcesses.Count == 0);
        flags.RuleLists[0] = childList;
        flags.Servers[0].RedirectProcesses.Add("launcher.exe");
        Check(RulePlan.Create(flags).Routes.Single().ChildProcesses.Count == 0);
        var package38 = new UserPackage("windows", [new SharedServer(Guid.NewGuid().ToString(), "Test", "example.org",
            1234, 1235, childList.Apps, [], [], null) { ChildApps = childList.ChildApps }], null);
        Check(UserPackageCodec.Decode(UserPackageCodec.Encode(package38)).Servers.Single().ChildApps.SequenceEqual(["launcher.exe"]));
        var renamed = list with { Name = "Renamed", Source = "https://example.org/rules", Version = 4 };
        Check(RuleCatalog.LocalCopy([renamed], "https://EXAMPLE.org:443/rules/", 1) == renamed);
        Check(RuleCatalog.LocalCopy([renamed], "https://example.org/rules", 2) == null);
        Check(RuleCatalog.LocalCopy([renamed], "https://other.example.org/rules", 1) == null);
        Check(RuleCatalog.LocalCopy([renamed], "https://example.org/Rules", 1) == null);
        Check(RuleCatalog.LocalCopy([renamed], "https://example.org:8443/rules", 1) == null);
        Check(RuleCatalog.LocalCopy([], "https://example.org/rules", 1) == null);
        var shared = new RuleCatalog.Result(2, "Shared", 3, "universal", "Author", [], ["*.example.org"], ["8.8.8.8"]);
        Check((shared with { Apps = null }).Compatible);
        var common = shared.ToList("https://example.org");
        Check(common.RemoteId == 2 && common.Version == 3 && common.Apps.Length == 0 &&
            common.Domains.Single() == "*.example.org" && common.Ips.Single() == "8.8.8.8");
        Check(!(shared with { Platform = "android" }).Compatible);
        Check(!(shared with { Apps = ["foo.exe"] }).Compatible);
        var imports = new CatalogImports();
        string key = new('a', 64);
        imports.Stage(list, null);
        Check(imports.Committed([list]).Length == 0);
        imports.Stage(list, key);
        imports.Discard();
        Check(imports.Committed([list]).Length == 0);
        imports.Stage(list, key);
        Check(imports.Committed([]).Length == 0);
        imports.Stage(list, key);
        Check(imports.Committed([list with { RemoteId = 5 }]).Length == 0);
        imports.Stage(list, key);
        var receipt = imports.Committed([list with { Name = "edited" }]).Single();
        Check(receipt.Id == list.RemoteId && receipt.Source == list.Source && receipt.Key == key);
        Check(imports.Committed([list with { Version = 3 }]).Length == 0);
        string device = CatalogImports.Fingerprint(key, "device");
        Check(device.Length == 64 && device == CatalogImports.Fingerprint(key, "device"));
        Check(device != CatalogImports.Fingerprint(key, "other") && device != CatalogImports.Fingerprint(new('b', 64), "device"));
        config.RuleLists.Add(list with { EnableWhenAssigned = true });
        var waiting = ClientConfigCodec.Decode(System.Text.Encoding.UTF8.GetString(RulePlan.Encode(config, new())), out _);
        Check(waiting.RuleLists.Single().EnableWhenAssigned && RulePlan.Create(waiting).Routes.All(r => !r.RedirectDomains.Contains("chat.example.org")));
        config.RuleLists[0] = list;
        a.Binding.Lists[list.Id] = false;
        b.Binding.Lists[list.Id] = true;
        ClientConfigCodec.Validate(config);
        var plan = RulePlan.Create(config);
        Check(plan.Warnings.Count == 0 && plan.Intersections.Count == 3 && plan.Routes[0].RedirectProcesses.SequenceEqual(["one.exe", "two.exe"]));
        Check(plan.Routes[0].RedirectIps.SequenceEqual(["1.1.1.1-1.1.1.3", "1.1.1.4-1.1.1.6", "1.1.1.7-1.1.1.10"]));
        Check(plan.Routes[1].RedirectIps.Count == 0);
        var saved = RulePlan.Encode(config, new());
        var restored = ClientConfigCodec.Decode(System.Text.Encoding.UTF8.GetString(saved), out _);
        Check(restored.Servers[0].RedirectIps.SequenceEqual(a.RedirectIps) && restored.Servers[1].RedirectProcesses.Count == 0);
        Check(restored.RuleLists.Single().Version == 2 && restored.Servers[1].Binding.Lists[list.Id]);
        Check(RulePlan.Migrate(restored) && !RulePlan.Migrate(restored));
        Check(restored.RuleLists.Count == 2 && restored.Servers[0].RedirectProcesses.Count == 0);
        restored.RuleLists[0] = list with { Source = null, Version = 0, RemoteId = 0, ChildApps = ["one.exe"] };
        var conflict = RulePlan.Create(restored);
        Check(conflict.Warnings.Count == 3);
        try { RulePlan.Encode(restored, new()); throw new Exception("Conflict bypass"); } catch (InvalidDataException) { }
        foreach (var entry in conflict.Intersections) restored.RuleChoices[entry.Key] = list.Id;
        var decided = ClientConfigCodec.Decode(System.Text.Encoding.UTF8.GetString(RulePlan.Encode(restored, new())), out _);
        var routes = RulePlan.Create(decided);
        Check(routes.Routes[0].ChildProcesses.Count == 0 && routes.Routes[1].ChildProcesses.SequenceEqual(["one.exe"]));
        using (var data = JsonDocument.Parse(RulePlan.Encode(decided, new())))
            Check(data.RootElement.GetProperty("servers")[1].GetProperty("child_processes")[0].GetString() == "one.exe");
        Check(routes.Warnings.Count == 0 && routes.Routes[1].RedirectDomains.Single() == "chat.example.org");
        Check(routes.Routes[1].RedirectIps.Single() == "1.1.1.4-1.1.1.6" && routes.Routes[0].RedirectIps.Count == 2);
        var exports = decided.Servers.SelectMany(s => UserPackageExchange.ListRoutes(s, decided)).ToArray();
        UserPackage Export(IEnumerable<ExportRoute> selected) => UserPackageCodec.Decode(
            UserPackageExchange.ExportSelection(decided, decided.Servers.ToHashSet(), selected, true, true, "System"));
        var single = Export(exports.Where(r => r.Server == decided.Servers[0]));
        Check(single.Servers[0].Ipv4.Contains("1.1.1.1-1.1.1.10") && single.Servers[0].Apps.Contains("one.exe"));
        var portable = Export(exports);
        Check(portable.Servers[0].ChildApps.Length == 0 && portable.Servers[1].ChildApps.SequenceEqual(["one.exe"]));
        Check(portable.Servers[0].Domains.SequenceEqual(["*.example.org"]) && portable.Servers[1].Domains.SequenceEqual(list.Domains));
        Check(portable.Servers[0].Apps.SequenceEqual(["two.exe"]) && portable.Servers[1].Apps.SequenceEqual(["one.exe"]));
        Check(portable.Servers[0].Ipv4.SequenceEqual(["1.1.1.1-1.1.1.3", "1.1.1.7-1.1.1.10"]) &&
            portable.Servers[1].Ipv4.SequenceEqual(["1.1.1.4-1.1.1.6"]));
        Check(decided.RuleLists.Any(l => l.Ips.Contains("1.1.1.1-1.1.1.10")));
        decided.Servers[1].Enabled = false;
        Check(RulePlan.Create(decided).Routes[0].RedirectProcesses.Contains("one.exe"));
        a.Binding.Lists[list.Id] = true;
        try { ClientConfigCodec.Validate(config); throw new Exception("Duplicate activation"); } catch (InvalidDataException) { }
        b.Enabled = false;
        ClientConfigCodec.Validate(config);
        Check(RulePlan.Create(config).Warnings.Count == 0);
        a.Binding = a.Binding with { Manual = false };
        Check(RulePlan.Create(config).Routes[0].RedirectProcesses.SequenceEqual(["one.exe"]));
        Console.WriteLine("Rule lists passed");
    }

    private static void Check(bool ok)
    {
        if (!ok) throw new Exception("Rule list assertion failed");
    }
}
