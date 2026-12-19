using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

internal static class ConfigMigrationTests
{
    public static async Task RunAsync()
    {
        const string server = """{"server_ip":"192.0.2.1","connection_name":"Первый","server_ports":{"start":10000,"end":15000},"encryption":{"xor_key":"obsolete-secret","swap_key":"obsolete-secret"},"redirect_processes":["App.EXE","other.exe"],"redirect_ips":["203.0.113.1","203.0.113.20-203.0.113.30"],"redirect_domains":["*.example.com","example.org"]}""";
        string conflicting = "{\"log_level\":\"warning\",\"tunnel_max_mss\":1380,\"servers\":[" + server + "," + server.Replace("Первый", "Второй") + "]}";
        var legacy = conflicting.Replace(server.Replace("Первый", "Второй"),
            server.Replace("Первый", "Второй").Replace("App.EXE", "app2.exe").Replace("other.exe", "other2.exe")
                .Replace("203.0.113.", "198.51.100.").Replace("example.", "second."));
        var directory = Path.Combine(Path.GetTempPath(), "miga-migration-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "config.json");
        var service = new ClientConfigService(path);
        int rejected = 0;
        try
        {
            await CheckSnapshotsAsync(directory, legacy);
            await CheckConflictingMigrationAsync(directory, conflicting);
            Check((await service.LoadAsync()).DnsResolverEnabled, "new configuration enables resolver");
            await File.WriteAllTextAsync(path, """{"protocol":2,"servers":[]}""");
            Check((await service.LoadAsync()).DnsResolverEnabled, "v2 configuration with missing option enables resolver");
            var oldRoot = await service.ReadSnapshotAsync();
            Check(oldRoot.RequiresMigration && (await File.ReadAllTextAsync(path)).Contains("\"protocol\""),
                "reading a legacy file unexpectedly saved it");
            Check(await service.TrySaveAsync(oldRoot.Config, oldRoot), "explicit migration save failed");
            using (var migratedRoot = JsonDocument.Parse(await File.ReadAllTextAsync(path)))
                Check(migratedRoot.RootElement.GetProperty("config_version").GetInt32() == 2 &&
                    !migratedRoot.RootElement.TryGetProperty("protocol", out _), "old root was not renamed");
            await File.WriteAllTextAsync(path, """
                {"config_version":2,"servers":[{"protocol":"2.0","profile_id":"legacy","server_ip":"192.0.2.1"},
                {"protocol":"2.1","profile_id":"challenge","server_ip":"192.0.2.2"},{"protocol":2,"profile_id":"auto","server_ip":"192.0.2.3"}]}
                """);
            var versions = await service.LoadAsync();
            var expectedVersions = new[] { ServerProtocol.V20, ServerProtocol.V21, ServerProtocol.Auto };
            Check(versions.Servers.Select(entry => entry.Protocol).SequenceEqual(expectedVersions), "protocol selection was not read");
            Check(versions.MaxProtocolVersion == "auto", "old profiles must negotiate automatically");
            await File.WriteAllTextAsync(path, """{"config_version":2,"servers":[{"protocol":2,"profile_id":"first","server_ip":"192.0.2.1","transport":"v2"}]}""");
            Check((await service.LoadAsync()).MaxProtocolVersion == "2.1", "legacy v2 limit not migrated");
            foreach (string maximum in new[] { "2.0", "2.1", "3.0", "auto" })
            {
                versions.MaxProtocolVersion = maximum;
                await service.SaveAsync(versions);
                Check((await service.LoadAsync()).MaxProtocolVersion == maximum, "global protocol limit was lost on save");
            }
            Check((await service.LoadAsync()).Servers.Select(entry => entry.Protocol).SequenceEqual(expectedVersions),
                "protocol selection was lost on save");
            await File.WriteAllTextAsync(path, """{"protocol":2,"dns_resolver_enabled":false,"servers":[]}""");
            Check(!(await service.LoadAsync()).DnsResolverEnabled, "v2 configuration preserves explicit false");
            await File.WriteAllTextAsync(path, legacy.Replace("1380", """1380,"dns_resolver_enabled":false"""));
            Check(!(await service.LoadAsync()).DnsResolverEnabled, "legacy migration preserves explicit false");
            Check(!(await service.LoadAsync()).DnsResolverEnabled, "explicit false survives reloading migrated configuration");
            await File.WriteAllTextAsync(path, legacy);
            var config = await service.LoadAsync();
            Check(config.ConfigVersion == 2 && config.LogLevel == "warning" && config.TunnelMaxMss == 1380, "global settings");
            Check(config.Servers.Count == 2 && config.Servers[1].ConnectionName == "Второй", "ordered servers");
            Check(config.Servers.All(s => s.Enabled && s.RequiresInvitation && s.ProfileId == null),
                "enabled pending invitations");
            var firstList = Assigned(config, 0);
            Check(firstList.Apps.SequenceEqual(["app.exe", "other.exe"]), "process rules");
            Check(firstList.Ips.SequenceEqual(["203.0.113.1", "203.0.113.20-203.0.113.30"]), "IP rules");
            Check(firstList.Domains.SequenceEqual(["*.example.com", "example.org"]), "domain rules");
            Check(Assigned(config, 1).Apps.SequenceEqual(["app2.exe", "other2.exe"]), "second assignment");
            foreach (string rule in new[] { "0.0.0.0", "255.255.255.255", "203.0.113.1-203.0.113.20" })
                Check(ClientConfigCodec.IsValidIpRule(rule), "valid IPv4 rule");
            string originalIp = firstList.Ips[0];
            foreach (string rule in new[] { "not-an-ip", "1.2.3", "127.1", "1.2.3.256", "01.2.3.4", "1.2.3.4-1.2.3.3", "1.2.3.4-", "::1", "1.2.3.4 -1.2.3.5" })
            {
                Check(!ClientConfigCodec.IsValidIpRule(rule), "invalid IPv4 rule");
                string beforeInvalidSave = await File.ReadAllTextAsync(path);
                firstList.Ips[0] = rule;
                bool invalidIpRejected = false;
                try { await service.SaveAsync(config); }
                catch (InvalidDataException) { invalidIpRejected = true; }
                Check(invalidIpRejected && await File.ReadAllTextAsync(path) == beforeInvalidSave, "invalid IPv4 does not overwrite config");
            }
            firstList.Ips[0] = originalIp;
            Check(await File.ReadAllTextAsync(path) == legacy, "reading did not preserve the source file");
            await service.SaveAsync(config);
            var saved = await File.ReadAllTextAsync(path);
            Check(!saved.Contains("obsolete-secret") && !saved.Contains("encryption") && !saved.Contains("server_ports"), "legacy credentials removed");
            await service.LoadAsync();
            Check(await File.ReadAllTextAsync(path) == saved, "load is idempotent");
            config.Servers[0].RequiresInvitation = false;
            config.Servers[0].ProfileId = "new-profile";
            await service.SaveAsync(config);
            var partial = await service.LoadAsync();
            Check(partial.Servers[0].ProfileId == "new-profile" && partial.Servers[1].RequiresInvitation, "partial invitation import preserves other server");
            Check(Assigned(partial, 0).Id == firstList.Id && Assigned(partial, 0).Apps.SequenceEqual(firstList.Apps), "invitation keeps rules");
            Check(partial.DnsResolverEnabled, "legacy configuration with missing option enables resolver");
            Check(partial.RoutingMode == "split" && partial.FullRoutingProfileId == "", "legacy configuration defaults to split");
            config.Servers[1].RequiresInvitation = false;
            config.Servers[1].ProfileId = "second-profile";
            config.DnsResolverEnabled = true;
            config.RoutingMode = "full";
            config.FullRoutingProfileId = "second-profile";
            config.Servers.Reverse();
            await service.SaveAsync(config);
            var full = await service.LoadAsync();
            Check(full.DnsResolverEnabled, "resolver selection survives save and reload");
            Check(full.RoutingMode == "full" && full.FullRoutingProfileId == "second-profile" &&
                full.Servers[0].ProfileId == full.FullRoutingProfileId &&
                Assigned(full, 1).Id == Assigned(partial, 0).Id,
                "full mode and stable profile selection round-trip without deleting split rules");
            config.Servers.RemoveAt(0);
            bool missingFullProfileRejected = false;
            try { await service.SaveAsync(config); }
            catch (InvalidDataException) { missingFullProfileRejected = true; }
            Check(missingFullProfileRejected && (await service.LoadAsync()).Servers.Count == 2,
                "removing the selected profile requires choosing another server");
            full.Servers[0].Enabled = false;
            bool disabledFullProfileRejected = false;
            try { await service.SaveAsync(full); }
            catch (InvalidDataException) { disabledFullProfileRejected = true; }
            Check(disabledFullProfileRejected && (await service.LoadAsync()).Servers[0].Enabled,
                "disabled full-routing profile requires choosing another server");
            full.Servers[0].RequiresInvitation = true;
            full.Servers[0].ProfileId = null;
            full.FullRoutingProfileId = "new-profile";
            await service.SaveAsync(full);
            var enabledFull = await service.LoadAsync();
            Check(!enabledFull.Servers[0].Enabled && enabledFull.Servers[0].RequiresInvitation &&
                Assigned(enabledFull, 0).Domains.SequenceEqual(Assigned(full, 0).Domains) &&
                enabledFull.Servers[1].Enabled && enabledFull.FullRoutingProfileId == "new-profile",
                "disabled pending entry survives save and does not block an active full-routing profile");
            foreach (string input in new[] { server, server.Replace("{\"server_ip\"", "{\"protocol\":1,\"server_ip\"") })
            {
                var single = ClientConfigCodec.Decode(input, out bool migrated);
                Check(migrated && single.Servers.Count == 1 && single.Servers[0].RequiresInvitation, "single server migration");
            }
            foreach (string invalid in new[] {
                "{}", "{",
                """{"config_version":2,"protocol":1,"servers":[]}""",
                """{"config_version":2,"servers":[{"protocol":"2.2","profile_id":"unknown","server_ip":"192.0.2.1"}]}""",
                """{"config_version":2,"servers":[{"protocol":2.1,"profile_id":"decimal","server_ip":"192.0.2.1"}]}""",
                legacy.Replace("\"log_level\"", "\"protocol\":3,\"log_level\""),
                legacy.Replace("\"log_level\"", "\"protocol\":\"1\",\"log_level\""),
                legacy.Replace("1380", "1380,\"dns_resolver_enabled\":\"true\""),
                legacy.Replace("1380", "null"), legacy.Replace("1380", "0"),
                legacy.Replace("\"warning\"", "\"unknown\""),
                legacy.Replace("[\"App.EXE\",\"other.exe\"]", "null"),
                legacy.Replace("[\"App.EXE\",\"other.exe\"]", "[42]"),
                legacy.Replace("\"server_ip\":", "\"server_ip\":\"duplicate\",\"server_ip\":"),
                saved.Replace("203.0.113.1", "999.0.113.1"),
                saved.Replace("\"enabled\": true", "\"enabled\": \"false\""),
                saved.Replace("\"requires_invitation\": true", "\"requires_invitation\": \"yes\""),
                saved.Replace("\"requires_invitation\": true", "\"requires_invitation\": true,\"profile_id\":\"unexpected\""),
                saved.Replace("\"requires_invitation\": true", "\"requires_invitation\": false") })
            {
                await File.WriteAllTextAsync(path, invalid);
                bool failed = false;
                try { await service.LoadAsync(); }
                catch (Exception e) when (e is InvalidDataException or JsonException) { failed = true; }
                Check(failed && await File.ReadAllTextAsync(path) == invalid, "invalid configuration must remain untouched");
                rejected++;
            }
            await File.WriteAllTextAsync(path, legacy);
            using (var locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                var lockedSnapshot = await service.ReadSnapshotAsync();
                Check(lockedSnapshot.RequiresMigration, "read-only load must still work while writes are blocked");
                bool failed = false;
                try { await service.TrySaveAsync(lockedSnapshot.Config, lockedSnapshot); } catch (IOException) { failed = true; }
                Check(failed, "locked destination must fail safely");
            }
            Check(await File.ReadAllTextAsync(path) == legacy && Directory.GetFiles(directory).Length == 1, "failed replacement preserves original and cleans temporary file");
            Console.WriteLine($"Windows migration: rules, invitation states, atomic persistence and {rejected} rejection cases passed");
        }
        finally { Directory.Delete(directory, true); }
    }

    private static RuleList Assigned(ClientConfig config, int index)
    {
        var id = config.Servers[index].Binding.Lists.Single(pair => pair.Value).Key;
        return config.RuleLists.Single(list => list.Id == id);
    }

    private static async Task CheckConflictingMigrationAsync(string directory, string legacy)
    {
        string path = Path.Combine(Directory.CreateDirectory(Path.Combine(directory, "overlap")).FullName, "conflicts.json");
        await File.WriteAllTextAsync(path, legacy);
        var service = new ClientConfigService(path);
        var snapshot = await service.ReadSnapshotAsync();
        var config = snapshot.Config;
        var plan = RulePlan.Create(config);
        Check(plan.Warnings.Count > 0, "ambiguous migration must require a choice");
        bool rejected = false;
        try { await service.TrySaveAsync(config, snapshot); }
        catch (InvalidDataException) { rejected = true; }
        Check(rejected && await File.ReadAllTextAsync(path) == legacy, "conflicts must preserve the original");
        foreach (var issue in plan.Intersections)
            config.RuleChoices[issue.Key] = issue.Candidates.Single(owner => owner.Server == 0).Id;
        Check(await service.TrySaveAsync(config, snapshot), "resolved choices save");
        var restored = await service.ReadSnapshotAsync();
        var resolved = RulePlan.Create(restored.Config);
        Check(!restored.RequiresMigration && resolved.Warnings.Count == 0 &&
            resolved.Routes[0].RedirectProcesses.Count == 2 && resolved.Routes[1].RedirectProcesses.Count == 0 &&
            Assigned(restored.Config, 1).Id == Assigned(config, 1).Id, "resolved choices and losing list persist");
    }

    private static async Task CheckSnapshotsAsync(string directory, string legacy)
    {
        string path = Path.Combine(directory, "preview", "config.json");
        var first = new ClientConfigService(path);
        var second = new ClientConfigService(path);
        var missing = await first.ReadSnapshotAsync();
        Check(missing.Revision == null && !missing.RequiresMigration && !Directory.Exists(Path.GetDirectoryName(path)),
            "previewing a missing config does not write a file or create a directory");

        missing.Config.LogLevel = "warning";
        var otherMissing = await second.ReadSnapshotAsync();
        otherMissing.Config.LogLevel = "info";
        var results = await Task.WhenAll(first.TrySaveAsync(missing.Config, missing),
            second.TrySaveAsync(otherMissing.Config, otherMissing));
        Check(results.Count(value => value) == 1, "only one writer can apply a preview of the empty config");
        Check((await first.LoadAsync()).LogLevel == (results[0] ? "warning" : "info"), "winning configuration persists");

        await File.WriteAllTextAsync(path, legacy);
        var preview = await first.ReadSnapshotAsync();
        Check(preview.RequiresMigration && preview.Config.Servers.All(entry => entry.RequiresInvitation) &&
            await File.ReadAllTextAsync(path) == legacy, "preview decodes legacy config without migrating it on disk");

        var newer = await second.LoadAsync();
        newer.LogLevel = "debug";
        await second.SaveAsync(newer);
        string current = await File.ReadAllTextAsync(path);
        Check(!await first.TrySaveAsync(preview.Config, preview) && await File.ReadAllTextAsync(path) == current,
            "stale preview leaves newer settings intact");
        Check(Directory.GetFiles(Path.GetDirectoryName(path)!).Length == 1, "stale preview leaves no temporary files");

        var latest = await first.ReadSnapshotAsync();
        latest.Config.TunnelMaxMss = 1320;
        Check(!latest.RequiresMigration && latest.Revision != preview.Revision &&
            await first.TrySaveAsync(latest.Config, latest) &&
            (await first.ReadSnapshotAsync()).Config.TunnelMaxMss == 1320, "current preview can atomically apply its config");
    }


    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
