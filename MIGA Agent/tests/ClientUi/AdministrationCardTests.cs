using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;
using MIGA_Agent.Views.Dialogs;

internal static class AdministrationCardTests
{
    internal static async Task RunAsync(string directory)
    {
        await VerifyRoutingReportAsync();
        await VerifyAddressRowsAsync(directory);
        await VerifyTunnelHandoffAsync(directory);
        const string host = "server.example";
        const string alias = "alias.example";
        var primary = new string('a', 32);
        var alternate = new string('b', 32);
        var distinct = new string('c', 32);
        var profileOnly = new string('d', 32);
        var hiddenWithRules = new string('e', 32);
        var access = new LocalInvitations(new()
        {
            [primary] = QuickVpsTests.MakeInvitation(host, 1, 1),
            [alternate] = QuickVpsTests.MakeInvitation(alias, 1, 2),
            [distinct] = QuickVpsTests.MakeInvitation(host, 2, 3),
            [profileOnly] = QuickVpsTests.MakeInvitation(alias, 3, 4),
            [hiddenWithRules] = QuickVpsTests.MakeInvitation(alias, 1, 5)
        });
        string key = ProtocolInvitation.Parse(access.Values[primary]).ServerKeyFingerprint!;
        string pin = new string('b', 64);
        var accepted = new VerifiedVpsManagement(host, key, host, 22, "root", pin);
        var legacy = new VerifiedVpsManagement(alias, key.ToLowerInvariant(), alias, 22, "root", pin);
        var config = new AdminConfigService(Path.Combine(directory, "ssh-admin-card-fixture.json"));
        await config.SaveAsync([
            new("Confirmed", host, "root", accepted, AcceptedManagement: accepted),
            new("Verified legacy", alias, "root", legacy),
            new("Unconfirmed", host, "root"),
            new("Duplicate SSH record", host.ToUpperInvariant() + ".", "root"),
            new("Inspection only", host, "root", accepted, ManagementInspectionOnly: true),
            new("Unpinned", host, "other", accepted with { SshUser = "other", SshFingerprint = new string('e', 64) })
        ]);
        byte[] saved = await File.ReadAllBytesAsync(config.FilePath);
        var tunnel = new ClientConfigService(Path.Combine(directory, "vpn-admin-card-fixture.json"));
        await tunnel.SaveAsync(new ClientConfig
        {
            PrimaryProfileId = primary,
            Servers =
            [
                new() { ProfileId = primary, ServerIp = host, RedirectDomains = ["example.org"], RedirectIps = ["192.0.2.1"] },
                new() { ProfileId = alternate, ServerIp = alias, Enabled = false, HiddenFromRoutes = true },
                new() { ProfileId = hiddenWithRules, ServerIp = alias, Enabled = false, HiddenFromRoutes = true,
                    RedirectDomains = ["retained.example.org"] },
                new() { ProfileId = distinct, ServerIp = host },
                new() { ProfileId = profileOnly, ServerIp = alias }
            ]
        });
        var dialogs = DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>();
        var service = new TestLocalService();
        var model = new MainViewModel(service, tunnel, dialogs, access);
        await model.Initialization;
        using var panel = new AdminPanel(dialogs, _ => Task.FromResult(false), config)
        {
            AdminModel = model,
            CardPinCheck = (_, _, fingerprint) => fingerprint == pin
        };
        await panel.ActivateAsync();
        var list = (ListView)panel.FindName("VpsTable");
        var details = (ContentControl)panel.FindName("VpsDetails");
        var cards = list.Items.Cast<ServerAdministrationCard>().ToArray();
        Require(cards.Length == 6, "expected one shared card, two VPN-only cards and three independent SSH entries");
        var grouped = cards.Single(card => card.Fingerprint == key);
        Require(grouped.SshRecords.Count == 2 && grouped.Profiles.Select(row => row.Id).SequenceEqual([primary, alternate, hiddenWithRules]),
            "a confirmed key should group aliases and prioritize the primary VPN profile");
        Require(cards.Count(card => card.HasIdentity && card.HasNoSsh) == 2,
            "different keys must remain separate even with the same endpoint");
        Require(cards.Single(card => card.DisplayName == "Unconfirmed").SshRecords.Count == 2,
            "identical unconfirmed SSH endpoints should appear in one card");
        var profile = model.SavedClientProfiles.Single(tab => tab.ProfileId == alternate);
        Require(await panel.OpenProfileCardAsync(profile) && ReferenceEquals(details.Content, grouped),
            "a VPN profile should open the same card as its confirmed SSH bindings");
        grouped.Ssh = grouped.SshRecords[1];
        await panel.RefreshQuickProfilesAsync();
        Require(ReferenceEquals(details.Content, grouped) && ReferenceEquals(list.SelectedItem, grouped) &&
            ReferenceEquals(grouped.Ssh, grouped.SshRecords[1]), "refresh changed the card or SSH selection");
        var matched = grouped.Profiles;
        grouped.Update(grouped.SshRecords, [matched[0]]);
        await panel.ProbeCardAccessAsync(grouped);
        Require(grouped.ShowDirectSession && grouped.ShowSshSession && !grouped.ShowOperations &&
            !grouped.HasHiddenRouteProfiles && access.StatusReads == 0,
            "a saved visible invitation must offer direct management alongside SSH with the tunnel off");
        grouped.Update(grouped.SshRecords, matched);
        Require(grouped.DirectProfiles.SequenceEqual(matched),
            "the direct invitation picker must include visible and hidden profiles for the same server");
        grouped.Update(grouped.SshRecords, [matched[0] with { Fingerprint = new string('0', 64) }]);
        Require(!grouped.ShowDirectSession, "a changed server key must not offer the previous invitation");
        grouped.Update(grouped.SshRecords, matched);
        var beforeCopy = JsonSerializer.Serialize((await tunnel.ReadSnapshotAsync()).Config);
        foreach (var hidden in grouped.Profiles.Where(row => row.Profile.HiddenFromRoutes))
            Require(await model.ReadHiddenAdminInvitationAsync(hidden) == access.Values[hidden.Id],
                "copying one of multiple hidden invitations must return that saved invitation");
        Require(beforeCopy == JsonSerializer.Serialize((await tunnel.ReadSnapshotAsync()).Config) &&
            profile.HiddenFromRoutes && access.StatusReads == 0, "copying changed routing or opened a session");
        VerifySharingForm(model, grouped.Profiles[0], grouped.Profiles.Single(row => row.Id == alternate));
        var vpnOnly = model.SavedClientProfiles.Single(tab => tab.ProfileId == profileOnly);
        bool openedVpnOnly = await panel.OpenProfileCardAsync(vpnOnly);
        byte[] afterOpening = await File.ReadAllBytesAsync(config.FilePath);
        Require(openedVpnOnly && details.Content is ServerAdministrationCard { HasNoSsh: true } &&
            saved.SequenceEqual(afterOpening) && access.StatusReads == 0,
            "opening a VPN-only card touched SSH configuration or contacted an inactive local service");

        var vpnCard = (ServerAdministrationCard)details.Content;
        Require(!vpnCard.ShowOperations, "inactive service exposed administrative actions");
        await VerifyProfileRefreshRemainsResponsiveAsync(panel, access);
        await VerifyCardAccessAsync(panel, vpnCard, service, access);
        await VerifyLiveAccessRefreshAsync(panel, vpnCard, profile, service, access);
        await VerifyCompatibleSshAsync(panel, dialogs, host, grouped.Profiles);
        await VerifyClientCommandRestrictionsAsync();
        await VerifyTimeSyncAsync();
        await VerifyUnknownOutcomeAsync();
        await VerifyInvitationRevisionAsync();
        await VerifyIssuanceWindowLifetimeAsync();
        await VerifyOwnSessionAsync();
        await VerifyManagementSectionsAsync();
        await VerifyCardRemovalAsync(directory, saved, model, tunnel, access, dialogs, key, pin, primary, profileOnly, alternate, hiddenWithRules);
        Console.WriteLine("Administration cards: live access refresh, SSH pagination, compatible settings and ports, client restrictions, time sync, invitation rebase and late issuance passed");
    }

    private static async Task VerifyAddressRowsAsync(string directory)
    {
        await VerifyDirectConnectionMessagesAsync();
        var hosts = new[] { "192.0.2.10", "vpn.example", "192.0.2.30" };
        var ids = hosts.Select((_, i) => new string((char)('a' + i), 32)).ToArray();
        var access = new LocalInvitations(ids.Select((id, i) => (id, i)).ToDictionary(item => item.id,
            item => QuickVpsTests.MakeInvitation(hosts[item.i], (byte)(item.i + 1), 1)));
        var proof = new VerifiedVpsManagement(hosts[0], ProtocolInvitation.Parse(access.Values[ids[0]]).ServerKeyFingerprint!,
            hosts[0], 22, "root", new string('b', 64));
        var config = new AdminConfigService(Path.Combine(directory, "ssh-address-rows.json"));
        await config.SaveAsync([new("First", hosts[0], "root", proof, ManagementInspectionOnly: true),
            new("Second", "VPN.EXAMPLE.", "other"), new("Third", hosts[2], "root")]);
        var tunnel = new ClientConfigService(Path.Combine(directory, "vpn-address-rows.json"));
        await tunnel.SaveAsync(new ClientConfig
        {
            Servers = [new() { ProfileId = ids[0], ServerIp = hosts[0], Enabled = false, HiddenFromRoutes = true },
                new() { ProfileId = ids[1], ServerIp = hosts[1] }, new() { ProfileId = ids[2], ServerIp = hosts[2] }]
        });
        var dialogs = DispatchProxy.Create<IDialogService, ConnectionDialogs>();
        var model = new MainViewModel(new TestLocalService(), tunnel, dialogs, access);
        await model.Initialization;
        using var panel = new AdminPanel(dialogs, _ => Task.FromResult(false), config)
            { AdminModel = model, CardPinCheck = (_, _, _) => true };
        await panel.ActivateAsync();
        var list = (ListView)panel.FindName("VpsTable");
        var details = (ContentControl)panel.FindName("VpsDetails");
        var rows = list.Items.Cast<ServerAdministrationCard>().ToArray();
        Require(rows.Length == 3 && rows.All(row => row.HasSeparateVpn && !row.HasIdentity && !row.ShowOperations &&
            row.Profiles.Count == 0 && row.VpnAtSameHost is { HasNoSsh: true, Profiles.Count: 1 } vpn &&
            vpn.ListStatus.Contains("сохранён") && !vpn.ShowOperations), "address grouping changed authority or lost the VPN status");
        var window = new Window { Content = panel, Width = 800, Height = 520, ShowActivated = false };
        try
        {
            window.Show();
            await RenderAsync(window);
            var link = Walk(list).OfType<TextBlock>().Where(text => text.IsVisible && text.DataContext == rows[0])
                .SelectMany(text => text.Inlines.OfType<Hyperlink>()).Single();
            link.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await panel.RefreshQuickProfilesAsync();
            Require(details.Content == rows[0].VpnAtSameHost && list.SelectedItem == rows[0] && access.StatusReads == 0,
                "VPN link opened SSH or lost its row on refresh");
            await RenderAsync(window);
            VerifyVpnView(details);
            Require(rows[0].VpnAtSameHost!.VpnStatus == "Сеанс управления MIGA не открыт.", "unexpected direct session status");
            var connect = Walk(details).OfType<Button>().Single(button => button.IsVisible && button.IsEnabled &&
                Equals(button.Content, "Подключиться по MIGA"));
            Click(connect);
            await RenderAsync(window);
            var warning = ((ConnectionDialogs)dialogs).Warning;
            Require(warning.Contains("miga_client.exe") && !warning.Contains("SSH") && connect.IsEnabled &&
                !rows[0].VpnAtSameHost!.ShowOperations, "missing MIGA client reported the wrong channel or left a busy card");
            panel.ShowVpsList();
            await RenderAsync(window);
            Click(Walk(list).OfType<Button>().Single(button => button.DataContext == rows[0] &&
                Equals(button.Content, "Подключиться по SSH")));
            await RenderAsync(window);
            Require(details.Content == rows[0] && Walk(details).OfType<PasswordBox>().Single().IsVisible &&
                Walk(details).OfType<TextBox>().Any(box => box.IsVisible && !box.IsReadOnly && box.Text == "First"),
                "the SSH button did not open the matching editable record");
            panel.ShowVpsList();
            rows[1].Ssh!.ServerIp = hosts[2];
            Require(list.Items.Count == 5 && !rows[1].HasSeparateVpn && !rows[2].HasSeparateVpn,
                "multiple SSH entries at one address must stay independent");
            rows[1].Ssh!.ServerIp = "VPN.EXAMPLE.";
            Require(list.Items.Count == 3, "restoring an address did not restore the row");
            var firstVpn = rows[0].VpnAtSameHost!;
            await panel.RemoveCardAsync(rows[0]);
            Require(list.Items.Contains(firstVpn) && !list.Items.Contains(rows[0]) && (await config.LoadAsync()).Count == 2,
                "removing the SSH record removed the VPN card");
            Require(await panel.OpenProfileCardAsync(firstVpn.Profiles.Single().Profile), "could not reopen VPN profile");
            await RenderAsync(window);
            VerifyVpnView(details);
            var visible = rows[1].VpnAtSameHost!;
            Require(await panel.OpenProfileCardAsync(visible.Profiles.Single().Profile), "could not open visible profile");
            await RenderAsync(window);
            VerifyVpnView(details);
            var direct = Walk(details).OfType<Button>().Single(button => button.IsVisible && button.IsEnabled &&
                Equals(button.Content, "Подключиться по MIGA"));
            ((ConnectionDialogs)dialogs).Warning = "";
            Click(direct);
            await RenderAsync(window);
            Require(((ConnectionDialogs)dialogs).Warning.Contains("miga_client.exe") && direct.IsEnabled &&
                !visible.ShowOperations && !visible.HasHiddenRouteProfiles && access.StatusReads == 0,
                "direct management from a visible invitation must use the standalone client without enabling the tunnel");
            await panel.RemoveCardAsync(visible);
            Require(list.Items.Contains(rows[1]) && !rows[1].HasSeparateVpn && (await config.LoadAsync()).Count == 2 &&
                (await tunnel.LoadAsync()).Servers.Count == 3, "removing the VPN card changed SSH or routing");
        }
        finally { window.Close(); }
    }

    public class ConnectionDialogs : UnifiedServersTests.TestDialogs
    {
        internal string Warning { get; set; } = "";
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowWarning)) Warning = (string)args![0]!;
            return base.Invoke(method, args);
        }
    }

    private static async Task VerifyDirectConnectionMessagesAsync()
    {
        await DirectServerAdminSession.WaitForReadyAsync(new StringReader("ready\n"), CancellationToken.None);
        foreach (var (reply, cancelled, expected) in new[]
        {
            ("", false, "Не удалось открыть сеанс"),
            ("unexpected", false, "Не удалось открыть сеанс"),
            ("", true, "Истекло время")
        })
        {
            try
            {
                await DirectServerAdminSession.WaitForReadyAsync(new StringReader(reply), new CancellationToken(cancelled));
                throw new InvalidOperationException("unexpected direct session success");
            }
            catch (ServerAdminAccessException error)
            {
                var message = SshCommandErrors.UserMessage(error, useSshFallback: false);
                Require(message.Contains(expected) && message.Contains("MIGA") && !message.Contains("SSH"),
                    "direct connection warning lost the MIGA failure reason");
            }
        }
        var failure = new IOException("private diagnostic");
        var fallback = SshCommandErrors.UserMessage(failure, useSshFallback: false);
        Require(!fallback.Contains("SSH") && !fallback.Contains(failure.Message) &&
            SshCommandErrors.UserMessage(failure).Contains("SSH"), "connection warning used the wrong fallback");
    }

    private static void VerifyVpnView(ContentControl details)
    {
        var card = (ServerAdministrationCard)details.Content;
        var labels = Walk(details).OfType<TextBlock>().Where(text => text.IsVisible).Select(text => text.Text).ToArray();
        Require(labels.Contains(card.DisplayName) && labels.Contains(card.ServerIp) && labels.Contains(card.VpnStatus) &&
            !labels.Contains("••••••••") && !labels.Any(label => label.Contains("SSH")) &&
            !Walk(details).OfType<TextBox>().Any(box => box.IsVisible) &&
            !Walk(details).OfType<PasswordBox>().Any(box => box.IsVisible) &&
            !Walk(details).OfType<Button>().Any(button => button.IsVisible &&
                button.Content is "Сохранить сервер" or "Переустановить службу…" or "Изменить"),
            "VPN view omitted its status or displayed unbound SSH controls");
    }

    private static void VerifySharingForm(MainViewModel model, AdminCardProfile route, AdminCardProfile hidden)
    {
        var owner = new Window { ShowActivated = false };
        object[] Actions(PackageExchangeWindow dialog)
        {
            dialog.Show();
            try
            {
                dialog.UpdateLayout();
                Require(dialog.SizeToContent == SizeToContent.Height && dialog.ActualHeight < 240,
                    "the sharing dialog should fit its information and actions without reserving a preview");
                return Buttons(dialog).Where(button => button.IsVisible && button.IsEnabled).Select(button => button.Content).ToArray();
            }
            finally { dialog.Close(); }
        }

        owner.Show();
        try
        {
            var routeForm = PackageExchangeWindow.ShareAccess(owner, model, route.Profile.ToServerEntry(), () => { });
            var hiddenForm = PackageExchangeWindow.ShareAccess(owner, model, hidden.Profile.ToServerEntry(), () => { },
                () => model.ReadHiddenAdminInvitationAsync(hidden));
            var actions = Actions(hiddenForm);
            Require(routeForm.Title == hiddenForm.Title && Actions(routeForm).SequenceEqual(actions) &&
                new object[] { "Показать QR-код", "Скопировать приглашение", "Сохранить файл…" }.All(actions.Contains),
                "hidden and route profiles must expose the same sharing form and actions");
        }
        finally { owner.Close(); }
    }

    private static async Task VerifyProfileRefreshRemainsResponsiveAsync(AdminPanel panel, LocalInvitations access)
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        access.BeforeExport = async () =>
        {
            started.TrySetResult();
            await release.Task;
        };
        var first = panel.RefreshQuickProfilesAsync();
        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(3));
            var navigation = panel.Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Input).Task;
            await navigation.WaitAsync(TimeSpan.FromSeconds(3));
            Require(!first.IsCompleted && ReferenceEquals(first, panel.RefreshQuickProfilesAsync()),
                "a slow invitation read blocked the dispatcher or started a second profile refresh");
        }
        finally
        {
            access.BeforeExport = null;
            release.TrySetResult();
            await first;
        }
    }

    private static async Task VerifyCardRemovalAsync(string directory, byte[] originalDirectory, MainViewModel model,
        ClientConfigService tunnel, LocalInvitations access, IDialogService dialogs, string key, string pin,
        string primary, string profileOnly, string adminOnly, string hiddenWithRules)
    {
        var config = new AdminConfigService(Path.Combine(directory, "ssh-admin-card-removal.json"));
        await File.WriteAllBytesAsync(config.FilePath, originalDirectory);
        var expected = (await tunnel.ReadSnapshotAsync()).Config;
        expected.Servers.RemoveAll(row => row.ProfileId == adminOnly || row.ProfileId == hiddenWithRules);
        var retainedInvitations = access.Values.Where(pair => pair.Key != adminOnly && pair.Key != hiddenWithRules).ToArray();
        var primaryProfile = model.SavedClientProfiles.Single(row => row.ProfileId == primary);
        var otherProfile = model.SavedClientProfiles.Single(row => row.ProfileId == profileOnly);
        AdminPanel OpenPanel() => new(dialogs, _ => Task.FromResult(false), config)
        {
            AdminModel = model,
            CardPinCheck = (_, _, fingerprint) => fingerprint == pin
        };

        using (var panel = OpenPanel())
        {
            await panel.ActivateAsync();
            var list = (ListView)panel.FindName("VpsTable");
            var details = (ContentControl)panel.FindName("VpsDetails");
            Require(await panel.OpenProfileCardAsync(primaryProfile), "could not open the grouped VPS before removal");
            var grouped = (ServerAdministrationCard)details.Content;
            Require(grouped.SshRecords.Count == 2, "removal fixture did not have both SSH records");
            await panel.RemoveCardAsync(grouped);
            Require(!list.Items.Contains(grouped) && details.Content == null && (await config.LoadAsync()).Count == 4,
                "grouped card or its SSH records survived removal");
            Require(await panel.OpenProfileCardAsync(otherProfile), "independent invitation-backed card disappeared");
            var vpnOnly = (ServerAdministrationCard)details.Content!;
            await panel.RemoveCardAsync(vpnOnly);
            Require(!list.Items.Contains(vpnOnly), "invitation-backed card survived removal");
            var remaining = list.Items.Cast<ServerAdministrationCard>().First(card => card.HasSsh).Ssh!;
            remaining.ConnectionName = "Renamed SSH record";
            Require(await panel.ConfirmServerAsync(remaining), "could not save a remaining SSH record");
        }

        using var reopened = OpenPanel();
        await reopened.ActivateAsync();
        var cards = ((ListView)reopened.FindName("VpsTable")).Items.Cast<ServerAdministrationCard>().ToArray();
        Require(cards.Length == 4 && cards.All(card => card.Fingerprint != key) &&
            !await reopened.OpenProfileCardAsync(primaryProfile) && !await reopened.OpenProfileCardAsync(otherProfile),
            "a removed VPS reappeared after reopening administration");
        Require(JsonSerializer.Serialize(expected) == JsonSerializer.Serialize((await tunnel.ReadSnapshotAsync()).Config) &&
            retainedInvitations.SequenceEqual(access.Values) &&
            model.SavedClientProfiles.All(row => row.ProfileId != adminOnly && row.ProfileId != hiddenWithRules) &&
            model.RuleLists.Any(list => list.Domains.Contains("retained.example.org")),
            "removal did not clean up hidden invitations and preserve routing profiles and lists");
    }

    private static async Task VerifyUnknownOutcomeAsync()
    {
        var journal = new ServerAdminOperations();
        var features = JsonSerializer.SerializeToElement(new { management = 1, add_request_id = true, client_roles = true });
        var writeId = Guid.NewGuid();
        bool dnsPending = true;
        int writes = 0;
        int reads = 0;
        var first = new ServerAdminChannel("SSH", "ssh", "host", features, (id, _, _, _) =>
        {
            Require(id == writeId, "write changed the original operation ID");
            writes++;
            throw new IOException("Reply lost");
        });
        var second = new ServerAdminChannel("MIGA", "vpn:fixture", "host", features, (id, scope, operation, _) =>
        {
            Require(id == Guid.Empty && scope == "settings" && operation == "get", "reconciliation replayed a write through VPN");
            reads++;
            return Task.FromResult(JsonSerializer.SerializeToElement(new { revision = 5, dns_server = "192.0.2.53", dns_reconcile_pending = dnsPending }));
        });
        var changes = new Dictionary<string, object?> { ["revision"] = 4, ["dns_server"] = "192.0.2.53" };
        await ExpectUnknown(() => journal.ExecuteAsync(first, writeId, "settings", "set", changes));
        await ExpectUnknown(() => journal.ExecuteAsync(second, Guid.NewGuid(), "settings", "set", changes));
        await ExpectUnknown(() => journal.CheckAsync(second, false));
        dnsPending = false;
        await journal.CheckAsync(second, false);
        Require(!journal.HasPending && reads == 2 && writes == 1, "outcome cleared early or generated a duplicate write");

        var issuedId = Guid.NewGuid();
        int issuanceCalls = 0;
        var issuing = first with
        {
            Request = (id, scope, operation, _) =>
            {
                Require(id == issuedId && scope == "client" && operation == "add", "recovery changed the request ID or command");
                if (++issuanceCalls == 1) throw new IOException("Reply lost");
                return Task.FromResult(JsonSerializer.SerializeToElement(new { invitation = QuickVpsTests.MakeInvitation("example.test", 1, 2) }));
            }
        };
        await ExpectUnknown(() => journal.ExecuteAsync(issuing, issuedId, "client", "add", new Dictionary<string, object?> { ["role"] = "admin" }));
        await ExpectUnknown(() => journal.CheckAsync(second, true));
        var recovered = await journal.CheckAsync(issuing, true);
        var confirmed = await journal.CheckAsync(second, false);
        Require(issuanceCalls == 2 && recovered.Invitation is { AdminRole: true } receipt && receipt.Id == issuedId &&
            confirmed.Invitation == recovered.Invitation && journal.HasPending,
            "explicit recovery lost the original issuer, operation ID, role or undisplayed receipt");
        journal.AcknowledgeInvitation(issuedId);
        Require(!journal.HasPending, "displayed receipt remained pending");

        var session = new Dictionary<string, object?> { ["id"] = "fixture-session" };
        var timedOut = first with { Request = (_, _, _, _) => throw new SshCommandFailure("""{"error":"admin_timeout"}""", 1) };
        var noPermission = second with { Request = (_, _, _, _) => throw new SshCommandFailure("""{"error":"permission_denied"}""", 1) };
        await ExpectUnknown(() => journal.ExecuteAsync(timedOut, Guid.NewGuid(), "session", "disconnect", session));
        await ExpectUnknown(() => journal.CheckAsync(noPermission, false));
        Require(journal.HasPending, "permission denial erased a possibly committed disconnect");
    }

    private static async Task VerifyCardAccessAsync(AdminPanel panel, ServerAdministrationCard card,
        TestLocalService service, LocalInvitations access)
    {
        service.Status = ServiceControllerStatus.Running;
        access.Session = new("ready") { Protocol = "2.1", AdminReady = true };
        access.Reply = () => Json("""{"error":"permission_denied"}""");
        await panel.ProbeCardAccessAsync(card);
        Require(!card.ShowOperations && card.VpnStatus.Contains("недостаточно прав"), "ordinary VPN invitation exposed management");

        int previous = access.CapabilityReads;
        access.Session = new("ready") { Protocol = "2.0" };
        await panel.ProbeCardAccessAsync(card);
        Require(!card.ShowOperations && access.CapabilityReads == previous && card.VpnStatus.Contains("2.0"),
            "a 2.0 session triggered administration");

        access.Session = new("ready");
        await panel.ProbeCardAccessAsync(card);
        Require(!card.ShowOperations && access.CapabilityReads == previous && card.VpnStatus.Contains("версия недоступна"),
            "old status IPC triggered administration");

        access.Session = new("ready") { Protocol = "2.1", AdminReady = true };
        access.Reply = () => throw new IOException("Older IPC rejected the bound request");
        await panel.ProbeCardAccessAsync(card);
        Require(!card.ShowOperations && card.VpnStatus.Contains("не удалось подтвердить"), "unsupported bound IPC exposed management");

        access.Reply = () => Json("""{"management":0}""");
        await panel.ProbeCardAccessAsync(card);
        Require(!card.ShowOperations && !card.VpnStatus.Contains("Администратор сервера"),
            "a ready tunnel without management rights must not claim administrator access");

        access.Reply = () => Json("""{"management":1,"client_roles":true}""");
        await panel.ProbeCardAccessAsync(card);
        Require(card.ShowOperations && !card.ShowDirectSession && card.VpnStatus.Contains("Администратор сервера") &&
            card.VpnStatus.Contains("Управление доступно через туннель MIGA"), "admin 2.1 did not explain tunnel access");
        service.Status = ServiceControllerStatus.Stopped;
        previous = access.StatusReads;
        await panel.ProbeCardAccessAsync(card);
        Require(!card.ShowOperations && access.StatusReads == previous && card.VpnStatus.Contains("отключена"),
            "the stopped service retained an old administrative proof");
    }

    private static async Task VerifyLiveAccessRefreshAsync(AdminPanel panel, ServerAdministrationCard card, ServerTabViewModel other,
        TestLocalService service, LocalInvitations access)
    {
        var window = new Window { Content = panel, Width = 800, Height = 600 };
        window.Show();
        try
        {
            service.Status = ServiceControllerStatus.Running;
            access.Session = new("ready") { Protocol = "2.1", AdminReady = true };
            access.Reply = () => Json("""{"management":1}""");
            await panel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            Require(card.ShowOperations, "periodic refresh did not show confirmed access");
            access.Session = new("recovering") { Protocol = "2.1" };
            await panel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            Require(!card.ShowOperations && card.VpnStatus.Contains("не готов"),
                "a lost remote session left administrative actions visible");
            access.Session = new("ready") { Protocol = "2.1", AdminReady = true };
            await panel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            access.Reply = () => Json("""{"error":"permission_denied"}""");
            await panel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            Require(!card.ShowOperations && card.VpnStatus.Contains("недостаточно прав"),
                "role demotion was not detected while the local service was running");

            access.Reply = () => Json("""{"management":1}""");
            var opening = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
            access.ReplyAsync = () => opening.Task;
            var request = panel.OpenProfileCardAsync(card.Profiles.Single().Profile, invitations: true);
            Require(!request.IsCompleted, "invitation shortcut returned before the permission check");
            access.ReplyAsync = null;
            bool opened = false;
            var watcher = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(20) };
            watcher.Tick += (_, _) =>
            {
                if (window.OwnedWindows.OfType<ServerClientsWindow>().SingleOrDefault() is not { } dialog) return;
                opened = true;
                dialog.Close();
            };
            watcher.Start();
            try
            {
                opening.SetResult(access.Reply());
                Require(await request && opened, "delayed confirmation did not open invitations");
            }
            finally { watcher.Stop(); }

            var delayed = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
            access.ReplyAsync = () => delayed.Task;
            int reads = access.CapabilityReads;
            var check = panel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            await panel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            Require(access.CapabilityReads == reads + 1 && !check.IsCompleted, "periodic entitlement probes overlapped");
            Require(await panel.OpenProfileCardAsync(other) && access.CapabilityReads == reads + 1,
                "switching cards overlapped the previous entitlement probe");
            access.ReplyAsync = null;
            delayed.SetResult(Json("""{"error":"permission_denied"}"""));
            await check;
            await RenderAsync(window);
            var selected = (ServerAdministrationCard)((ContentControl)panel.FindName("VpsDetails")).Content;
            Require(card.ShowOperations, "a late result changed the previously open card");
            Require(selected != card && selected.ShowOperations,
                $"the newly opened card did not obtain a read-only proof: {selected.VpnStatus}");
            var details = (ContentControl)panel.FindName("VpsDetails");
            var buttons = Buttons(details).Where(button => button.IsVisible).Select(button => button.Content).ToArray();
            Require(selected.HasSsh && buttons.Contains("Приглашения") && buttons.Contains("Диагностика сервера") &&
                !buttons.Contains("Подключиться по MIGA") && !buttons.Contains("Подключиться по SSH") &&
                Walk(details).OfType<TextBlock>().Any(text => text.IsVisible && text.Text == selected.VpnStatus) &&
                !Walk(details).OfType<TextBlock>().Any(text => text.IsVisible && text.Text == "SSH отключён"),
                "the active administrative tunnel must show the role and actions without prompting another login");
            service.Status = ServiceControllerStatus.Stopped;
            await panel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            await RenderAsync(window);
            Require(!selected.ShowOperations && !selected.VpnStatus.Contains("Администратор сервера") &&
                Buttons(details).Any(button => button.IsVisible && Equals(button.Content, "Подключиться по MIGA")),
                "losing the tunnel must restore direct login and clear the administrator status");
        }
        finally
        {
            access.ReplyAsync = null;
            window.Close();
            window.Content = null;
            service.Status = ServiceControllerStatus.Stopped;
        }
    }

    private static async Task VerifyCompatibleSshAsync(AdminPanel panel, IDialogService dialogs, string host,
        IReadOnlyList<AdminCardProfile> profiles)
    {
        using var ssh = DispatchProxy.Create<ISshManager, UnifiedServersTests.SimulatedSsh>();
        var fixture = (UnifiedServersTests.SimulatedSsh)(object)ssh;
        fixture.Capabilities = """{"add_request_id":true}""";
        fixture.ManagedDns = "192.0.2.53";
        fixture.ManagedLog = "info";
        fixture.LegacyConfig = """{"protocol":2,"dns_server":"192.0.2.53","log_level":"info"}""";
        var fingerprint = fixture.ServiceKey = profiles[0].Fingerprint;
        var binding = new VerifiedVpsManagement(host, fingerprint, host, 22, "root", fixture.Fingerprint!);
        var server = new ManagedServerViewModel(dialogs, ssh, _ => Task.FromResult(false))
        {
            ConnectionName = "Legacy", ServerIp = host, ServerSshUser = "root", ServerSshPassword = "synthetic",
            VerifyCardPin = (_, _, pin) => pin == fixture.Fingerprint
        };
        server.LoadManagementBinding(new("Legacy", host, "root", binding, AcceptedManagement: binding));
        await server.ToggleSshCommand.ExecuteAsync(null);
        var card = new ServerAdministrationCard(fingerprint);
        card.Update([server], []);
        await panel.ProbeCardAccessAsync(card);
        Require(card.ShowOperations && card.ShowLegacySshSettings && !card.ShowModernSettings && server.CanManageInstalled,
            "the legacy installation lost its confirmed SSH editor");
        var otherLogin = new ManagedServerViewModel(dialogs, ssh, _ => Task.FromResult(false));
        card.Update([server, otherLogin], profiles);
        card.Ssh = otherLogin;
        Require(card.HasHiddenRouteProfiles && !card.ShowDirectSession && card.ShowSshSession &&
            ReferenceEquals(card.SshActionServer, server) && card.SshActionServer.CardSshButtonText == "Отключить SSH",
            "publishing the hidden invitation while any SSH login is active must only offer disconnecting that login");
        VerifySshCardControls(panel, card, fixture);
        var legacy = await server.ReadLiveCardChannelAsync(fingerprint) ?? throw new InvalidOperationException("Missing old SSH route");
        await VerifyPagedInvitationsAsync(legacy, fixture);
        server.DnsServer = "192.0.2.54";
        server.ServerLogLevel = "debug";
        await server.ApplyServerSettingsCommand.ExecuteAsync(null);
        Require(fixture.LegacyConfigWrite is { } command && command.Contains("192.0.2.54") && command.Contains("debug"),
            "the legacy SSH route did not apply the DNS and log edits");

        fixture.Capabilities = """{"management":1,"control_ports":1,"client_roles":true}""";
        fixture.ServerRunning = false;
        var stopped = await server.ReadLiveCardChannelAsync(fingerprint) ?? throw new InvalidOperationException("SSH lost after legacy settings");
        Require(stopped.SshServiceActive == false && stopped.Supports("client_roles") &&
            stopped.ClientRoleRestriction?.Contains("запущенной службе") == true &&
            !await AdminPanel.IsOnlinePortsAvailableAsync(stopped), "stopped 2.1 exposed online ports or role changes");
        fixture.ServerRunning = true;
        Require(await AdminPanel.IsOnlinePortsAvailableAsync(stopped), "running 2.1 did not expose online ports");
        server.DisconnectSsh();
        Require(card.ShowSshSession && card.ShowDirectSession,
            "disconnecting SSH must make both connection options available again");
        card.ObserveVpnAccess(card.BeginVpnCheck(), profiles[0], "MIGA");
        Require(!card.ShowSshSession && !card.ShowDirectSession,
            "an already confirmed MIGA channel must suppress additional connections");
        card.ObserveVpnAccess(card.BeginVpnCheck(), null, "");
        Require(card.ShowSshSession && card.ShowDirectSession,
            "after losing the MIGA channel both connection options must be restored");
        Require(!card.ShowOperations, "a disconnected SSH route retained management access");
    }

    private static void VerifySshCardControls(AdminPanel panel, ServerAdministrationCard card,
        UnifiedServersTests.SimulatedSsh ssh)
    {
        var details = (ContentControl)panel.FindName("VpsDetails");
        var view = new ContentControl { Content = card, ContentTemplate = details.ContentTemplate };
        var window = new Window { Content = view, Width = 900, Height = 780, ShowActivated = false };
        window.Show();
        try
        {
            window.Hide();
            window.Show();
            window.UpdateLayout();
            var buttons = Buttons(view).Where(button => button.IsVisible).ToArray();
            var device = buttons.Single(button => Equals(button.Content, "Подключить это устройство"));
            var share = buttons.Single(button => Equals(button.Content, "Поделиться"));
            var devicePosition = device.TranslatePoint(new Point(), view);
            var sharePosition = share.TranslatePoint(new Point(), view);
            Require(devicePosition.X < sharePosition.X && Math.Abs(devicePosition.Y - sharePosition.Y) < 2 &&
                sharePosition.X + share.ActualWidth <= view.ActualWidth,
                "invitation actions must be visible side by side in the card header");
            var disconnect = buttons.Single(button => Equals(button.Content, "Отключить SSH"));
            Require(device.TranslatePoint(new Point(), view).Y < disconnect.TranslatePoint(new Point(), view).Y &&
                buttons.All(button => !Equals(button.Content, "Подключиться по MIGA") &&
                    !Equals(button.Content, "Подключиться по SSH")) && ssh.ConnectCalls == 1,
                "restoring the card must preserve the same SSH login and display only its disconnect action below device setup");
        }
        finally { window.Close(); }
    }

    private static IEnumerable<Button> Buttons(DependencyObject root)
    {
        if (root is Button button) yield return button;
        for (int index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
            foreach (var child in Buttons(VisualTreeHelper.GetChild(root, index)))
                yield return child;
    }

    private static async Task VerifyPagedInvitationsAsync(ServerAdminChannel channel, UnifiedServersTests.SimulatedSsh fixture)
    {
        const int pageSize = 192;
        var rows = Enumerable.Range(0, 768).Select(index => new
        {
            id = index.ToString("D4", System.Globalization.CultureInfo.InvariantCulture),
            name = new string('x', 240), limit = 1, sessions = 0
        }).ToArray();
        string whole = JsonSerializer.Serialize(rows);
        Require(whole.Length > 128 * 1024, "pagination fixture must exceed a single bounded response");
        var commands = new List<string>();
        fixture.InvitationListReply = command =>
        {
            commands.Add(command);
            Require(command.StartsWith("miga-server client list --page --json", StringComparison.Ordinal),
                "old SSH capabilities disabled supported pagination");
            var index = commands.Count - 1;
            if (index > 0) Require(command.EndsWith($"--after '{index * pageSize - 1:D4}'"), "page cursor was not passed");
            return JsonSerializer.Serialize(new
            {
                clients = rows.Skip(index * pageSize).Take(pageSize),
                next = (index + 1) * pageSize < rows.Length ? rows[(index + 1) * pageSize - 1].id : null
            });
        };
        var window = new ServerClientsWindow(channel.Request, _ => Task.CompletedTask, managedByCard: true);
        window.Show();
        try
        {
            await RenderAsync(window);
            Require(Walk(window).OfType<ListBox>().Single().Items.Count == rows.Length && commands.Count == rows.Length / pageSize,
                "the editor did not load every invitation beyond 128 KiB");
        }
        finally { window.Close(); }

        var unsupported = new SshCommandFailure("""{"error":"unknown_option","option":"--page"}""", 1);
        foreach (var rejection in new[]
        {
            unsupported,
            new SshCommandFailure("""{"error":"pagination_unavailable"}""", 1),
            new SshCommandFailure("", 1, "miga-server: unrecognized option '--page'")
        })
        {
            commands.Clear();
            fixture.InvitationListReply = command =>
            {
                commands.Add(command);
                if (command.Contains(" --page")) throw rejection;
                return whole;
            };
            var result = await channel.Request(Guid.Empty, "client", "list", null);
            Require(result.GetArrayLength() == rows.Length && commands.SequenceEqual([
                "miga-server client list --page --json", "miga-server client list --json"]),
                "explicit rejection of pagination did not allow the bounded compatibility fallback");
        }

        fixture.InvitationListReply = _ => whole;
        Require((await channel.Request(Guid.Empty, "client", "list", null)).GetArrayLength() == rows.Length,
            "a bounded legacy array from the first page was rejected");

        fixture.InvitationListReply = command => command.Contains(" --page") ? throw unsupported :
            "[" + new string(' ', 1024 * 1024) + "]";
        try
        {
            await channel.Request(Guid.Empty, "client", "list", null);
            throw new InvalidOperationException("oversized legacy response reached the editor");
        }
        catch (InvalidDataException error) when (error.Message.Contains("размер")) { }

        foreach (var rejection in new[]
        {
            new SshCommandFailure("", 1, "admin_command_failed"),
            new SshCommandFailure("", 1),
            new SshCommandFailure("""{"error":"permission_denied"}""", 1),
            new SshCommandFailure("""{"error":"unknown_option"}""", 1),
            new SshCommandFailure("""{"error":"unknown_option","option":"--json"}""", 1),
        })
        {
            commands.Clear();
            fixture.InvitationListReply = command =>
            {
                commands.Add(command);
                if (command.Contains(" --page")) throw rejection;
                return whole;
            };
            try
            {
                await channel.Request(Guid.Empty, "client", "list", null);
                throw new InvalidOperationException("an unrelated CLI error became a successful unpaged read");
            }
            catch (SshCommandFailure error) when (ReferenceEquals(error, rejection)) { }
            Require(commands.SequenceEqual(["miga-server client list --page --json"]),
                "an unrelated CLI error triggered an unpaged command");
        }

        fixture.InvitationListReply = command => command.Contains(" --page")
            ? """{"error":"unknown_option","option":"--page"}"""
            : """{"clients":[],"next":"partial"}""";
        try
        {
            await channel.Request(Guid.Empty, "client", "list", null);
            throw new InvalidOperationException("a page was accepted as the complete legacy list");
        }
        catch (InvalidDataException error) when (error.Message.Contains("полный список")) { }

        fixture.InvitationListReply = _ => whole;
        try
        {
            await channel.Request(Guid.Empty, "client", "list", new Dictionary<string, object?> { ["after"] = "191" });
            throw new InvalidOperationException("a legacy array was accepted after a pagination cursor");
        }
        catch (InvalidDataException) { }
        fixture.InvitationListReply = null;
    }

    private static async Task VerifyClientCommandRestrictionsAsync()
    {
        var token = QuickVpsTests.MakeInvitation("server.example", 1, 2);
        var parsed = ProtocolInvitation.Parse(token);
        string encodedId = Convert.ToBase64String(Convert.FromHexString(parsed.ClientId!)).TrimEnd('=');
        var features = Json("""{"management":1,"client_roles":true,"add_request_id":true}""");
        int sent = 0;
        var journal = new ServerAdminOperations();
        var vpn = new ServerAdminChannel("M.I.G.A.", "vpn:" + parsed.ClientId, "server.example", features,
            (_, _, operation, _) =>
            {
                ++sent;
                return Task.FromResult(operation == "add" ? JsonSerializer.SerializeToElement(new { invitation = token }) : Json("{}"));
            });
        var fields = new Dictionary<string, object?> { ["id"] = encodedId };
        foreach (string operation in new[] { "disconnect", "revoke" })
            await ExpectBlocked(() => journal.ExecuteAsync(vpn, Guid.NewGuid(), "client", operation, fields), "собственного приглашения");
        var roleEdit = new Dictionary<string, object?>(fields) { ["role"] = "user" };
        await ExpectBlocked(() => journal.ExecuteAsync(vpn, Guid.NewGuid(), "client", "update", roleEdit), "собственного приглашения");
        Require(sent == 0 && !journal.HasPending, "a known forbidden client mutation entered the journal or reached the wire");

        var ssh = vpn with { Label = "SSH", Initiator = "ssh", SshServiceActive = true };
        await journal.ExecuteAsync(ssh, Guid.NewGuid(), "client", "update", roleEdit);
        await journal.ExecuteAsync(ssh, Guid.NewGuid(), "client", "disconnect", fields);
        await journal.ExecuteAsync(ssh, Guid.NewGuid(), "client", "revoke", fields);
        Require(sent == 3 && !journal.HasPending, "a compatible live SSH channel rejected valid operations");

        var stopped = ssh with { SshServiceActive = false };
        await ExpectBlocked(() => journal.ExecuteAsync(stopped, Guid.NewGuid(), "client", "update", roleEdit), "запущенной службе");
        var ordinary = new Dictionary<string, object?> { ["name"] = "Устройство", ["limit"] = 1 };
        var window = new ServerClientsWindow((_, scope, operation, _) => Task.FromResult((scope, operation) switch
        {
            ("client", "capabilities") => features,
            ("client", "list") => Json("""{"clients":[],"next":null}"""),
            ("settings", "get") => Json("""{"revision":0,"max_sessions":64}"""),
            _ => throw new InvalidOperationException("Unexpected offline role UI request")
        }), _ => Task.CompletedTask, managedByCard: true);
        window.ObserveChannel(stopped);
        window.Show();
        try
        {
            await RenderAsync(window);
            Require(!Walk(window).OfType<CheckBox>().Single().IsEnabled &&
                Walk(window).OfType<TextBlock>().Any(text => text.IsVisible && text.Text.Contains("запущенной службе")),
                "offline SSH did not disable and explain the role field");
            await ExpectBlocked(() => journal.ExecuteAsync(stopped, Guid.NewGuid(), "client", "add",
                new Dictionary<string, object?>(ordinary) { ["role"] = "admin" }), "запущенной службе");
            Guid issueId = Guid.NewGuid();
            await journal.ExecuteAsync(stopped, issueId, "client", "add", ordinary);
            Require(sent == 4 && journal.SelectedInvitation?.Id == issueId,
                "ordinary issuance on the stopped server no longer works");
            journal.AcknowledgeInvitation(issueId);
        }
        finally { window.Close(); }
    }

    private static async Task VerifyTimeSyncAsync()
    {
        var journal = new ServerAdminOperations();
        var features = Json("""{"management":1}""");
        int sent = 0;
        int read = 0;
        string outcome = "admin_busy";
        string sync = "running";
        var ssh = new ServerAdminChannel("SSH", "ssh", "server.example", features, (_, scope, operation, _) =>
        {
            Require(scope == "server", "unexpected time reconciliation scope");
            if (operation == "time")
            {
                ++read;
                return Task.FromResult(JsonSerializer.SerializeToElement(new { sync_request = sync }));
            }
            Require(operation == "sync_time", "unexpected time reconciliation command");
            ++sent;
            throw new SshCommandFailure(JsonSerializer.Serialize(new { error = outcome }), 1);
        });
        try
        {
            await journal.ExecuteAsync(ssh, Guid.NewGuid(), "server", "sync_time", null);
            throw new InvalidOperationException("acknowledged SSH busy response returned success");
        }
        catch (SshCommandFailure error) when (error.ServerErrorCode == "admin_busy") { }
        Require(!journal.HasPending, "acknowledged SSH busy was treated as unknown");

        var vpn = ssh with { Initiator = "vpn:fixture" };
        Guid vpnId = Guid.NewGuid();
        await ExpectUnknown(() => journal.ExecuteAsync(vpn, vpnId, "server", "sync_time", null));
        Require((await journal.CheckAsync(ssh, false)).ReviewedTimeSync == null, "running sync allowed another write");
        journal.AcknowledgeReviewedTimeSync(vpnId);
        Require(journal.HasPending, "running sync lost its pending record");
        sync = "requested";
        var result = await journal.CheckAsync(ssh, false);
        Require(result.ReviewedTimeSync == vpnId && result.Message.Contains("не подтверждён") && journal.HasPending &&
            sent == 2 && read == 2, "reconciliation replayed sync_time or claimed a global result belonged to the request");
        journal.AcknowledgeReviewedTimeSync(vpnId);
        Require(!journal.HasPending && sent == 2, "acknowledgement sent another synchronization");

        outcome = "admin_timeout";
        Guid sshId = Guid.NewGuid();
        await ExpectUnknown(() => journal.ExecuteAsync(ssh, sshId, "server", "sync_time", null));
        sync = "failed";
        Require((await journal.CheckAsync(ssh, false)).ReviewedTimeSync == sshId && journal.HasPending && sent == 3,
            "lost SSH reply was cleared or blindly retried");
    }

    private static async Task ExpectBlocked(Func<Task> execute, string reason)
    {
        try
        {
            await execute();
            throw new InvalidOperationException("expected a local command restriction");
        }
        catch (ServerAdminAccessException error) when (error.Message.Contains(reason, StringComparison.Ordinal)) { }
    }

    private static async Task VerifyInvitationRevisionAsync()
    {
        int writes = 0;
        ServerAdminRequest request = (_, scope, operation, fields) =>
        {
            if (operation == "update")
            {
                writes++;
                Require((ulong)fields!["revision"]! == (ulong)writes &&
                    fields["name"] as string == "Моя правка" && !fields.ContainsKey("role") && !fields.ContainsKey("limit"),
                    "retry was sent with a stale revision or overwrote unrelated fields");
                if (writes == 1) throw new SshCommandFailure("""{"error":"revision_conflict"}""", 1);
                return Task.FromResult(Json("{}"));
            }
            var result = (scope, operation) switch
            {
                ("client", "capabilities") => """{"management":1,"client_roles":true}""",
                ("client", "list") when writes == 0 => """{"clients":[{"id":"reduced","name_unavailable":true},{"id":"client","name":"Старое имя","limit":1,"sessions":0,"role":"user","revision":1}],"next":null}""",
                ("client", "list") => """{"clients":[{"id":"client","name":"Имя на сервере","limit":4,"sessions":0,"role":"admin","revision":2}],"next":null}""",
                ("settings", "get") => """{"max_sessions":64,"revision":0}""",
                _ => throw new InvalidOperationException("Unexpected invitation request")
            };
            return Task.FromResult(Json(result));
        };
        var window = new ServerClientsWindow(request, _ => Task.CompletedTask);
        window.Show();
        try
        {
            await RenderAsync(window);
            var controls = Walk(window).OfType<FrameworkElement>().ToArray();
            var clients = controls.OfType<ListBox>().Single();
            Require(clients.Items.Count == 2, "reduced invitation is missing");
            clients.SelectedIndex = 0;
            var name = (TextBox)controls.OfType<Label>().Single(label => Equals(label.Content, "Имя устройства или получателя")).Target;
            var limit = (TextBox)controls.OfType<Label>().Single(label => Equals(label.Content, "Лимит подключений (0 — общий)")).Target;
            var role = controls.OfType<CheckBox>().Single();
            var save = controls.OfType<Button>().Single(button => Equals(button.Content, "Сохранить изменения"));
            Require(!name.IsEnabled && !limit.IsEnabled && !role.IsEnabled && !save.IsEnabled &&
                controls.OfType<TextBlock>().Any(text => text.Text == "ID reduced"), "reduced invitation exposed editable fields or lost its ID");
            clients.SelectedIndex = 1;
            name.Text = "Моя правка";
            Click(save);
            await RenderAsync(window);
            Require(writes == 1 && name.Text == "Моя правка" && limit.Text == "4" && role.IsChecked == true &&
                Walk(window).OfType<NotificationHost>().Single().Center.Items.Any(item =>
                    item.Kind == NotificationKind.Warning && item.Message.Contains("Актуальная ревизия 2") &&
                    item.Message.Contains("Имя на сервере") && item.Message.Contains("Администратор сервера")),
                "revision conflict did not reread the role and fields while preserving the draft");
            Click(save);
            await RenderAsync(window);
            Require(writes == 2, "the updated revision was not retried explicitly");
        }
        finally { window.Close(); }
    }

    private static async Task VerifyIssuanceWindowLifetimeAsync()
    {
        var delayed = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        var journal = new ServerAdminOperations();
        var features = Json("""{"management":1,"client_roles":true,"add_request_id":true}""");
        var channel = new ServerAdminChannel("SSH", "ssh", "server.example", features,
            (_, scope, operation, _) => (scope, operation) switch
            {
                ("client", "capabilities") => Task.FromResult(features),
                ("client", "add") => delayed.Task,
                ("client", "list") => Task.FromResult(Json("""{"clients":[],"next":null}""")),
                ("settings", "get") => Task.FromResult(Json("""{"max_sessions":64,"revision":0}""")),
                _ => throw new InvalidOperationException("Unexpected issuance request")
            });
        var window = new ServerClientsWindow((id, scope, operation, fields) =>
            journal.ExecuteAsync(channel, id, scope, operation, fields), _ => Task.CompletedTask,
            managedByCard: true, invitationDisplayed: journal.AcknowledgeInvitation);
        var shown = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Guid issuedId = Guid.Empty;
        window.Show();
        try
        {
            await RenderAsync(window);
            var name = (TextBox)Walk(window).OfType<Label>().Single(label => Equals(label.Content, "Имя устройства или получателя")).Target;
            name.Text = "Ноутбук";
            Click(Walk(window).OfType<Button>().Single(button => Equals(button.Content, "Выдать доступ")));
            window.Close();
            Require(window.IsVisible && journal.HasPending, "the owner closed during an in-flight issuance");
            journal.Changed += OnJournalChanged;
            delayed.SetResult(JsonSerializer.SerializeToElement(new { invitation = QuickVpsTests.MakeInvitation("server.example", 1, 2) }));
            Require(await shown.Task.WaitAsync(TimeSpan.FromSeconds(5)) && issuedId != Guid.Empty && !journal.HasPending,
                "a late successful issuance was not shown and acknowledged");

            void OnJournalChanged()
            {
                if (journal.SelectedInvitation is not { } receipt) return;
                issuedId = receipt.Id;
                _ = window.Dispatcher.InvokeAsync(() =>
                {
                    var issued = Application.Current.Windows.OfType<InvitationWindow>().SingleOrDefault();
                    shown.TrySetResult(issued?.Owner == window);
                    issued?.Close();
                }, DispatcherPriority.ApplicationIdle);
            }
        }
        finally
        {
            delayed.TrySetException(new IOException("Synthetic issuance discarded"));
            await RenderAsync(window);
            if (window.IsVisible) window.Close();
        }
    }

    private static async Task VerifyOwnSessionAsync()
    {
        var own = Convert.ToBase64String(new byte[16]).TrimEnd('=');
        var other = Convert.ToBase64String(Enumerable.Repeat((byte)1, 16).ToArray()).TrimEnd('=');
        var data = JsonSerializer.SerializeToElement(new
        {
            sessions = new[] { new { id = own, client_id = own, protocol = "2.1", state = "active" },
                new { id = other, client_id = other, protocol = "2.1", state = "active" } },
            next = (string?)null
        });
        int disconnects = 0;
        int sessionReads = 0;
        bool networkFailure = false;
        var theme = ThemePreference.Selected;
        ThemePreference.Apply(Application.Current, "Dark");
        var window = new ServerManagementWindow((_, scope, operation, _) => Task.FromResult((scope, operation) switch
        {
            ("client", "capabilities") => Json("""{"management":1}"""),
            ("server", "status") => Json("""{"running":true,"version":"2.1","sessions":2,"max_sessions":64}"""),
            ("server", "network") => networkFailure ? throw new IOException() :
                Json("""{"interface":"ens192","udp_receive_errors":0,"udp_send_errors":0,"tun_read_errors":0,"tun_write_errors":0}"""),
            ("server", "time") => Json("""{"unix_time":1797685200,"ntp_synchronized":true,"sync_request":""}"""),
            ("session", "list") => ++sessionReads == 1 ? data : Json("""{"sessions":[],"next":null}"""),
            _ => throw new InvalidOperationException("Unexpected session request")
        }), "server.example", "Сервер", section: ServerManagementSection.Diagnostics,
            canDisconnectClient: client => client != ProtocolInvitation.ParseClientId(own),
            disconnectSession: (_, _, _) =>
            {
                disconnects++;
                return Task.FromResult(Json("{}"));
            });
        window.Show();
        try
        {
            await RenderAsync(window);
            Require(window.tabs.Items.Count == 3 && window.tabs.SelectedIndex == 0 && window.serviceState.Text == "Запущена" &&
                window.networkInterface.Text == "ens192" && window.ntp.Text == "Подтверждена" && sessionReads == 0,
                "overview did not load all diagnostics independently from sessions");
            UnifiedServersTests.Capture(window, "diagnostics-dark.png");
            window.Height = 650;
            await RenderAsync(window);
            UnifiedServersTests.Capture(window, "diagnostics-tall.png");
            window.routingTab.IsSelected = true;
            await RenderAsync(window);
            var routing = Walk(window).OfType<Button>().Single(button => Equals(button.Content, "Проверить маршрутизацию"));
            Require(!routing.IsEnabled && Walk(window).OfType<TextBlock>().Any(t => t.IsVisible && t.Text.Contains("по SSH")),
                "routing must explain why a VPN-only session cannot run shell commands");
            window.sessionsTab.IsSelected = true;
            await RenderAsync(window);
            var sessions = window.sessions;
            var disconnect = window.disconnect;
            Require(sessionReads == 1 && sessions.Items.Count == 2 && sessions.ActualHeight > 300, "session list did not fill tab");
            UnifiedServersTests.Capture(window, "diagnostics-sessions.png");
            sessions.SelectedIndex = 0;
            Require(!disconnect.IsEnabled, "the initiating VPN invitation offered its own session disconnect");
            Click(disconnect);
            Require(disconnects == 0, "the known rejection was dispatched");
            sessions.SelectedIndex = 1;
            Require(disconnect.IsEnabled, "the admin could not select another invitation's session");
            Click(window.reloadSessions);
            await RenderAsync(window);
            Require(window.emptySessions.IsVisible && !disconnect.IsEnabled, "empty session list did not clear selection");
            window.tabs.SelectedIndex = 0;
            ThemePreference.Apply(Application.Current, "Light");
            window.Width = window.MinWidth;
            window.Height = window.MinHeight;
            await RenderAsync(window);
            UnifiedServersTests.Capture(window, "diagnostics-narrow.png");
            Require(window.synchronize.IsVisible && window.synchronize.ActualWidth >= 152 &&
                window.udpErrors.ActualWidth > 100, "overview clipped at minimum size");
            networkFailure = true;
            Click(window.refresh);
            await RenderAsync(window);
            Require(window.networkInterface.Text == "Нет данных" && window.serviceState.Text == "Запущена" &&
                window.ntp.Text == "Подтверждена", "partial failure lost the other diagnostics");
        }
        finally
        {
            window.Close();
            ThemePreference.Apply(Application.Current, theme);
        }
    }

    private static async Task VerifyManagementSectionsAsync()
    {
        int routingCalls = 0;
        var previous = ThemePreference.Selected;
        ThemePreference.Apply(Application.Current, "Dark");
        try
        {
            foreach (var section in new[] { ServerManagementSection.Settings, ServerManagementSection.All, ServerManagementSection.Diagnostics })
            {
                var window = new ServerManagementWindow((_, scope, operation, _) => Task.FromResult((scope, operation) switch
                {
                    ("client", "capabilities") => Json("""{"management":1,"control_ports":1}"""),
                    ("server", "status") => Json("""{"running":true,"version":"2.1","sessions":0,"max_sessions":64}"""),
                    ("server", "network") => Json("""{"interface":"eth0","udp_receive_errors":1,"udp_send_errors":2,"tun_read_errors":0,"tun_write_errors":0}"""),
                    ("server", "time") => Json("""{"unix_time":1797685200,"ntp_synchronized":false,"sync_request":"running"}"""),
                    ("settings", "get") => Json("""{"dns_server":"192.0.2.1","log_level":"info","max_sessions":64}"""),
                    _ => throw new InvalidOperationException("Unexpected management request")
                }), "server.example", "Сервер", section: section, routingReport: () =>
                {
                    routingCalls++;
                    return Task.FromResult("=== Пересылка IPv4 ===\nnet.ipv4.ip_forward = 1\n\n=== Таблица маршрутизации ===\ndefault via 192.0.2.1 dev eth0");
                });
                window.Show();
                try
                {
                    await RenderAsync(window);
                    Require(window.tools.IsVisible == (section == ServerManagementSection.All), "wrong management toolbar");
                    if (section != ServerManagementSection.Diagnostics)
                    {
                        if (section == ServerManagementSection.All) window.settingsTab.IsSelected = true;
                        await RenderAsync(window);
                        Require(window.dns.IsVisible && window.dns.Text == "192.0.2.1" && window.limit.Text == "64",
                            "settings are missing or were not populated");
                        continue;
                    }
                    window.routingTab.IsSelected = true;
                    await RenderAsync(window);
                    Require(routingCalls == 0, "routing ran automatically");
                    Click(Walk(window).OfType<Button>().Single(b => Equals(b.Content, "Проверить маршрутизацию")));
                    await RenderAsync(window);
                    Require(routingCalls == 1 && Walk(window).OfType<TextBox>().Single().Text.Contains("ip_forward"),
                        "routing report did not load inside the diagnostics window");
                    UnifiedServersTests.Capture(window, "diagnostics-routing.png");
                }
                finally { window.Close(); }
            }
        }
        finally { ThemePreference.Apply(Application.Current, previous); }
    }

    private static async Task VerifyRoutingReportAsync()
    {
        using var ssh = DispatchProxy.Create<ISshManager, UnifiedServersTests.SimulatedSsh>();
        var transport = (UnifiedServersTests.SimulatedSsh)ssh;
        var reply = new TaskCompletionSource<string>();
        int calls = 0;
        transport.RoutingReport = (command, timeout) =>
        {
            Require(!command.Contains('\r') && command.Contains("MIGA_V2_FORWARD") && command.Contains("MIGA_V2_NAT")
                && command.Contains("sudo -n") && timeout == TimeSpan.FromSeconds(30), "invalid routing script or SSH timeout");
            return ++calls == 1 ? reply.Task : Task.FromResult("new report");
        };
        var window = new ServerRoutingWindow(() => ServerRoutingWindow.CollectAsync(ssh));
        window.Show();
        try
        {
            await RenderAsync(window);
            var buttons = Walk(window).OfType<Button>().ToArray();
            var repeat = buttons.Single(button => Equals(button.Content, "Повторить проверку"));
            var copy = buttons.Single(button => Equals(button.Content, "Скопировать отчёт"));
            var output = Walk(window).OfType<TextBox>().Single();
            Require(calls == 1 && !repeat.IsEnabled && !copy.IsEnabled, "routing allowed overlapping checks");
            reply.SetResult("FORWARD\n[Ошибка, код 1]\nPOSTROUTING");
            await RenderAsync(window);
            Require(output.IsReadOnly && output.Text.Contains("POSTROUTING") && copy.IsEnabled && repeat.IsEnabled,
                "partial routing report unavailable");
            Click(repeat);
            await RenderAsync(window);
            Require(calls == 2 && output.Text == "new report", "repeat did not replace the routing report");
        }
        finally { window.Close(); }
    }

    private static JsonElement Json(string value)
    {
        using var document = JsonDocument.Parse(value);
        return document.RootElement.Clone();
    }

    private static Task RenderAsync(Window window) =>
        window.Dispatcher.InvokeAsync(window.UpdateLayout, DispatcherPriority.ApplicationIdle).Task;

    private static void Click(Button button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    private static IEnumerable<DependencyObject> Walk(DependencyObject root)
    {
        for (int index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
        {
            var child = VisualTreeHelper.GetChild(root, index);
            yield return child;
            foreach (var descendant in Walk(child)) yield return descendant;
        }
    }

    private static async Task ExpectUnknown(Func<Task> execute)
    {
        try
        {
            await execute();
            throw new InvalidOperationException("expected unknown outcome");
        }
        catch (ServerAdminOutcomeUnknownException) { }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class LocalInvitations(Dictionary<string, string> values) : IClientProfileAccess
    {
        internal Dictionary<string, string> Values { get; } = values;
        internal int StatusReads { get; private set; }
        internal int CapabilityReads { get; private set; }
        internal ProfileSessionStatus? Session { get; set; }
        internal Func<JsonElement>? Reply { get; set; }
        internal Func<Task<JsonElement>>? ReplyAsync { get; set; }
        internal Func<Task>? BeforeExport { get; set; }

        public async Task<string> GetStatusAsync(string profileId) => (await GetSessionStatusAsync(profileId)).State;
        public Task<ProfileSessionStatus> GetSessionStatusAsync(string profileId)
        {
            StatusReads++;
            return Task.FromResult(Session ?? throw new InvalidOperationException("Stopped VPN service must not be queried"));
        }
        public Task<JsonElement> RunBoundServerAdminAsync(string profileId, Guid operationId, JsonElement command,
            string expectedFingerprint, string expectedClientId)
        {
            var invitation = ProtocolInvitation.Parse(Values[profileId]);
            Require(operationId != Guid.Empty && invitation.ServerKeyFingerprint == expectedFingerprint && invitation.ClientId == expectedClientId,
                "the admin probe was not bound to the profile's server key and initiator");
            var operation = command.GetProperty("operation").GetString();
            if (operation == "list") return Task.FromResult(Json("""{"clients":[],"next":null}"""));
            Require(operation == "capabilities", "unexpected administration command");
            CapabilityReads++;
            return ReplyAsync?.Invoke() ?? Task.FromResult(Reply?.Invoke() ?? throw new InvalidOperationException("Missing capability fixture"));
        }

        public Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles) => throw new InvalidOperationException();
        public async Task<string> ExportAccessAsync(string profileId)
        {
            if (BeforeExport is { } wait) await wait();
            return Values[profileId];
        }
        public Task RemoveUnreferencedAccessAsync(string profileId)
        {
            Require(Values.Remove(profileId), "removed a missing invitation");
            return Task.CompletedTask;
        }
    }

    private sealed class DirectSession(bool allowed = true) : IDirectServerAdminSession
    {
        internal Task Completion { get; set; } = Task.CompletedTask;
        internal int Checks { get; private set; }
        public bool IsAlive { get; private set; } = true;
        public void Dispose() => IsAlive = false;
        public Task DisconnectAsync()
        {
            Dispose();
            return Completion;
        }
        public Task<JsonElement> RequestAsync(Guid requestId, JsonElement command, Func<bool> isCurrent)
        {
            Require(isCurrent() && IsAlive && command.GetProperty("operation").GetString() == "capabilities",
                "restoring administration must recheck the bound invitation");
            Checks++;
            return Task.FromResult(Json(allowed ? """{"management":1}""" : """{"management":0}"""));
        }
    }

    private static async Task VerifyTunnelHandoffAsync(string directory)
    {
        const string host = "192.0.2.50";
        string primary = new('1', 32), other = new('2', 32);
        var access = new LocalInvitations(new()
        {
            [primary] = QuickVpsTests.MakeInvitation(host, 1, 1),
            [other] = QuickVpsTests.MakeInvitation(host, 1, 2)
        })
        {
            Session = new("ready") { Protocol = "2.1", AdminReady = true },
            Reply = () => Json("""{"management":1}""")
        };
        var tunnel = new ClientConfigService(Path.Combine(directory, "handoff.json"));
        await tunnel.SaveAsync(new ClientConfig
        {
            RoutingMode = "full", FullRoutingProfileId = primary,
            Servers = [new() { ProfileId = primary, ServerIp = host }, new() { ProfileId = other, ServerIp = host }]
        });
        var dialogs = DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>();
        var service = new TestLocalService { AllowTransitions = true };
        var model = new MainViewModel(service, tunnel, dialogs, access);
        await model.Initialization;
        using var panel = new AdminPanel(dialogs, _ => Task.FromResult(false),
            new AdminConfigService(Path.Combine(directory, "handoff-admin.json"))) { AdminModel = model };
        await panel.ActivateAsync();
        var card = ((ListView)panel.FindName("VpsTable")).Items.Cast<ServerAdministrationCard>().Single();
        var selected = card.Profiles.Single(row => row.Id == primary);
        var opened = new List<DirectSession>();
        bool allow = true;
        panel.OpenDirectSession = target =>
        {
            Require(target == selected && service.Status == ServiceControllerStatus.Stopped, "wrong invitation or overlapping session");
            opened.Add(new(allow));
            return Task.FromResult<IDirectServerAdminSession>(opened.Last());
        };
        var start = model.StartLocalServiceCommand;
        var stop = model.StopLocalServiceCommand;
        await start.ExecuteAsync(null);
        await stop.ExecuteAsync(null);
        Require(opened.Count == 0, "a tunnel alone must never create a direct session");
        var separate = new DirectSession();
        card.SetDirectSession(separate, card.Profiles.Single(row => row.Id == other));
        await start.ExecuteAsync(null);
        await stop.ExecuteAsync(null);
        Require(separate.IsAlive && opened.Count == 0, "another invitation on the same server was interrupted");
        var split = (await tunnel.ReadSnapshotAsync()).Config;
        split.RoutingMode = "split";
        split.PrimaryProfileId = primary;
        var sync = model.SyncAdminTunnelAsync!;
        await sync(split, true);
        Require(separate.IsAlive, "a profile without active split rules must not interrupt administration");
        split.Servers.Single(row => row.ProfileId == other).RedirectDomains.Add("handoff.example");
        await sync(split, true);
        Require(!separate.IsAlive && card.PausedDirect != null, "a second routed profile retained the direct session");
        panel.CloseDirectSessions();
        await sync(null, false);
        Require(opened.Count == 0, "a cancelled direct session was restored");

        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var direct = new DirectSession { Completion = gate.Task };
        card.SetDirectSession(direct, selected);
        var starting = start.ExecuteAsync(null);
        await Dispatcher.Yield(DispatcherPriority.Background);
        for (int i = 0; direct.IsAlive && i < 100; i++) await Task.Delay(10);
        Require(!direct.IsAlive && service.Status == ServiceControllerStatus.Stopped && !starting.IsCompleted,
            "the tunnel did not wait for the previous session to release its slot");
        gate.SetResult();
        await starting;
        await panel.ProbeCardAccessAsync(card, vpnOnly: true);
        Require(card.ShowOperations && !card.ShowDirectSession && !card.IsDirectConnected && opened.Count == 0,
            "management was not handed to the verified tunnel");
        await stop.ExecuteAsync(null);
        Require(card.IsDirectConnected && opened.Count == 1 && opened[0].Checks == 1,
            "the previous direct session was not restored exactly once");
        service.FailStart = true;
        await start.ExecuteAsync(null);
        Require(card.IsDirectConnected && opened.Count == 2, "failed tunnel start lost the direct session");
        service.FailStart = false;
        await start.ExecuteAsync(null);
        allow = false;
        await stop.ExecuteAsync(null);
        Require(!card.IsDirectConnected && !card.ShowOperations && opened.Count == 3 && !opened.Last().IsAlive,
            "an unconfirmed administrator retained access");
        card.SetDirectSession(new DirectSession(), selected);
        await start.ExecuteAsync(null);
        selected.Profile.CredentialId = new string('3', 32);
        await stop.ExecuteAsync(null);
        Require(!card.IsDirectConnected && opened.Count == 3, "a replaced credential was reopened");
        Console.WriteLine("Tunnel administration handoff: slot release, independent invitation, stop, startup failure, demotion and changed credential passed");
    }

    private sealed class TestLocalService : ILocalServiceManager
    {
        internal ServiceControllerStatus Status { get; set; } = ServiceControllerStatus.Stopped;
        public ServiceControllerStatus? GetStatus() => Status;
        internal bool AllowTransitions { get; init; }
        internal bool FailStart { get; set; }
        public void Start()
        {
            if (!AllowTransitions || FailStart) throw new InvalidOperationException("Unexpected start");
            Status = ServiceControllerStatus.Running;
        }
        public void Stop()
        {
            if (!AllowTransitions) throw new InvalidOperationException("Unexpected stop");
            Status = ServiceControllerStatus.Stopped;
        }
        public void ReloadConfig() => throw new InvalidOperationException();
        public Task ReloadAndWaitForAppliedConfigurationAsync(string path, string revision, CancellationToken token) =>
            throw new InvalidOperationException();
    }
}
