using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent.Views;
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
        Task<string> ReadSecret(string id)
        {
            Interlocked.Increment(ref secretReads);
            return Task.FromResult(id == first.ProfileId ? Invitation() : Invitation(outside.ServerIp, client: 1));
        }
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
        var overlapping = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(root.ToJsonString()));
        await Reject(() => UserPackageExchange.PlanAsync(original, overlapping, false, false, ReadSecret, [0, 1]),
            "incoming ranges cannot overlap across different target profiles");
        await CheckMappedSourcesAsync(fixture, package, first, outside, original, ReadSecret);
        await CheckCurrentAccessQrAsync(package);
        await CheckFirstInvitationAsync();
        await CheckRunningServiceImportAsync(confirmedEmpty: true, reloadFails: false, existingProfile: false);
        await CheckRunningServiceImportAsync(confirmedEmpty: true, reloadFails: true, existingProfile: false);
        await CheckRunningServiceImportAsync(confirmedEmpty: false, reloadFails: false, existingProfile: false);
        await CheckRunningServiceImportAsync(confirmedEmpty: false, reloadFails: false, existingProfile: true);
        await CheckApplyAsync(package);
        Console.WriteLine("User package: Android fixture, selective access, scoped replacement, dedup, deferred routing, strict schema passed");
    }

    private static async Task CheckMappedSourcesAsync(byte[] fixture, UserPackage originalPackage, ServerEntry first,
        ServerEntry outside, ClientConfig original, Func<string, Task<string>> read)
    {
        var root = JsonNode.Parse(fixture)!;
        var rows = root["servers"]!.AsArray();
        var other = rows[0]!.DeepClone();
        other["id"] = "dc263ffe-f501-477a-b926-c1559af2bc87";
        other["host"] = "8.8.4.4";
        other["ports"] = new JsonArray(12010, 12015);
        other["domains"] = new JsonArray("two.example.org");
        other["invitation"] = Invitation("8.8.4.4", client: 2, key: 1, first: 12010, last: 12015);
        rows.Add(other);
        var package = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(root.ToJsonString()));
        var matches = await UserPackageExchange.MatchAsync(original, package, read);
        Assert(matches.Rows[0].Target == 0 && matches.Rows[1].Target == null,
            "exact endpoint match or conflicting key on unique IP failed");
        var differentPort = originalPackage with { Servers = [originalPackage.Servers[0] with { First = 13000, Last = 13005 }] };
        Assert((await UserPackageExchange.MatchAsync(original, differentPort, read)).Rows[0].Target == 0,
            "unique IP with different ports did not match");
        var sameId = originalPackage with { Servers = [originalPackage.Servers[0] with { Id = UserPackageExchange.ExchangeId(first) }] };
        Assert((await UserPackageExchange.MatchAsync(original, sameId, read)).Rows[0].Reason == "ID профиля",
            "stable ID should win over endpoint fallback");
        var movedAccess = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(Invitation("1.0.0.1")));
        Assert((await UserPackageExchange.MatchAsync(original, movedAccess, read)).Rows[0].Target == 0,
            "same pinned server key and client ID did not match after address change");
        await Reject(() => UserPackageExchange.PlanAsync(original, package, true, false, read, [0, 1]),
            "duplicate route assigned to different target profiles");
        await Reject(() => UserPackageExchange.ExportAsync(original, original.Servers, original.Servers, false, read),
            "multiple credentials exported to a file");

        using var temp = new TemporaryConfig();
        var profiles = new TestAccess { ReadAccess = id => read(id).GetAwaiter().GetResult() };
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        foreach (bool replace in new[] { false, true })
        {
            var config = temp.Config;
            await config.SaveAsync(original);
            var model = new MainViewModel(new OfflineService(), config, dialogs, profiles);
            await model.Initialization;
            var context = await model.ReadExchangeAsync();
            var owner = new Window { Width = 1000, Height = 570 };
            owner.Show();
            try
            {
                Exception? failure = null;
                async void DrivePreview()
                {
                    var dialog = owner.OwnedWindows.Cast<Window>().Single();
                    try
                    {
                        var selectors = Elements(dialog).OfType<ComboBox>().ToArray();
                        var matchMode = selectors.Single(box => box.Name == "PackageMatchingMode");
                        var applyMode = selectors.Single(box => box.Name == "PackageApplyMode");
                        var buttons = Elements(dialog).OfType<Button>().ToArray();
                        var review = buttons.Single(button => Equals(button.Content, "Предпросмотр"));
                        var confirm = buttons.Single(button => Equals(button.Content, "Применить"));
                        Fire(review);
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        while (!review.IsEnabled && DateTime.UtcNow < deadline) await Task.Delay(10);
                        Assert(review.IsEnabled, "automatic preview timed out");
                        Assert(!confirm.IsEnabled && Elements(dialog).OfType<ComboBox>().Count(box => box.IsVisible) == 3,
                            "ambiguous auto match should show one manual choice and require resolution");
                        matchMode.SelectedIndex = 1;
                        applyMode.SelectedIndex = replace ? 1 : 0;
                        dialog.UpdateLayout();
                        var targets = Elements(dialog).OfType<ComboBox>().Where(box => box.IsVisible && string.IsNullOrEmpty(box.Name)).ToArray();
                        Assert(targets.Length == 2, "manual mode must allow mapping each source");
                        foreach (var target in targets) target.SelectedIndex = 0;
                        Elements(dialog).OfType<CheckBox>().Single(check => check.IsVisible).IsChecked = true;
                        Fire(review);
                        Assert(confirm.IsEnabled, "manual 2-to-1 mapping could not be confirmed");
                        if (replace) Fire(confirm);
                        else dialog.Close();
                    }
                    catch (Exception error) { failure = error; dialog.Close(); }
                }
                _ = owner.Dispatcher.InvokeAsync(DrivePreview, DispatcherPriority.Background);
                var plan = PackageExchangeWindow.PreviewImport(owner, model, context, package);
                if (failure != null) throw failure;
                if (!replace)
                {
                    Assert(plan == null && (await config.LoadAsync()).Servers[0].RedirectDomains.SequenceEqual(first.RedirectDomains),
                        "cancel after preview changed local configuration");
                    plan = await UserPackageExchange.PlanAsync(context.Current, package, false, true, read, [0, 0]);
                }
                var target = plan!.Config.Servers[0];
                Assert(plan.Access.Count == 0 && target.ProfileId == first.ProfileId && target.ConnectionName == first.ConnectionName &&
                    target.ServerIp == first.ServerIp && target.ControlPorts.Start == first.ControlPorts.Start &&
                    target.RedirectIps.Count(rule => rule == "9.9.9.0-9.9.9.255") == 1 &&
                    target.RedirectDomains.Contains("*.example.org") && target.RedirectDomains.Contains("two.example.org") &&
                    target.RedirectDomains.Contains("local.test") == !replace && target.RedirectProcesses.SequenceEqual(first.RedirectProcesses) &&
                    plan.Config.Servers[1].RedirectIps.SequenceEqual(outside.RedirectIps) && plan.Config.PrimaryProfileId == first.ProfileId,
                    "2-to-1 union, local credential preservation, routing or out-of-scope profile");
                Assert(await model.ApplyExchangeAsync(context, plan) && profiles.ImportCount == 0, "2-to-1 import rewrote a credential");
                var current = await model.ReadExchangeAsync();
                var repeated = await UserPackageExchange.PlanAsync(current.Current, package, replace, true, read, [0, 0]);
                Assert(!await model.ApplyExchangeAsync(current, repeated), "same manual import was not idempotent");
            }
            finally { owner.Close(); }
        }
        var settingsOnly = package with { Servers = package.Servers.Select(row => row with { Invitation = null }).ToArray() };
        var rememberedConfig = temp.Config;
        await rememberedConfig.SaveAsync(original);
        var rememberedModel = new MainViewModel(new OfflineService(), rememberedConfig, dialogs, profiles);
        await rememberedModel.Initialization;
        var initial = await rememberedModel.ReadExchangeAsync();
        var manual = await UserPackageExchange.PlanAsync(initial.Current, settingsOnly, true, false, read, [0, 0]);
        Assert(await rememberedModel.ApplyExchangeAsync(initial, manual), "manual mapping save failed");
        var reopenedModel = new MainViewModel(new OfflineService(), rememberedConfig, dialogs, profiles);
        await reopenedModel.Initialization;
        var reopened = await reopenedModel.ReadExchangeAsync();
        var automatic = await UserPackageExchange.PlanAsync(reopened.Current, settingsOnly, true, false, read);
        Assert(!await reopenedModel.ApplyExchangeAsync(reopened, automatic) &&
            reopened.Current.Servers[0].PackageImportSources?.Count == 1 &&
            reopened.Current.Servers[1].PackageImportSources == null,
            "automatic repeat after reopening ignored the confirmed manual mapping");
        var newTarget = await UserPackageExchange.PlanAsync(new ClientConfig(), package, true, true, read,
            [UserPackageExchange.NewTarget(0), UserPackageExchange.NewTarget(0)]);
        Assert(newTarget.Config.Servers.Count == 1 && newTarget.Config.Servers[0].RedirectDomains.Count == 2 &&
            newTarget.Access.Count == 0, "multiple source rows cannot share a new profile or imported a foreign invitation");
        Console.WriteLine("Package mapping: ID, access, IP and conflicting keys; 2-to-1 merge/replace, distinct-target conflict, cancel and repeat passed");
    }

    private static async Task CheckCurrentAccessQrAsync(UserPackage package)
    {
        using var temp = new TemporaryConfig();
        var config = temp.Config;
        var service = new OfflineService();
        var profiles = new TestAccess();
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(service, config, dialogs, profiles);
        await model.Initialization;
        string host = string.Join(".", Enumerable.Repeat(new string('a', 62), 4)) + ".b";
        string invitation = Invitation(host);
        var first = new ServerEntry { ProfileId = new string('a', 32), ConnectionName = "QR fixture", ServerIp = host,
            ControlPorts = new() { Start = 12000, End = 12005 }, RedirectDomains = ["local.test"] };
        var second = new ServerEntry { ProfileId = new string('b', 32), ServerIp = "second.example.test" };
        var disabled = new ServerEntry { ProfileId = new string('d', 32), ServerIp = "disabled.example.test", Enabled = false };
        var settings = new ServerEntry { ServerIp = "settings.example.test", RequiresInvitation = true, Enabled = false };
        var export = new ClientConfig { Servers = [first, second, disabled, settings] };
        var reads = new List<string>();
        profiles.ReadAccess = id =>
        {
            reads.Add(id);
            if (id != first.ProfileId) throw new IOException("test credential unavailable");
            return invitation;
        };

        var context = await model.ReadExchangeAsync();
        var owner = new Window { Width = 1000, Height = 570 };
        owner.Show();
        string? scanned = null;
        try
        {
            var dialog = PackageExchangeWindow.CreateExport(owner, model, export, true, () => { });
            dialog.Show();
            try
            {
                var qr = Elements(dialog).OfType<Button>().Single(button => Equals(button.Content, "Показать QR-код"));
                var selections = Elements(dialog).OfType<RadioButton>().ToArray();
                var copy = Elements(dialog).OfType<Button>().Single(button => Equals(button.Content, "Скопировать приглашение"));
                Assert(selections.Length == 4 && !qr.IsEnabled && !copy.IsEnabled &&
                    !selections[2].IsEnabled && !selections[3].IsEnabled && reads.Count == 0,
                    "missing selection, disabled profile or settings-only row allows access sharing");
                selections[1].IsChecked = true;
                Fire(qr);
                Assert(qr.IsEnabled && reads.SequenceEqual([second.ProfileId]) &&
                    Elements(dialog).OfType<TextBlock>().Any(text => text.Text == "Не удалось открыть или передать сохранённый VPN-доступ."),
                    "unavailable access opened a QR or left selection locked");
                selections[0].IsChecked = true;
                var save = Elements(dialog).OfType<Button>().Single(button => Equals(button.Content, "Сохранить файл…"));
                Assert(qr.IsEnabled && copy.IsEnabled && save.IsEnabled && selections.Count(row => row.IsChecked == true) == 1,
                    "access sharing did not enforce a single profile");
                dialog.Width = dialog.MinWidth;
                dialog.Height = dialog.MinHeight;
                dialog.UpdateLayout();
                Assert(qr.ActualWidth > 0 && qr.TranslatePoint(new Point(qr.ActualWidth, qr.ActualHeight), dialog).Y < dialog.ActualHeight,
                    "QR action is clipped at minimum dialog size");

                Exception? failure = null;
                _ = dialog.Dispatcher.InvokeAsync(() =>
                {
                    var qrWindow = dialog.OwnedWindows.Cast<Window>().Single();
                    try
                    {
                        qrWindow.UpdateLayout();
                        var image = Elements(qrWindow).OfType<Image>().Single();
                        Assert(image.Source is BitmapSource && image.ActualWidth >= 280 &&
                            qrWindow.ActualHeight <= SystemParameters.WorkArea.Height, "QR image is missing or too small");
                        var encoder = new PngBitmapEncoder();
                        encoder.Frames.Add(BitmapFrame.Create((BitmapSource)image.Source));
                        string path = Path.Combine(Path.GetDirectoryName(config.ConfigFilePath)!, "current-access-test.png");
                        using (var stream = File.Create(path)) encoder.Save(stream);
                        scanned = InvitationQrReader.Read(path);
                    }
                    catch (Exception error) { failure = error; }
                    finally { qrWindow.Close(); }
                }, DispatcherPriority.Background);
                Fire(qr);
                if (failure != null) throw failure;
                Assert(scanned == invitation && reads.SequenceEqual([second.ProfileId, first.ProfileId]),
                    "QR did not decode to the selected existing miga2 access");
            }
            finally { dialog.Close(); }

            var settingsExport = PackageExchangeWindow.CreateExport(owner, model, new ClientConfig
            {
                Servers = [
                    new() { ServerIp = "8.8.8.8", ProfileId = first.ProfileId, RedirectDomains = ["local.test"] },
                    new() { ServerIp = "8.8.4.4", ProfileId = second.ProfileId },
                    new() { ServerIp = "1.1.1.1", ProfileId = disabled.ProfileId, Enabled = false },
                    new() { ServerIp = "1.0.0.1", RequiresInvitation = true, Enabled = false }
                ]
            }, false, () => { });
            settingsExport.Show();
            try
            {
                var checkboxes = Elements(settingsExport).OfType<CheckBox>()
                    .Where(check => check.Content is TextBlock).ToArray();
                var buttons = Elements(settingsExport).OfType<Button>().ToArray();
                Assert(checkboxes.Length == 4 && checkboxes.All(check => check.IsChecked == false) &&
                    buttons.All(button => !Equals(button.Content, "Показать QR-код")), "settings export needs a single checklist");
                Fire(buttons.Single(button => Equals(button.Content, "Выбрать все")));
                Fire(buttons.Single(button => Equals(button.Content, "Предпросмотр")));
                Assert(checkboxes.All(check => check.IsChecked == true) &&
                    buttons.Single(button => Equals(button.Content, "Сохранить файл…")).IsEnabled &&
                    reads.SequenceEqual([second.ProfileId, first.ProfileId]), "select-all export failed or accessed VPN credentials");
            }
            finally { settingsExport.Close(); }

            Exception? previewFailure = null;
            _ = owner.Dispatcher.InvokeAsync(() =>
            {
                var dialog = owner.OwnedWindows.Cast<Window>().Single();
                try
                {
                    var mode = Elements(dialog).OfType<ComboBox>().Single(box => box.Name == "PackageApplyMode");
                    Assert(mode.Items.Cast<string>().SequenceEqual(["Дополнить мои настройки", "Заменить настройки профилей из файла"]),
                        "package mode labels");
                    Assert(Elements(dialog).OfType<TextBlock>().Any(text => text.Text.Contains("В файле: основной профиль")),
                        "package routing summary missing");
                    mode.SelectedIndex = 1;
                    Assert(Elements(dialog).OfType<TextBlock>().Any(text => text.Text.Contains("остальные профили сохранятся")),
                        "replace scope not explicit");
                    var buttons = Elements(dialog).OfType<Button>().ToArray();
                    var confirm = buttons.Single(button => Equals(button.Content, "Применить"));
                    Assert(!confirm.IsEnabled, "file can apply without preview");
                    Fire(buttons.Single(button => Equals(button.Content, "Предпросмотр")));
                    Assert(confirm.IsEnabled && Elements(dialog).OfType<ListBox>().Single().Items.Cast<string>()
                        .Any(item => item.Contains("После применения: основной профиль") && item.Contains("режим")),
                        "package preview omitted the resulting routing selection");
                    Fire(confirm);
                }
                catch (Exception error) { previewFailure = error; dialog.Close(); }
            }, DispatcherPriority.Background);
            var filePreview = PackageExchangeWindow.PreviewImport(owner, model, context, package);
            if (previewFailure != null) throw previewFailure;
            Assert(filePreview != null && filePreview.Config.Servers.Count == 1 &&
                (await config.LoadAsync()).Servers.Count == 0, "confirmed preview did not preserve the separate apply step");
        }
        finally { owner.Close(); }

        var imported = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(scanned!));
        var plan = await UserPackageExchange.PlanAsync(context.Current, imported, false, false, profiles.ExportAccessAsync);
        Assert(imported.Legacy && plan.Access.Single().Invitation == invitation &&
            plan.Config.Servers.Single().RedirectDomains.Count == 0 &&
            await model.ApplyExchangeAsync(context, plan) && profiles.ImportCount == 1 &&
            (await config.LoadAsync()).Servers.Single().ServerIp == host,
            "QR imports the current VPN access without local settings");
        Console.WriteLine("Package WPF: QR selection, disabled and unavailable access, long-host QR decode/import, file preview scope and confirmation passed");
    }

    private static void Fire(Button button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    private static IEnumerable<DependencyObject> Elements(DependencyObject root)
    {
        yield return root;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
            foreach (var child in Elements(VisualTreeHelper.GetChild(root, i)))
                yield return child;
    }

    private static async Task CheckFirstInvitationAsync()
    {
        using var temp = new TemporaryConfig();
        var config = temp.Config;
        var service = new OfflineService();
        var profiles = new TestAccess();
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(service, config, dialogs, profiles);
        await model.Initialization;
        var legacy = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(Invitation()));
        var context = await model.ReadExchangeAsync();
        var plan = await UserPackageExchange.PlanAsync(context.Current, legacy, false, false, profiles.ExportAccessAsync);
        Assert(plan.Config.RoutingMode == "full" && plan.Config.FullRoutingProfileId == plan.Access.Single().Target.ProfileId &&
            plan.Changes.Any(change => change.Contains("режим полный")), "first invitation did not preview the default full route");
        Assert(await model.ApplyExchangeAsync(context, plan), "first invitation apply failed");
        var first = await config.LoadAsync();
        var id = first.Servers.Single().ProfileId;
        Assert(first.RoutingMode == "full" && first.FullRoutingProfileId == id &&
            first.PrimaryProfileId == id && model.HomePrimary?.ProfileId == id && !model.HomeSplitEnabled,
            "first invitation did not save the real profile as the first full route");
        Assert(await model.SetHomeSplitAsync(true), "explicit switch to split failed");
        var split = await config.LoadAsync();
        split.Servers.Single().RedirectProcesses = ["old.exe"];
        var next = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(Invitation("8.8.4.4")));
        var nextPlan = await UserPackageExchange.PlanAsync(split, next, false, false, profiles.ExportAccessAsync);
        Assert(nextPlan.Config.RoutingMode == "split" && nextPlan.Config.FullRoutingProfileId == "" &&
            nextPlan.Config.PrimaryProfileId == id && nextPlan.Config.Servers[0].RedirectProcesses.SequenceEqual(["old.exe"]),
            "later invitation overwrote the user-selected mode, primary profile, or routes");

        Assert(await model.RemoveLocalProfileAsync(model.HomePrimary!, false), "could not remove the original profile");
        var empty = await config.LoadAsync();
        var reopened = await UserPackageExchange.PlanAsync(empty, next, false, false, profiles.ExportAccessAsync);
        Assert(empty.Servers.Count == 0 && empty.KeepSplitAfterLastProfile && reopened.Config.RoutingMode == "split",
            "removing the last profile and reopening reset the first-import default");
        var explicitSplit = legacy with { Routing = new(legacy.Servers.Single().Id, true) };
        var explicitPlan = await UserPackageExchange.PlanAsync(new ClientConfig(), explicitSplit, false, true, profiles.ExportAccessAsync);
        Assert(explicitPlan.Config.RoutingMode == "split", "an explicitly chosen split import mode was replaced");
        Console.WriteLine("First invitation: full route, real ID remap, explicit split, later imports and removal history passed");
    }

    private static async Task CheckRunningServiceImportAsync(bool confirmedEmpty, bool reloadFails, bool existingProfile)
    {
        using var temp = new TemporaryConfig();
        var config = temp.Config;
        if (existingProfile)
        {
            await config.SaveAsync(new ClientConfig
            {
                PrimaryProfileId = new string('a', 32),
                Servers = [new ServerEntry
                {
                    ProfileId = new string('a', 32), ServerIp = "8.8.4.4", RedirectProcesses = ["preserved.exe"]
                }]
            });
        }
        else
        {
            await File.WriteAllTextAsync(config.ConfigFilePath,
                """{"protocol":2,"routing_mode":"split","has_configured_vpn":true,"servers":[]}""");
        }

        var service = new OfflineService
        {
            Running = true,
            FailReload = reloadFails,
            AppliedRevision = confirmedEmpty ? (await config.ReadSnapshotAsync()).Revision : "unrelated"
        };
        var profiles = new TestAccess();
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(service, config, dialogs, profiles);
        await model.Initialization;
        var legacy = UserPackageCodec.Decode(Encoding.UTF8.GetBytes(Invitation()));
        var context = await model.ReadExchangeAsync();
        var plan = await UserPackageExchange.PlanAsync(context.Current, legacy, false, false, profiles.ExportAccessAsync);
        Assert(plan.ApplyToEmptyService == !existingProfile &&
            plan.Config.RoutingMode == (existingProfile ? "split" : "full"), "running-service import preview chose the wrong mode");
        Assert(await model.ApplyExchangeAsync(context, plan), "running-service import was not saved");
        var saved = await config.ReadSnapshotAsync();
        Assert(service.ReloadCount == (confirmedEmpty ? 1 : 0), "unexpected reload for running-service import");
        Assert(model.ExchangeNeedsReload == (!confirmedEmpty || reloadFails), "reload state does not reflect acknowledgement");
        if (existingProfile)
        {
            Assert(saved.Config.RoutingMode == "split" && saved.Config.Servers.Count == 2 &&
                saved.Config.PrimaryProfileId == new string('a', 32) &&
                saved.Config.Servers[0].RedirectProcesses.SequenceEqual(["preserved.exe"]), "running existing VPN was changed by import");
        }
        else
        {
            Assert(saved.Config.RoutingMode == "full" && saved.Config.FullRoutingProfileId == saved.Config.Servers.Single().ProfileId,
                "full route did not survive import on an empty running service");
            if (confirmedEmpty && !reloadFails)
                Assert(service.AppliedRevision == saved.Revision && !model.HomeShowApply,
                    "acknowledged empty-service import still asks for a manual apply");
        }
        Console.WriteLine($"Running import passed (empty receipt={confirmedEmpty}, reload rejected={reloadFails}, existing profile={existingProfile})");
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
        public bool Running { get; init; }
        public bool FailReload { get; init; }
        public string? AppliedRevision { get; set; }
        public System.ServiceProcess.ServiceControllerStatus? GetStatus() => Running
            ? System.ServiceProcess.ServiceControllerStatus.Running : System.ServiceProcess.ServiceControllerStatus.Stopped;
        public void Start() => throw new InvalidOperationException("profile exchange attempted to start a service");
        public void Stop() => throw new InvalidOperationException("profile exchange attempted to stop a service");
        public Task<bool> HasAppliedConfigurationAsync(string configPath, string revision) =>
            Task.FromResult(AppliedRevision == revision);
        public async Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            ReloadConfig();
            Assert((await new ClientConfigService(configPath).ReadSnapshotAsync()).Revision == revision,
                "reload did not target the written revision");
            if (FailReload) throw new IOException("test service refused reload");
            AppliedRevision = revision;
        }

        public void ReloadConfig() { ReloadCount++; }
    }

    private sealed class TestAccess : IClientProfileAccess
    {
        public Func<Task>? AfterImport { get; set; }
        public Func<string, string>? ReadAccess { get; set; }
        public int ImportCount { get; private set; }
        public List<string> Removed { get; } = [];
        public Task<string> GetStatusAsync(string profileId) => throw new InvalidOperationException();
        public async Task<string> ImportNewAsync(string invitation, IReadOnlyList<string> existingProfiles)
        {
            ImportCount++;
            if (AfterImport != null) await AfterImport();
            return new string('c', 32);
        }
        public Task<string> ExportAccessAsync(string profileId) => Task.FromResult(
            ReadAccess?.Invoke(profileId) ?? throw new InvalidOperationException("unexpected access export"));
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

    private static string Invitation(string host = "8.8.8.8", byte client = 0, byte key = 0, int first = 12000, int last = 12005)
    {
        const string secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        string clientId = Convert.ToBase64String(Enumerable.Repeat(client, 16).ToArray()).TrimEnd('=');
        string serverKey = Convert.ToBase64String(Enumerable.Repeat(key, 32).ToArray()).TrimEnd('=');
        var json = $$"""{"v":2,"host":"{{host}}","ports":[{{first}},{{last}}],"server_key":"{{serverKey}}","server_secret":"{{secret}}","client_id":"{{clientId}}","client_secret":"{{secret}}"}""";
        return "miga2:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+','-').Replace('/','_');
    }
}
