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
using System.Text.Json;
using System.Text.Json.Nodes;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

internal static class UserPackageTests
{
    internal static async Task CheckConfigurationPolicyAsync()
    {
        await CheckFirstInvitationAsync();
        await CheckRunningServiceImportAsync(confirmedEmpty: true, reloadFails: false, existingProfile: false);
        await CheckRunningServiceImportAsync(confirmedEmpty: true, reloadFails: true, existingProfile: false);
        await CheckRunningServiceImportAsync(confirmedEmpty: false, reloadFails: false, existingProfile: true);
        await CheckStagedPortUpdateAsync();
    }

    private static async Task CheckStagedPortUpdateAsync()
    {
        using var temp = new TemporaryConfig();
        var config = temp.Config;
        string id = new('a', 32);
        await config.SaveAsync(new ClientConfig
        {
            RoutingMode = "full", FullRoutingProfileId = id, PrimaryProfileId = id,
            Servers = [new() { ProfileId = id, ServerIp = "8.8.8.8" }]
        });
        var service = new OfflineService { Running = true };
        var profiles = new TestAccess { ReadAccess = _ => Invitation("8.8.8.8", first: 10000, last: 15000) };
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(service, config, dialogs, profiles);
        await model.Initialization;
        string update = """{"version":2,"host":"8.8.8.8","server_key":"sample","old_ports":[10000,15000],"new_ports":[16000,16001],"proof":"sample"}""";
        await model.Servers.Single().StageControlPortUpdateAsync(update);
        Assert(profiles.ImportCount == 0 && profiles.UpdatedPorts.Count == 0 &&
            (await config.LoadAsync()).Servers.Single().ControlPorts.Start == 10000, "port update modified saved access before Apply");
        Assert(await model.SaveAndApplyConfigurationAsync() && profiles.UpdatedPorts.SequenceEqual([new string('c', 32)]) &&
            profiles.Removed.SequenceEqual([id]) && (await config.LoadAsync()).Servers.Single().ControlPorts.Start == 16000,
            "port update did not use isolated access and publish the new ports on Apply");
    }

    internal static async Task CheckSelectiveExportAsync()
    {
        var androidSettings = UserPackageCodec.Decode("""
            {"format":"miga-user","version":2,"platform":"android","servers":[],"settings":{"theme":"Dark","strict_full_mode":true}}
            """u8);
        var androidPlan = await UserPackageExchange.PlanAsync(new() { TunnelMaxMss = 1370, DnsResolverEnabled = false },
            androidSettings, false, true, _ => throw new InvalidOperationException());
        Assert(androidPlan.Theme == "Dark" && androidPlan.Config.TunnelMaxMss == 1370 && !androidPlan.Config.DnsResolverEnabled &&
            androidPlan.Skipped.Any(item => item.Contains("Android", StringComparison.Ordinal)),
            "Android settings changed Windows-specific options or lost their theme");

        var first = new ServerEntry { ProfileId = "first", ServerIp = "8.8.8.8", RedirectDomains = ["first.example", "omitted.example"] };
        var second = new ServerEntry { ProfileId = "second", ServerIp = "server.example", RedirectDomains = ["second.example"] };
        var config = new ClientConfig { Servers = [first, second], TunnelMaxMss = 1280, LogLevel = "warning", DnsResolverEnabled = false };
        var route = new ExportRoute(first, RedirectKind.Domain, "first.example");
        Task<string> NoAccess(string _) => throw new InvalidOperationException("configuration export must have no access secrets");
        var selected = UserPackageCodec.Decode(UserPackageExchange.ExportSelection(config, new HashSet<ServerEntry> { second },
            [route], includeRouting: false, includeSettings: true, "Dark"));
        Assert(selected.Settings == new SharedProgramSettings(1280, "warning", false, "Dark") && selected.Servers.Count == 2 &&
            selected.Servers[0].RoutesOnly && selected.Servers[0].Domains.SequenceEqual(["first.example"]) &&
            !selected.Servers[1].RoutesOnly && selected.Servers[1].Domains.Count == 0 && selected.Servers.All(server => server.Invitation == null),
            "selection of options, servers or individual routes did not round trip");

        var local = new ClientConfig { Servers = [new ServerEntry { ProfileId = "local", ServerIp = first.ServerIp }] };
        var planned = await UserPackageExchange.PlanAsync(local, selected, false, true, NoAccess);
        Assert(planned.Config.TunnelMaxMss == 1280 && planned.Config.LogLevel == "warning" && !planned.Config.DnsResolverEnabled &&
            planned.Theme == "Dark" && planned.Config.Servers[0].RedirectDomains.SequenceEqual(["first.example"]) &&
            planned.Config.Servers[1].ServerIp == "server.example", "selected package did not produce the requested config");
        Assert(planned.Changes.Any(item => item.StartsWith("TCP MSS", StringComparison.Ordinal)) &&
            planned.Changes.Any(item => item.Contains("Добавить маршрут first.example", StringComparison.Ordinal)),
            "the preview omitted settings or routes that will be saved");
        var missing = await UserPackageExchange.PlanAsync(new(), selected, false, true, NoAccess);
        Assert(missing.Config.Servers.Count == 1 && missing.Config.Servers[0].ServerIp == "server.example" &&
            missing.Skipped.Any(value => value.StartsWith("Маршруты для", StringComparison.Ordinal)), "route-only import created an unselected server");

        var unchangedConfig = new ClientConfig
        {
            Servers = [first], RoutingMode = "full", FullRoutingProfileId = first.ProfileId!, PrimaryProfileId = first.ProfileId!
        };
        var identical = UserPackageCodec.Decode(UserPackageExchange.ExportSelection(unchangedConfig, new HashSet<ServerEntry> { first },
            [route], includeRouting: true, includeSettings: true, "System"));
        var unchanged = await UserPackageExchange.PlanAsync(unchangedConfig, identical, false, true, NoAccess);
        Assert(unchanged.Changes.Count == 0 && unchanged.Skipped.Count == 0 &&
            unchanged.Unchanged.Any(item => item.Contains("уже в списке", StringComparison.Ordinal)) &&
            unchanged.Unchanged.Any(item => item.Contains("режим полный", StringComparison.Ordinal)) &&
            unchanged.Unchanged.Any(item => item.Contains("first.example", StringComparison.Ordinal)) &&
            unchanged.Config.Servers[0].SharedId == first.SharedId, "re-importing the same server and routing looked like a change");

        var importRoute = UserPackageExchange.ListImportRoutes(selected.Servers[0], selected.Platform).Single();
        var onlyRoutes = UserPackageExchange.SelectImport(selected, new HashSet<string>(), [importRoute], false, false);
        var routePlan = await UserPackageExchange.PlanAsync(local, onlyRoutes, false, true, NoAccess, applyPendingRouting: false);
        Assert(routePlan.Config.Servers.Count == 1 && routePlan.Config.TunnelMaxMss == local.TunnelMaxMss &&
            routePlan.Config.Servers[0].RedirectDomains.SequenceEqual(["first.example"]) && routePlan.Theme == null,
            "route-only selection saved an unchecked server or program options");
        var onlyServer = UserPackageExchange.SelectImport(selected, new HashSet<string> { selected.Servers[1].Id }, [], false, false);
        Assert(onlyServer.Servers.Count == 1 && !onlyServer.Servers[0].RoutesOnly &&
            onlyServer.Servers[0].Domains.Count == 0 && onlyServer.Settings == null, "server-only selection included unchecked data");
        var onlyMode = UserPackageExchange.SelectImport(identical, new HashSet<string>(), [], true, false);
        var modeWithoutServer = await UserPackageExchange.PlanAsync(new(), onlyMode, false, true, NoAccess, applyPendingRouting: false);
        Assert(modeWithoutServer.Config.Servers.Count == 0 && modeWithoutServer.Skipped.Count > 0,
            "selected routing mode created an unchecked server");
        var invitation = MigaIncomingData.Decode(Invitation());
        Assert(UserPackageExchange.SelectImport(invitation, new HashSet<string>(), [], false, false).Servers.Count == 0,
            "unchecked invitation remained selected");

        var settingsOnly = UserPackageCodec.Decode(UserPackageExchange.ExportSelection(config, new HashSet<ServerEntry>(), [],
            includeRouting: false, includeSettings: true, "System"));
        Assert(settingsOnly.Servers.Count == 0 && (await UserPackageExchange.PlanAsync(local, settingsOnly, false, false, NoAccess))
            .Config.Servers.Count == 1, "settings-only package changed the server list");
        var legacy = UserPackageExchange.ExportSelection(config, new HashSet<ServerEntry> { first }, [route], false, false, "System");
        using var json = JsonDocument.Parse(legacy);
        Assert(json.RootElement.GetProperty("version").GetInt32() == 1, "portable export lost version 1 compatibility");

        var android = UserPackageCodec.Decode(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "user-package-v1.json")));
        Assert(android.Platform == "android" && android.Servers.Count != 0, "version 1 Android import is no longer supported");
        using var temp = new TemporaryConfig();
        var service = temp.Config;
        await service.SaveAsync(local);
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(new OfflineService(), service, dialogs, new TestAccess());
        await model.Initialization;
        var context = await model.ReadExchangeAsync();
        Assert(await model.StageExchangeAsync(context, planned) && (await service.LoadAsync()).TunnelMaxMss == local.TunnelMaxMss &&
            await model.SaveAndApplyConfigurationAsync(), "selected changes were not staged and then saved");
        var saved = await service.LoadAsync();
        Assert(saved.TunnelMaxMss == 1280 && saved.RuleLists.SelectMany(list => list.Domains).SequenceEqual(["first.example"]),
            "preview was saved outside of the main configuration");

        var page = new ConfigurationExchangePage { DataContext = model };
        ((TabControl)page.FindName("ExchangeTabs")).SelectedIndex = 1;
        await page.RefreshAsync();
        Assert(new[] { "ExportSettings", "ExportAllServers", "ExportAllRoutes" }
            .All(name => page.FindName(name) is CheckBox { IsChecked: true }) &&
            page.FindName("SaveExport") is Button { IsEnabled: true }, "export selections were not checked by default");
        string[] exportOptions = ["ExportSettings", "ExportAllServers", "ExportAllRoutes", "ExportRoutingMode"];
        Fire((Button)page.FindName("ClearAllExport"));
        Assert(exportOptions.All(name => page.FindName(name) is CheckBox { IsChecked: false }) &&
            page.FindName("SaveExport") is Button { IsEnabled: false }, "clearing all export selections left data selected");
        Fire((Button)page.FindName("SelectAllExport"));
        Assert(exportOptions.All(name => page.FindName(name) is CheckBox { IsChecked: true }) &&
            page.FindName("SaveExport") is Button { IsEnabled: true }, "selecting all export options omitted data");

        string importPath = Path.Combine(Path.GetDirectoryName(service.ConfigFilePath)!, "select-import.miga");
        await File.WriteAllBytesAsync(importPath, UserPackageCodec.Encode(selected with { Routing = new(selected.Servers[0].Id, true) }));
        await page.LoadImportAsync(importPath);
        string[] importOptions = ["ImportSettings", "ImportAllServers", "ImportAllRoutes", "ImportRoutingMode"];
        Assert(importOptions.All(name => page.FindName(name) is CheckBox { IsChecked: true }), "import selections were not checked by default");
        Fire((Button)page.FindName("ClearAllImport"));
        Assert(importOptions.All(name => page.FindName(name) is CheckBox { IsChecked: false }) &&
            page.FindName("SaveImport") is Button { IsEnabled: false } &&
            ((ItemsControl)page.FindName("ImportChanges")).Items.Count == 0 &&
            page.Notifications.Items.Any(item => item.Message == "Выберите данные для импорта."), "clearing the import selection left a stale save action");
        Fire((Button)page.FindName("SelectAllImport"));
        Assert(importOptions.All(name => page.FindName(name) is CheckBox { IsChecked: true }) &&
            page.FindName("SaveImport") is Button { IsEnabled: true } &&
            ((ItemsControl)page.FindName("ImportChanges")).Items.Count > 0, "selecting all import options did not refresh the preview");
        Fire((Button)page.FindName("ClearAllImport"));
        ((CheckBox)page.FindName("ImportSettings")).IsChecked = true;
        await page.RefreshImportSelectionAsync();
        Assert(page.FindName("SaveImport") is Button { IsEnabled: true } &&
            ((ItemsControl)page.FindName("ImportChanges")).Items.Count > 0, "selecting data did not refresh the import preview");

        var footerConfig = new ClientConfigService(Path.Combine(Path.GetDirectoryName(service.ConfigFilePath)!, "footer-test.json"));
        await footerConfig.SaveAsync(new ClientConfig { Servers = [first], PrimaryProfileId = first.ProfileId! });
        var runningModel = new MainViewModel(new OfflineService { Running = true }, footerConfig, dialogs, new TestAccess());
        await runningModel.Initialization;
        var shell = new MainWindow(runningModel, new NotificationCenter(), dialogs);
        var initialTheme = ThemePreference.Selected;
        try
        {
            var menu = (RadioButton)shell.FindName("NavShare");
            var label = ((StackPanel)menu.Content).Children.OfType<TextBlock>().Single();
            var frame = (Border)shell.FindName("ShellFrame");
            var sidebar = ((Grid)frame.Child).ColumnDefinitions[0];
            var size = new Size(shell.MinWidth, shell.MinHeight);
            var apply = (Button)shell.FindName("ApplyChangesButton");
            var applyPanel = (StackPanel)apply.Parent;
            var projectLink = (System.Windows.Documents.Hyperlink)shell.FindName("ProjectLink");
            var linkText = (TextBlock)projectLink.Parent;
            await shell.Dispatcher.InvokeAsync(() => { }, DispatcherPriority.DataBind);
            Assert(applyPanel.Visibility == Visibility.Visible && apply.Visibility == Visibility.Visible && !apply.IsEnabled,
                "Apply must remain visible and disabled without changes");
            var applyLabel = (TextBlock)apply.Content;
            var compactRefresh = new Button { Style = (Style)shell.FindResource("CompactRefreshButtonStyle") };
            ButtonBase[] iconButtons = [compactRefresh, (Button)shell.FindName("RefreshDiagnosticsStatusButton"),
                (ToggleButton)shell.FindName("MssHelpButton"), (ToggleButton)shell.FindName("DnsHelpButton")];
            foreach (var theme in new[] { "Dark", "Light" })
            {
                ThemePreference.Apply(Application.Current, theme);
                apply.ApplyTemplate();
                Assert(!Equals(apply.Background, shell.FindResource("MigaBrandBrush")) &&
                    Equals(applyLabel.Foreground, shell.FindResource("TextFillColorDisabledBrush")),
                    $"Apply does not use the disabled appearance in {theme} mode");
                foreach (var icon in iconButtons)
                {
                    Assert(icon.Cursor == System.Windows.Input.Cursors.Hand &&
                        icon.Template.Triggers.OfType<MultiTrigger>().Any(trigger =>
                            trigger.Conditions.Any(condition => condition.Property == UIElement.IsMouseOverProperty && Equals(condition.Value, true)) &&
                            trigger.Conditions.Any(condition => condition.Property == UIElement.IsEnabledProperty && Equals(condition.Value, true)) &&
                            trigger.Setters.OfType<Setter>().Any(setter => setter.Property == Border.BackgroundProperty)),
                        $"{icon.Name} must highlight on hover only when enabled and use a hand cursor in {theme} mode");
                }
            }
            Assert(apply.GetBindingExpression(ButtonBase.CommandProperty)?.ParentBinding.Path.Path == nameof(MainViewModel.ApplyConfigurationCommand),
                "Apply is missing the configuration command binding");
            Assert(sidebar.Width.IsAbsolute, "sidebar does not have a fixed width");
            foreach (var section in ((StackPanel)menu.Parent).Children.OfType<RadioButton>())
            {
                section.IsChecked = true;
                frame.Measure(size);
                frame.Arrange(new Rect(size));
                Assert(sidebar.ActualWidth == sidebar.Width.Value, "sidebar width changed after selecting a section");
                var right = label.TranslatePoint(new Point(label.ActualWidth, 0), menu).X;
                Assert(label.ActualWidth > 0 && right <= menu.ActualWidth - menu.Padding.Right,
                    "Import / Export label is clipped at the minimum window width");
                Assert(apply.ActualWidth > 0 && apply.ActualWidth < menu.ActualWidth, "Apply stretches across the full sidebar width");
            }

            ((RadioButton)shell.FindName("NavRoutes")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            runningModel.LogLevel = "debug";
            await shell.Dispatcher.InvokeAsync(() => { }, DispatcherPriority.DataBind);
            Assert(((FrameworkElement)shell.FindName("HomePanel")).Visibility == Visibility.Collapsed,
                "routing navigation did not leave the tunnel page");
            shell.Width = shell.MinWidth;
            shell.Height = shell.MinHeight;
            shell.Opacity = 0;
            shell.ShowActivated = false;
            shell.ShowInTaskbar = false;
            shell.Show();
            var editor = (RoutingEditor)shell.FindName("RoutesPanel");
            shell.UpdateLayout();
            Program.VisualDescendants((StackPanel)editor.FindName("ListRows")).OfType<Button>()
                .First(b => Equals(b.Content, "Редактировать")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            var transfer = (Button)editor.FindName("PickButton");
            foreach (var tabName in new[] { "DomainTab", "AddressTab" })
            {
                ((RadioButton)editor.FindName(tabName)).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                shell.UpdateLayout();
                double arrangedWidth = transfer.ActualWidth;
                transfer.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                double neededWidth = transfer.DesiredSize.Width - transfer.Margin.Left - transfer.Margin.Right;
                Assert(Equals(transfer.Content, "Перенести из списка…") && arrangedWidth > 0 &&
                    neededWidth <= arrangedWidth + 1, $"Transfer button on {tabName} needs {neededWidth} and has {arrangedWidth}");
            }
            Assert(applyPanel.Visibility == Visibility.Visible && apply.IsEnabled, "pending changes did not enable Apply");
            var navigation = (RadioButton)shell.FindName("NavRoutes");
            navigation.IsChecked = true;
            navigation.ApplyTemplate();
            var selectedSurface = (Border)navigation.Template.FindName("PageSurface", navigation);
            foreach (var theme in new[] { "Dark", "Light" })
            {
                ThemePreference.Apply(Application.Current, theme);
                apply.ApplyTemplate();
                var brandBrush = (SolidColorBrush)shell.FindResource("MigaBrandBrush");
                bool light = theme == "Light";
                Assert(brandBrush.Color == (light ? Color.FromRgb(22, 116, 197) : Color.FromRgb(0, 140, 255)),
                    $"Unexpected brand color in {theme} mode");
                Assert(selectedSurface.Background is SolidColorBrush selectedBrush &&
                    selectedBrush.Color == (light ? Color.FromRgb(173, 212, 243) : brandBrush.Color) &&
                    Equals(navigation.Foreground, shell.FindResource(light ? "TextFillColorPrimaryBrush" : "TextOnAccentFillColorSelectedTextBrush")),
                    $"Unexpected active navigation colors in {theme} mode");
                Assert(Equals(apply.Background, brandBrush) &&
                    Equals(applyLabel.Foreground, shell.FindResource("TextOnAccentFillColorSelectedTextBrush")),
                    $"Enabled Apply does not use the brand fill and accent text in {theme} mode");
            }
            Assert(linkText.Parent is StackPanel footer && footer.Orientation == Orientation.Vertical &&
                footer.Children.IndexOf(applyPanel) > footer.Children.IndexOf(linkText), "Apply must be below GitHub");
            var versionText = (TextBlock)shell.FindName("AppVersionText");
            string version = typeof(MainWindow).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!
                .InformationalVersion.Split('+')[0];
            shell.UpdateLayout();
            Assert(versionText.IsVisible && versionText.Text == $"Версия {version}", "The current app version must be visible");
            double versionBottom = versionText.TranslatePoint(new Point(0, versionText.ActualHeight), linkText).Y;
            Assert(versionBottom <= 1, $"The app version ends {versionBottom} DIPs below the top of the GitHub link");
        }
        finally
        {
            shell.Close();
            ThemePreference.Apply(Application.Current, initialTheme);
        }
        Console.WriteLine("Configuration exchange: sidebar label, selective export, preview persistence, defaults and version 1 compatibility passed");
    }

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
            collision.Skipped.Any(change => change.Contains("пересекается с маршрутом")), "merge keeps outside route on range overlap");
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
            fixtureText.Replace("\"version\": 1", "\"version\": 3"),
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
        Assert((await UserPackageExchange.MatchAsync(original, sameId, read)).Rows[0].Reason == "ID записи сервера",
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
                        var confirm = buttons.Single(button => Equals(button.Content, "Импортировать"));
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
                    var disk = await config.LoadAsync();
                    Assert(plan == null && RulePlan.Create(disk).Routes[0].RedirectDomains.SequenceEqual(first.RedirectDomains),
                        "cancel after preview changed local configuration");
                    plan = await UserPackageExchange.PlanAsync(context.Current, package, false, true, read, [0, 0]);
                }
                var target = plan!.Config.Servers[0];
                var routes = RulePlan.Create(plan.Config).Routes;
                Assert(plan.Access.Count == 0 && target.ProfileId == first.ProfileId && target.ConnectionName == first.ConnectionName &&
                    target.ServerIp == first.ServerIp && target.ControlPorts.Start == first.ControlPorts.Start &&
                    routes[0].RedirectIps.Count(rule => rule == "9.9.9.0-9.9.9.255") == 1 &&
                    routes[0].RedirectDomains.Contains("*.example.org") && routes[0].RedirectDomains.Contains("two.example.org") &&
                    routes[0].RedirectDomains.Contains("local.test") == !replace && routes[0].RedirectProcesses.SequenceEqual(first.RedirectProcesses) &&
                    routes[1].RedirectIps.SequenceEqual(outside.RedirectIps) && plan.Config.PrimaryProfileId == first.ProfileId,
                    "2-to-1 union, local credential preservation, routing or out-of-scope profile");
                Assert(await model.StageExchangeAsync(context, plan) && profiles.ImportCount == 0, "2-to-1 import rewrote a credential");
                var current = await model.ReadExchangeAsync();
                var repeated = await UserPackageExchange.PlanAsync(current.Current, package, replace, true, read, [0, 0]);
                Assert(!await model.StageExchangeAsync(current, repeated), "same manual import was not idempotent");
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
        Assert(await rememberedModel.StageExchangeAsync(initial, manual) && await rememberedModel.SaveAndApplyConfigurationAsync(), "manual mapping save failed");
        var reopenedModel = new MainViewModel(new OfflineService(), rememberedConfig, dialogs, profiles);
        await reopenedModel.Initialization;
        var reopened = await reopenedModel.ReadExchangeAsync();
        var automatic = await UserPackageExchange.PlanAsync(reopened.Current, settingsOnly, true, false, read);
        Assert(!await reopenedModel.StageExchangeAsync(reopened, automatic) &&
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
            var unavailable = PackageExchangeWindow.ShareAccess(owner, model, second, () => { });
            unavailable.Show();
            try
            {
                var qr = Elements(unavailable).OfType<Button>().Single(button => Equals(button.Content, "Показать QR-код"));
                Fire(qr);
                Assert(qr.IsEnabled && unavailable.OwnedWindows.Count == 0 && reads.SequenceEqual([second.ProfileId]) &&
                    Elements(unavailable).OfType<NotificationHost>().Single().Center.Items.Any(item =>
                        item.Kind == NotificationKind.Error && item.Message == "Не удалось открыть или передать сохранённый VPN-доступ."),
                    "unavailable access opened a QR or left the action locked");
            }
            finally { unavailable.Close(); }

            var dialog = PackageExchangeWindow.ShareAccess(owner, model, first, () => { });
            dialog.Show();
            try
            {
                var qr = Elements(dialog).OfType<Button>().Single(button => Equals(button.Content, "Показать QR-код"));
                var copy = Elements(dialog).OfType<Button>().Single(button => Equals(button.Content, "Скопировать приглашение"));
                var save = Elements(dialog).OfType<Button>().Single(button => Equals(button.Content, "Сохранить файл…"));
                Assert(qr.IsEnabled && copy.IsEnabled && save.IsEnabled && !Elements(dialog).OfType<RadioButton>().Any() &&
                    Elements(dialog).OfType<TextBlock>().Any(text => text.Text.StartsWith(first.ConnectionName, StringComparison.Ordinal)),
                    "access sharing did not open the requested server directly");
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

            Exception? previewFailure = null;
            _ = owner.Dispatcher.InvokeAsync(() =>
            {
                var dialog = owner.OwnedWindows.Cast<Window>().Single();
                try
                {
                    var mode = Elements(dialog).OfType<ComboBox>().Single(box => box.Name == "PackageApplyMode");
                    Assert(mode.Items.Cast<string>().SequenceEqual(["Дополнить мои настройки", "Заменить настройки серверов из файла"]),
                        "package mode labels");
                    Assert(Elements(dialog).OfType<TextBlock>().Any(text => text.Text.Contains("В файле: основной сервер")),
                        "package routing summary missing");
                    mode.SelectedIndex = 1;
                    Assert(Elements(dialog).OfType<TextBlock>().Any(text => text.Text.Contains("остальные серверы сохранятся")),
                        "replace scope not explicit");
                    var buttons = Elements(dialog).OfType<Button>().ToArray();
                    var confirm = buttons.Single(button => Equals(button.Content, "Импортировать"));
                    Assert(!confirm.IsEnabled, "file can apply without preview");
                    Fire(buttons.Single(button => Equals(button.Content, "Предпросмотр")));
                    Assert(confirm.IsEnabled && Elements(dialog).OfType<ListBox>().Single().Items.Cast<string>()
                        .Any(item => item.Contains("После применения: основной сервер") && item.Contains("режим")),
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
            await model.StageExchangeAsync(context, plan) && profiles.ImportCount == 0 && (await config.LoadAsync()).Servers.Count == 0 &&
            await model.SaveAndApplyConfigurationAsync() && profiles.ImportCount == 1 &&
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
        Assert(await model.StageExchangeAsync(context, plan) && profiles.ImportCount == 0 &&
            (await config.LoadAsync()).Servers.Count == 0 && await model.SaveAndApplyConfigurationAsync(), "first invitation did not wait for Apply");
        var first = await config.LoadAsync();
        var id = first.Servers.Single().ProfileId;
        Assert(first.RoutingMode == "full" && first.FullRoutingProfileId == id &&
            first.PrimaryProfileId == id && model.HomePrimary?.ProfileId == id && !model.HomeSplitEnabled,
            "first invitation did not save the real profile as the first full route");
        Assert(!await model.SetHomeSplitAsync(true) && !model.CanToggleHomeSplit, "split mode was offered without rules");
        var server = model.HomePrimary!;
        var local = new RuleList(Guid.NewGuid().ToString(), "Test", ["old.exe"], [], []);
        model.RuleLists.Add(local);
        server.RuleBinding.Lists[local.Id] = true;
        model.ListsChanged();
        Assert(model.HomeSplitEnabled && model.CanToggleHomeSplit, "adding the first rule did not offer split mode");
        Assert((await config.LoadAsync()).RoutingMode == "full" && await model.SaveAndApplyConfigurationAsync(),
            "the new mode was saved without Apply");
        var split = await config.LoadAsync();
        Assert(split.RoutingMode == "split" && RulePlan.Create(split).Routes.Single().RedirectProcesses.SequenceEqual(["old.exe"]),
            "Apply did not save the first rule and the selected mode");
        model.RuleLists.Remove(local);
        server.RuleBinding.Lists.Remove(local.Id);
        model.ListsChanged();
        Assert(!model.HomeSplitEnabled && !model.CanToggleHomeSplit && (await config.LoadAsync()).RoutingMode == "split",
            "removing the last rule did not stage disabling split mode");
        Assert(await model.SaveAndApplyConfigurationAsync() && (await config.LoadAsync()).RoutingMode == "full",
            "Apply did not save full routing after removing the last rule");

        var prompts = ((TestDialogs)(object)dialogs).Questions;
        int beforeImport = prompts.Count;
        context = await model.ReadExchangeAsync();
        var imported = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(context.Current))!;
        imported.Servers[0].RedirectDomains.Add("first.example");
        Assert(await model.StageExchangeAsync(context, new ExchangePreview(imported, [], [], 0, IncludesRoutingMode: true)) &&
            prompts.Count == beforeImport && !model.HomeSplitEnabled, "imported routing mode was overridden by the first-rule prompt");

        var stagedServer = model.HomePrimary!;
        var staged = model.RuleLists.Single();
        Assert(staged.Domains.SequenceEqual(["first.example"]) && stagedServer.RuleBinding.Lists.Remove(staged.Id) &&
            model.RuleLists.Remove(staged), "could not restore the empty rule list");
        model.ListsChanged();
        context = await model.ReadExchangeAsync();
        var routesOnly = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(context.Current))!;
        routesOnly.Servers[0].RedirectDomains.Add("first.example");
        Assert(await model.StageExchangeAsync(context, new ExchangePreview(routesOnly, [], [], 0)) &&
            prompts.Count == beforeImport + 1 && model.HomeSplitEnabled, "import without routing mode did not ask about split tunneling");

        Assert(await model.RemoveLocalProfileAsync(model.HomePrimary!, false) && (await config.LoadAsync()).Servers.Count == 1 &&
            await model.SaveAndApplyConfigurationAsync() && (await config.LoadAsync()).Servers.Count == 0,
            "profile removal did not wait for Apply");
        Console.WriteLine("First invitation and routing: staged access, first rule prompt, empty rule list and profile removal passed");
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
        Assert(plan.Config.RoutingMode == (existingProfile ? "split" : "full"), "running-service import preview chose the wrong mode");
        var beforeApply = await config.ReadSnapshotAsync();
        Assert(await model.StageExchangeAsync(context, plan) && service.ReloadCount == 0 && profiles.ImportCount == 0 &&
            (await config.ReadSnapshotAsync()).Revision == beforeApply.Revision, "import changed the active configuration before Apply");
        Assert(await model.SaveAndApplyConfigurationAsync() == !reloadFails, "apply outcome did not follow the reload result");
        var saved = await config.ReadSnapshotAsync();
        Assert(service.ReloadCount >= 1 && saved.Config.Servers.Count == (reloadFails ? beforeApply.Config.Servers.Count : existingProfile ? 2 : 1),
            "Apply did not write the import or restore the previous configuration after failure");
        Assert(model.HasUnsavedChanges == reloadFails, "failed apply did not retain the staged import");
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
        Assert(await model.StageExchangeAsync(context, plan) && model.Servers.Contains(draft) &&
            model.SelectedServer == draft && model.HasUnsavedChanges && (await config.LoadAsync()).Servers.Count == 0,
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
        model.Servers.Remove(draft);
        context = await model.ReadExchangeAsync();
        plan = await UserPackageExchange.PlanAsync(context.Current, legacy, false, false, profiles.ExportAccessAsync);
        Assert(await model.StageExchangeAsync(context, plan) && !await model.SaveAndApplyConfigurationAsync(), "stale disk write passed");
        var current = await config.LoadAsync();
        Assert(current.LogLevel == "debug" && current.Servers.Count == 0 &&
            profiles.ImportCount == 1 && profiles.Removed.SequenceEqual([new string('c', 32)]) && service.ReloadCount == 0 && model.HasUnsavedChanges,
            "stale apply did not clean up the new access or preserve the newer config and the open edits");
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
        public List<string> UpdatedPorts { get; } = [];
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
        public Task UpdateControlPortsAsync(string profileId, JsonElement update)
        {
            UpdatedPorts.Add(profileId);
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
