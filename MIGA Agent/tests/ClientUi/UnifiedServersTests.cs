using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;
using MIGA_Agent.Views.Dialogs;

internal static class UnifiedServersTests
{
    internal static async Task RunAsync(string directory)
    {
        var vpn = new ClientConfigService(Path.Combine(directory, "old-vpn.json"));
        await vpn.SaveAsync(new ClientConfig
        {
            Servers = [new ServerEntry
            {
                ProfileId = new string('a', 32), ServerIp = "vpn.example.org", ConnectionName = "По приглашению",
                RedirectProcesses = ["browser.exe"], RedirectIps = ["192.0.2.1"], RedirectDomains = ["one.example.org"]
            }]
        });
        var admin = new AdminConfigService(Path.Combine(directory, "old-admin-servers.json"));
        await admin.SaveAsync([new("Стокгольм", "owned.example.org", "root"), new("Стокгольм", "backup.example.org", "operator")]);
        var oldVpn = await File.ReadAllBytesAsync(vpn.ConfigFilePath);
        var oldAdmin = await File.ReadAllBytesAsync(admin.FilePath);
        var dialogs = DispatchProxy.Create<IDialogService, TestDialogs>();
        var model = new MainViewModel(new InactiveService(), vpn, dialogs);
        await model.Initialization;

        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var notifications = new NotificationCenter();
        var window = new MainWindow(model, notifications, dialogs, admin);
        try
        {
            window.Show();
            Check(window.Title == "MIGA", "the Windows title must use the unified application name");
            var progress = notifications.ShowProgress("Проверка уведомлений");
            Click((RadioButton)window.FindName("NavServers"));
            await LayoutAsync(window);
            Check(Descendants(window).OfType<NotificationHost>().Single().Center.Items.Contains(progress),
                "an operation notification did not survive navigation");
            notifications.Dismiss(progress);
            Check(((FrameworkElement)window.FindName("VpnServersPane")).IsVisible, "VPN pane should be the first server view");
            Check(Descendants(window).OfType<TextBlock>().Any(text => text.IsVisible && text.Text.StartsWith("По приглашению", StringComparison.Ordinal)), "legacy VPN profile lost");
            Capture(window, "servers-vpn.png");

            Click((RadioButton)window.FindName("ManagedServersTab"));
            var host = (ContentControl)window.FindName("ManagedServersPane");
            var panel = (AdminPanel)host.Content;
            var table = (ListView)panel.FindName("VpsTable");
            var details = (ContentControl)panel.FindName("VpsDetails");
            var back = (Hyperlink)panel.FindName("BackToVps");
            var backHost = (TextBlock)panel.FindName("BackToVpsHost");
            var add = (Button)panel.FindName("AddVps");
            var deadline = DateTime.UtcNow.AddSeconds(4);
            while ((!panel.IsEnabled || table.Items.Count != 2) && DateTime.UtcNow < deadline) await Task.Delay(15);
            await LayoutAsync(window);
            Check(table.Items.Count == 2 && host.IsVisible && Window.GetWindow(panel) == window && Application.Current.Windows.Count == 1,
                "management did not load saved records inside the main WPF window");
            Check(((TextBlock)panel.FindName("ProjectLinkFooter")).Visibility == Visibility.Collapsed,
                "embedded VPS management duplicated the sidebar project link");
            Check(((RadioButton)window.FindName("NavServers")).IsChecked == true, "VPS view moved away from Servers");
            var firstCard = (ServerAdministrationCard)table.Items[0];
            var secondCard = (ServerAdministrationCard)table.Items[1];
            var first = firstCard.Ssh!;
            var second = secondCard.Ssh!;
            Check(first.ServerIp == "owned.example.org" && second.ServerSshUser == "operator", "existing SSH settings were lost");
            Check(table.IsVisible && table.Items.Count == 2, "managed VPS table missing");
            Capture(window, "servers-vps-table.png");
            var initialTheme = ThemePreference.Selected;
            var initialResources = resources.ToArray();
            var initialWidth = window.Width;
            try
            {
                resources.Remove(fluent);
                foreach (var theme in new[] { "Light", "Dark" })
                {
                    ThemePreference.Apply(Application.Current, theme);
                    foreach (var width in new[] { 1000d, 855d })
                    {
                        window.Width = width;
                        await LayoutAsync(window);
                        var headers = Descendants(table).OfType<GridViewColumnHeader>().Where(item => item.Content is string).ToArray();
                        Check(headers.Length == ((GridView)table.View).Columns.Count, $"VPS headers missing at {width} in {theme}");
                        foreach (var header in headers)
                        {
                            var surface = Descendants(header).OfType<Border>().First();
                            var title = Descendants(header).OfType<TextBlock>().Single();
                            Check(Equals(surface.Background, header.FindResource("SolidBackgroundFillColorSecondaryBrush")) &&
                                Equals(title.Foreground, header.FindResource("TextFillColorPrimaryBrush")),
                                $"VPS header colors did not use Fluent resources at {width} in {theme}");
                        }
                    }
                }
            }
            finally
            {
                ThemePreference.Apply(Application.Current, initialTheme);
                resources.Clear();
                foreach (var resource in initialResources)
                    resources.Add(resource);
                window.Width = initialWidth;
            }
            await CheckSshOutcomesAsync(dialogs, window, table, details, back);
            await CheckSshSettingsPatchAsync(dialogs);
            await CheckCardSshVisibilityAsync(dialogs, window, table, details, back);
            await CheckFullRemovalChoiceAsync(window);
            await CheckInvitationsLayoutAsync(window);
            await CheckInvitationLimitsAsync(window);
            await CheckVpsMenuLayoutAsync(window, table, secondCard);
            Check(Descendants(table).OfType<Button>().Any(button => ReferenceEquals(button.DataContext, secondCard) &&
                Equals(button.Content, "Подключиться по SSH")), "VPS row does not expose SSH entry");
            var actions = Descendants(table).OfType<Button>().Single(button => ReferenceEquals(button.DataContext, secondCard) && Equals(button.Content, "⋯"));
            var row = table.ItemContainerGenerator.ContainerFromItem(secondCard) as ListViewItem
                ?? throw new InvalidOperationException("VPS row container missing");
            table.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
                { RoutedEvent = Control.MouseDoubleClickEvent, Source = actions });
            Check(table.IsVisible, "double-clicking the row menu should not open the card");
            table.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
                { RoutedEvent = Control.MouseDoubleClickEvent, Source = row });
            await LayoutAsync(window);
            Check(details.IsVisible && ReferenceEquals(details.Content, secondCard) && !second.IsSshConnected,
                "double-click should open the exact row without connecting via SSH");
            back.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await LayoutAsync(window);
            actions.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            Check(actions.ContextMenu.Items.OfType<MenuItem>().All(item => !Equals(item.Header, "Проверить права на управление")),
                "VPS menu offers a second authentication entry");
            ((MenuItem)actions.ContextMenu.Items[0]).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            actions.ContextMenu.IsOpen = false;
            Check(details.IsVisible && ReferenceEquals(details.Content, secondCard), "VPS row menu opened wrong server");
            await LayoutAsync(window);
            Check(!first.CanManageInstalled && !second.CanManageInstalled &&
                !Descendants(panel).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "Приглашения")),
                "administrative controls visible without verified access");
            foreach (double width in new[] { 1000d, 855d })
            {
                window.Width = width;
                window.Height = 570;
                await LayoutAsync(window);
                Check(backHost.IsVisible && !table.IsVisible && !add.IsVisible &&
                    !Descendants(panel).OfType<TabControl>().Any(item => item.IsVisible), "detail view contains VPS list controls");
                var labels = Descendants(details).OfType<TextBlock>().Where(item => item.IsVisible).Select(item => item.Text).ToArray();
                Check(labels.Contains("Стокгольм") && labels.Contains("backup.example.org:22") &&
                    !labels.Contains("owned.example.org:22"), "the card mixed two records with the same name");
                Capture(window, $"servers-vps-details-{width:0}.png");
            }
            back.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await LayoutAsync(window);
            Check(table.IsVisible && add.IsVisible && !backHost.IsVisible && ReferenceEquals(table.SelectedItem, secondCard),
                "К списку did not restore the exact VPS list row");
            var ssh = Descendants(table).OfType<Button>().Single(button =>
                ReferenceEquals(button.DataContext, firstCard) && Equals(button.Content, "Подключиться по SSH"));
            ssh.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(details.Content, firstCard) &&
                Keyboard.FocusedElement is PasswordBox { Name: "VpsSshPassword" }, "SSH entry targeted the wrong card or field");
            back.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await LayoutAsync(window);
            var adminAfterNavigation = await File.ReadAllBytesAsync(admin.FilePath);
            Check(oldAdmin.SequenceEqual(adminAfterNavigation), "opening and returning rewrote existing VPS settings");
            add.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(table.Items.Count == 2 && details.Content is ServerAdministrationCard { Ssh.IsDraft: true } && !add.IsVisible,
                "adding a server should open a draft outside the list");
            var draft = ((ServerAdministrationCard)details.Content).Ssh ?? throw new InvalidOperationException("draft card missing");
            draft.ConnectionName = "Отменённый сервер";
            draft.ServerIp = "cancelled.example.org";
            ((IInvokeProvider)new HyperlinkAutomationPeer(back).GetPattern(PatternInterface.Invoke)!).Invoke();
            await LayoutAsync(window);
            var adminAfterDiscard = await File.ReadAllBytesAsync(admin.FilePath);
            Check(table.IsVisible && table.Items.Count == 2 && ReferenceEquals(table.SelectedItem, firstCard) &&
                oldAdmin.SequenceEqual(adminAfterDiscard), "returning to the list saved the draft or lost the previous selection");

            var draftTransport = DispatchProxy.Create<ISshManager, SimulatedSsh>();
            var rejectedLogin = (SimulatedSsh)(object)draftTransport;
            rejectedLogin.Outcome = "auth";
            panel.CreateSshManager = () => draftTransport;
            add.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            var newServer = ((ServerAdministrationCard)details.Content).Ssh ?? throw new InvalidOperationException("new server card missing");
            var addAndConnect = Descendants(details).OfType<Button>().Single(button =>
                button.IsVisible && Equals(button.Content, "Добавить и подключиться по SSH"));
            Check(!Descendants(details).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "Сохранить сервер")),
                "the draft exposes a separate save action");
            addAndConnect.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            Check(table.Items.Count == 2 && newServer.IsDraft, "an incomplete draft was added to the list");
            first.ConnectionName = "Несохранённая правка";
            newServer.ServerIp = "confirmed.example.org";
            newServer.ServerSshPassword = "synthetic";
            addAndConnect.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            for (int attempt = 0; panel.IsBusy && attempt < 100; attempt++) await Task.Delay(20);
            Check(table.Items.Count == 3 && ReferenceEquals(((ServerAdministrationCard)table.Items[2]).Ssh, newServer) && !newServer.IsDraft, "confirmation did not add the server");
            Check(rejectedLogin.ConnectCalls == 1 && !newServer.IsSshConnected && newServer.SshRowStatus == "Не удалось подключиться по SSH",
                "the draft did not attempt SSH or did not report the rejected login");
            var confirmedEntries = await admin.LoadAsync();
            Check(confirmedEntries.Count == 3 && confirmedEntries[0].Name == "Стокгольм" &&
                confirmedEntries[2].Host == "confirmed.example.org", "confirmation did not persist only the selected server");
            first.ConnectionName = confirmedEntries[0].Name;
            first.MarkClean();
            newServer.ConnectionName = "Новое имя";
            await LayoutAsync(window);
            var save = Descendants(details).OfType<Button>().Single(button => button.IsVisible && Equals(button.Content, "Сохранить сервер"));
            save.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            for (int attempt = 0; panel.IsBusy && attempt < 100; attempt++) await Task.Delay(20);
            Check((await admin.LoadAsync())[2].Name == "Новое имя" && !newServer.IsDirty,
                "saving the card did not immediately persist the changed name");
            back.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(((ServerAdministrationCard)table.SelectedItem).Ssh, newServer), "return did not select the confirmed server");
            add.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            var duplicate = ((ServerAdministrationCard)details.Content).Ssh!;
            duplicate.ServerIp = "CONFIRMED.example.org.";
            duplicate.ServerSshUser = newServer.ServerSshUser;
            duplicate.ServerSshPassword = "synthetic";
            Descendants(details).OfType<Button>().Single(button => button.IsVisible &&
                Equals(button.Content, "Добавить и подключиться по SSH")).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            Check(duplicate.IsDraft && table.Items.Count == 3 && (await admin.LoadAsync()).Count == 3 && rejectedLogin.ConnectCalls == 1,
                "a duplicate SSH endpoint was saved or used for authentication");
            back.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await LayoutAsync(window);
            Click((RadioButton)window.FindName("VpnServersTab"));
            Check(!host.IsVisible && ((FrameworkElement)window.FindName("VpnServersPane")).IsVisible, "VPN view could not be reopened");
            await CheckStalledInstallTransferAsync(window, notifications);
        }
        finally
        {
            window.Close();
            resources.Remove(pages);
            resources.Remove(fluent);
        }

        using (admin.AcquireEditorLock()) { }
        var reopenedVpn = await File.ReadAllBytesAsync(vpn.ConfigFilePath);
        var reopenedAdmin = await admin.LoadAsync();
        Check(oldVpn.SequenceEqual(reopenedVpn) && reopenedAdmin.Count == 3 &&
            reopenedAdmin[0].Host == "owned.example.org" && reopenedAdmin[1].Host == "backup.example.org" &&
            reopenedAdmin[2].Host == "confirmed.example.org",
            "only the confirmed VPS should persist alongside existing settings");
        var emptyAdmin = new AdminConfigService(Path.Combine(directory, "first-admin.json"));
        Check((await emptyAdmin.LoadAsync(vpn.ConfigFilePath)).Count == 0, "a VPN-only profile must not become an SSH record");
        await CheckPerServerRightsAsync(dialogs);
        await CheckSavedSshPasswordAsync(dialogs, directory);
        Console.WriteLine("Unified Servers: one WPF window, preserved VPN and Admin data, no SSH for VPN-only profiles, and per-server rights passed");
    }

    private static async Task CheckStalledInstallTransferAsync(MainWindow window, NotificationCenter notifications)
    {
        var created = new List<string>();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var transfer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var manager = DispatchProxy.Create<ISshManager, SimulatedSsh>();
        var ssh = (SimulatedSsh)(object)manager;
        ssh.Outcome = "clean";
        ssh.Upload = () => { started.TrySetResult(); return transfer.Task; };
        var server = new ManagedServerViewModel(new DialogService(notifications), manager, _ => Task.FromResult(false))
        {
            ServerIp = "owned.example.org", ServerSshUser = "root", ServerSshPassword = "synthetic"
        };
        try
        {
            foreach (string name in new[] { "miga_server", "install.sh", "install-v2.sh", "prepare-dependencies.sh" })
            {
                var path = Path.Combine(AppContext.BaseDirectory, name);
                if (File.Exists(path)) continue;
                await File.WriteAllTextAsync(path, "synthetic test asset");
                created.Add(path);
            }
            await server.ToggleSshCommand.ExecuteAsync(null);
            var install = typeof(ManagedServerViewModel).GetMethod("InstallProtocolV2Async", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var operation = (Task)install.Invoke(server, ["eth0"])!;
            try
            {
                await started.Task.WaitAsync(TimeSpan.FromSeconds(3));
                var notification = notifications.Items.Single(item => item.Kind == NotificationKind.Progress);
                Check(notification.Message.Contains("miga_server по SFTP"), "the upload notification did not identify the current file");
                Click((RadioButton)window.FindName("NavTunnel"));
                await LayoutAsync(window).WaitAsync(TimeSpan.FromSeconds(3));
                Check(((FrameworkElement)window.FindName("HomePanel")).IsVisible && !operation.IsCompleted &&
                    notifications.Items.Contains(notification), "a stalled upload blocked navigation or lost its notification");
                transfer.TrySetException(new System.TimeoutException("Тест: SFTP не отвечает"));
                await operation.WaitAsync(TimeSpan.FromSeconds(3));
                Check(notification.Kind == NotificationKind.Error && ssh.InstallCleanups == 1,
                    "transfer timeout did not complete the notification and clean staging");
            }
            finally
            {
                transfer.TrySetCanceled();
                await operation.WaitAsync(TimeSpan.FromSeconds(3));
            }
        }
        finally
        {
            server.DisconnectSsh();
            foreach (var path in created) File.Delete(path);
        }
    }

    private static ServerAdministrationCard Card(ManagedServerViewModel server)
    {
        var card = new ServerAdministrationCard(null);
        card.Update([server], []);
        return card;
    }

    private static async Task CheckCardSshVisibilityAsync(IDialogService dialogs, Window window, ListView table,
        ContentControl details, Hyperlink back)
    {
        const string host = "owned.example.org";
        const string user = "test";
        var ssh = DispatchProxy.Create<ISshManager, SimulatedSsh>();
        var transport = (SimulatedSsh)(object)ssh;
        var binding = new VerifiedVpsManagement(host, new string('A', 64), host, 22, user, transport.Fingerprint!);
        var server = new ManagedServerViewModel(dialogs, ssh, _ => Task.FromResult(false))
        {
            ServerIp = host, ServerSshUser = user, ServerSshPassword = "synthetic"
        };
        server.LoadManagementBinding(new("Test", host, user, binding, AcceptedManagement: binding));
        server.MarkClean();
        var original = table.ItemsSource;
        try
        {
            var card = Card(server);
            table.ItemsSource = new[] { card };
            await LayoutAsync(window);
            var row = table.ItemContainerGenerator.ContainerFromItem(card) as ListViewItem
                ?? throw new InvalidOperationException("VPS row container missing");
            table.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
                { RoutedEvent = Control.MouseDoubleClickEvent, Source = row });
            await LayoutAsync(window);

            Button SshButton(string caption) => Descendants(details).OfType<Button>()
                .Single(button => button.IsVisible && Equals(button.Content, caption));

            int VisibleManagementActions()
            {
                var children = Descendants(details).OfType<FrameworkElement>().Where(element => element.IsVisible).ToArray();
                return children.OfType<Button>().Count(button => button.Command == server.ManageClientsCommand ||
                    button.Command == server.OpenDiagnosticsCommand || button.Command == server.CheckCardStatusCommand) +
                    children.OfType<Expander>().Count(item => Equals(item.Header, "Технические настройки")) +
                    children.OfType<GroupBox>().Count(item => Equals(item.Header, "Удаление с сервера"));
            }

            var connect = SshButton("Подключиться по SSH");
            Check(VisibleManagementActions() == 0 && transport.ConnectCalls == 0,
                "a previously bound card should wait for explicit SSH connection");
            connect.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);

            var disconnect = SshButton("Отключить SSH");
            Check(server.CanManageInstalled && VisibleManagementActions() == 5 && transport.ConnectCalls == 1,
                "explicit SSH connection should show the verified management actions");
            Check(Descendants(details).OfType<Button>().Any(button => button.IsVisible &&
                Equals(button.Content, "Подключить это устройство")),
                "the card should name the action for this device");
            disconnect.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);

            Check(SshButton("Подключиться по SSH").IsVisible && VisibleManagementActions() == 0 &&
                !server.IsSshConnected && transport.ConnectCalls == 1,
                "disconnecting should restore only the SSH connect entry");

            server.ServerSshPassword = "synthetic";
            SshButton("Подключиться по SSH").RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(server.IsSshConnected, "explicit reconnect should restore the session");
            ssh.Disconnect();
            await server.CheckCardStatusCommand.ExecuteAsync(null);
            await LayoutAsync(window);
            Check(!server.IsSshConnected && VisibleManagementActions() == 0 && transport.ConnectCalls == 2,
                "refresh after a dropped SSH session must not silently reconnect");
        }
        finally
        {
            server.DisconnectSsh();
            back.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            table.ItemsSource = original;
            await LayoutAsync(window);
        }
    }

    private static async Task CheckSshSettingsPatchAsync(IDialogService dialogs)
    {
        var transport = DispatchProxy.Create<ISshManager, SimulatedSsh>();
        var fake = (SimulatedSsh)(object)transport;
        fake.ManagedDns = "192.0.2.53";
        fake.ManagedLog = "info";
        using (transport)
        {
            const string host = "owned.example.org";
            var server = new ManagedServerViewModel(dialogs, transport, _ => Task.FromResult(false))
            {
                ServerIp = host, ServerSshUser = "root", ServerSshPassword = "synthetic",
                AcceptedManagement = new(host, new string('A', 64), host, 22, "root", fake.Fingerprint!)
            };
            await server.ToggleSshCommand.ExecuteAsync(null);
            Check(server.CanManageInstalled && server.DnsServer == fake.ManagedDns && server.ServerLogLevel == "info",
                "SSH settings were unavailable after authenticating the VPS");

            server.DnsServer = "192.0.2.54";
            fake.ManagedLog = "debug";
            fake.SettingsRevision = 1;
            await server.CheckCardStatusCommand.ExecuteAsync(null);
            Check(server.DnsServer == "192.0.2.54" && server.ServerLogLevel == "debug",
                "Refreshing the SSH card changed the DNS draft or retained the stale log level");
            fake.LoseNextSettingsReply = true;
            await server.ApplyServerSettingsCommand.ExecuteAsync(null);
            var patch = fake.SettingsMutations.Single();
            Check(patch.Contains("--dns-server '192.0.2.54'", StringComparison.Ordinal) &&
                patch.Contains("--revision '1'", StringComparison.Ordinal) &&
                !patch.Contains("--log-level", StringComparison.Ordinal) && fake.ManagedLog == "debug" &&
                fake.ManagedDns == "192.0.2.54" && fake.SettingsEffects == 1,
                "The first attempt must update DNS once and preserve the newer log level");
            fake.ManagedLog = "warning";
            ++fake.SettingsRevision;
            await server.CheckCardStatusCommand.ExecuteAsync(null);
            int reads = fake.SettingsReads;
            await server.ApplyServerSettingsCommand.ExecuteAsync(null);
            Check(fake.SettingsMutations.SequenceEqual([patch, patch]) && fake.SettingsEffects == 1 &&
                fake.SettingsReads == reads && fake.ManagedLog == "warning" && server.ServerLogLevel == "warning",
                "Retrying after a lost reply must use the original ID and fields and preserve a later unrelated change");

            server.DnsServer = "192.0.2.55";
            fake.ManagedDns = "192.0.2.56";
            ++fake.SettingsRevision;
            await server.CheckCardStatusCommand.ExecuteAsync(null);
            await server.ApplyServerSettingsCommand.ExecuteAsync(null);
            Check(fake.SettingsMutations.Count == 2 && fake.ManagedDns == "192.0.2.56" && server.DnsServer == "192.0.2.55",
                "The SSH card must preserve a dirty field and reject a conflict on the same field");
        }
        Console.WriteLine("SSH settings repeat the original patch after a lost reply, preserve unrelated fields and detect same-field conflicts");
    }

    private static async Task CheckInvitationsLayoutAsync(Window owner)
    {
        var ssh = DispatchProxy.Create<ISshManager, SimulatedSsh>();
        var transport = (SimulatedSsh)(object)ssh;
        transport.InvitationPage = """{"clients":[],"next":null}""";
        var dialog = new ProtocolV2ClientsWindow(ssh, _ => Task.CompletedTask, server: "Test") { Owner = owner };
        dialog.Show();
        try
        {
            await LayoutAsync(dialog);
            var list = Descendants(dialog).OfType<ListBox>().Single();
            var empty = Descendants(dialog).OfType<TextBlock>().Single(block => block.Text == "Приглашений пока нет");
            var buttons = Descendants(dialog).OfType<Button>().ToArray();
            var issue = buttons.Single(button => Equals(button.Content, "Выдать доступ"));
            var refresh = buttons.Single(button => System.Windows.Automation.AutomationProperties.GetName(button) == "Обновить список");
            var title = Descendants(dialog).OfType<TextBlock>().Single(block => block.Text == "Список приглашений");
            var icon = Descendants(refresh).OfType<Viewbox>().Single(frame => frame.Name == "RefreshIconFrame");
            Check(ReferenceEquals(refresh.Parent, title.Parent) && icon.ActualWidth == 12 && icon.ActualHeight == 12,
                "the invitations list should use the compact refresh icon next to its title");
            Check(dialog.Title == "Приглашения — Test" && list.Items.Count == 0 && empty.IsVisible &&
                Descendants(dialog).OfType<TextBlock>().All(block => block.Text != "Готово"),
                "empty invitations should show a specific message without an idle status");
            double initialHeight = list.ActualHeight;
            dialog.Height += 60;
            await LayoutAsync(dialog);
            Check(list.ActualHeight >= initialHeight + 50 && list.ActualHeight > 200,
                "the invitations list should use the available height");

            transport.InvitationPage = """{"clients":[{"id":"fixture","name":"Laptop","limit":1,"sessions":0}],"next":null}""";
            refresh.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(dialog);
            Check(list.Items.Count == 1 && !empty.IsVisible, "refresh should replace the empty message with the fetched invitation");
            list.SelectedIndex = 0;
            Check(Equals(issue.Content, "Новое приглашение"), "the new invitation action should describe switching to creation");
            issue.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            Check(list.SelectedIndex == -1 && Equals(issue.Content, "Выдать доступ"),
                "starting a new invitation should clear the selection and restore the issue action");
        }
        finally { dialog.Close(); }
    }

    private static async Task CheckInvitationLimitsAsync(Window owner)
    {
        const string page = """
            {"clients":[{"id":"a","name":"Laptop","limit":3,"sessions":0},
            {"id":"b","name":"Workstation","limit":4294967295,"sessions":0}],"next":null}
            """;
        var transport = DispatchProxy.Create<ISshManager, SimulatedSsh>();
        var ssh = (SimulatedSsh)(object)transport;
        ssh.InvitationPage = page;
        using (transport)
        {
            await VerifyAsync(new ProtocolV2ClientsWindow(transport, _ => Task.CompletedTask),
                () => ssh.InvitationMutations.Count);
            Check(ssh.InvitationMutations.Single().Contains("--limit '4294967294'", StringComparison.Ordinal),
                "SSH did not send a UInt32 invitation limit");
        }

        var vpn = new List<uint>();
        ServerAdminRequest request = (_, scope, operation, fields) =>
        {
            string reply = (scope, operation) switch
            {
                ("client", "capabilities") => """{"management":1}""",
                ("client", "list") => page,
                ("settings", "get") => """{"max_sessions":64}""",
                ("client", "update") => ReadMutation(fields!),
                _ => throw new InvalidOperationException("Unexpected administration request")
            };
            using var document = System.Text.Json.JsonDocument.Parse(reply);
            return Task.FromResult(document.RootElement.Clone());
        };
        await VerifyAsync(new ProtocolV2ClientsWindow(request, _ => Task.CompletedTask), () => vpn.Count);
        Check(vpn.Single() == uint.MaxValue - 1, "VPN administration did not send a UInt32 invitation limit");
        Console.WriteLine("SSH and VPN invitation editors accept UInt32 limits and reject out-of-range input");

        string ReadMutation(IReadOnlyDictionary<string, object?> fields)
        {
            vpn.Add(System.Text.Json.JsonSerializer.SerializeToElement(fields).GetProperty("limit").GetUInt32());
            return """{"ok":true}""";
        }

        async Task VerifyAsync(ProtocolV2ClientsWindow dialog, Func<int> sent)
        {
            dialog.Owner = owner;
            dialog.Show();
            try
            {
                await LayoutAsync(dialog);
                var list = Descendants(dialog).OfType<ListBox>().Single();
                var limit = (TextBox)Descendants(dialog).OfType<Label>()
                    .Single(label => Equals(label.Content, "Лимит подключений (0 — общий)")).Target;
                var update = Descendants(dialog).OfType<Button>().Single(button => Equals(button.Content, "Сохранить изменения"));
                Check(list.Items.Count == 2, "an invitation with UInt32.MaxValue hid the list");
                list.SelectedIndex = 0;
                Check(limit.Text == "3", "ordinary limits must still load");
                list.SelectedIndex = 1;
                Check(limit.Text == "4294967295", "UInt32.MaxValue did not load into the editor");
                limit.Text = "4294967296";
                update.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                await LayoutAsync(dialog);
                Check(sent() == 0, "an invalid limit above UInt32.MaxValue was submitted");
                limit.Text = "4294967294";
                update.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                await LayoutAsync(dialog);
                Check(sent() == 1, "a valid limit above Int32.MaxValue was not submitted");
            }
            finally { dialog.Close(); }
        }
    }

    private static async Task CheckFullRemovalChoiceAsync(Window owner)
    {
        const string host = "server.example.org";
        var standard = new ServerLifecycle.Result("preview", Host: host, Files: ["/etc/miga/config.json"], Token: new string('a', 64));
        var full = standard with { Directories = ["/var/lib/miga", "/var/backups/miga-update-fixture"], Token = new string('b', 64) };
        int previews = 0;
        var dialog = new RemoveMigaWindow(host, standard, () =>
        {
            previews++;
            return Task.FromResult(full);
        }) { Owner = owner };
        var exercise = owner.Dispatcher.InvokeAsync(() =>
        {
            try
            {
                var checkbox = Descendants(dialog).OfType<CheckBox>().Single();
                var confirmation = Descendants(dialog).OfType<TextBox>().Single();
                var remove = Descendants(dialog).OfType<Button>().Single(button => Equals(button.Content, "Удалить службу с сервера"));
                Check(checkbox.IsChecked == false && !remove.IsEnabled && previews == 0, "standard removal must be the default");
                checkbox.IsChecked = true;
                Check(previews == 1 && !remove.IsEnabled &&
                    Descendants(dialog).OfType<TextBlock>().Any(block => block.Text.Contains("/var/lib/miga")),
                    "full removal must load its own preview and still need address confirmation");
                confirmation.Text = host;
                Check(remove.IsEnabled, "a confirmed full removal with a preview should be available");
                remove.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            }
            finally { if (dialog.IsVisible) dialog.Close(); }
        }, DispatcherPriority.ApplicationIdle);
        bool? confirmed = dialog.ShowDialog();
        await exercise;
        Check(confirmed == true && dialog.FullRemoval && dialog.Token == full.Token,
            "full removal must use the token from its own preview");

    }

    private static async Task CheckVpsMenuLayoutAsync(Window window, ListView table, ServerAdministrationCard row)
    {
        var rowButtons = Descendants(table).OfType<Button>().Where(button => ReferenceEquals(button.DataContext, row)).ToArray();
        var primary = rowButtons.Single(button => Equals(button.Content, "Подключиться по SSH"));
        var menu = rowButtons.Single(button => Equals(button.Content, "⋯"));
        const string longLabel = "Подключиться по SSH и открыть управление выбранным сервером";
        primary.Content = longLabel;
        primary.FontSize = 17;
        try
        {
            foreach (double width in new[] { 1000d, window.MinWidth })
            {
                window.Width = width;
                await LayoutAsync(window);
                Capture(window, $"servers-vps-long-action-{width:0}.png");
                var label = Descendants(primary).OfType<TextBlock>().Single(block => Equals(block.Text, longLabel));
                Check(label.ActualHeight > label.FontSize * 1.5 && Equals(primary.ToolTip, longLabel),
                    "long action did not wrap or provide its full tooltip");
                Check(menu.ActualWidth >= 36 && menu.ActualHeight >= 32, "VPS menu hit area shrank with long caption");
                foreach (double x in new[] { 2d, menu.ActualWidth / 2, menu.ActualWidth - 2 })
                {
                    var point = menu.TranslatePoint(new Point(x, menu.ActualHeight / 2), window);
                    var hit = window.InputHitTest(point) as DependencyObject;
                    while (hit is Visual && hit != menu) hit = VisualTreeHelper.GetParent(hit);
                    Check(hit == menu, $"VPS menu is clipped or covered at {width:0} DIP");
                }
                window.Activate();
                Check(Keyboard.Focus(menu) == menu, "VPS menu cannot take keyboard focus");
                var invoke = (IInvokeProvider)new ButtonAutomationPeer(menu).GetPattern(PatternInterface.Invoke)!;
                invoke.Invoke();
                await LayoutAsync(window);
                Check(menu.ContextMenu is { IsOpen: true } opened && ReferenceEquals(opened.PlacementTarget, menu) &&
                    opened.Items.OfType<MenuItem>().Any(item => Equals(item.Header, "Открыть управление")),
                    "VPS menu invocation opened no menu or selected the wrong row");
                menu.ContextMenu.IsOpen = false;
                await LayoutAsync(window);
            }
        }
        finally
        {
            primary.ClearValue(ContentControl.ContentProperty);
            primary.ClearValue(Control.FontSizeProperty);
            window.Width = 1000;
            await LayoutAsync(window);
        }
        Console.WriteLine("VPS row menu: long caption wraps, fixed hit zone, keyboard focus and invocation at 1000 and minimum width passed");
    }

    private static async Task CheckSshOutcomesAsync(IDialogService dialogs, Window window, ListView table,
        ContentControl details, Hyperlink back)
    {
        var rows = new List<ManagedServerViewModel>();
        var cardStatuses = new List<string>();
        SimulatedSsh? installTransport = null;
        foreach (var (outcome, ssh, rights, cardStatus, checks) in new[]
        {
            ("auth", "Не удалось подключиться по SSH", "Права на управление не проверены", "Права на управление не проверены", 0),
            ("denied", "SSH подключён", "Недостаточно прав", "Недостаточно прав\nДля этой операции войдите по SSH с правами root.", 1),
            ("installed", "SSH подключён", "Управление доступно", "Управление доступно\nОбнаружена служба 1.3.0.1 · работает", 1),
            ("clean", "SSH подключён", "Служба не установлена · Есть права на установку", "Служба не установлена · Есть права на установку", 1),
            ("technical", "SSH подключён", "Не удалось проверить права на управление", "Не удалось проверить службу", 1),
            ("incomplete", "SSH подключён", "Не удалось проверить права на управление",
                "Обнаружены остатки или неполная установка службы. Проверьте её в диагностике перед дальнейшими действиями.", 1)
        })
        {
            var transport = DispatchProxy.Create<ISshManager, SimulatedSsh>();
            var fake = (SimulatedSsh)(object)transport;
            fake.Outcome = outcome;
            if (outcome == "clean") installTransport = fake;
            var server = new ManagedServerViewModel(dialogs, transport, _ => Task.FromResult(false))
                { ServerIp = outcome + ".example", ServerSshUser = "test", ServerSshPassword = "synthetic" };
            await server.ToggleSshCommand.ExecuteAsync(null);
            Check(server.SshRowStatus == ssh && server.ManagementCheckStatus == rights &&
                fake.ConnectCalls == 1 && fake.InspectCalls == checks && fake.RecoverCalls == 0,
                $"SSH outcome {outcome} reported the wrong row status or repeated login");
            Check(server.CanInstallFromSsh == (outcome == "clean") && !server.CanIssueDevice && !server.CanManageInstalled &&
                (outcome != "denied" || !server.ShowServerLifecycleAction), $"SSH outcome {outcome} allowed an unsupported administrative action");
            rows.Add(server);
            cardStatuses.Add(cardStatus);
        }
        var existing = table.ItemsSource;
        try
        {
            var cards = rows.ToDictionary(server => server, Card);
            table.ItemsSource = cards.Values;
            await LayoutAsync(window);
            foreach (var server in rows)
            {
                var labels = Descendants(table).OfType<TextBlock>().Where(text => text.IsVisible && ReferenceEquals(text.DataContext, cards[server])).ToArray();
                Check(labels.Any(text => text.Text == server.SshRowStatus) && labels.Any(text => text.Text == server.ManagementCheckStatus),
                    "an outcome was shown outside its VPS row");
            }
            Capture(window, "servers-vps-ssh-outcomes.png");
            var connected = rows[2];
            var open = Descendants(table).OfType<Button>().Single(button =>
                ReferenceEquals(button.DataContext, cards[connected]) && Equals(button.Content, "Открыть управление"));
            open.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(details.Content, cards[connected]) && connected.IsSshConnected &&
                !Descendants(details).OfType<TextBlock>().Any(block => block.IsVisible && Equals(block.Text, "••••••••")),
                "opening a connected row changed its session or indicated a nonexistent saved password");
            connected.HasSavedSshPassword = true;
            var initialWidth = window.Width;
            foreach (double width in new[] { 1000d, 855d })
            {
                window.Width = width;
                await LayoutAsync(window);
                var input = Descendants(details).OfType<TextBox>().First(box => box.IsVisible);
                var edit = Descendants(details).OfType<Button>().Single(button => button.IsVisible && Equals(button.Content, "Изменить"));
                var inputTop = input.TranslatePoint(new Point(), details).Y;
                var editTop = edit.TranslatePoint(new Point(), details).Y;
                Capture(window, $"servers-admin-saved-ssh-{width:0}.png");
                Check(Math.Abs(inputTop - editTop) <= 1 && Math.Abs(input.ActualHeight - edit.ActualHeight) <= 1 && !edit.IsEnabled,
                    $"saved SSH password edit at {width:0} DIP: input y={inputTop}, height={input.ActualHeight}; edit y={editTop}, height={edit.ActualHeight}, enabled={edit.IsEnabled}");
            }
            window.Width = initialWidth;
            connected.HasSavedSshPassword = false;
            foreach (var (server, cardStatus) in rows.Zip(cardStatuses))
            {
                details.Content = cards[server];
                await LayoutAsync(window);
                var labels = Descendants(details).OfType<TextBlock>().Where(block => block.IsVisible).ToArray();
                var status = labels.Single(block => block.Inlines.OfType<Run>().Any(run =>
                    run.GetBindingExpression(Run.TextProperty)?.ParentBinding.Path?.Path == nameof(ManagedServerViewModel.CardStatus)));
                Check(labels.Any(block => block.Text == server.SshRowStatus) &&
                    status.Inlines.OfType<Run>().Single(run => run.GetBindingExpression(Run.TextProperty) != null).Text == cardStatus,
                    $"unexpected statuses in the card for {server.ServerIp}");
                if (server.ShowVpsActions)
                {
                    var refresh = Descendants(details).OfType<Button>().Single(button => button.Command == server.CheckCardStatusCommand);
                    var inline = status.Inlines.OfType<InlineUIContainer>().Single();
                    var icon = Descendants(refresh).OfType<Viewbox>().Single(frame => frame.Name == "RefreshIconFrame");
                    double centerY = refresh.TranslatePoint(new Point(0, refresh.ActualHeight / 2), status).Y;
                    Check(refresh.IsVisible && ReferenceEquals(inline.Child, refresh) && inline.BaselineAlignment == BaselineAlignment.Center &&
                        icon.ActualWidth == 12 && icon.ActualHeight == 12 &&
                        (!cardStatus.Contains('\n') || centerY > status.ActualHeight / 2),
                        "server refresh should use a 12 DIP icon aligned with the last status line");
                }
            }
            var clean = rows.Single(server => server.CanInstallFromSsh);
            details.Content = cards[clean];
            await LayoutAsync(window);
            var inspectSelection = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = Application.Current.Windows.OfType<ServerInterfaceWindow>().Single();
                try
                {
                    var options = Descendants(dialog).OfType<ComboBox>().Single();
                    Check(!options.IsEditable && options.Items.Cast<string>().SequenceEqual(["Автоматически", "ens3", "eth0"]) &&
                        Equals(options.SelectedItem, "Автоматически") && dialog.SelectedInterface == string.Empty,
                        "interface selection did not use the server choices and automatic default");
                    options.SelectedItem = "eth0";
                    Check(dialog.SelectedInterface == "eth0", "the selected interface was not passed to the installer");
                }
                finally { dialog.Close(); }
            }, DispatcherPriority.ApplicationIdle);
            await clean.DynamicDemoCommand.ExecuteAsync(null);
            await inspectSelection;
            Check(clean.IsNotBusy && installTransport is { InterfaceRequests: 1, UnexpectedCalls: 0 },
                "cancelling the interface dialog must leave the SSH session idle without starting the installation");

            installTransport!.FailInterfaceList = true;
            var inspectFallback = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = Application.Current.Windows.OfType<ServerInterfaceWindow>().Single();
                try
                {
                    var options = Descendants(dialog).OfType<ComboBox>().Single();
                    Check(options.Items.Cast<string>().SequenceEqual(["Автоматически"]) &&
                        options.SelectedIndex == 0 && dialog.SelectedInterface == string.Empty,
                        "automatic selection should remain available when the interface request fails");
                }
                finally { dialog.Close(); }
            }, DispatcherPriority.ApplicationIdle);
            await clean.DynamicDemoCommand.ExecuteAsync(null);
            await inspectFallback;
            Check(clean.IsNotBusy && installTransport is { InterfaceRequests: 2, UnexpectedCalls: 0 },
                "cancelling the fallback must not start the installation");
            details.Content = cards[connected];
            back.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(table.SelectedItem, cards[connected]) && connected.IsSshConnected,
                "return changed the connected row or closed its active SSH session");
        }
        finally
        {
            table.ItemsSource = existing;
            foreach (var server in rows)
            {
                server.DisconnectSsh();
                Check(server.SshRowStatus == "SSH отключён" && server.ManagementCheckStatus == "Права на управление не проверены" &&
                    server.CardStatus == "Права на управление не проверены",
                    "disconnect kept an old rights result");
            }
            await LayoutAsync(window);
        }
        Console.WriteLine("VPS SSH: row and card statuses, one login, read-only automatic check, and no extra privileges passed");
    }

    private static async Task CheckSavedSshPasswordAsync(IDialogService dialogs, string directory)
    {
        var fingerprint = new string('A', 64);
        bool pinValid = true;
        const string original = "synthetic-first-password";
        const string replacement = "synthetic-replacement-password";
        var path = Path.Combine(directory, "ssh-passwords");
        var store = new SshPasswordStore(path, (host, port, key) =>
            pinValid && host == "owned.example.org" && port == 22 && key == fingerprint);
        var connection = DispatchProxy.Create<ISshManager, SimulatedSsh>();
        var transport = (SimulatedSsh)(object)connection;
        transport.Fingerprint = fingerprint;
        var server = NewServer(null);
        server.ServerSshPassword = original;
        await server.ToggleSshCommand.ExecuteAsync(null);
        Check(server.IsSshConnected && !server.HasSavedSshPassword && !Directory.Exists(path), "SSH session alone created a saved password");
        server.DisconnectSsh();

        server.ServerSshPassword = original;
        server.SaveSshPassword = true;
        await server.ToggleSshCommand.ExecuteAsync(null);
        Check(server.ShowSavedSshPassword && server.SshCredentialId != null && server.ServerSshPassword.Length == 0,
            "opt-in did not store a secret or clear the active input");
        var id = server.SshCredentialId.GetValueOrDefault();
        string blob = Path.Combine(path, id.ToString("N") + ".bin");
        Check(!File.Exists(blob) && server.PendingSshPassword != null, "authentication saved the credential before Apply");
        store.Save(id, server.PendingSshPassword!);
        server.AcceptSavedSshPassword();
        Check(!System.Text.Encoding.UTF8.GetString(await File.ReadAllBytesAsync(blob)).Contains(original), "password stored in clear text");
        server.DisconnectSsh();

        var config = new AdminConfigService(Path.Combine(directory, "saved-password-admin.json"));
        await config.SaveAsync([new("A", server.ServerIp, server.ServerSshUser, SshCredentialId: id),
            new("A", server.ServerIp, server.ServerSshUser)]);
        var records = await config.LoadAsync();
        Check(!(await File.ReadAllTextAsync(config.FilePath)).Contains(original) && NewServer(records[1].SshCredentialId).ShowSshPasswordInput,
            "password entered the VPS config or appeared for another row with the same SSH address");
        server = NewServer(records[0].SshCredentialId);
        await server.ToggleSshCommand.ExecuteAsync(null);
        Check(server.IsSshConnected && transport.LastPassword == original && transport.ExpectedFingerprint == fingerprint,
            "reopen failed to use the saved password with its original key constraint");
        server.DisconnectSsh();

        server.EditSshPasswordCommand.Execute(null);
        Check(server.ShowSshPasswordInput && server.ServerSshPassword.Length == 0 && !server.ShowSavedSshPassword,
            "changing a saved password prefilled the input");
        server.ServerSshPassword = replacement;
        server.CancelSshPasswordEditCommand.Execute(null);
        Check(server.ShowSavedSshPassword && Read() == original, "cancellation discarded the original password");
        server.EditSshPasswordCommand.Execute(null);
        server.ServerSshPassword = replacement;
        transport.Outcome = "auth";
        await server.ToggleSshCommand.ExecuteAsync(null);
        Check(!server.IsSshConnected && server.ShowSavedSshPassword && Read() == original, "failed replacement modified the previous secret");

        transport.Outcome = "clean";
        server.EditSshPasswordCommand.Execute(null);
        server.ServerSshPassword = replacement;
        await server.ToggleSshCommand.ExecuteAsync(null);
        var replacementId = server.SshCredentialId.GetValueOrDefault();
        Check(Read() == original && replacementId != id && server.PendingSshPassword?.Password == replacement &&
            !File.Exists(Path.Combine(path, replacementId.ToString("N") + ".bin")), "authentication overwrote the stored credential before Apply");
        store.Save(replacementId, server.PendingSshPassword!);
        await config.SaveAsync([records[0] with { SshCredentialId = replacementId }, records[1]]);
        server.AcceptSavedSshPassword();
        store.Remove(id);
        Check(!File.Exists(blob), "the previous configured credential was not cleaned up after Apply");
        id = replacementId;
        blob = Path.Combine(path, id.ToString("N") + ".bin");
        server.DisconnectSsh();
        pinValid = false;
        int calls = transport.ConnectCalls;
        await server.ToggleSshCommand.ExecuteAsync(null);
        Check(!server.HasSavedSshPassword && calls == transport.ConnectCalls, "old password was used after host key changed");
        pinValid = true;
        server.ServerSshUser = "operator";
        Check(!server.HasSavedSshPassword && store.Read(id, server.ServerIp, 2222, "root") == null,
            "saved password lost its user or port restriction");
        Check(File.Exists(blob), "editing the SSH user removed a saved secret before Apply");
        Console.WriteLine("Saved SSH password: explicit opt-in, DPAPI, reopen, per-row host/user/port/key, replacement, cancellation and deletion passed");

        string? Read() => store.Read(id, "owned.example.org", 22, "root")?.Password;

        ManagedServerViewModel NewServer(Guid? credentialId)
        {
            var item = new ManagedServerViewModel(dialogs, connection, _ => Task.FromResult(false))
                { ServerIp = "owned.example.org", ServerSshUser = "root" };
            item.ConfigureSshPasswords(store, credentialId);
            return item;
        }
    }

    private static async Task CheckPerServerRightsAsync(IDialogService dialogs)
    {
        var owner = CreateServer("owned.example.org", "root", denied: false);
        var reader = CreateServer("backup.example.org", "operator", denied: true);
        try
        {
            await owner.ToggleSshCommand.ExecuteAsync(null);
            Check(!owner.CanManageInstalled, "SSH alone granted the rights");
            await owner.DynamicDemoCommand.ExecuteAsync(null);
            Check(owner.CanManageInstalled && owner.CanIssueDevice, "recovered owner cannot manage its server");
            Check(owner.ServerSshPassword.Length == 0, "successful SSH connection retained the password field");
            reader.ServerIp = "new.example.org";
            Check(reader.ServerSshPassword.Length == 0, "a new address kept the previous password");
            reader.ServerSshPassword = "synthetic-2";
            reader.ServerSshUser = "another";
            Check(reader.ServerSshPassword.Length == 0, "a new login kept the previous password");
            reader.ServerSshPassword = "synthetic-3";
            await reader.ToggleSshCommand.ExecuteAsync(null);
            Check(reader.IsSshConnected && !reader.CanManageInstalled && !reader.CanIssueDevice && owner.CanManageInstalled,
                "a denied SSH account inherited another VPS's rights");
            owner.ServerSshPassword = "synthetic-4";
            owner.DisconnectSsh();
            Check(owner.ServerSshPassword.Length == 0, "disconnect retained the password");
            Check(!owner.CanManageInstalled && !owner.CanIssueDevice, "disconnected VPS retained its rights");
        }
        finally
        {
            owner.DisconnectSsh();
            reader.DisconnectSsh();
        }

        ManagedServerViewModel CreateServer(string host, string user, bool denied)
        {
            var transport = DispatchProxy.Create<ISshManager, SimulatedSsh>();
            ((SimulatedSsh)(object)transport).Denied = denied;
            return new(dialogs, transport, _ => Task.FromResult(false)) { ServerIp = host, ServerSshUser = user, ServerSshPassword = "synthetic" };
        }
    }

    private static void Click(RadioButton button)
    {
        button.IsChecked = true;
        button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
    }

    private static Task LayoutAsync(Window window) => window.Dispatcher.InvokeAsync(window.UpdateLayout, DispatcherPriority.ApplicationIdle).Task;

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (int index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
        {
            var child = VisualTreeHelper.GetChild(root, index);
            yield return child;
            foreach (var next in Descendants(child)) yield return next;
        }
    }

    internal static void Capture(Window window, string name)
    {
        string? target = Environment.GetEnvironmentVariable("MIGA_UNIFIED_SNAPSHOT_DIRECTORY");
        if (string.IsNullOrWhiteSpace(target)) return;
        var frame = (FrameworkElement)window.FindName("ShellFrame");
        var scale = VisualTreeHelper.GetDpi(frame);
        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(frame.ActualWidth * scale.DpiScaleX),
            (int)Math.Ceiling(frame.ActualHeight * scale.DpiScaleY), scale.PixelsPerInchX, scale.PixelsPerInchY, PixelFormats.Pbgra32);
        bitmap.Render(frame);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(Path.Combine(target, name));
        encoder.Save(stream);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    public class TestDialogs : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? method, object?[]? args) => method?.Name == nameof(IDialogService.ShowUnsavedChangesDialog)
            ? UnsavedChangesDecision.Discard : method?.ReturnType == typeof(bool) ? true : null;
    }

    public class SimulatedSsh : DispatchProxy
    {
        public Func<Task>? Upload { get; set; }
        public int InstallCleanups { get; private set; }
        public bool Denied { get; set; }
        public string Outcome { get; set; } = "installed";
        public string? Fingerprint { get; set; } = new string('B', 64);
        public string? LastPassword { get; private set; }
        public string? ExpectedFingerprint { get; private set; }
        public int ConnectCalls { get; private set; }
        public int InspectCalls { get; private set; }
        public int RecoverCalls { get; private set; }
        public int InterfaceRequests { get; private set; }
        public string? InvitationPage { get; set; }
        public Func<string, string>? InvitationListReply { get; set; }
        public string? Capabilities { get; set; }
        public bool ServerRunning { get; set; } = true;
        public string? LegacyConfig { get; set; }
        public string? LegacyConfigWrite { get; private set; }
        public int UnexpectedCalls { get; private set; }
        public bool FailInterfaceList { get; set; }
        public string? ManagedDns { get; set; }
        public string ManagedLog { get; set; } = "none";
        public int SettingsRevision { get; set; }
        public int SettingsReads { get; private set; }
        public int SettingsEffects { get; private set; }
        public bool LoseNextSettingsReply { get; set; }
        public List<string> SettingsMutations { get; } = [];
        public List<string> InvitationMutations { get; } = [];
        private readonly Dictionary<string, string> settingsReplies = new(StringComparer.Ordinal);
        private bool connected;

        private string SettingsReply() => System.Text.Json.JsonSerializer.Serialize(new
        {
            dns_server = ManagedDns, log_level = ManagedLog, max_sessions = 64, revision = SettingsRevision
        });

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            switch (method?.Name)
            {
                case "get_IsConnected": return connected;
                case "get_ConnectedHostFingerprint": return connected ? Fingerprint : null;
                case nameof(ISshManager.ConnectAsync):
                    ConnectCalls++;
                    LastPassword = (string?)args?[3];
                    ExpectedFingerprint = (string?)args?[4];
                    if (Outcome == "auth") return Task.FromException(new Renci.SshNet.Common.SshAuthenticationException("synthetic rejection"));
                    connected = true;
                    return Task.CompletedTask;
                case nameof(ISshManager.Disconnect):
                case nameof(ISshManager.Dispose): connected = false; return null;
                case nameof(ISshManager.UploadFileAsync) when Upload != null: return Upload();
                case nameof(ISshManager.ExecuteCheckedAsync) when Upload != null && args is [string command, ..] &&
                    command.StartsWith("mkdir -m 700 /usr/local/.miga-install-", StringComparison.Ordinal):
                    return Task.FromResult("");
                case nameof(ISshManager.ExecuteCheckedAsync) when Upload != null && args is [string command, ..] &&
                    command.StartsWith("rm -f /usr/local/.miga-install-", StringComparison.Ordinal):
                    InstallCleanups++;
                    return Task.FromResult("");
                case nameof(ISshManager.ExecuteCheckedAsync) when Capabilities != null &&
                    args is [string command, ..] && command == "miga-server client capabilities --json":
                    return Task.FromResult(Capabilities);
                case nameof(ISshManager.ExecuteCheckedAsync) when args is [string command, ..] && command == "miga-server server status --json":
                    return Task.FromResult(System.Text.Json.JsonSerializer.Serialize(new { running = ServerRunning }));
                case nameof(ISshManager.ExecuteCommandAsync) when LegacyConfig != null &&
                    args is [string command, ..] && command.Contains("cat /etc/miga/config.json", StringComparison.Ordinal):
                    return Task.FromResult(LegacyConfig + "\nMIGA_CONFIG_EXIT=0\n");
                case nameof(ISshManager.ExecuteCheckedAsync) when LegacyConfig != null &&
                    args is [string command, ..] && command.StartsWith("set -eu; umask 077;", StringComparison.Ordinal):
                    LegacyConfigWrite = command;
                    return Task.FromResult("");
                case nameof(ISshManager.ExecuteCheckedAsync) when ManagedDns != null &&
                    args is [string command, ..] && command == "miga-server client capabilities --json":
                    return Task.FromResult("""{"management":1,"add_request_id":true,"client_roles":true}""");
                case nameof(ISshManager.ExecuteCheckedAsync) when ManagedDns != null &&
                    args is [string command, ..] && command == "miga-server settings get --json":
                    ++SettingsReads;
                    return Task.FromResult(SettingsReply());
                case nameof(ISshManager.ExecuteCheckedAsync) when ManagedDns != null &&
                    args is [string command, ..] && command.StartsWith("miga-server settings set --json ", StringComparison.Ordinal):
                    SettingsMutations.Add(command);
                    if (settingsReplies.TryGetValue(command, out var previousReply)) return Task.FromResult(previousReply);
                    ++SettingsEffects;
                    if (command.Contains("--dns-server '192.0.2.54'", StringComparison.Ordinal)) ManagedDns = "192.0.2.54";
                    if (command.Contains("--log-level 'info'", StringComparison.Ordinal)) ManagedLog = "info";
                    ++SettingsRevision;
                    string settingsReply = SettingsReply();
                    settingsReplies.Add(command, settingsReply);
                    if (!LoseNextSettingsReply) return Task.FromResult(settingsReply);
                    LoseNextSettingsReply = false;
                    return Task.FromException<string>(new System.TimeoutException("synthetic response loss after apply"));
                case nameof(ISshManager.ExecuteCheckedAsync) when InvitationPage != null &&
                    args is [string command, ..] && command == "miga-server client capabilities --json":
                    return Task.FromResult("""{"add_request_id":true,"client_roles":true}""");
                case nameof(ISshManager.ExecuteCheckedAsync) when InvitationListReply != null &&
                    args is [string command, ..] && command.StartsWith("miga-server client list ", StringComparison.Ordinal):
                    return Task.FromResult(InvitationListReply(command));
                case nameof(ISshManager.ExecuteCheckedAsync) when InvitationPage != null &&
                    args is [string command, ..] && command == "miga-server client list --page --json":
                    return Task.FromResult(InvitationPage);
                case nameof(ISshManager.ExecuteCheckedAsync) when InvitationPage != null &&
                    args is [string command, ..] && command.StartsWith("miga-server client update --json ", StringComparison.Ordinal):
                    InvitationMutations.Add(command);
                    return Task.FromResult("""{"ok":true}""");
                case nameof(ISshManager.ExecuteCheckedAsync) when InvitationPage != null &&
                    args is [string command, ..] && command == "miga-server settings get --json":
                    return Task.FromResult("""{"max_sessions":64}""");
                case nameof(ISshManager.ExecuteCheckedAsync) when args is [string command, ..] && command == "LC_ALL=C ls -1 /sys/class/net":
                    InterfaceRequests++;
                    return FailInterfaceList ? Task.FromException<string>(new IOException("synthetic interface request failure")) :
                        Task.FromResult("lo\r\neth0\r\nens3\r\neth0\r\nbad name\r\n");
                case nameof(ISshManager.ExecuteCheckedAsync) when args is [string command, ..] &&
                    (command.Contains("python3 - inspect", StringComparison.Ordinal) || command.Contains("python3 - recover", StringComparison.Ordinal)):
                    if (command.Contains("python3 - inspect", StringComparison.Ordinal)) InspectCalls++;
                    else RecoverCalls++;
                    if (Outcome == "technical") return Task.FromException<string>(new IOException("synthetic probe failure"));
                    if (Outcome == "clean") return Task.FromResult("{\"status\":\"clean\"}");
                    if (Outcome == "incomplete") return Task.FromResult("{\"status\":\"error\",\"reason\":\"incomplete\"}");
                    if (Denied || Outcome == "denied") return Task.FromResult("{\"status\":\"error\",\"reason\":\"root_required\"}");
                    return Task.FromResult(System.Text.Json.JsonSerializer.Serialize(new
                    {
                        status = "installed", host = "owned.example.org", server_fingerprint = new string('A', 64),
                        version = "1.3.0.1", active = ServerRunning, ports = new[] { 41000, 41010 }, invitations = 2,
                        dns = ManagedDns, log = ManagedLog
                    }));
                default:
                    UnexpectedCalls++;
                    throw new InvalidOperationException($"Unexpected SSH operation: {method?.Name}");
            }
        }
    }

    private sealed class InactiveService : ILocalServiceManager
    {
        public ServiceControllerStatus? GetStatus() => ServiceControllerStatus.Stopped;
        public void Start() => throw new InvalidOperationException();
        public void Stop() => throw new InvalidOperationException();
        public Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token) { ReloadConfig(); return Task.CompletedTask; }

        public void ReloadConfig() => throw new InvalidOperationException();
    }
}
