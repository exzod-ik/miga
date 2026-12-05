using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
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
        var window = new MainWindow(model, new NotificationCenter(), dialogs, admin);
        try
        {
            window.Show();
            Check(window.Title == "MIGA", "the Windows title must use the unified application name");
            Click((RadioButton)window.FindName("NavServers"));
            await LayoutAsync(window);
            Check(((FrameworkElement)window.FindName("VpnServersPane")).IsVisible, "VPN pane should be the first server view");
            Check(Descendants(window).OfType<TextBlock>().Any(text => text.IsVisible && text.Text.StartsWith("По приглашению", StringComparison.Ordinal)), "legacy VPN profile lost");
            Capture(window, "servers-vpn.png");

            Click((RadioButton)window.FindName("ManagedServersTab"));
            var host = (ContentControl)window.FindName("ManagedServersPane");
            var panel = (AdminPanel)host.Content;
            var table = (ListView)panel.FindName("VpsTable");
            var details = (ContentControl)panel.FindName("VpsDetails");
            var back = (Button)panel.FindName("BackToVps");
            var add = (Button)panel.FindName("AddVps");
            var deadline = DateTime.UtcNow.AddSeconds(4);
            while ((!panel.IsEnabled || table.Items.Count != 2) && DateTime.UtcNow < deadline) await Task.Delay(15);
            await LayoutAsync(window);
            Check(table.Items.Count == 2 && host.IsVisible && Window.GetWindow(panel) == window && Application.Current.Windows.Count == 1,
                "management did not load saved records inside the main WPF window");
            Check(((RadioButton)window.FindName("NavServers")).IsChecked == true, "VPS view moved away from Servers");
            var first = (ManagedServerViewModel)table.Items[0];
            var second = (ManagedServerViewModel)table.Items[1];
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
            await CheckVpsMenuLayoutAsync(window, table, second);
            Check(Descendants(table).OfType<Button>().Any(button => ReferenceEquals(button.DataContext, second) &&
                Equals(button.Content, "Подключиться по SSH")), "VPS row does not expose SSH entry");
            var actions = Descendants(table).OfType<Button>().Single(button => ReferenceEquals(button.DataContext, second) && Equals(button.Content, "⋯"));
            actions.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            Check(actions.ContextMenu.Items.OfType<MenuItem>().All(item => !Equals(item.Header, "Проверить права MIGA")),
                "VPS menu offers a second authentication entry");
            ((MenuItem)actions.ContextMenu.Items[0]).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            actions.ContextMenu.IsOpen = false;
            Check(details.IsVisible && ReferenceEquals(details.Content, second), "VPS row menu opened wrong server");
            await LayoutAsync(window);
            Check(!first.CanManageInstalled && !second.CanManageInstalled &&
                !Descendants(panel).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "Приглашения MIGA")),
                "administrative controls visible without verified access");
            foreach (double width in new[] { 1000d, 855d })
            {
                window.Width = width;
                window.Height = 570;
                await LayoutAsync(window);
                Check(back.IsVisible && !table.IsVisible && !add.IsVisible &&
                    !Descendants(panel).OfType<TabControl>().Any(item => item.IsVisible), "detail view contains VPS list controls");
                var labels = Descendants(details).OfType<TextBlock>().Where(item => item.IsVisible).Select(item => item.Text).ToArray();
                Check(labels.Contains("Стокгольм") && labels.Contains("backup.example.org:22") &&
                    !labels.Contains("owned.example.org:22"), "the card mixed two records with the same name");
                Capture(window, $"servers-vps-details-{width:0}.png");
            }
            var grantEndpoint = new AdminGrantAccess("localhost", 18443, new string('A', 43), new string('a', 64), new string('a', 32));
            var key = AdminDeviceKey.LoadOrCreate(Path.Combine(directory, "test-admin-key.bin"));
            using (var grantClient = new AdminGrantClient(grantEndpoint.Endpoint.Address, grantEndpoint.Pin, grantEndpoint.Installation, key))
            {
                var revoked = new AdminGrantWindow(second.DisplayName, grantEndpoint, grantClient, directory, true,
                    () => second.ReturnToVpsList?.Invoke()) { Owner = window };
                revoked.ShowRevoked();
                revoked.Show();
                await LayoutAsync(revoked);
                var returnButton = Descendants(revoked).OfType<Button>().Single(button => Equals(button.Content, "К списку"));
                ((IInvokeProvider)new ButtonAutomationPeer(returnButton).GetPattern(PatternInterface.Invoke)!).Invoke();
                await LayoutAsync(window);
                Check(!revoked.IsVisible && details.Content == null, "revoked device remained in its VPS card");
            }
            Check(table.IsVisible && add.IsVisible && !back.IsVisible && ReferenceEquals(table.SelectedItem, second),
                "К списку after revocation did not restore the exact VPS list row");
            Console.WriteLine("R11 revoked administrator: WPF button returned to the VPS list");
            var ssh = Descendants(table).OfType<Button>().Single(button =>
                ReferenceEquals(button.DataContext, first) && Equals(button.Content, "Подключиться по SSH"));
            ssh.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(details.Content, first) &&
                Keyboard.FocusedElement is PasswordBox { Name: "VpsSshPassword" }, "SSH entry targeted the wrong card or field");
            back.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            var adminAfterNavigation = await File.ReadAllBytesAsync(admin.FilePath);
            Check(oldAdmin.SequenceEqual(adminAfterNavigation), "opening and returning rewrote existing VPS settings");
            add.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(table.Items.Count == 3 && ReferenceEquals(details.Content, table.Items[2]) &&
                !ReferenceEquals(details.Content, first) && !ReferenceEquals(details.Content, second) && !add.IsVisible,
                "Add VPS did not open a new isolated card from the list");
            back.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(table.SelectedItem, table.Items[2]), "return did not select the added VPS row");
            await panel.SaveAsync();
            Click((RadioButton)window.FindName("VpnServersTab"));
            Check(!host.IsVisible && ((FrameworkElement)window.FindName("VpnServersPane")).IsVisible, "VPN view could not be reopened");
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
            reopenedAdmin[0].Host == "owned.example.org" && reopenedAdmin[1].Host == "backup.example.org",
            "adding a VPS through the integrated UI rewrote existing settings");
        var emptyAdmin = new AdminConfigService(Path.Combine(directory, "first-admin.json"));
        Check((await emptyAdmin.LoadAsync(vpn.ConfigFilePath)).Count == 0, "a VPN-only profile must not become an SSH record");
        await CheckPerServerRightsAsync(dialogs);
        await CheckSavedSshPasswordAsync(dialogs, directory);
        Console.WriteLine("Unified Servers: one WPF window, preserved VPN and Admin data, no SSH for VPN-only profiles, and per-server rights passed");
    }

    private static async Task CheckVpsMenuLayoutAsync(Window window, ListView table, ManagedServerViewModel row)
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
        ContentControl details, Button back)
    {
        var rows = new List<ManagedServerViewModel>();
        foreach (var (outcome, ssh, rights, checks) in new[]
        {
            ("auth", "Не удалось подключиться по SSH", "Права MIGA не проверены", 0),
            ("denied", "SSH подключён", "Недостаточно прав", 1),
            ("installed", "SSH подключён", "Управление доступно", 1),
            ("clean", "SSH подключён", "MIGA не установлена · Есть права на установку", 1),
            ("technical", "SSH подключён", "Не удалось проверить права MIGA", 1)
        })
        {
            var transport = DispatchProxy.Create<ISshManager, SimulatedSsh>();
            var fake = (SimulatedSsh)(object)transport;
            fake.Outcome = outcome;
            var server = new ManagedServerViewModel(dialogs, transport, _ => Task.FromResult(false))
                { ServerIp = outcome + ".example", ServerSshUser = "test", ServerSshPassword = "synthetic" };
            await server.ToggleSshCommand.ExecuteAsync(null);
            Check(server.SshRowStatus == ssh && server.ManagementCheckStatus == rights &&
                fake.ConnectCalls == 1 && fake.InspectCalls == checks && fake.RecoverCalls == 0,
                $"SSH outcome {outcome} reported the wrong row status or repeated login");
            Check(server.CanInstallFromSsh == (outcome == "clean") && !server.CanIssueDevice && !server.CanManageInstalled &&
                (outcome != "denied" || !server.ShowServerLifecycleAction), $"SSH outcome {outcome} allowed an unsupported administrative action");
            rows.Add(server);
        }
        var existing = table.ItemsSource;
        try
        {
            table.ItemsSource = rows;
            await LayoutAsync(window);
            foreach (var server in rows)
            {
                var labels = Descendants(table).OfType<TextBlock>().Where(text => text.IsVisible && ReferenceEquals(text.DataContext, server)).ToArray();
                Check(labels.Any(text => text.Text == server.SshRowStatus) && labels.Any(text => text.Text == server.ManagementCheckStatus),
                    "an outcome was shown outside its VPS row");
            }
            Capture(window, "servers-vps-ssh-outcomes.png");
            var connected = rows[2];
            var open = Descendants(table).OfType<Button>().Single(button =>
                ReferenceEquals(button.DataContext, connected) && Equals(button.Content, "Открыть управление"));
            open.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(details.Content, connected) && connected.IsSshConnected &&
                !Descendants(details).OfType<TextBlock>().Any(block => block.IsVisible && Equals(block.Text, "••••••••")),
                "opening a connected row changed its session or indicated a nonexistent saved password");
            back.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            await LayoutAsync(window);
            Check(ReferenceEquals(table.SelectedItem, connected) && connected.IsSshConnected,
                "return changed the connected row or closed its active SSH session");
        }
        finally
        {
            table.ItemsSource = existing;
            foreach (var server in rows)
            {
                server.DisconnectSsh();
                Check(server.SshRowStatus == "SSH отключён" && server.ManagementCheckStatus == "Права MIGA не проверены",
                    "disconnect kept an old rights result");
            }
            await LayoutAsync(window);
        }
        Console.WriteLine("VPS SSH: five outcome rows, one login, read-only automatic check, and no extra privileges passed");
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
        Check(Read() == replacement && server.SshCredentialId == id, "authenticated replacement did not update the same record");
        server.DisconnectSsh();
        pinValid = false;
        int calls = transport.ConnectCalls;
        await server.ToggleSshCommand.ExecuteAsync(null);
        Check(!server.HasSavedSshPassword && calls == transport.ConnectCalls, "old password was used after host key changed");
        pinValid = true;
        server.ServerSshUser = "operator";
        Check(!server.HasSavedSshPassword && store.Read(id, server.ServerIp, 2222, "root") == null,
            "saved password lost its user or port restriction");
        Check(server.RemoveSavedSshPassword() && !File.Exists(blob), "local deletion left a saved SSH secret");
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
        protected override object? Invoke(MethodInfo? method, object?[]? args) => method?.ReturnType == typeof(bool) ? true : null;
    }

    public class SimulatedSsh : DispatchProxy
    {
        public bool Denied { get; set; }
        public string Outcome { get; set; } = "installed";
        public string? Fingerprint { get; set; } = new string('B', 64);
        public string? LastPassword { get; private set; }
        public string? ExpectedFingerprint { get; private set; }
        public int ConnectCalls { get; private set; }
        public int InspectCalls { get; private set; }
        public int RecoverCalls { get; private set; }
        private bool connected;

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
                case nameof(ISshManager.ExecuteCheckedAsync) when args is [string command, ..] &&
                    (command.Contains("python3 - inspect", StringComparison.Ordinal) || command.Contains("python3 - recover", StringComparison.Ordinal)):
                    if (command.Contains("python3 - inspect", StringComparison.Ordinal)) InspectCalls++;
                    else RecoverCalls++;
                    if (Outcome == "technical") return Task.FromException<string>(new IOException("synthetic probe failure"));
                    if (Outcome == "clean") return Task.FromResult("{\"status\":\"clean\"}");
                    if (Denied || Outcome == "denied") return Task.FromResult("{\"status\":\"error\",\"reason\":\"root_required\"}");
                    return Task.FromResult(System.Text.Json.JsonSerializer.Serialize(new
                    {
                        status = "installed", host = "owned.example.org", server_fingerprint = new string('A', 64),
                        version = "1.3.0.1", active = true, ports = new[] { 41000, 41010 }, invitations = 2
                    }));
                default: throw new InvalidOperationException($"Unexpected SSH operation: {method?.Name}");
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
