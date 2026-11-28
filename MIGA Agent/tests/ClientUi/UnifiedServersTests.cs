using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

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
        await admin.SaveAsync([new("Стокгольм", "owned.example.org", "root"), new("Резервный VPS", "backup.example.org", "operator")]);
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
            var tabs = (TabControl)panel.FindName("Tabs");
            var deadline = DateTime.UtcNow.AddSeconds(4);
            while ((!panel.IsEnabled || tabs.Items.Count != 2) && DateTime.UtcNow < deadline) await Task.Delay(15);
            await LayoutAsync(window);
            Check(tabs.Items.Count == 2 && host.IsVisible && Window.GetWindow(panel) == window && Application.Current.Windows.Count == 1,
                "management did not load saved records inside the main WPF window");
            Check(((RadioButton)window.FindName("NavServers")).IsChecked == true, "VPS view moved away from Servers");
            var first = (ManagedServerViewModel)tabs.Items[0];
            var second = (ManagedServerViewModel)tabs.Items[1];
            Check(first.ServerIp == "owned.example.org" && second.ServerSshUser == "operator", "existing SSH settings were lost");
            var table = (ListView)panel.FindName("VpsTable");
            Check(table.IsVisible && table.Items.Count == 2, "managed VPS table missing");
            Capture(window, "servers-vps-table.png");
            var actions = Descendants(table).OfType<Button>().Single(button => ReferenceEquals(button.DataContext, second));
            actions.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
            ((MenuItem)actions.ContextMenu.Items[0]).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            actions.ContextMenu.IsOpen = false;
            Check(tabs.IsVisible && ReferenceEquals(tabs.SelectedItem, second), "VPS row menu opened wrong server");
            await LayoutAsync(window);
            Check(!first.CanManageInstalled && !second.CanManageInstalled &&
                !Descendants(panel).OfType<Button>().Any(button => button.IsVisible && Equals(button.Content, "Клиенты, приглашения и лимиты")),
                "administrative controls visible without verified access");
            Capture(window, "servers-vps.png");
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
        var reopenedAdmin = await File.ReadAllBytesAsync(admin.FilePath);
        Check(oldVpn.SequenceEqual(reopenedVpn) &&
            oldAdmin.SequenceEqual(reopenedAdmin), "opening the integrated UI rewrote existing settings");
        var emptyAdmin = new AdminConfigService(Path.Combine(directory, "first-admin.json"));
        Check((await emptyAdmin.LoadAsync(vpn.ConfigFilePath)).Count == 0, "a VPN-only profile must not become an SSH record");
        await CheckPerServerRightsAsync(dialogs);
        Console.WriteLine("Unified Servers: one WPF window, preserved VPN and Admin data, no SSH for VPN-only profiles, and per-server rights passed");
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

    private static void Capture(Window window, string name)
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
        private bool connected;

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            switch (method?.Name)
            {
                case "get_IsConnected": return connected;
                case nameof(ISshManager.ConnectAsync): connected = true; return Task.CompletedTask;
                case nameof(ISshManager.Disconnect):
                case nameof(ISshManager.Dispose): connected = false; return null;
                case nameof(ISshManager.ExecuteCheckedAsync) when args is [string command, ..] &&
                    (command.Contains("python3 - inspect", StringComparison.Ordinal) || command.Contains("python3 - recover", StringComparison.Ordinal)):
                    return Task.FromResult(Denied ? """{"status":"error","reason":"root_required"}"""
                        : """{"status":"installed","host":"owned.example.org","version":"1.3.0.1","active":true,"ports":[41000,41010],"invitations":2}""");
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
