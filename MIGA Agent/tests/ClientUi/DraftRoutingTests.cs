using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;

internal static class DraftRoutingTests
{
    private static readonly string FirstId = new('a', 32);
    private static readonly string SecondId = new('b', 32);

    internal static async Task RunAsync(string directory)
    {
        var settings = new ClientConfigService(Path.Combine(directory, "routing-draft.json"));
        await settings.SaveAsync(new ClientConfig { PrimaryProfileId = FirstId, Servers =
        [
            new ServerEntry { ProfileId = FirstId, ServerIp = "first.example.net", ConnectionName = "Стокгольм",
                RedirectProcesses = ["original.exe"], RedirectDomains = ["live.example.org"], RedirectIps = ["192.0.2.1"] },
            new ServerEntry { ProfileId = SecondId, ServerIp = "second.example.net", ConnectionName = "Хельсинки",
                RedirectProcesses = ["backup.exe"], RedirectDomains = ["backup.example.org"], RedirectIps = ["192.0.2.2"] }
        ] });
        var service = new Runtime(ServiceControllerStatus.Running, settings);
        var dialogs = DispatchProxy.Create<IDialogService, Dialogs>();
        var messages = (Dialogs)(object)dialogs;
        var model = await OpenAsync(service, settings, dialogs);
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            window.Show();
            window.Activate();
            await Layout(window);
            var apply = (Button)window.FindName("HomeApplyButton");
            var switcher = (ToggleButton)window.FindName("HomeSplitSwitch");
            Check(!apply.IsVisible, "clean home shows Apply");
            CheckToggle(switcher, true);
            Click((RadioButton)window.FindName("NavRoutes"));
            await Layout(window);
            var editor = (RoutingEditor)window.FindName("RoutesPanel");
            var source = (ComboBox)editor.FindName("ServerBox");
            Check(editor.IsVisible && source.Items.Count == 2 && source.SelectedIndex == 0, "routing did not immediately show the primary server editor");
            var add = (Button)editor.FindName("AddButton");
            var input = (TextBox)editor.FindName("AddRuleBox");
            var list = (ListBox)editor.FindName("RuleList");
            var select = (Button)editor.FindName("SelectButton");
            var search = (TextBox)editor.FindName("FindRuleBox");
            Check(list.Items.Count == 1 && Keyboard.Focus(input) == input, "initial rule is hidden or input not focusable");
            input.Text = "draft.exe\nDRAFT.EXE";
            Click(add);
            Check(list.Items.Count == 2 && ((RadioButton)editor.FindName("ApplicationTab")).Content.ToString()!.Contains("(2)"), "batch dedup or count failed");
            Click(select);
            search.Text = "draft";
            Check(list.Items.Count == 1 && Equals(select.Content, "Снять выделение найденных"), "filter didn't restrict selected items");
            Click(select);
            Check(!((Button)editor.FindName("DeleteButton")).IsEnabled, "hidden selection can delete rules");
            search.Clear();
            Click((RadioButton)editor.FindName("AddressTab"));
            input.Text = "garbage";
            Click(add);
            Check(list.Items.Count == 1 && ((TextBlock)editor.FindName("EditorStatus")).Text.Contains("Неверный ввод"), "invalid IP was not reported");
            input.Text = "198.51.100.0/30;198.51.100.0–198.51.100.3";
            Click(add);
            Check(list.Items.Count == 2 && Equals(((Button)editor.FindName("DeleteAllButton")).Content, "Удалить все (2)"), "CIDR and range dedup failed");
            await Layout(window);
            Capture(window, "windows-routing-ip.png");
            window.Width = 855;
            window.Height = 530;
            await Layout(window);
            Check(input.IsVisible && list.ActualHeight > 40 && add.ActualHeight > 0, "routing UI clipped at the minimum size");
            Capture(window, "windows-routing-minimum.png");
            window.Width = 1000;
            window.Height = 570;

            var first = model.Servers[0];
            var second = model.Servers[1];
            Check(model.AssignRoutingRules(RedirectKind.Domain, first, [], "draft.example.org, DRAFT.example.org", (_, _) => false, out _), "domain batch was not added");
            Check(model.DeleteServerRoutingRules(RedirectKind.Domain, first, model.GetServerRoutingRules(RedirectKind.Domain, first), n => n != 2) == 0,
                "delete-all ignored its count or cancellation");
            Check(model.GetServerRoutingRules(RedirectKind.Domain, second).Count == 1, "rules changed on a different server");
            Check(service.Applied.Count == 0 && (await settings.LoadAsync()).Servers[0].RedirectProcesses.SequenceEqual(["original.exe"]),
                "routing editor mutated live configuration");
            Check(File.Exists(settings.ConfigFilePath + ".draft.json") && !model.NeedsCloseConfirmation, "draft not saved before close");
            Click((RadioButton)window.FindName("NavTunnel"));
            await Layout(window);
            Check(apply.IsVisible, "running VPN with draft does not show Apply");
            CheckToggle(switcher, true);
            Capture(window, "windows-tunnel-split-draft.png");
            ClickToggle(switcher, false);
            await Wait(() => !model.HomeSplitEnabled && model.CanInteractWithConfiguration);
            CheckToggle(switcher, false);
            Check(apply.IsVisible && service.Applied.Count == 1 && service.Applied[0].RoutingMode == "full" &&
                service.Applied[0].Servers[0].RedirectProcesses.Count == 1, "mode switch applied the routing draft");
            Capture(window, "windows-tunnel-full-draft.png");
            service.FailNext = true;
            Check(!await model.SaveAndApplyConfigurationAsync(), "simulated error reported success");
            await Layout(window);
            Check(apply.IsVisible && !model.HomeSplitEnabled && !string.IsNullOrEmpty(model.ApplyPreparedError) &&
                (await settings.LoadAsync()).Servers[0].RedirectProcesses.Count == 1 && File.Exists(settings.ConfigFilePath + ".draft.json"),
                "failed Apply dropped changes, changed active mode or didn't show its error");
            var applyError = (TextBlock)window.FindName("ApplyPreparedErrorText");
            var errorBottom = applyError.TranslatePoint(new Point(0, applyError.ActualHeight), window);
            Check(applyError.IsVisible && applyError.ActualHeight > 0 && errorBottom.Y < window.ActualHeight,
                "Apply error text is clipped at the standard window size");
            Capture(window, "windows-tunnel-apply-error.png");
        }
        finally { window.Close(); resources.Remove(pages); resources.Remove(fluent); }

        var restored = await OpenAsync(service, settings, dialogs);
        Check(restored.HomeShowApply && !restored.HomeSplitEnabled && restored.Servers[0].RedirectProcesses.Any(item => item.Value == "draft.exe"),
            "routing draft or active mode was lost after reopening");
        var changedElsewhere = await settings.LoadAsync();
        changedElsewhere.Servers[0].RedirectProcesses.Add("external.exe");
        await settings.SaveAsync(changedElsewhere);
        restored = await OpenAsync(service, settings, dialogs);
        messages.AcceptConflicts = false;
        Check(!await restored.SaveAndApplyConfigurationAsync() && messages.DraftConflictRequests == 1 &&
            (await settings.LoadAsync()).Servers[0].RedirectProcesses.Contains("external.exe"), "stale routing draft silently overwrote concurrent changes");
        messages.AcceptConflicts = true;
        Check(await restored.SaveAndApplyConfigurationAsync() && messages.DraftConflictRequests == 2 &&
            !restored.HomeShowApply && !File.Exists(settings.ConfigFilePath + ".draft.json"), "confirmed Apply didn't clear draft");

        var activeServer = restored.Servers[0];
        Check(restored.AssignRoutingRules(RedirectKind.Process, activeServer, ["temporary.exe"], "", (_, _) => false, out _) && restored.HomeShowApply,
            "new draft didn't show Apply");
        var temporary = activeServer.RedirectProcesses.Single(item => item.Value == "temporary.exe");
        Check(restored.DeleteServerRoutingRules(RedirectKind.Process, activeServer, [temporary]) == 1 && !restored.HomeShowApply,
            "restoring original rules didn't hide Apply");

        await service.StopAsyncForTest();
        await restored.RefreshHomeAsync();
        Check(restored.AssignRoutingRules(RedirectKind.Process, activeServer, ["after-start.exe"], "", (_, _) => false, out _) && !restored.HomeShowApply,
            "stopped VPN with a draft showed Apply");
        restored = await OpenAsync(service, settings, dialogs);
        await restored.HomeToggleCommand.ExecuteAsync(null);
        Check(service.StartedConfig?.Servers[0].RedirectProcesses.Contains("after-start.exe") == true && !restored.HomeShowApply,
            "VPN started without the prepared rule");
        Console.WriteLine("Draft routing: embedded editor, mode isolation, rollback, reopen conflict, staged start and toggle screenshots passed");
    }

    private static void CheckToggle(ToggleButton toggle, bool active)
    {
        toggle.ApplyTemplate();
        var track = (Border)toggle.Template.FindName("Track", toggle);
        var thumb = (FrameworkElement)toggle.Template.FindName("Thumb", toggle);
        Check(toggle.IsChecked == active && track.IsVisible && thumb.HorizontalAlignment == (active ? HorizontalAlignment.Right : HorizontalAlignment.Left),
            "split tunnel switch should have a round thumb on different sides");
    }

    private static async Task<MainViewModel> OpenAsync(Runtime runtime, ClientConfigService config, IDialogService dialogs)
    {
        var model = new MainViewModel(runtime, config, dialogs, new Profiles());
        await model.Initialization;
        return model;
    }

    private static void ClickToggle(ToggleButton toggle, bool value)
    {
        toggle.SetCurrentValue(ToggleButton.IsCheckedProperty, value);
        Click(toggle);
    }

    private static void Click(ButtonBase button)
    {
        if (button is RadioButton radio) radio.IsChecked = true;
        button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
    }

    private static Task Layout(Window window) => window.Dispatcher.InvokeAsync(window.UpdateLayout, DispatcherPriority.ApplicationIdle).Task;
    private static async Task Wait(Func<bool> done)
    {
        var timeout = DateTime.UtcNow.AddSeconds(5);
        while (!done() && DateTime.UtcNow < timeout) await Task.Delay(15);
        Check(done(), "WPF action timed out");
    }

    private static void Capture(Window window, string file)
    {
        string? destination = Environment.GetEnvironmentVariable("MIGA_134_SNAPSHOTS");
        if (destination is null) return;
        window.UpdateLayout();
        var frame = (FrameworkElement)window.FindName("ShellFrame");
        var dpi = VisualTreeHelper.GetDpi(frame);
        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(frame.ActualWidth * dpi.DpiScaleX),
            (int)Math.Ceiling(frame.ActualHeight * dpi.DpiScaleY), dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        bitmap.Render(frame);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(Path.Combine(destination, file));
        encoder.Save(stream);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    public class Dialogs : DispatchProxy
    {
        public bool AcceptConflicts { get; set; } = true;
        public int DraftConflictRequests { get; private set; }
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowIssuesConfirmation) && args?[0] as string == "Действующие правила изменились")
            {
                DraftConflictRequests++;
                return AcceptConflicts;
            }
            return method?.ReturnType == typeof(bool) ? true : null;
        }
    }

    private sealed class Runtime(ServiceControllerStatus status, ClientConfigService config) : ILocalServiceManager
    {
        public bool FailNext { get; set; }
        public List<ClientConfig> Applied { get; } = [];
        public ClientConfig? StartedConfig { get; private set; }
        public ServiceControllerStatus? GetStatus() => status;
        public async Task<bool> HasAppliedConfigurationAsync(string path, string revision) =>
            status == ServiceControllerStatus.Running && (await config.ReadSnapshotAsync()).Revision == revision;
        public void Start() { StartedConfig = config.ReadSnapshotAsync().GetAwaiter().GetResult().Config; status = ServiceControllerStatus.Running; }
        public void Stop() => status = ServiceControllerStatus.Stopped;
        public Task StopAsyncForTest() { Stop(); return Task.CompletedTask; }
        public void ReloadConfig() => throw new InvalidOperationException("reload didn't check for acknowledgement");
        public async Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            var snapshot = await config.ReadSnapshotAsync();
            Check(snapshot.Revision == revision, "sent wrong revision");
            if (FailNext) { FailNext = false; throw new OperationCanceledException(); }
            Applied.Add(snapshot.Config);
        }
    }

    private sealed class Profiles : IClientProfileAccess
    {
        public Task<string> GetStatusAsync(string id) => Task.FromResult("ready");
        public Task<string> ImportNewAsync(string value, IReadOnlyList<string> known) => throw new InvalidOperationException();
    }
}
