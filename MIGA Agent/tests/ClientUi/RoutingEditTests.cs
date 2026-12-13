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
using MIGA_Agent.Views.Dialogs;

internal static class RoutingEditTests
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
        var model = await OpenAsync(service, settings, dialogs);
        var resources = Application.Current.Resources.MergedDictionaries;
        var fluent = new ResourceDictionary { Source = new("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.xaml") };
        var pages = new ResourceDictionary { Source = new("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(fluent);
        resources.Add(pages);
        var listStyle = new Style(typeof(ListBox), Application.Current.TryFindResource(typeof(ListBox)) as Style);
        listStyle.Setters.Add(new Setter(FrameworkElement.MaxHeightProperty, 200d));
        var compactLists = new ResourceDictionary { [typeof(ListBox)] = listStyle };
        resources.Add(compactLists);
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            window.Show();
            window.Activate();
            await Layout(window);
            var apply = (Button)window.FindName("ApplyChangesButton");
            var switcher = (ToggleButton)window.FindName("HomeSplitSwitch");
            Check(apply.IsVisible && !apply.IsEnabled, "Apply must be visible and disabled without changes");
            Check(window.Title == "MIGA", "the title marked an unchanged configuration as edited");
            CheckToggle(switcher, true);
            Click((RadioButton)window.FindName("NavRoutes"));
            await Layout(window);
            var editor = (RoutingEditor)window.FindName("RoutesPanel");
            var rows = (StackPanel)editor.FindName("ListRows");
            Check(rows.Children.Count == 0, "Server-specific lists must not appear in the shared library");
            Click((RadioButton)editor.FindName("RoutesTab"));
            Check(rows.Children.OfType<DockPanel>().Count() == 1, "The server's manual list is missing from routes");
            var assign = (Button)editor.FindName("AssignList");
            var status = (TextBlock)editor.FindName("ListStatus");
            Check(!assign.IsEnabled && status.Text.Contains("Списки правил"), "No guidance for an empty library");
            var sample = new RuleList(Guid.NewGuid().ToString(), "Видеосвязь", ["video.exe"], [], []);
            model.RuleLists.Add(sample);
            var imported = new RuleList(Guid.NewGuid().ToString(), "Музыка", [], ["music.example.org"], [], "https://example.org", 1, 1);
            model.RuleLists.Add(imported);
            Click((RadioButton)editor.FindName("LibraryTab"));
            await Layout(window);
            Check(rows.Children.OfType<DockPanel>().Count() == 2, "Expected only the local and imported lists");
            Capture(window, "windows-shared-lists.png");
            var filter = (TextBox)editor.FindName("ListFilter");
            filter.Text = "Ручной список";
            Check(rows.Children.Count == 0, "Search returned a server's manual list");
            foreach (var expected in new[] { sample, imported })
            {
                filter.Text = expected.Name;
                Check(rows.Children.OfType<DockPanel>().Count() == 1 &&
                    Program.VisualDescendants(rows).OfType<TextBlock>().Any(t => t.Text == expected.Name), "Library search lost a list");
            }
            async Task DeleteFromLibrary(RuleList item)
            {
                await Layout(window);
                var delete = Program.VisualDescendants(rows).OfType<Button>().Single(b =>
                    Equals(b.ToolTip, "Удалить список с устройства") &&
                    System.Windows.Automation.AutomationProperties.GetName(b).Contains(item.Name));
                var assigned = model.Servers.Where(s => s.RuleBinding.Lists.ContainsKey(item.Id)).ToArray();
                foreach (var confirmed in new[] { false, true })
                {
                    var answer = window.Dispatcher.InvokeAsync(() =>
                    {
                        var prompt = window.OwnedWindows.OfType<MessageDialog>().Single();
                        prompt.DialogResult = confirmed;
                    }, DispatcherPriority.ApplicationIdle);
                    Click(delete);
                    await answer;
                    Check(model.RuleLists.Contains(item) == !confirmed &&
                        assigned.All(s => s.RuleBinding.Lists.ContainsKey(item.Id) == !confirmed),
                        "Library deletion must respect confirmation and clear all assignments");
                }
            }
            await DeleteFromLibrary(imported);
            Check(model.RuleLists.Single() == sample && rows.Children.Count == 0, "Filtered deletion changed another list");
            filter.Clear();
            Click((RadioButton)editor.FindName("RoutesTab"));
            await Layout(window);
            Check(assign.IsVisible && assign.IsEnabled && status.Text.Contains("Добавить список"), "Adding a list is not discoverable");
            Capture(window, "windows-add-list.png");
            async Task ChooseList(Action<Window, Button>? submit = null)
            {
                var choose = window.Dispatcher.InvokeAsync(() =>
                {
                    var picker = window.OwnedWindows.OfType<Window>().Single(w => w.Title == "Добавить списки правил");
                    try
                    {
                        var confirm = Program.VisualDescendants(picker).OfType<Button>().Single(b => Equals(b.Content, "Добавить"));
                        Check(!confirm.IsEnabled, "Empty selection can be submitted");
                        var option = Program.VisualDescendants(picker).OfType<CheckBox>().Single();
                        option.IsChecked = true;
                        Check(confirm.IsEnabled && Equals(confirm.Content, "Добавить (1)"), "No selection count");
                        if (submit == null) Click(confirm);
                        else submit(picker, confirm);
                    }
                    finally { if (picker.IsVisible) picker.Close(); }
                }, DispatcherPriority.ApplicationIdle);
                Click(assign);
                await choose;
            }
            await ChooseList();
            var selectedServer = (ServerTabViewModel)((ComboBox)editor.FindName("RouteServer")).SelectedItem;
            Check(selectedServer.RuleBinding.Lists[sample.Id] && !assign.IsEnabled && selectedServer.Enabled &&
                model.PlanLists().Routes.Any(r => r.RedirectProcesses.Contains("video.exe")),
                "New lists must be active by default");
            await Layout(window);
            Capture(window, "windows-remove-list.png");
            var remove = Program.VisualDescendants(rows).OfType<Button>().Single(b => Equals(b.ToolTip, "Убрать список с сервера"));
            Check(remove.Cursor == Cursors.Hand && System.Windows.Automation.AutomationProperties.GetName(remove).Contains(sample.Name),
                "The removal icon needs a descriptive accessible name and a hand cursor");
            foreach (var confirmed in new[] { false, true })
            {
                var answer = window.Dispatcher.InvokeAsync(() =>
                {
                    var prompt = window.OwnedWindows.OfType<MessageDialog>().Single();
                    prompt.DialogResult = confirmed;
                }, DispatcherPriority.ApplicationIdle);
                Click(remove);
                await answer;
                Check(selectedServer.RuleBinding.Lists.ContainsKey(sample.Id) == !confirmed && model.RuleLists.Contains(sample),
                    "Removing an assignment must respect confirmation and keep the list in the library");
            }
            var otherServer = model.Servers.Single(s => s != selectedServer);
            var serverPicker = (ComboBox)editor.FindName("RouteServer");
            otherServer.Enabled = false;
            serverPicker.SelectedItem = otherServer;
            await Layout(window);
            await ChooseList();
            Check(!otherServer.Enabled && otherServer.RuleBinding.Lists[sample.Id], "Adding a list must not enable a disabled server");
            otherServer.Enabled = true;
            serverPicker.SelectedItem = selectedServer;
            await Layout(window);
            await ChooseList((picker, confirm) =>
            {
                foreach (var allow in new[] { false, true })
                {
                    picker.Dispatcher.InvokeAsync(() => picker.OwnedWindows.OfType<MessageDialog>().Single().DialogResult = allow,
                        DispatcherPriority.ApplicationIdle);
                    Click(confirm);
                    Check(selectedServer.RuleBinding.Lists.GetValueOrDefault(sample.Id) == allow &&
                        otherServer.RuleBinding.Lists[sample.Id] != allow, "Transfer must require confirmation");
                }
            });
            Click((RadioButton)editor.FindName("LibraryTab"));
            await DeleteFromLibrary(sample);
            Check(rows.Children.Count == 0 && !apply.IsEnabled, "Deleting the last new list did not restore the original state");
            Click((RadioButton)editor.FindName("RoutesTab"));
            await Layout(window);
            Click(Program.VisualDescendants(rows).OfType<Button>().First(b => Equals(b.Content, "Открыть")));
            await Layout(window);
            var source = (ComboBox)editor.FindName("ServerBox");
            Check(editor.IsVisible && source.Items.Count == 2 && source.SelectedIndex == 0, "routing did not immediately show the primary server editor");
            var add = (Button)editor.FindName("AddButton");
            var input = (TextBox)editor.FindName("AddRuleBox");
            var list = (ListBox)editor.FindName("RuleList");
            var select = (CheckBox)editor.FindName("SelectAllBox");
            var search = (TextBox)editor.FindName("FindRuleBox");
            var menuButton = (Button)editor.FindName("ListMenuButton");
            var header = (Border)editor.FindName("RuleListHeader");
            foreach (string name in new[] { "DomainTab", "AddressTab", "ApplicationTab" })
            {
                Click((RadioButton)editor.FindName(name));
                await Layout(window);
                var firstRule = (ListBoxItem)list.ItemContainerGenerator.ContainerFromIndex(0);
                double gap = firstRule.TranslatePoint(new Point(), header).Y - header.ActualHeight;
                Check(list.ActualHeight > 200 && gap is >= 0 and <= 8, $"the first rule on {name} is {gap} DIPs below the header");
                var ruleCheck = Program.VisualDescendants(firstRule).OfType<CheckBox>().Single();
                double checkOffset = ruleCheck.TranslatePoint(new Point(), select).X;
                double labelOffset = ((TextBlock)ruleCheck.Content).TranslatePoint(new Point(), (TextBlock)select.Content).X;
                Check(Math.Abs(checkOffset) <= 1 && Math.Abs(labelOffset) <= 1,
                    $"rule and header columns on {name} are offset by {checkOffset} and {labelOffset} DIPs");
            }
            Check(list.Items.Count == 1 && Keyboard.Focus(input) == input, "initial rule is hidden or input not focusable");
            Click(menuButton);
            Check(menuButton.ContextMenu.IsOpen && menuButton.ContextMenu.PlacementTarget == menuButton, "the list menu did not open next to the ellipsis");
            menuButton.ContextMenu.IsOpen = false;
            var editItem = (MenuItem)menuButton.ContextMenu.Items[0];
            editItem.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Check(input.Text == "original.exe" && Equals(add.Content, "Готово"), "editing did not load the current list into the adjacent editor");
            input.Text = "invalid/path.exe";
            Click(add);
            Check(editor.Notifications.Items.Any(item => item.Message.Contains("Исправьте строки")) && input.Text == "invalid/path.exe", "invalid replacement was not kept in the editor");
            input.Text = "original.exe\ndraft.exe";
            var confirmation = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = Application.Current.Windows.OfType<IssuesDialog>().Single();
                Click((Button)dialog.FindName("CancelButton"));
            }, DispatcherPriority.ApplicationIdle);
            Click(add);
            await confirmation;
            Check(input.Text == "original.exe\ndraft.exe" && list.Items.Count == 1, "declined change updated the list or cleared the editor");
            Click((Button)editor.FindName("CloseEditButton"));
            Check(Equals(add.Content, "Добавить правила") && input.Text.Length == 0 && !apply.IsEnabled, "closing the editor changed the configuration");
            input.Text = "draft.exe\nDRAFT.EXE";
            Click(add);
            Check(apply.IsVisible && apply.IsEnabled, "routing changes did not enable Apply in the sidebar");
            Check(window.Title == "MIGA (изменено)", "the title did not show the unsaved changes marker");
            Check(list.Items.Count == 2 && ((RadioButton)editor.FindName("ApplicationTab")).Content.ToString()!.Contains("(2)"), "batch dedup or count failed");
            Click(select);
            search.Text = "draft";
            Check(list.Items.Count == 1 && select.IsChecked == true &&
                ((TextBlock)editor.FindName("RuleCount")).Text == "Найдено 1 из 2", "filter didn't restrict selected items");
            Click(select);
            Check(select.IsChecked == false && !((Button)editor.FindName("DeleteButton")).IsEnabled &&
                ((WrapPanel)editor.FindName("SelectionActions")).Visibility == Visibility.Collapsed, "hidden selection can delete rules");
            search.Clear();
            Click((RadioButton)editor.FindName("AddressTab"));
            input.Text = "garbage";
            Click(add);
            Check(list.Items.Count == 1 && editor.Notifications.Items.Any(item => item.Message.Contains("Неверный ввод")), "invalid IP was not reported");
            input.Text = "198.51.100.0/30;198.51.100.0–198.51.100.3";
            Click(add);
            Check(list.Items.Count == 2 && ((TextBlock)editor.FindName("RuleCount")).Text == "Правил 2" &&
                Equals(((MenuItem)menuButton.ContextMenu.Items[1]).Header, "Удалить все…"), "CIDR and range dedup failed or delete all is missing");
            await Layout(window);
            Capture(window, "windows-routing-ip.png");
            window.Width = 855;
            window.Height = 530;
            await Layout(window);
            Check(input.IsVisible && list.ActualHeight > 40 && add.ActualHeight > 0, "routing UI clipped at the minimum size");
            Capture(window, "windows-routing-minimum.png");
            Click((RadioButton)editor.FindName("ApplicationTab"));
            await Layout(window);
            var pick = (Button)editor.FindName("PickButton");
            var browse = (Button)editor.FindName("BrowseExeButton");
            var pickPosition = pick.TranslatePoint(new Point(), editor);
            var browsePosition = browse.TranslatePoint(new Point(), editor);
            Check(Equals(pick.Content, "Процессы…") && pick.IsVisible && browse.IsVisible && Math.Abs(pickPosition.Y - browsePosition.Y) <= 1 &&
                pickPosition.X + pick.ActualWidth <= browsePosition.X && Math.Abs(pick.ActualWidth - browse.ActualWidth) <= 1 &&
                add.TranslatePoint(new Point(0, add.ActualHeight), editor).Y < pickPosition.Y,
                "application sources must sit side by side below Add at the minimum window size");
            var fields = (Grid)editor.FindName("EditorFields");
            var transfer = (Button)editor.FindName("TransferButton");
            foreach (string name in new[] { "ApplicationTab", "DomainTab", "AddressTab" })
            {
                window.Height = 530;
                Click((RadioButton)editor.FindName(name));
                await Layout(window);
                double inputHeight = input.ActualHeight;
                window.Height = 650;
                await Layout(window);
                var lastAction = transfer.IsVisible ? transfer : pick;
                double bottomGap = fields.ActualHeight - lastAction.TranslatePoint(new Point(0, lastAction.ActualHeight), fields).Y;
                Check(input.ActualHeight >= inputHeight + 100 && bottomGap is >= 11 and <= 13,
                    $"the routing input on {name} did not fill the available height");
            }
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
            Check(!File.Exists(settings.ConfigFilePath + ".draft.json") && model.NeedsCloseConfirmation, "routing changes did not stay in the open window");
            Click((RadioButton)window.FindName("NavTunnel"));
            await Layout(window);
            Check(apply.IsVisible, "running VPN with draft does not show Apply");
            CheckToggle(switcher, true);
            Capture(window, "windows-tunnel-split-draft.png");
            ClickToggle(switcher, false);
            await Wait(() => !model.HomeSplitEnabled && model.CanInteractWithConfiguration);
            CheckToggle(switcher, false);
            Check(apply.IsVisible && model.ReconnectRequired && service.Applied.Count == 0 && service.StartedConfig == null &&
                (await settings.LoadAsync()).RoutingMode == "split", "toggling the mode applied the open edits");
            Capture(window, "windows-tunnel-full-draft.png");
            service.FailNext = true;
            Check(!await model.SaveAndApplyConfigurationAsync(), "simulated error reported success");
            await Layout(window);
            Check(apply.IsVisible && !model.HomeSplitEnabled && !string.IsNullOrEmpty(model.ApplyPreparedError) &&
                (await settings.LoadAsync()).Servers[0].RedirectProcesses.Count == 1 && !File.Exists(settings.ConfigFilePath + ".draft.json") &&
                model.Servers[0].RedirectProcesses.Any(item => item.Value == "draft.exe"),
                "failed Apply dropped changes, changed active mode or didn't show its error");
            var applyError = (TextBlock)window.FindName("ApplyPreparedErrorText");
            var errorBottom = applyError.TranslatePoint(new Point(0, applyError.ActualHeight), window);
            Check(applyError.IsVisible && applyError.ActualHeight > 0 && errorBottom.Y < window.ActualHeight,
                "Apply error text is clipped at the standard window size");
            Capture(window, "windows-tunnel-apply-error.png");
        }
        finally { window.Close(); resources.Remove(compactLists); resources.Remove(pages); resources.Remove(fluent); }

        var restored = await OpenAsync(service, settings, dialogs);
        Check(!restored.ApplyConfigurationCommand.CanExecute(null) && restored.HomeSplitEnabled && restored.Servers[0].RedirectProcesses.All(item => item.Value != "draft.exe"),
            "discarded routing changes reappeared after reopening");
        Check(restored.AssignRoutingRules(RedirectKind.Process, restored.Servers[0], ["draft.exe"], "", (_, _) => false, out _),
            "routing changes could not be entered again");
        var changedElsewhere = await settings.LoadAsync();
        changedElsewhere.Servers[0].RedirectProcesses.Add("external.exe");
        await settings.SaveAsync(changedElsewhere);
        Check(!await restored.SaveAndApplyConfigurationAsync() &&
            (await settings.LoadAsync()).Servers[0].RedirectProcesses.Contains("external.exe") &&
            restored.Servers[0].RedirectProcesses.Any(item => item.Value == "draft.exe"), "apply overwrote concurrent rules or lost pending edits");
        changedElsewhere.Servers[0].RedirectProcesses.Remove("external.exe");
        await settings.SaveAsync(changedElsewhere);
        Check(await restored.SaveAndApplyConfigurationAsync() && !restored.ApplyConfigurationCommand.CanExecute(null) && !File.Exists(settings.ConfigFilePath + ".draft.json"),
            "confirmed Apply did not save the pending rules");

        var activeServer = restored.Servers[0];
        Check(restored.AssignRoutingRules(RedirectKind.Process, activeServer, ["temporary.exe"], "", (_, _) => false, out _) && restored.ApplyConfigurationCommand.CanExecute(null),
            "new routing changes didn't enable Apply");
        var temporary = activeServer.RedirectProcesses.Single(item => item.Value == "temporary.exe");
        Check(restored.DeleteServerRoutingRules(RedirectKind.Process, activeServer, [temporary]) == 1 && !restored.ApplyConfigurationCommand.CanExecute(null),
            "restoring original rules didn't disable Apply");

        await service.StopAsyncForTest();
        await restored.RefreshHomeAsync();
        Check(restored.AssignRoutingRules(RedirectKind.Process, activeServer, ["after-start.exe"], "", (_, _) => false, out _) && restored.ApplyConfigurationCommand.CanExecute(null),
            "stopped VPN didn't allow saving routing changes");
        var priorStart = service.StartedConfig;
        await restored.HomeToggleCommand.ExecuteAsync(null);
        Check(service.StartedConfig == priorStart && restored.ApplyConfigurationCommand.CanExecute(null), "Connect implicitly applied edits");
        Check(await restored.SaveAndApplyConfigurationAsync(), "could not apply while stopped");
        await restored.HomeToggleCommand.ExecuteAsync(null);
        Check(service.StartedConfig?.Servers[0].RedirectProcesses.Contains("after-start.exe") == true && !restored.ApplyConfigurationCommand.CanExecute(null),
            "VPN did not start with the applied rule");
        var library = new RuleList(Guid.NewGuid().ToString(), "Calls", ["calls.exe"], [], []);
        restored.RuleLists.Add(library);
        activeServer.RuleBinding.Lists.Add(library.Id, true);
        restored.ListsChanged();
        Check(restored.ApplyConfigurationCommand.CanExecute(null), "list changes did not enable Apply");
        Check(await restored.SaveAndApplyConfigurationAsync(), "failed to apply a new list");
        var reopened = await OpenAsync(service, settings, dialogs);
        Check(!reopened.ApplyConfigurationCommand.CanExecute(null) && reopened.RuleLists.Single().Id == library.Id &&
            reopened.PlanLists().Routes.Any(r => r.RedirectProcesses.Contains("calls.exe")), "list lost after reopen");
        Console.WriteLine("Routing edits: embedded editor, mode isolation, rollback, discard on close, concurrent edits and start passed");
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
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name == nameof(IDialogService.ShowUnsavedChangesDialog)) return UnsavedChangesDecision.Discard;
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
        public void Start()
        {
            if (FailNext) { FailNext = false; throw new IOException("simulated reconnect failure"); }
            StartedConfig = config.ReadSnapshotAsync().GetAwaiter().GetResult().Config;
            status = ServiceControllerStatus.Running;
        }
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
