using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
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
        var originalTheme = ThemePreference.Selected;
        var pages = new ResourceDictionary { Source = new("/MIGA;component/Views/TabPages.xaml", UriKind.Relative) };
        resources.Add(pages);
        ThemePreference.Apply(Application.Current, "Dark");
        var listStyle = new Style(typeof(ListBox), Application.Current.TryFindResource(typeof(ListBox)) as Style);
        listStyle.Setters.Add(new Setter(FrameworkElement.MaxHeightProperty, 200d));
        var compactLists = new ResourceDictionary { [typeof(ListBox)] = listStyle };
        resources.Add(compactLists);
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            await CheckOfflineOverlapsAsync(directory);
            window.Show();
            await CheckProcessRowsAsync(model, window);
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
            Check(rows.Children.OfType<DockPanel>().Count() == 2 && model.RuleLists.Count == 2, "Expected two migrated lists");
            var filter = (ComboBox)editor.FindName("RouteServer");
            filter.SelectedIndex = 2;
            Check(rows.Children.OfType<DockPanel>().Count() == 1, "Server filter ignored");
            var find = (TextBox)editor.FindName("ListFilter");
            find.Text = "Хельсинки";
            Check(!rows.Children.OfType<DockPanel>().Any(), "Search ignored server selection");
            filter.SelectedIndex = 0;
            Check(rows.Children.OfType<DockPanel>().Count() == 1, "Search did not update");
            find.Clear();
            await Layout(window);
            await CheckPriorityAsync(window);
            var localDefaults = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = window.OwnedWindows.Cast<Window>().Single(w => w.IsVisible);
                try
                {
                    var activation = Program.VisualDescendants(dialog).OfType<CheckBox>().Single();
                    var picker = Program.VisualDescendants(dialog).OfType<ComboBox>().Single();
                    Check(picker.SelectedIndex == 0 && activation.IsChecked == true &&
                        activation.Template == editor.FindResource("PendingListCheck"), "New local list must default to enabled without a server");
                    ClickToggle(activation, false);
                    picker.SelectedIndex = 1;
                    Check(activation.IsChecked == false, "Picking a server overrode explicit opt-out");
                }
                finally { dialog.Close(); }
            }, DispatcherPriority.ApplicationIdle);
            Click(Program.VisualDescendants(editor).OfType<Button>().Single(b => Equals(b.Content, "＋ Создать")));
            await localDefaults;
            await CheckCatalogAsync(window, editor, model);
            var firstRow = rows.Children.OfType<DockPanel>().First();
            var check = Program.VisualDescendants(firstRow).OfType<CheckBox>().Single();
            ClickToggle(check, false);
            Check(!model.Servers[0].RuleBinding.Lists[model.RuleLists[0].Id], "Toggle did not disable list");
            await Layout(window);
            ClickToggle(Program.VisualDescendants(rows).OfType<CheckBox>().First(), true);
            Check(!model.NeedsCloseConfirmation, "Restoring enabled state left unsaved changes");
            var other = new RuleList(Guid.NewGuid().ToString(), "Рабочие приложения", ["original.exe"], [], []);
            model.RuleLists.Add(other);
            model.Servers[1].RuleBinding.Lists.Add(other.Id, false);
            model.ListsChanged();
            filter.SelectedIndex = 3;
            filter.SelectedIndex = 0;
            ClickToggle(Program.VisualDescendants(rows).OfType<CheckBox>().Last(), true);
            Check(!model.ApplyConfigurationCommand.CanExecute(null), "Unresolved split routes allowed Apply");
            var issue = model.PlanLists().Intersections.Single();
            await Layout(window);
            var resolveAll = (Hyperlink)editor.FindName("ResolveAll");
            var summary = (TextBlock)editor.FindName("ConflictStatus");
            Check(summary.IsVisible && summary.Inlines.Single() == resolveAll &&
                Equals(resolveAll.Foreground, editor.FindResource("MigaRuleConflictBrush")) &&
                apply.IsEnabled && Equals(apply.Content, "Разрешить конфликты") &&
                apply.Command == resolveAll.Command && apply.Command != null,
                "Sidebar does not offer the same conflict resolution as the list");
            Capture(window, "windows-resolve-conflicts.png");
            var conflictLinks = Program.VisualDescendants(rows).OfType<TextBlock>().SelectMany(t => t.Inlines.OfType<Hyperlink>()).ToArray();
            Check(conflictLinks.Length == 2 && conflictLinks.All(link => link.FontWeight == FontWeights.SemiBold &&
                Equals(link.Foreground, editor.FindResource("MigaRuleConflictBrush"))) &&
                !Program.VisualDescendants(rows).OfType<Button>().Any(b => Equals(b.Content, "Разрешить")),
                "Expected one conflict link per affected list without extra buttons");
            ThemePreference.Apply(Application.Current, "Light");
            await Layout(window);
            Check(conflictLinks.All(link => Equals(link.Foreground, editor.FindResource("MigaRuleConflictBrush"))),
                "Conflict links did not follow the active theme");
            Capture(window, "windows-resolve-conflicts-light.png");
            ThemePreference.Apply(Application.Current, "Dark");
            await Layout(window);
            Check(await model.SetHomeSplitAsync(false) && apply.Command == model.ApplyConfigurationCommand && apply.IsEnabled,
                "Inactive split rules blocked full routing");
            Check(await model.SetHomeSplitAsync(true) && apply.Command == resolveAll.Command && apply.IsEnabled,
                "Switching back to split routing did not restore conflict resolution");
            foreach (bool save in new[] { false, true })
            {
                var choose = window.Dispatcher.InvokeAsync(() =>
                {
                    var dialog = window.OwnedWindows.OfType<RulePriorityDialog>().Single();
                    try
                    {
                        var table = (DataGrid)dialog.FindName("Rules");
                        Check(table.Items.Count == 1, "Unexpected rule count in sidebar resolution");
                        Check(!((Button)dialog.FindName("MakeLocal")).IsVisible, "Sidebar guessed a list for conversion");
                        Click(Program.VisualDescendants(table).OfType<RadioButton>().Last());
                        if (save) Click((Button)dialog.FindName("Save"));
                    }
                    finally { if (dialog.IsVisible) dialog.Close(); }
                }, DispatcherPriority.ApplicationIdle);
                if (save)
                {
                    find.Text = "нет такого списка";
                    Check(summary.IsVisible && !rows.Children.OfType<DockPanel>().Any(), "Filtering hid the conflict link");
                    resolveAll.Command!.Execute(null);
                    find.Clear();
                }
                else conflictLinks[0].RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
                await choose;
                await Layout(window);
                Check(service.Applied.Count == 0 && !(await settings.ReadSnapshotAsync()).Config.RuleLists.Any(l => l.Id == other.Id),
                    "Resolving a conflict implicitly applied settings");
                if (!save) Check(!model.RuleChoices.ContainsKey(issue.Key) && apply.IsEnabled &&
                    Equals(apply.Content, "Разрешить конфликты"), "Cancel lost conflict resolution");
            }
            Check(!summary.IsVisible && model.RuleChoices[issue.Key] == other.Id && apply.IsEnabled && apply.Command == model.ApplyConfigurationCommand &&
                Equals(apply.Content, "Применить изменения"), "Resolved rules still blocked");
            foreach (bool sidebar in new[] { true, false })
            {
                model.RuleChoices.Clear();
                model.ListsChanged();
                await Layout(window);
                Click(Program.VisualDescendants(rows).OfType<Button>().First(b => Equals(b.Content, "Редактировать")));
                await Layout(window);
                var marks = (CheckBox)editor.FindName("SelectAllBox");
                var draft = (TextBox)editor.FindName("AddRuleBox");
                var alerts = (StackPanel)editor.FindName("EditorAlerts");
                Hyperlink Alert() => Program.VisualDescendants(alerts).OfType<TextBlock>()
                    .SelectMany(t => t.Inlines.OfType<Hyperlink>()).Single();
                Click(marks);
                draft.Text = "pending.exe";
                Check(marks.IsChecked == true && Equals(Alert().Foreground, editor.FindResource("MigaRuleConflictBrush")),
                    "expected a checked rule with an unresolved conflict");
                var resolve = window.Dispatcher.InvokeAsync(() =>
                {
                    var dialog = window.OwnedWindows.OfType<RulePriorityDialog>().Single();
                    try
                    {
                        Click(Program.VisualDescendants((DataGrid)dialog.FindName("Rules")).OfType<RadioButton>().Last());
                        Click((Button)dialog.FindName("Save"));
                    }
                    finally { if (dialog.IsVisible) dialog.Close(); }
                }, DispatcherPriority.ApplicationIdle);
                if (sidebar) apply.Command!.Execute(null);
                else Alert().RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
                await resolve;
                await Layout(window);
                Check(model.RuleChoices[issue.Key] == other.Id && apply.Command == model.ApplyConfigurationCommand &&
                    Equals(Alert().Foreground, editor.FindResource("SystemFillColorCautionBrush")) &&
                    Program.VisualDescendants((ListBox)editor.FindName("RuleList")).OfType<CheckBox>().Single(box => box.Content is TextBlock)
                        .Content is TextBlock display && !display.Text.Contains("Конфликт"),
                    $"priority left stale conflict indicators (sidebar={sidebar})");
                Check(marks.IsChecked == true && draft.Text == "pending.exe", $"priority cleared selection or draft (sidebar={sidebar})");
                draft.Clear();
                Click((Button)editor.FindName("BackToLists"));
                await Layout(window);
            }
            model.RuleChoices.Clear();
            model.Servers[1].RuleBinding.Lists.Remove(other.Id);
            model.RuleLists.Remove(other);
            model.ListsChanged();
            await Layout(window);
            Click(Program.VisualDescendants(rows).OfType<Button>().First(b => Equals(b.Content, "Редактировать")));
            await Layout(window);
            var source = (ComboBox)editor.FindName("ServerBox");
            Check(editor.IsVisible && source.Items.Count == 2 && source.SelectedIndex == 0, "routing did not immediately show the primary server editor");
            Check(RoutingAssignmentsWindow.ProcessFileName(null, "company.app") == "company.app.exe" &&
                RoutingAssignmentsWindow.ProcessFileName("game.pae", "game") == "game.pae", "incorrect process name fallback");
            var originalList = (RuleList)source.SelectedItem;
            async Task Rename(string name)
            {
                var menu = ((Button)((ContentControl)editor.FindName("EditorListActions")).Content).ContextMenu!;
                var rename = menu.Items.OfType<MenuItem>().Single(i => Equals(i.Header, "Переименовать…"));
                var fill = window.Dispatcher.InvokeAsync(() =>
                {
                    var popup = Application.Current.Windows.OfType<Window>().Single(w => w.Title == "Переименовать список");
                    Program.VisualDescendants(popup).OfType<TextBox>().First().Text = name;
                    Click(Program.VisualDescendants(popup).OfType<Button>().Single(b => Equals(b.Content, "Готово")));
                }, DispatcherPriority.ApplicationIdle);
                rename.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
                await fill;
                await Layout(window);
                Check(source.Text == name, "renamed list did not refresh in the editor");
            }
            ComboBox Assignment() => Program.VisualDescendants((ContentControl)editor.FindName("EditorAssignment")).OfType<ComboBox>().Single();
            var assignedIndex = Assignment().SelectedIndex;
            var select = (CheckBox)editor.FindName("SelectAllBox");
            var input = (TextBox)editor.FindName("AddRuleBox");
            Click(select);
            input.Text = "new.example.exe";
            await Rename("Новое название");
            Check(select.IsChecked == true && input.Text == "new.example.exe", "rename cleared selection or draft");
            Assignment().SelectedIndex = 0;
            await Layout(window);
            Check(model.RuleLists.Single(l => l.Id == originalList.Id).Name == "Новое название" &&
                !model.Servers.Any(s => s.RuleBinding.Lists.ContainsKey(originalList.Id)), "unassign lost the new list name");
            Check(select.IsChecked == true && input.Text == "new.example.exe", "unassign cleared selection or draft");
            Assignment().SelectedIndex = assignedIndex;
            await Layout(window);
            await Rename(originalList.Name);
            var add = (Button)editor.FindName("AddButton");
            Check(select.IsChecked == true && input.Text == "new.example.exe", "reassign cleared selection or draft");
            input.Clear();
            var list = (ListBox)editor.FindName("RuleList");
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
                var boxes = Program.VisualDescendants(firstRule).OfType<CheckBox>().ToArray();
                var ruleCheck = boxes.Single(box => box.Content is TextBlock);
                var inherit = boxes.Single(box => Equals(box.Content, "Применять к дочерним процессам"));
                Check(inherit.IsVisible == (name == "ApplicationTab") && inherit.IsChecked == false, "per-app inheritance default");
                if (inherit.IsVisible)
                {
                    ClickToggle(inherit, true);
                    await Layout(window);
                    Check(model.RuleLists.Single(l => l.Id == originalList.Id).ChildApps.Length == 1, "inheritance not saved");
                    firstRule = (ListBoxItem)list.ItemContainerGenerator.ContainerFromIndex(0);
                    ClickToggle(Program.VisualDescendants(firstRule).OfType<CheckBox>().Single(box => box.Content is string), false);
                    await Layout(window);
                    firstRule = (ListBoxItem)list.ItemContainerGenerator.ContainerFromIndex(0);
                    ruleCheck = Program.VisualDescendants(firstRule).OfType<CheckBox>().Single(box => box.Content is TextBlock);
                }
                double checkOffset = ruleCheck.TranslatePoint(new Point(), select).X;
                double labelOffset = ((TextBlock)ruleCheck.Content).TranslatePoint(new Point(), (TextBlock)select.Content).X;
                Check(Math.Abs(checkOffset) <= 1 && Math.Abs(labelOffset) <= 1,
                    $"rule and header columns on {name} are offset by {checkOffset} and {labelOffset} DIPs");
            }
            Check(select.IsChecked == false, "selection leaked to another category");
            Check(list.Items.Count == 1 && Keyboard.Focus(input) == input, "initial rule is hidden or input not focusable");
            Click(menuButton);
            Check(menuButton.ContextMenu.IsOpen && menuButton.ContextMenu.PlacementTarget == menuButton, "the list menu did not open next to the ellipsis");
            menuButton.ContextMenu.IsOpen = false;
            var editItem = (MenuItem)menuButton.ContextMenu.Items[0];
            editItem.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Check(input.Text == "original.exe" && Equals(add.Content, "Готово"), "editing did not load the current list into the adjacent editor");
            input.Text = "invalid/path.exe";
            Click(add);
            Check(editor.Notifications.Items.Any(item => item.Message.Contains("Некорректное правило")) && input.Text == "invalid/path.exe", "invalid replacement was not kept in the editor");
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

            Check(model.RuleLists[1].Domains.SequenceEqual(["backup.example.org"]), "rules changed on a different server");
            Check(service.Applied.Count == 0 && (await settings.LoadAsync()).RuleLists[0].Apps.SequenceEqual(["original.exe"]),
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
                (await settings.LoadAsync()).RuleLists[0].Apps.Length == 1 && !File.Exists(settings.ConfigFilePath + ".draft.json") &&
                model.RuleLists[0].Apps.Contains("draft.exe"),
                "failed Apply dropped changes, changed active mode or didn't show its error");
            var applyError = (TextBlock)window.FindName("ApplyPreparedErrorText");
            var errorBottom = applyError.TranslatePoint(new Point(0, applyError.ActualHeight), window);
            Check(applyError.IsVisible && applyError.ActualHeight > 0 && errorBottom.Y < window.ActualHeight,
                "Apply error text is clipped at the standard window size");
            Capture(window, "windows-tunnel-apply-error.png");
        }
        finally { window.Close(); resources.Remove(compactLists); ThemePreference.Apply(Application.Current, originalTheme); resources.Remove(pages); }

        var restored = await OpenAsync(service, settings, dialogs);
        Check(!restored.ApplyConfigurationCommand.CanExecute(null) && restored.HomeSplitEnabled && !restored.RuleLists[0].Apps.Contains("draft.exe"),
            "discarded routing changes reappeared after reopening");
        restored.RuleLists[0] = restored.RuleLists[0] with { Apps = ["original.exe", "draft.exe"] };
        restored.ListsChanged();
        var changedElsewhere = await settings.LoadAsync();
        changedElsewhere.RuleLists[0] = changedElsewhere.RuleLists[0] with { Apps = ["original.exe", "external.exe"] };
        await settings.SaveAsync(changedElsewhere);
        Check(!await restored.SaveAndApplyConfigurationAsync() &&
            (await settings.LoadAsync()).RuleLists[0].Apps.Contains("external.exe") &&
            restored.RuleLists[0].Apps.Contains("draft.exe"), "apply overwrote concurrent rules or lost pending edits");
        changedElsewhere.RuleLists[0] = changedElsewhere.RuleLists[0] with { Apps = ["original.exe"] };
        await settings.SaveAsync(changedElsewhere);
        Check(await restored.SaveAndApplyConfigurationAsync() && !restored.ApplyConfigurationCommand.CanExecute(null) && !File.Exists(settings.ConfigFilePath + ".draft.json"),
            "confirmed Apply did not save the pending rules");

        var activeServer = restored.Servers[0];
        var current = restored.RuleLists[0];
        restored.RuleLists[0] = current with { Apps = [.. current.Apps, "temporary.exe"] };
        restored.ListsChanged();
        Check(restored.ApplyConfigurationCommand.CanExecute(null), "new routing changes didn't enable Apply");
        restored.RuleLists[0] = current;
        restored.ListsChanged();
        Check(!restored.ApplyConfigurationCommand.CanExecute(null), "restoring original rules didn't disable Apply");
        await service.StopAsyncForTest();
        await restored.RefreshHomeAsync();
        restored.RuleLists[0] = current with { Apps = [.. current.Apps, "after-start.exe"] };
        restored.ListsChanged();
        Check(restored.ApplyConfigurationCommand.CanExecute(null), "stopped VPN didn't allow saving routing changes");
        var priorStart = service.StartedConfig;
        await restored.HomeToggleCommand.ExecuteAsync(null);
        Check(service.StartedConfig == priorStart && restored.ApplyConfigurationCommand.CanExecute(null), "Connect implicitly applied edits");
        Check(await restored.SaveAndApplyConfigurationAsync(), "could not apply while stopped");
        await restored.HomeToggleCommand.ExecuteAsync(null);
        Check(service.StartedConfig?.RuleLists[0].Apps.Contains("after-start.exe") == true && !restored.ApplyConfigurationCommand.CanExecute(null),
            "VPN did not start with the applied rule");
        var library = new RuleList(Guid.NewGuid().ToString(), "Calls", ["calls.exe"], [], []);
        restored.RuleLists.Add(library);
        activeServer.RuleBinding.Lists.Add(library.Id, true);
        restored.ListsChanged();
        Check(restored.ApplyConfigurationCommand.CanExecute(null), "list changes did not enable Apply");
        Check(await restored.SaveAndApplyConfigurationAsync(), "failed to apply a new list");
        var reopened = await OpenAsync(service, settings, dialogs);
        Check(!reopened.ApplyConfigurationCommand.CanExecute(null) && reopened.RuleLists.Any(l => l.Id == library.Id) &&
            reopened.PlanLists().Routes.Any(r => r.RedirectProcesses.Contains("calls.exe")), "list lost after reopen");
        Console.WriteLine("Routing edits: embedded editor, mode isolation, rollback, discard on close, concurrent edits and start passed");
    }

    private static async Task CheckProcessRowsAsync(MainViewModel model, Window owner)
    {
        string longProcess = "sample-long-" + new string('a', 110) + ".exe";
        string longList = "Рабочие приложения " + new string('Я', 60);
        var current = new RuleList(Guid.NewGuid().ToString(), "Текущий",
            Enumerable.Range(1, 77).Select(i => $"sample-{i:00}.exe").ToArray(), [], []);
        var work = new RuleList(Guid.NewGuid().ToString(), "Работа", ["SAMPLE-01.EXE", "sample-06.exe"], [], []);
        var calls = new RuleList(Guid.NewGuid().ToString(), "Видеосвязь", ["sample-01.exe", "sample-03.exe"], [], [],
            "https://example.org", 1, 1);
        var other = new RuleList(Guid.NewGuid().ToString(), longList, [longProcess], [], []);
        var choices = RoutingEditor.ProcessChoices([current, work, calls, other], current.Id).ToArray();
        Check(choices.Length == 78 && choices.Single(c => c.Value == "sample-01.exe").Servers == "Работа, Видеосвязь" &&
            choices.Single(c => c.Value == "sample-02.exe").Servers == "" && choices.Single(c => c.Value == longProcess).Servers == longList,
            "Process list membership lost another list, repeated the current one or duplicated a process");
        var dialog = new RoutingAssignmentsWindow(model, RedirectKind.Process, null, false, choices) { Owner = owner };
        dialog.SetResourceReference(Control.BackgroundProperty, "SolidBackgroundFillColorBaseBrush");
        try
        {
            var search = (TextBox)dialog.FindName("SearchBox");
            var list = (ListBox)dialog.FindName("ChoicesList");
            search.Text = "sample-";
            dialog.Show();
            await Layout(dialog);
            foreach (var theme in new[] { "Light", "Dark" })
            {
                ThemePreference.Apply(Application.Current, theme);
                await Layout(dialog);
                var row = (ListBoxItem)list.ItemContainerGenerator.ContainerFromIndex(0);
                var check = Program.VisualDescendants(row).OfType<CheckBox>().Single();
                Capture((FrameworkElement)dialog, $"windows-process-list-{theme}.png");
                Check(row.ActualHeight is >= 24 and <= 30 && check.ActualHeight >= 20,
                    $"Process row height {row.ActualHeight}, checkbox height {check.ActualHeight}");
                var name = Program.VisualDescendants(row).OfType<TextBlock>().Single(t => t.Text == "sample-01.exe");
                var names = Program.VisualDescendants(row).OfType<TextBlock>().Single(t => t.Text == "Работа, Видеосвязь");
                var header = Program.VisualDescendants((Border)dialog.FindName("ProcessHeader"))
                    .OfType<TextBlock>().Single(t => t.Text == "Другие списки");
                Check(Math.Abs(header.TranslatePoint(new Point(), names).X) < 2, "List names are misaligned with their heading");
                var offset = names.TranslatePoint(new Point(), name);
                Check(offset.X > list.ActualWidth * 0.35 && Math.Abs(offset.Y) < 2,
                    "Other lists must appear in a second column beside the process");
                var ninth = list.ItemContainerGenerator.ContainerFromIndex(8) as ListBoxItem;
                Check(ninth != null && ninth.TranslatePoint(new Point(0, ninth.ActualHeight), list).Y <= list.ActualHeight,
                    "Fewer than nine process rows fit in the default window");
            }
            search.Text = "sample-long-";
            dialog.Width = dialog.MinWidth;
            await Layout(dialog);
            Capture((FrameworkElement)dialog, "windows-process-list-long.png");
            var longRow = (ListBoxItem)list.ItemContainerGenerator.ContainerFromIndex(0);
            var labels = Program.VisualDescendants(longRow).OfType<TextBlock>().Where(t => t.Text == longProcess || t.Text == longList).ToArray();
            Check(longRow.ActualHeight <= 30 && labels.Length == 2 && labels.All(t => t.IsVisible &&
                t.TextTrimming == TextTrimming.CharacterEllipsis && Equals(t.ToolTip, t.Text)),
                "Long names must remain available without increasing the row height");
        }
        finally { dialog.Close(); }
    }

    private static async Task CheckOfflineOverlapsAsync(string directory)
    {
        var settings = new ClientConfigService(Path.Combine(directory, "offline-lists.json"));
        var local = new RuleList(Guid.NewGuid().ToString(), "Работа", ["work.exe"], ["work.example"], ["192.0.2.1-192.0.2.8"]);
        var catalog = local with { Id = Guid.NewGuid().ToString(), Name = "Работа (2)", Source = "https://example.org",
            RemoteId = 1, Version = 1, Ips = ["192.0.2.4-192.0.2.12"] };
        var first = new ServerEntry { ProfileId = FirstId, ServerIp = "first.example.net", ConnectionName = "Стокгольм" };
        var second = new ServerEntry { ProfileId = SecondId, ServerIp = "second.example.net", ConnectionName = "Хельсинки" };
        first.Binding.Lists[local.Id] = second.Binding.Lists[catalog.Id] = false;
        await settings.SaveAsync(new ClientConfig { RoutingMode = "full", FullRoutingProfileId = FirstId, PrimaryProfileId = FirstId,
            Servers = [first, second], RuleLists = [local, catalog] });
        var service = new Runtime(ServiceControllerStatus.Stopped, settings);
        var dialogs = DispatchProxy.Create<IDialogService, Dialogs>();
        var model = await OpenAsync(service, settings, dialogs);
        var window = new MainWindow(model, new NotificationCenter(), dialogs);
        try
        {
            window.Show();
            await Layout(window);
            Click((RadioButton)window.FindName("NavRoutes"));
            await Layout(window);
            var editor = (RoutingEditor)window.FindName("RoutesPanel");
            var rows = (StackPanel)editor.FindName("ListRows");
            Check(model.IsFullRouting && !model.HasRoutingRules && !model.NeedsCloseConfirmation && service.StartedConfig == null &&
                !((TextBlock)editor.FindName("OverlapStatus")).IsVisible && !((TextBlock)editor.FindName("ConflictStatus")).IsVisible &&
                !Program.VisualDescendants(rows).OfType<TextBlock>().Any(t => t.Inlines.OfType<Hyperlink>().Any()),
                "Unchecked lists must not raise warnings when the tunnel is stopped");
            foreach (var list in model.RuleLists)
            {
                var row = rows.Children.OfType<DockPanel>().Single(line =>
                    Program.VisualDescendants(line).OfType<TextBlock>().Any(text => text.Text == list.Name));
                ClickToggle(Program.VisualDescendants(row).OfType<CheckBox>().Single(), true);
                await Layout(window);
            }
            Check(((TextBlock)editor.FindName("OverlapStatus")).IsVisible && model.PlanLists().Intersections.Count == 3 &&
                service.StartedConfig == null, "Active overlaps must be visible even with the tunnel stopped");
            Capture(window, "windows-offline-overlap.png");

        }
        finally { window.Close(); }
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

    private static async Task CheckPriorityAsync(Window window)
    {
        string[] domains = ["*.youtube.com", "*.googleapis.com", "*.ggpht.com", "*.googlevideo.com", "*.ytimg.com",
            "youtu.be", "youtube.com", "youtube-nocookie.com", "ytimg.com", "youtubei.googleapis.com", "yt.be"];
        string[] servers = ["USA 2", "Finland", "Германия", "Нидерланды", "Швеция"];
        string[] names = ["YouTube - domains", "Видео", "Стриминг", "Медиасервисы", "Развлечения"];
        foreach (var count in new[] { 2, 3, 5, 1 })
        {
            var config = new ClientConfig();
            for (int i = 0; i < Math.Max(count, 2); i++)
            {
                var server = new ServerEntry { ConnectionName = servers[i] };
                var list = new RuleList(Guid.NewGuid().ToString(), names[i], [], domains, [],
                    count == 1 && i == 1 ? null : "https://example.org", i + 1, 1);
                server.Binding.Lists[list.Id] = true;
                config.Servers.Add(server);
                config.RuleLists.Add(list);
            }
            if (count == 3)
            {
                var extra = config.RuleLists[1] with { Id = Guid.NewGuid().ToString(), Name = "Музыка", RemoteId = 6 };
                config.RuleLists.Add(extra);
                config.Servers[1].Binding.Lists[extra.Id] = true;
            }
            if (count == 5)
            {
                for (int i = 0; i < 3; i++)
                {
                    var extra = new RuleList(Guid.NewGuid().ToString(), names[i] + " (IP)", [], [], ["192.0.2.1"],
                        i == 0 ? "https://example.org" : null, 7, 1);
                    config.RuleLists.Add(extra);
                    config.Servers[i].Binding.Lists[extra.Id] = true;
                }
            }
            var entries = RulePlan.Create(config).Intersections.ToArray();
            if (count == 1) await CheckPreviewAsync(window, config);
            if (count == 1)
            {
                var germany = new ServerEntry { ConnectionName = "Germany" };
                var google = domains.Where((_, index) => index is 1 or 3 or 9 or 10).ToArray();
                var local = config.RuleLists[1] with { Name = "Мои правила · Finland", Domains = domains.Except(google).ToArray() };
                var other = new RuleList(Guid.NewGuid().ToString(), "Google", [], google, []);
                config.RuleLists[1] = local;
                config.RuleLists.Add(other);
                germany.Binding.Lists[other.Id] = true;
                config.Servers.Add(germany);
                var plan = RulePlan.Create(config);
                entries = plan.Intersections.ToArray();
                RulePlan.Intersection[] opened = [];
                var preview = new RuleListPreviewDialog(config.RuleLists[0], plan, (_, all) => { opened = all; return null; }) { Owner = window };
                try
                {
                    preview.Show();
                    await Layout(preview);
                    var links = Program.VisualDescendants(preview).OfType<TextBlock>().Where(t => t.IsVisible)
                        .SelectMany(t => t.Inlines.OfType<Hyperlink>()).ToArray();
                    links[1].RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
                    Check(opened.Length == 11 && opened[0].Value == domains[1], "Preview did not show all priority groups");
                }
                finally { preview.Close(); }
            }
            var dialog = new RulePriorityDialog(entries) { Owner = window, Icon = window.Icon };
            try
            {
                dialog.Show();
                await Layout(dialog);
                var table = (DataGrid)dialog.FindName("Rules");
                Check(table.Items.Count == entries.Length && table.Columns.Count == (count == 3 ? 4 : 3), "Missing priority rows or columns");
                Capture((FrameworkElement)dialog.Content, $"priority-{count}.png");
                if (count == 1)
                {
                    Click((Button)dialog.FindName("ResetAll"));
                    Check(dialog.Resets.Count == 0 && dialog.Choices.Count == 0, "Automatic priority was reset");
                    var labels = Program.VisualDescendants(table).OfType<TextBlock>().Select(t => t.Text).ToArray();
                    Check(labels.Count(t => t == "Finland") == 7 && labels.Count(t => t == "Мои правила · Finland") == 7 &&
                        labels.Count(t => t == "Germany") == 4 && labels.Count(t => t == "Google") == 4,
                        "Automatic server and list assignments must be visible together");
                    Check(!((Button)dialog.FindName("Save")).IsVisible && !Program.VisualDescendants(table).Any(t => t is ComboBox or RadioButton),
                        "Automatic priority allowed manual changes");
                    continue;
                }
                if (count <= 3)
                {
                    var buttons = Program.VisualDescendants(table).OfType<Button>().Where(b => Equals(b.Content, "Для всех")).ToArray();
                    Check(buttons.Length == count && !Program.VisualDescendants(table).OfType<ComboBox>().Any(),
                        "Expected a switch column and a bulk button for each server");
                    Click(buttons.Last());
                }
                else
                {
                    var bulk = (ComboBox)dialog.FindName("BulkServer");
                    Check(bulk.Items.Count == count, "Expected one option per server");
                    bulk.SelectedIndex = count - 1;
                    Click((Button)dialog.FindName("Assign"));
                }
                await Layout(dialog);
                Check(dialog.Choices.Count == 11 && dialog.Choices.Values.All(id => config.Servers[count - 1].Binding.Lists.ContainsKey(id)),
                    "Bulk choice modified incompatible rules or missed eligible rules");
                var first = (DataGridRow)table.ItemContainerGenerator.ContainerFromIndex(0);
                if (count <= 3)
                {
                    var switches = Program.VisualDescendants(first).OfType<RadioButton>().ToArray();
                    Check(switches.Length == count && switches.Single(s => s.IsChecked == true) == switches.Last(), "Bulk switch not shown");
                    Click(switches.First());
                    Check(switches.First().IsChecked == true && switches.Last().IsChecked == false, "Wrong active switch");
                }
                else
                {
                    var picker = Program.VisualDescendants(first).OfType<ComboBox>().Single();
                    Check(picker.SelectedIndex == count - 1, "Bulk choice not shown");
                    picker.SelectedIndex = 0;
                }
                await Layout(dialog);
                Capture((FrameworkElement)dialog.Content, $"priority-{count}-override.png");
                Check(dialog.Choices[entries[0].Key] == config.RuleLists[0].Id &&
                    Program.VisualDescendants(table).OfType<TextBlock>().Any(t => t.Text == names[0]),
                    $"Individual override did not update the priority list: {count} servers");
                if (count == 5)
                {
                    table.ScrollIntoView(table.Items[11]);
                    await Layout(dialog);
                    var last = (DataGridRow)table.ItemContainerGenerator.ContainerFromIndex(11);
                    var localPicker = Program.VisualDescendants(last).OfType<ComboBox>().Single();
                    Check(localPicker.Items.Count == 2 && localPicker.SelectedIndex < 0, "Catalog server overrode local priority");
                    localPicker.SelectedIndex = 1;
                    await Layout(dialog);
                    Check(dialog.Choices.Count == 12 && dialog.Choices[entries.Last().Key] == config.RuleLists.Last().Id,
                        "Missing selection in the second group");
                }
                Capture((FrameworkElement)dialog.Content, $"priority-{count}-selected.png");
                var saved = dialog.Choices.ToArray();
                dialog.Width = dialog.MinWidth;
                dialog.Height = dialog.MinHeight;
                await Layout(dialog);
                table.ScrollIntoView(table.Items[^1]);
                await Layout(dialog);
                table.ScrollIntoView(table.Items[0]);
                await Layout(dialog);
                Check(table.Columns.Sum(c => c.ActualWidth) <= table.ActualWidth + 1 && saved.SequenceEqual(dialog.Choices),
                    "Scrolling changed choices or clipped a column");
                if (count == 3)
                {
                    dialog.Resources.MergedDictionaries.Add(new ResourceDictionary
                        { Source = new Uri("pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.Light.xaml") });
                    await Layout(dialog);
                    Capture((FrameworkElement)dialog.Content, "priority-3-light.png");
                }
            }
            finally { dialog.Close(); }
            if (count == 3)
            {
                var pairs = entries.Take(3).Select((e, i) =>
                {
                    var sources = e.Candidates.Where(o => o.Server != i).ToArray();
                    return e with { Group = e.Group + i, Participants = sources, Candidates = sources };
                }).ToArray();
                var mixed = new RulePriorityDialog(pairs) { Owner = window, Width = 560 };
                try
                {
                    mixed.Show();
                    await Layout(mixed);
                    var table = (DataGrid)mixed.FindName("Rules");
                    var choices = Program.VisualDescendants(table).OfType<RadioButton>().Where(b => b.IsVisible).ToArray();
                    Check(choices.Length == 6, "Unavailable servers must not have a switch");
                    Click(Program.VisualDescendants(table).OfType<Button>().First(b => Equals(b.Content, "Для 2 из 3")));
                    await Layout(mixed);
                    Check(mixed.Choices.Count == 2 && !mixed.Choices.ContainsKey(pairs[0].Key) &&
                        choices.Count(b => b.IsChecked == true) == 2, "Partial assignment crossed server groups");
                    Capture((FrameworkElement)mixed.Content, "priority-mixed.png");
                }
                finally { mixed.Close(); }
            }
        }
    }

    private static async Task CheckPreviewAsync(Window owner, ClientConfig config)
    {
        var list = config.RuleLists[0];
        var plan = RulePlan.Create(config);
        RulePlan.Intersection[] opened = [];
        var dialog = new RuleListPreviewDialog(list, plan, (_, entries) => { opened = entries; return plan; }) { Owner = owner };
        try
        {
            dialog.Show();
            await Layout(dialog);
            var rows = (ListBox)dialog.FindName("Rows");
            var search = (TextBox)dialog.FindName("Search");
            Check(rows.Items.Count == 11 && ((WrapPanel)dialog.FindName("Categories")).Children.Count == 1,
                "Preview included empty categories or omitted rules");
            var link = (Hyperlink)dialog.FindName("CommonLink");
            Check(((TextBlock)dialog.FindName("Summary")).IsVisible &&
                Equals(link.Foreground, dialog.FindResource("SystemFillColorCautionBrush")), "Missing shared priority warning");
            Capture((FrameworkElement)dialog.Content, "preview-domains.png");
            link.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            Check(opened.Length == 11 && opened.DistinctBy(i => i.Key).Count() == 11, "Preview duplicated overlapping domains");
            search.Text = "GOOGLE";
            Check(rows.Items.Count == 3, "Domain search ignored case or included conflict descriptions");
            search.Text = "missing";
            Check(rows.Items.Count == 0 && ((TextBlock)dialog.FindName("Empty")).IsVisible, "Missing empty search message");
        }
        finally { dialog.Close(); }

        var mixed = list with { Domains = ["*.googleapis.com", "free.example"], Apps = ["player.exe"], Ips = ["192.0.2.1"] };
        var other = config.RuleLists[1] with { Source = list.Source, RemoteId = 2, Domains = ["*.googleapis.com", "youtubei.googleapis.com"] };
        var mixedPlan = RulePlan.Create(new ClientConfig { Servers = config.Servers, RuleLists = [mixed, other] });
        var preview = new RuleListPreviewDialog(mixed, mixedPlan, (_, entries) => { opened = entries; return mixedPlan; }) { Owner = owner };
        try
        {
            preview.Show();
            await Layout(preview);
            var tabs = ((WrapPanel)preview.FindName("Categories")).Children.OfType<RadioButton>().ToArray();
            Check(tabs.Length == 3, "Missing preview tabs");
            Click(tabs[1]);
            await Layout(preview);
            var rows = (ListBox)preview.FindName("Rows");
            var warning = Program.VisualDescendants(rows).OfType<TextBlock>().Where(t => t.IsVisible)
                .SelectMany(t => t.Inlines.OfType<Hyperlink>()).Single();
            Check(rows.Items.Count == 2 && Equals(warning.Foreground, preview.FindResource("MigaRuleConflictBrush")),
                "Expected one unresolved rule in the domain tab");
            Capture((FrameworkElement)preview.Content, "preview-mixed.png");
            warning.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            Check(opened.Length == 2, "Partial wildcard overlap detail missing");
            Click(tabs[2]);
            Check(rows.Items.Count == 1, "IP tab did not change rules");
        }
        finally { preview.Close(); }
    }

    private static async Task CheckCatalogAsync(Window window, RoutingEditor editor, MainViewModel model)
    {
        var items = new[] { 1, 2 }.Select(i => new RuleCatalog.Result(i, $"Pack {i}", 1, "windows",
            "Test", [], ["shared.example", "video.example"], [])).ToArray();
        var firstPage = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstPick = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        string? request = null;
        var previous = RuleCatalog.UseWebView(url =>
        {
            if (request == null)
            {
                request = url;
                return firstPage.Task;
            }
            request = url;
            if (url.Contains("&id=1&") && url.Contains("&import_key=1")) return firstPick.Task;
            if (url.Contains("&q=error&")) return Task.FromException<string>(new IOException("Test offline"));
            var lists = items.Where(item => url.Contains("&id=0&") || url.Contains($"&id={item.Id}&"));
            return Task.FromResult(System.Text.Json.JsonSerializer.Serialize(new { lists }));
        });
        try
        {
            var drive = window.Dispatcher.InvokeAsync(async () =>
            {
                var dialog = window.OwnedWindows.OfType<Window>().Single(w => w.IsVisible);
                Button ButtonByName(string name) => Program.VisualDescendants(dialog).OfType<Button>().Single(b => Equals(b.Content, name));
                try
                {
                    var grid = Program.VisualDescendants(dialog).OfType<DataGrid>().Single();
                    var search = Program.VisualDescendants(dialog).OfType<TextBox>().Single(t =>
                        System.Windows.Automation.AutomationProperties.GetName(t) == "Поиск по каталогу");
                    var find = ButtonByName("Найти");
                    async Task Ready()
                    {
                        await Wait(() => find.IsEnabled);
                        await Layout(dialog);
                    }
                    await Wait(() => request != null);
                    await Layout(dialog);
                    Check(!grid.IsVisible && !find.IsEnabled && Program.VisualDescendants(dialog).OfType<ProgressBar>()
                        .Any(p => p.IsVisible && p.IsIndeterminate), "Empty table visible while the catalog is loading");
                    var hint = Program.VisualDescendants(dialog).OfType<TextBlock>().Single(t => t.Text == "Поиск...");
                    Check(hint.IsVisible && !hint.IsHitTestVisible && search.Text.Length == 0 && request!.Contains("&q=&"),
                        "Catalog search hint was missing or sent to the repository");
                    Capture((FrameworkElement)dialog, "catalog-loading.png");
                    ThemePreference.Apply(Application.Current, "Light");
                    await Layout(dialog);
                    Capture((FrameworkElement)dialog, "catalog-loading-light.png");
                    ThemePreference.Apply(Application.Current, "Dark");
                    firstPage.SetResult(System.Text.Json.JsonSerializer.Serialize(new { lists = items }));
                    await Ready();
                    var picker = Program.VisualDescendants(dialog).OfType<ComboBox>().Single(c => c.IsVisible);
                    Check(grid.IsVisible && grid.Items.Count == 2 && picker.TranslatePoint(new Point(), grid).Y - grid.ActualHeight >= 8,
                        "Missing gap between the catalog and server picker");
                    void CheckSelectionColumn()
                    {
                        dialog.UpdateLayout();
                        var header = Program.VisualDescendants(grid).OfType<DataGridColumnHeader>().Single(h => h.Column == grid.Columns[0]);
                        var mark = Program.VisualDescendants(header).OfType<TextBlock>().Single(t => t.Text == "✓");
                        double Center(FrameworkElement element) => element.TranslatePoint(new Point(element.ActualWidth / 2, 0), grid).X;
                        var boxes = Program.VisualDescendants(grid).OfType<CheckBox>().Where(box => box.IsVisible).ToArray();
                        Check(boxes.Length == 2, "Missing catalog selection boxes");
                        foreach (var box in boxes)
                        {
                            var square = Program.VisualDescendants(box).OfType<Border>().First(b => b.ActualWidth == b.ActualHeight && b.ActualWidth > 10);
                            Check(Math.Abs(Center(mark) - Center(header)) <= 1 && Math.Abs(Center(mark) - Center(square)) <= 1,
                                $"Catalog selection centers: column {Center(header)}, mark {Center(mark)}, square {Center(square)}, checkbox {Center(box)}");
                        }
                    }
                    Capture((FrameworkElement)dialog, "catalog-dark.png");
                    CheckSelectionColumn();
                    ThemePreference.Apply(Application.Current, "Light");
                    await Layout(dialog);
                    Capture((FrameworkElement)dialog, "catalog-light.png");
                    CheckSelectionColumn();
                    ThemePreference.Apply(Application.Current, "Dark");
                    search.Text = "error";
                    Check(!hint.IsVisible, "Search hint covered typed input");
                    Click(find);
                    await Ready();
                    Check(Program.VisualDescendants(dialog).OfType<TextBlock>().Any(t => t.IsVisible && t.Text.Contains("Test offline")) &&
                        !Program.VisualDescendants(dialog).OfType<ProgressBar>().Any(p => p.IsVisible), "Stuck loading after failed search");
                    search.Clear();
                    Check(hint.IsVisible, "Search hint did not return");
                    Click(find);
                    await Ready();
                    var activation = Program.VisualDescendants(dialog).OfType<CheckBox>()
                        .Single(c => c.Content is string label && label.StartsWith("Включить"));
                    Check(activation.IsChecked == true && activation.IsEnabled && Equals(activation.Content, "Включить после выбора сервера") &&
                        activation.Template == editor.FindResource("PendingListCheck"), "Catalog import must default to enabled without a server");
                    CheckBox[] Options() { dialog.UpdateLayout(); return Program.VisualDescendants(grid).OfType<CheckBox>().ToArray(); }
                    ClickToggle(Options().First(), true);
                    await Layout(dialog);
                    Check(grid.IsVisible && grid.IsEnabled && !grid.IsHitTestVisible && grid.Items.Count == 2 &&
                        Options().Length == 2 && !find.IsEnabled, "Picking a list disabled or cleared the catalog");
                    ClickToggle(Options().Last(), true);
                    Check(Options().Last().IsChecked == false && request!.Contains("&id=1&"),
                        "A second toggle replaced the pending request");
                    Capture((FrameworkElement)dialog, "catalog-picking.png");
                    CheckSelectionColumn();
                    firstPick.SetResult(System.Text.Json.JsonSerializer.Serialize(new { lists = items.Take(1) }));
                    await Ready();
                    Click(ButtonByName("→"));
                    await Ready();
                    Check(Options().First().IsChecked == true, "Paging reset catalog selection");
                    grid.SelectedIndex = 1;
                    Click(ButtonByName("Просмотр"));
                    await Ready();
                    dialog.UpdateLayout();
                    var back = Program.VisualDescendants(dialog).OfType<Button>().Single(b => Equals(b.ToolTip, "К каталогу правил"));
                    Program.CheckHeaderBack(back, dialog.Title);
                    Click(back);
                    await Ready();
                    Check(Options().First().IsChecked == true, "Preview reset catalog selection");
                    ClickToggle(Options().Last(), true);
                    await Ready();
                    Click(ButtonByName("Импортировать (2)"));
                }
                finally
                {
                    if (dialog.IsVisible) dialog.Close();
                    firstPage.TrySetResult("""{"lists":[]}""");
                    firstPick.TrySetResult("""{"lists":[]}""");
                    ThemePreference.Apply(Application.Current, "Dark");
                }
            }, DispatcherPriority.ApplicationIdle).Task.Unwrap();
            Click(Program.VisualDescendants(editor).OfType<Button>().Single(b => Equals(b.Content, "Из каталога…")));
            await drive;
            var added = model.RuleLists.Where(l => l.Source != null).ToArray();
            Check(added.Length == 2 && added.All(l => l.Count == 2 && l.EnableWhenAssigned && model.Servers.All(s => !s.RuleBinding.Lists.ContainsKey(l.Id))),
                "Batch import did not preserve two unassigned lists");
            var rows = (StackPanel)editor.FindName("ListRows");
            var originalWidth = window.Width;
            foreach (var width in new[] { window.MinWidth, originalWidth })
            {
                window.Width = width;
                await Layout(window);
                var lines = rows.Children.OfType<DockPanel>().ToArray();
                var pickers = lines.Select(line => Program.VisualDescendants(line).OfType<ComboBox>().Single()).ToArray();
                Check(lines.Length == 4 && lines.Take(2).All(line => line.ActualHeight <= 48) && lines.Skip(2).All(line => line.ActualHeight <= 70) &&
                    pickers.All(picker => Math.Abs(picker.TranslatePoint(new Point(), rows).X -
                        pickers[0].TranslatePoint(new Point(), rows).X) < 1), "List rows or server columns misaligned");
                foreach (var line in lines)
                {
                    var action = Program.VisualDescendants(line).OfType<Button>().Single(b => Equals(b.Content, "⋯"));
                    Check(action.TranslatePoint(new Point(action.ActualWidth, 0), rows).X <= rows.ActualWidth + 1, "Clipped list menu");
                }
                if (width == window.MinWidth)
                {
                    var picker = pickers[0];
                    picker.IsDropDownOpen = true;
                    await Layout(window);
                    var item = (ComboBoxItem)picker.ItemContainerGenerator.ContainerFromIndex(1);
                    Check(Program.VisualDescendants(item).OfType<TextBlock>().Any(t => t.Text == model.Servers[0].SelectionLabel),
                        "Server picker did not show the full endpoint");
                    picker.IsDropDownOpen = false;
                }
            }
            var filter = (ComboBox)editor.FindName("RouteServer");
            DockPanel CatalogRow(int index) => rows.Children.OfType<DockPanel>().Single(line =>
                Program.VisualDescendants(line).OfType<TextBlock>().Any(t => t.Text == added[index].Name));
            CheckBox Toggle(int index) => Program.VisualDescendants(CatalogRow(index)).OfType<CheckBox>().Single();
            ComboBox Server(int index) => Program.VisualDescendants(CatalogRow(index)).OfType<ComboBox>().Single();
            var unassigned = Toggle(0);
            Check(unassigned.IsEnabled && unassigned.IsChecked == true, "New list should await assignment by default");
            await Layout(window);
            Capture(window, "windows-list-pending.png");
            var mark = Program.VisualDescendants(Toggle(0)).OfType<Border>().Single(b => b.Name == "Box");
            Check(mark.ActualWidth >= 20 && mark.TranslatePoint(new Point(), CatalogRow(0)).X >= 0,
                "Pending check clipped by its column");
            Check(!Server(0).IsDropDownOpen && Toggle(0).IsChecked == true && Toggle(0).IsEnabled &&
                Toggle(0).Template == editor.FindResource("PendingListCheck") &&
                Program.VisualDescendants(CatalogRow(0)).OfType<TextBlock>().Any(t => t.Text.Contains("пока не выбран сервер")),
                "Unassigned check did not explain its pending state");
            Check(model.Servers.All(s => !s.RuleBinding.Lists.ContainsKey(added[0].Id)) &&
                model.RuleLists.Single(l => l.Id == added[0].Id).EnableWhenAssigned, "Pending list assigned a server");
            ClickToggle(Toggle(0), false);
            await Layout(window);
            Server(0).SelectedIndex = 1;
            await Layout(window);
            Check(!model.Servers[0].RuleBinding.Lists[added[0].Id], "Unchecked list was activated on assignment");
            ClickToggle(Toggle(0), true);
            await Layout(window);
            Server(1).SelectedIndex = 2;
            await Layout(window);
            Check(model.Servers[1].RuleBinding.Lists[added[1].Id] && Toggle(1).IsChecked == true &&
                Toggle(1).Template != editor.FindResource("PendingListCheck") &&
                !model.RuleLists.Single(l => l.Id == added[1].Id).EnableWhenAssigned, "Assignment did not activate pending list");
            Server(1).SelectedIndex = 0;
            await Layout(window);
            Check(Toggle(1).IsChecked == true && model.PlanLists().Intersections.Count == 0,
                "Unassigning a server lost the check or kept effective rules");
            Server(1).SelectedIndex = 2;
            await Layout(window);
            filter.SelectedIndex = 3;
            await Layout(window);
            Check(!model.ApplyConfigurationCommand.CanExecute(null), "Filtering hid a blocking conflict");
            Check(Program.VisualDescendants(rows).OfType<TextBlock>().SelectMany(t => t.Inlines.OfType<Hyperlink>())
                .Any(link => Equals(link.Foreground, editor.FindResource("MigaRuleConflictBrush"))),
                "Unresolved conflict missing action");
            var resolve = window.Dispatcher.InvokeAsync(() =>
            {
                var preview = window.OwnedWindows.OfType<RuleListPreviewDialog>().Single();
                try
                {
                    var link = (Hyperlink)preview.FindName("CommonLink");
                    Check(Equals(link.Foreground, preview.FindResource("MigaRuleConflictBrush")), "Missing conflict in preview");
                    var choose = window.Dispatcher.InvokeAsync(() =>
                    {
                        var dialog = preview.OwnedWindows.OfType<RulePriorityDialog>().Single();
                        try
                        {
                            var buttons = Program.VisualDescendants(dialog).OfType<Button>().ToArray();
                            dialog.Width = dialog.MinWidth;
                            dialog.Dispatcher.Invoke(dialog.UpdateLayout, DispatcherPriority.ApplicationIdle);
                            Capture((FrameworkElement)dialog.Content, "priority-actions-narrow.png");
                            Click(buttons.First(b => Equals(b.Content, "Для всех")));
                            Check(!((Button)dialog.FindName("MakeLocal")).IsEnabled, "Conversion could discard a pending choice");
                            Click(buttons.Single(b => Equals(b.Content, "Сохранить выбор")));
                        }
                        finally { if (dialog.IsVisible) dialog.Close(); }
                    }, DispatcherPriority.ApplicationIdle);
                    link.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
                    choose.Task.GetAwaiter().GetResult();
                    Check(Equals(link.Foreground, preview.FindResource("SystemFillColorCautionBrush")) &&
                        ((Run)preview.FindName("CommonMessage")).Text.Contains("Стокгольм"), "Stale preview after changing priority");
                }
                finally { preview.Close(); }
            }, DispatcherPriority.ApplicationIdle);
            Click(Program.VisualDescendants(rows).OfType<Button>().Single(b => Equals(b.Content, "Просмотр")));
            await resolve;
            await Layout(window);
            Check(model.RuleChoices.Count == 2 && model.PlanLists().Intersections.All(i => i.Winner?.Server == 0),
                "Group decision did not resolve both domains");
            var catalogRow = rows.Children.OfType<DockPanel>().Single(line =>
                Program.VisualDescendants(line).OfType<Button>().Any(b => Equals(b.Content, "Просмотр")));
            var warning = Program.VisualDescendants(catalogRow).OfType<TextBlock>().SelectMany(t => t.Inlines.OfType<Hyperlink>()).Single();
            Check(warning.Inlines.OfType<Run>().Single().Text.EndsWith("и ещё 1") &&
                Equals(warning.Foreground, editor.FindResource("SystemFillColorCautionBrush")) &&
                !Program.VisualDescendants(catalogRow).OfType<Button>().Any(b => Equals(b.Content, "Почему?")),
                "Resolved conflicts should be one warning link");
            Capture(window, "windows-warning-link.png");
            var inspect = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = window.OwnedWindows.OfType<Window>().Single(w => w.IsVisible);
                try
                {
                    Check(dialog.Title == "Приоритет правил" && Program.VisualDescendants(dialog).OfType<DataGrid>()
                        .Single().Items.Count == 2, "Warning link did not open both rules");
                    Click((Button)dialog.FindName("ResetAll"));
                    Check(((RulePriorityDialog)dialog).Resets.Count == 2, "Reset did not cover both manual choices");
                }
                finally { dialog.Close(); }
            }, DispatcherPriority.ApplicationIdle);
            warning.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await inspect;
            Check(model.RuleChoices.Count == 2, "Closing without saving reset priorities");
            for (int left = 1; left >= 0; --left)
            {
                var reset = window.Dispatcher.InvokeAsync(() =>
                {
                    var dialog = window.OwnedWindows.OfType<RulePriorityDialog>().Single();
                    try
                    {
                        var table = (DataGrid)dialog.FindName("Rules");
                        if (left == 1)
                        {
                            Click(Program.VisualDescendants(table).OfType<Button>().First(b => b.Name == "Reset"));
                            dialog.UpdateLayout();
                            Capture((FrameworkElement)dialog.Content, "priority-reset.png");
                        }
                        else Click((Button)dialog.FindName("ResetAll"));
                        Check(dialog.Resets.Count == 1 && ((Button)dialog.FindName("Save")).IsEnabled, "Reset did not stage a change");
                        Click((Button)dialog.FindName("Save"));
                    }
                    finally { if (dialog.IsVisible) dialog.Close(); }
                }, DispatcherPriority.ApplicationIdle);
                warning.RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
                await reset;
                await Layout(window);
                Check(model.RuleChoices.Count == left && model.PlanLists().Intersections.Count(i => i.Winner == null) == 2 - left &&
                    !model.ApplyConfigurationCommand.CanExecute(null), "Reset did not restore the conflict");
                catalogRow = rows.Children.OfType<DockPanel>().Single(line =>
                    Program.VisualDescendants(line).OfType<Button>().Any(b => Equals(b.Content, "Просмотр")));
                if (left > 0)
                {
                    var links = Program.VisualDescendants(catalogRow).OfType<TextBlock>().SelectMany(t => t.Inlines.OfType<Hyperlink>()).ToArray();
                    Check(links.Length == 2 && links.Any(link => Equals(link.Foreground, editor.FindResource("SystemFillColorCautionBrush"))),
                        "Mixed conflicts lost the warning link");
                    warning = links.Single(link => Equals(link.Foreground, editor.FindResource("MigaRuleConflictBrush")));
                    Capture(window, "windows-mixed-conflict-links.png");
                }
            }
            var more = Program.VisualDescendants(catalogRow).OfType<Button>().Single(b => Equals(b.Content, "⋯"));
            Click(more);
            var menu = more.ContextMenu;
            Check(menu.IsOpen && menu.Items.OfType<MenuItem>().Any(i => Equals(i.Header, "Обновить…")), "Catalog menu missing");
            if (Environment.GetEnvironmentVariable("MIGA_134_SNAPSHOTS") != null) await Task.Delay(250);
            await Layout(window);
            menu.UpdateLayout();
            Capture(menu, "windows-list-menu.png");
            Check(menu.Items.OfType<MenuItem>().All(i => i.FontSize == editor.FontSize && i.ActualHeight is > 0 and <= 30),
                $"List menu not compact: {menu.ActualWidth} x {menu.ActualHeight}, item {((MenuItem)menu.Items[0]).ActualHeight}");
            Check(menu.PointToScreen(new Point(menu.ActualWidth, 0)).X <= more.PointToScreen(new Point(more.ActualWidth, 0)).X + 2,
                "List menu extended beyond the right edge of its button");
            menu.IsOpen = false;
            var previousFilter = filter.SelectedIndex;
            var convert = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = window.OwnedWindows.OfType<IssuesDialog>().Single();
                Click((Button)dialog.FindName("ApplyButton"));
            }, DispatcherPriority.ApplicationIdle);
            menu.Items.OfType<MenuItem>().Single(i => Equals(i.Header, "Сделать локальным…")).RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            await convert;
            Check(model.RuleLists.Single(l => l.Id == added[1].Id).Source == null &&
                model.PlanLists().Intersections.All(i => i.Winner?.Server == 1 && i.Affects(added[0].Id) && !i.Affects(added[1].Id)),
                "Conversion did not reverse the warning or preserve the list identity");
            void BackToLists()
            {
                window.UpdateLayout();
                var back = (Button)editor.FindName("BackToLists");
                Program.CheckHeaderBack(back, "Редактор · Локальный список");
                Click(back);
            }
            await Layout(window);
            Check(rows.IsVisible && !((FrameworkElement)editor.FindName("ManualPanel")).IsVisible &&
                filter.SelectedIndex == previousFilter && Program.VisualDescendants(CatalogRow(1)).OfType<Button>()
                    .Any(button => Equals(button.Content, "Редактировать")),
                "Conversion from the row menu must preserve the list view and server filter");
            filter.SelectedIndex = 0;
            await Layout(window);
            ClickToggle(Toggle(0), false);
            await Layout(window);
            Check(!((TextBlock)editor.FindName("OverlapStatus")).IsVisible &&
                !((TextBlock)editor.FindName("ConflictStatus")).IsVisible && model.PlanLists().Intersections.Count == 0 &&
                !Program.VisualDescendants(rows).OfType<TextBlock>().Any(t => t.Inlines.OfType<Hyperlink>().Any()),
                "An unchecked catalog list must not warn about an enabled local list");
            ClickToggle(Toggle(0), true);
            await Layout(window);
            void ConvertFromPriority(Window parent, bool accept)
            {
                var priority = parent.OwnedWindows.OfType<RulePriorityDialog>().Single();
                try
                {
                    var button = (Button)priority.FindName("MakeLocal");
                    var close = (Button)priority.FindName("Cancel");
                    if (!accept) priority.Width = priority.MinWidth;
                    priority.UpdateLayout();
                    var offset = button.TranslatePoint(new Point(button.ActualWidth, 0), close);
                    Check(button.IsVisible && button.IsEnabled && button.ToolTip is string hint && hint.Contains(added[0].Name) &&
                        !((Button)priority.FindName("Save")).IsVisible, "Automatic priority did not identify the catalog list");
                    Check(Equals(close.Content, "Закрыть") && Math.Abs(offset.Y) < 1 && offset.X is >= -10 and <= -6 &&
                        !Program.VisualDescendants(priority).OfType<TextBlock>().Any(t => t.Text.Contains(added[0].Name)),
                        "Conversion must sit beside Close without an extra catalog label");
                    Capture((FrameworkElement)priority.Content, accept ? "priority-make-local.png" : "priority-make-local-narrow.png");
                    var confirmation = window.Dispatcher.InvokeAsync(() =>
                    {
                        var dialog = priority.OwnedWindows.OfType<IssuesDialog>().Single();
                        try
                        {
                            Check(((ListBox)dialog.FindName("IssuesList")).Items.Cast<string>().Count(s => s.EndsWith("→ Конфликт")) == 2,
                                "Conversion preview did not warn about both new conflicts");
                            Click((Button)dialog.FindName(accept ? "ApplyButton" : "CancelButton"));
                        }
                        finally { if (dialog.IsVisible) dialog.Close(); }
                    }, DispatcherPriority.ApplicationIdle);
                    Click(button);
                    confirmation.Task.GetAwaiter().GetResult();
                    Check(priority.IsVisible != accept, "Conversion did not respect confirmation");
                }
                finally { if (priority.IsVisible) priority.Close(); }
            }
            var cancel = window.Dispatcher.InvokeAsync(() => ConvertFromPriority(window, false), DispatcherPriority.ApplicationIdle);
            Program.VisualDescendants(CatalogRow(0)).OfType<TextBlock>().SelectMany(t => t.Inlines.OfType<Hyperlink>()).Single()
                .RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
            await cancel;
            Check(model.RuleLists.Single(l => l.Id == added[0].Id).Source != null, "Cancellation converted the catalog list");
            Server(0).SelectedIndex = 0;
            await Layout(window);
            Check(model.RuleLists.Single(l => l.Id == added[0].Id).EnableWhenAssigned, "catalog list not pending");
            var edit = window.Dispatcher.InvokeAsync(() =>
            {
                var preview = window.OwnedWindows.OfType<RuleListPreviewDialog>().Single();
                try
                {
                    Program.VisualDescendants((ContentControl)preview.FindName("PreviewAssignment")).OfType<ComboBox>().Single().SelectedIndex = 1;
                    preview.UpdateLayout();
                    var choose = window.Dispatcher.InvokeAsync(() => ConvertFromPriority(preview, true), DispatcherPriority.ApplicationIdle);
                    ((Hyperlink)preview.FindName("CommonLink")).RaiseEvent(new RoutedEventArgs(Hyperlink.ClickEvent));
                    choose.Task.GetAwaiter().GetResult();
                    Check(!preview.IsVisible, "Catalog preview stayed open after conversion");
                }
                finally { if (preview.IsVisible) preview.Close(); }
            }, DispatcherPriority.ApplicationIdle);
            Click(Program.VisualDescendants(CatalogRow(0)).OfType<Button>().Single(b => Equals(b.Content, "Просмотр")));
            await edit;
            await Layout(window);
            Check(rows.IsVisible && !((FrameworkElement)editor.FindName("ManualPanel")).IsVisible &&
                model.HasBlockingRuleConflicts, "Conversion from priorities must return to the lists with conflicts visible");
            Click(Program.VisualDescendants(CatalogRow(0)).OfType<Button>().Single(b => Equals(b.Content, "Редактировать")));
            await Layout(window);
            Click((RadioButton)editor.FindName("DomainTab"));
            await Layout(window);
            var selected = (RuleList)((ComboBox)editor.FindName("ServerBox")).SelectedItem;
            Check(selected.Id == added[0].Id && selected.Source == null && !selected.EnableWhenAssigned && model.Servers[0].RuleBinding.Lists[selected.Id] &&
                ((RadioButton)editor.FindName("DomainTab")).IsChecked == true && ((ListBox)editor.FindName("RuleList")).Items.Count == 2 &&
                ((FrameworkElement)editor.FindName("ManualPanel")).IsVisible && model.HasBlockingRuleConflicts,
                "Explicit editing after conversion lost the affected rules or their assignment");
            Click((RadioButton)editor.FindName("ApplicationTab"));
            BackToLists();
            foreach (var entry in added)
            {
                model.RuleLists.RemoveAll(l => l.Id == entry.Id);
                foreach (var server in model.Servers) server.RuleBinding.Lists.Remove(entry.Id);
            }
            model.RuleChoices.Clear();
            model.ListsChanged();
            filter.SelectedIndex = 0;
            await Layout(window);
        }
        finally { RuleCatalog.UseWebView(previous); }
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

    private static void Capture(Window window, string file) => Capture((FrameworkElement)window.FindName("ShellFrame"), file);

    private static void Capture(FrameworkElement frame, string file)
    {
        string? destination = Environment.GetEnvironmentVariable("MIGA_134_SNAPSHOTS");
        if (destination is null) return;
        frame.UpdateLayout();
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
