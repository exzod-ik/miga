using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Navigation;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Services;
using MIGA_Agent.Views.Dialogs;

namespace MIGA_Agent.Views
{
    /// <summary>
    /// Interaction logic for MainWindow.xaml
    /// </summary>
    public partial class MainWindow : Window
    {
        private bool _forceClose;
        private readonly string _adminPath = Path.Combine(AppContext.BaseDirectory, "MIGA Admin.exe");
        private readonly System.Windows.Threading.DispatcherTimer _homeRefreshTimer = new() { Interval = TimeSpan.FromSeconds(3) };
        private readonly NotificationCenter _notificationCenter;
        private readonly IDialogService _dialogService;

        public MainWindow(MainViewModel viewModel, NotificationCenter notificationCenter, IDialogService dialogService)
        {
            InitializeComponent();
            OpenAdminButton.Visibility = File.Exists(_adminPath) ? Visibility.Visible : Visibility.Collapsed;
            _notificationCenter = notificationCenter;
            _dialogService = dialogService;
            NotificationList.ItemsSource = notificationCenter.Items;
            DataContext = viewModel;
            viewModel.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(MainViewModel.SavedClientProfiles) && SharePanel.IsVisible) RefreshShareChoices();
            };
            _homeRefreshTimer.Tick += async (_, _) =>
            {
                if (HomePanel.IsVisible && viewModel.Initialization.IsCompletedSuccessfully) await viewModel.RefreshHomeAsync();
            };
            Loaded += (_, _) => _homeRefreshTimer.Start();
            Closed += (_, _) => _homeRefreshTimer.Stop();
        }



        private void SetSection(string section, string? highlight = null)
        {
            HomePanel.Visibility = section == "Tunnel" ? Visibility.Visible : Visibility.Collapsed;
            ServersPanel.Visibility = section == "Servers" ? Visibility.Visible : Visibility.Collapsed;
            SharePanel.Visibility = section == "Share" ? Visibility.Visible : Visibility.Collapsed;
            RoutesPanel.Visibility = section == "Routes" ? Visibility.Visible : Visibility.Collapsed;
            PreferencesPanel.Visibility = section == "Preferences" ? Visibility.Visible : Visibility.Collapsed;
            ConnectionPanel.Visibility = section == "Connection" ? Visibility.Visible : Visibility.Collapsed;
            SettingsPanel.Visibility = section == "Advanced" ? Visibility.Visible : Visibility.Collapsed;
            string? nav = highlight ?? (section is "Tunnel" or "Servers" or "Share" or "Routes" ? section : null);
            if (nav != null)
            {
                NavTunnel.IsChecked = nav == "Tunnel";
                NavServers.IsChecked = nav == "Servers";
                NavShare.IsChecked = nav == "Share";
                NavRoutes.IsChecked = nav == "Routes";
            }
            if (section == "Share") RefreshShareChoices();
            if (section == "Tunnel" && DataContext is MainViewModel model && model.Initialization.IsCompletedSuccessfully)
                _ = model.RefreshHomeAsync();
        }

        private void NavigateSection_Click(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement { Tag: string section }) SetSection(section);
        }

        private void ShowSettings_Click(object sender, RoutedEventArgs e) => SetSection("Preferences");
        private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
        private void Maximize_Click(object sender, RoutedEventArgs e) =>
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        private void Close_Click(object sender, RoutedEventArgs e) => Close();

        private void AddServerManually_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model) return;
            SetSection("Advanced", "Servers");
            model.AddServerCommand.Execute(null);
        }

        private void OpenServerSettings_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || sender is not FrameworkElement { DataContext: ServerTabViewModel server }) return;
            SetSection("Advanced", "Servers");
            model.SelectedServer = server;
        }

        private void OpenHomeDiagnostics_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is MainViewModel { HomePrimary: { } profile })
                new DiagnosticsWindow(profile.ServerIp, profile.ProfileId) { Owner = this }.Show();
        }

        private void OpenAdmin_Click(object sender, RoutedEventArgs e)
        {
            if (!File.Exists(_adminPath)) return;
            try { Process.Start(new ProcessStartInfo(_adminPath) { UseShellExecute = true })?.Dispose(); }
            catch (Win32Exception) { _dialogService.ShowError("Не удалось открыть MIGA Admin."); }
        }


        private async void OpenProfileFile_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            var dialog = new OpenFileDialog { Title = "Открыть приглашение MIGA", Filter = "Приглашение MIGA (*.miga)|*.miga" };
            if (dialog.ShowDialog(this) != true) return;
            try { await OpenUserPackageAsync(await ClientFileActivation.ReadFileAsync(dialog.FileName)); }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException ? error.Message : "Не удалось импортировать приглашение MIGA.");
            }
        }


        internal async Task OpenUserPackageAsync(string payload)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            try
            {
                var package = UserPackageCodec.Decode(UserPackageCodec.Utf8.GetBytes(payload));
                var context = await model.ReadExchangeAsync();
                var preview = PackageExchangeWindow.PreviewImport(this, model, context, package);
                if (preview == null) return;
                bool applied = await model.ApplyExchangeAsync(context, preview);
                _notificationCenter.Show("Импорт .miga", applied
                    ? model.ExchangeNeedsReload ? "Изменения записаны. Примените конфигурацию к текущему подключению."
                      : "Изменения сохранены."
                    : "Конфигурация уже совпадает с выбранным дополнением.", NotificationKind.Information);
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException or InvalidOperationException
                    ? error.Message : "Не удалось импортировать файл .miga.");
            }
        }

        private sealed record ShareChoice(string Label, ServerTabViewModel? Server);

        private void RefreshShareChoices()
        {
            if (DataContext is not MainViewModel model) return;
            var previous = (ShareProfileBox.SelectedItem as ShareChoice)?.Server;
            var available = model.SavedClientProfiles.Select(server => new ShareChoice(server.DisplayName, server)).ToList();
            ShareContextCard.Visibility = available.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
            ShareEmptyCard.Visibility = available.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (available.Count > 1) available.Add(new("Пакет профилей", null));
            ShareProfileBox.ItemsSource = available;
            var preferred = previous ?? model.HomePrimary;
            ShareProfileBox.SelectedItem = available.FirstOrDefault(choice => choice.Server == preferred && preferred != null) ?? available.FirstOrDefault();
        }

        private void ShareProfile_Changed(object sender, SelectionChangedEventArgs e)
        {
            if (ShareAccessButton == null || ShareSettingsButton == null) return;
            var choice = ShareProfileBox.SelectedItem as ShareChoice;
            var model = DataContext as MainViewModel;
            bool canCopy = choice is { Server: { } server }
                ? !server.RequiresInvitation && !string.IsNullOrWhiteSpace(server.ProfileId)
                : choice != null && model?.SavedClientProfiles.Any(tab => !tab.RequiresInvitation && !string.IsNullOrWhiteSpace(tab.ProfileId)) == true;
            ShareAccessButton.Visibility = canCopy ? Visibility.Visible : Visibility.Collapsed;
            ShareSettingsButton.Visibility = choice == null ? Visibility.Collapsed : Visibility.Visible;
        }

        private void ShareServer_Click(object sender, RoutedEventArgs e)
        {
            if (sender is not FrameworkElement { DataContext: ServerTabViewModel server }) return;
            SetSection("Share");
            ShareProfileBox.SelectedItem = ShareProfileBox.Items.OfType<ShareChoice>().FirstOrDefault(choice => choice.Server == server);
        }


        private async void ShareUserPackage_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            try
            {
                var context = await model.ReadExchangeAsync();
                if (ShareProfileBox.SelectedItem is not ShareChoice choice) return;
                var source = choice.Server;
                var anchor = source == null ? null : context.Current.Servers.FirstOrDefault(profile =>
                    (!string.IsNullOrWhiteSpace(source.ProfileId) && profile.ProfileId == source.ProfileId) ||
                    (source.SharedId != null && profile.SharedId == source.SharedId) ||
                    (profile.RequiresInvitation && profile.ServerIp == source.ServerIp && profile.ConnectionName == source.ConnectionName &&
                        profile.ControlPorts.Start == source.ControlPortsStart && profile.ControlPorts.End == source.ControlPortsEnd));
                if (source != null && anchor == null) throw new InvalidOperationException("Выбранный профиль изменился. Откройте раздел заново.");
                bool access = sender is FrameworkElement { Tag: "Access" };
                PackageExchangeWindow.ShowExport(this, model, context.Current, anchor, access,
                    () => _notificationCenter.Show("Экспорт .miga", "Пользовательский пакет сохранён.", NotificationKind.Information));
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException or InvalidOperationException
                    ? error.Message : "Не удалось подготовить экспорт .miga.");
            }
        }


        private void RuleColumns_SizeChanged(object sender, SizeChangedEventArgs e)
        {
            if (e.WidthChanged && sender is UniformGrid rules)
                rules.Columns = e.NewSize.Width < 620 ? 1 : 3;
        }

        private void AdvancedTabScroller_GotKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
        {
            if (e.NewFocus is FrameworkElement control)
                control.BringIntoView();
        }

        private void AdvancedTabScroller_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
        {
            if (sender is not ScrollViewer outer || outer.ScrollableHeight <= 0 || e.Delta == 0)
                return;

            for (var item = e.OriginalSource as DependencyObject; item != null && item != outer;
                 item = item is Visual ? VisualTreeHelper.GetParent(item) : LogicalTreeHelper.GetParent(item))
            {
                if (item is not ScrollViewer inner)
                    continue;

                bool innerCanScroll = e.Delta < 0
                    ? inner.VerticalOffset < inner.ScrollableHeight
                    : inner.VerticalOffset > 0;

                if (!innerCanScroll)
                {
                    e.Handled = true;
                    outer.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta)
                    {
                        RoutedEvent = MouseWheelEvent,
                        Source = outer
                    });
                }
                return;
            }
        }


        private void ServerTabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (sender is not TabControl tabs || e.OriginalSource != tabs) return;
            _ = Dispatcher.InvokeAsync(() =>
            {
                if (tabs.Template.FindName("AdvancedTabScroller", tabs) is ScrollViewer scroller)
                    scroller.ScrollToTop();
                if (tabs.SelectedItem is { } item && tabs.ItemContainerGenerator.ContainerFromItem(item) is TabItem tab)
                    tab.BringIntoView();
            }, System.Windows.Threading.DispatcherPriority.Loaded);
        }

        private void ProjectLink_RequestNavigate(object sender, RequestNavigateEventArgs e)
        {
            e.Handled = true;
            try
            {
                Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true })?.Dispose();
            }
            catch (Win32Exception)
            {
                _notificationCenter.Show("GitHub", "Не удалось открыть ссылку в браузере.", NotificationKind.Error);
            }
        }

        private void OpenRoutingAssignments_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model ||
                sender is not Button { Tag: string kind } || !Enum.TryParse(kind, out RedirectKind ruleKind) ||
                !model.CanEditRules || model.ApplyConfigurationCommand.IsRunning || model.Servers.Any(server => server.IsBusy)) return;

            var window = new RoutingAssignmentsWindow(model, ruleKind) { Owner = this };
            if (window.ShowDialog() == true)
                _notificationCenter.Show("Назначения обновлены", window.Report, NotificationKind.Information);
        }

        private void EditRoutingRules_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model ||
                sender is not Button { Tag: string kind, DataContext: ServerTabViewModel server } ||
                !Enum.TryParse(kind, out RedirectKind ruleKind) || !model.CanEditRules ||
                model.ApplyConfigurationCommand.IsRunning || model.Servers.Any(tab => tab.IsBusy)) return;

            var (title, format) = ruleKind switch
            {
                RedirectKind.Process => ("Редактировать процессы", "Одно имя файла .exe на строку."),
                RedirectKind.Ip => ("Редактировать IP-адреса", "Один IPv4-адрес, диапазон или подсеть CIDR на строку."),
                _ => ("Редактировать домены", "Один домен или маска *.example.org на строку.")
            };
            string serverLabel = model.RoutingServerLabel(server);
            string prompt = $"Сервер «{serverLabel}». {format}\n" +
                "Измените строки, чтобы заменить правила, или удалите строки, чтобы убрать правила из списка.";
            string text = model.GetRoutingRuleList(ruleKind, server);
            string error = string.Empty;
            do
            {
                string? input = _dialogService.ShowMultiLineInputDialog(
                    error.Length == 0 ? prompt : $"{error}\n{prompt}", title, text, "Проверить замену");
                if (input == null) return;
                text = input;
                if (model.ReplaceRoutingRules(ruleKind, server, text, ConfirmReplacement, out error))
                {
                    _notificationCenter.Show("Назначения обновлены", error, NotificationKind.Information);
                    return;
                }
            } while (error.Length > 0);

            bool ConfirmReplacement(string action, IReadOnlyList<string> rules)
            {
                var dialog = new IssuesDialog("Подтвердите изменение списка",
                    $"Список на сервере «{serverLabel}» изменится. Для записи нажмите «Применить конфигурацию» в главном окне.",
                    rules, action) { Owner = this };
                return dialog.ShowDialog() == true;
            }
        }


        private void DismissNotification_Click(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement { DataContext: NotificationEntry entry })
                _notificationCenter.Dismiss(entry);
        }

        protected override async void OnClosing(CancelEventArgs e)
        {
            base.OnClosing(e);

            if (_forceClose)
                return;

            if (DataContext is MainViewModel active && !active.CanInteractWithConfiguration)
            {
                e.Cancel = true;
                return;
            }

            // При наличии несохранённых изменений спрашиваем пользователя
            if (DataContext is MainViewModel vm && vm.HasUnsavedChanges)
            {
                e.Cancel = true;

                try
                {
                    if (await vm.ConfirmClosingAsync())
                    {
                        _forceClose = true;
                        _ = Dispatcher.BeginInvoke(new System.Action(Close));
                    }
                }
                catch (Exception error)
                {
                    _notificationCenter.Show("Ошибка сохранения", $"Не удалось сохранить конфигурацию: {error.Message}", NotificationKind.Error);
                }
            }
        }
    }
}
