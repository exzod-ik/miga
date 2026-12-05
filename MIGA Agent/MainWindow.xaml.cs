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
        private string? _openedTunnelProfile;
        private AdminPanel? _adminPanel;
        private bool _savingAdminOnClose;
        private readonly System.Windows.Threading.DispatcherTimer _homeRefreshTimer = new() { Interval = TimeSpan.FromSeconds(3) };
        private readonly NotificationCenter _notificationCenter;
        private readonly IDialogService _dialogService;

        private readonly AdminConfigService? _adminConfig;

        public MainWindow(MainViewModel viewModel, NotificationCenter notificationCenter, IDialogService dialogService,
            AdminConfigService? adminConfig = null)
        {
            InitializeComponent();
            _notificationCenter = notificationCenter;
            _dialogService = dialogService;
            ThemeSelection.SelectedValue = ThemePreference.Selected;
            ThemeSelection.SelectionChanged += ThemeSelection_Changed;
            RoutesPanel.Dialogs = dialogService;
            _adminConfig = adminConfig;
            NotificationList.ItemsSource = notificationCenter.Items;
            DataContext = viewModel;
            viewModel.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(MainViewModel.SavedClientProfiles))
                {
                    if (SharePanel.IsVisible) RefreshShareChoices();
                    if (_adminPanel != null) _ = _adminPanel.RefreshQuickProfilesAsync();
                }
                if (e.PropertyName is nameof(MainViewModel.SavedClientProfiles) or nameof(MainViewModel.HomePrimary))
                    RefreshOpenedTunnelProfile(viewModel);
                if (e.PropertyName == nameof(MainViewModel.ApplyPreparedError) && HomePanel.IsVisible && viewModel.ApplyPreparedError.Length > 0)
                    _ = Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, new Action(ApplyPreparedErrorText.BringIntoView));
            };
            _homeRefreshTimer.Tick += async (_, _) =>
            {
                if (HomePanel.IsVisible && viewModel.Initialization.IsCompletedSuccessfully) await viewModel.RefreshHomeAsync();
            };
            Loaded += (_, _) => _homeRefreshTimer.Start();
            Closed += (_, _) =>
            {
                _homeRefreshTimer.Stop();
                _adminPanel?.Dispose();
            };
        }



        private void SetSection(string section, string? highlight = null)
        {
            HomePanel.Visibility = section == "Tunnel" ? Visibility.Visible : Visibility.Collapsed;
            ServersPanel.Visibility = section == "Servers" ? Visibility.Visible : Visibility.Collapsed;
            SharePanel.Visibility = section == "Share" ? Visibility.Visible : Visibility.Collapsed;
            RoutesPanel.Visibility = section == "Routes" ? Visibility.Visible : Visibility.Collapsed;
            PreferencesPanel.Visibility = section == "Preferences" ? Visibility.Visible : Visibility.Collapsed;
            ConnectionPanel.Visibility = section == "Connection" ? Visibility.Visible : Visibility.Collapsed;
            DnsPanel.Visibility = section == "Dns" ? Visibility.Visible : Visibility.Collapsed;
            DiagnosticsPanel.Visibility = section == "Diagnostics" ? Visibility.Visible : Visibility.Collapsed;
            SettingsPanel.Visibility = section == "Advanced" ? Visibility.Visible : Visibility.Collapsed;
            string? nav = highlight ?? (section is "Tunnel" or "Servers" or "Share" or "Routes" ? section : null);
            if (nav != null)
            {
                NavTunnel.IsChecked = nav == "Tunnel";
                NavServers.IsChecked = nav == "Servers";
                NavShare.IsChecked = nav == "Share";
                NavRoutes.IsChecked = nav == "Routes";
            }
            if (section != "Tunnel" && DataContext is MainViewModel viewModel)
            {
                _openedTunnelProfile = null;
                RefreshOpenedTunnelProfile(viewModel);
            }
            if (section == "Share") RefreshShareChoices();
            if (section == "Tunnel" && DataContext is MainViewModel model && model.Initialization.IsCompletedSuccessfully)
                _ = model.RefreshHomeAsync();
        }

        private void NavigateSection_Click(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement { Tag: string section }) SetSection(section);
        }

        private void ThemeSelection_Changed(object sender, SelectionChangedEventArgs e)
        {
            if (ThemeSelection.SelectedValue is not string selected)
                return;

            ThemePreference.Apply(Application.Current, selected);
            try
            {
                ThemePreference.Save(ThemePreference.FilePath, selected);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                _dialogService.ShowError("Не удалось сохранить тему для следующего запуска MIGA.");
            }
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

        private void OpenConnectionOptions_Click(object sender, RoutedEventArgs e) => SetSection("Connection", "Servers");

        private void OpenVpnRowMenu_Click(object sender, RoutedEventArgs e)
        {
            if (sender is not Button { DataContext: ServerTabViewModel server } button || DataContext is not MainViewModel model) return;
            var menu = new ContextMenu { PlacementTarget = button, Placement = PlacementMode.Bottom };
            var details = new MenuItem { Header = "Настроить профиль" };
            details.Click += (_, _) => { model.SelectedServer = server; SetSection("Advanced", "Servers"); };
            var routing = new MenuItem { Header = "Посмотреть правила маршрутизации" };
            routing.Click += (_, _) =>
            {
                RoutesPanel.ShowProfile(MainViewModel.RuleProfileKey(server.ToServerEntry()));
                SetSection("Routes");
            };
            var remove = new MenuItem { Header = "Удалить подключение с этого устройства" };
            remove.Click += async (_, _) => await RemoveVpnProfileAsync(model, server);
            menu.Items.Add(details);
            menu.Items.Add(routing);
            menu.Items.Add(remove);
            button.ContextMenu = menu;
            menu.IsOpen = true;
        }

        private async Task RemoveVpnProfileAsync(MainViewModel model, ServerTabViewModel server, string? verifiedEndpoint = null)
        {
            try
            {
                Task<string?> ReadFingerprint() => model.ReadProfileServerFingerprintAsync(server);
                string endpoint = verifiedEndpoint ?? server.ServerIp;
                bool admin = _adminPanel is { RecordsLoaded: true } adminPanel
                    ? await adminPanel.HasVerifiedManagementAsync(endpoint, ReadFingerprint)
                    : await (_adminConfig ?? new AdminConfigService()).HasVerifiedManagementAsync(endpoint, ReadFingerprint, SshManager.MatchesPinnedIdentity);
                await model.RemoveLocalProfileAsync(server, admin);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                _dialogService.ShowError("Не удалось прочитать список управления VPS. Подключение и правила маршрутизации сохранены.");
            }
        }

        private async Task<IReadOnlyList<VpsQuickProfile>?> FindVpsProfilesAsync(ManagedServerEntry entry)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return null;
            var profiles = await model.FindVpsProfilesAsync(entry, SshManager.MatchesPinnedIdentity);
            return profiles?.GroupBy(match => match.Profile.SelectionLabel, StringComparer.CurrentCultureIgnoreCase)
                .SelectMany(group => group.Select(match => new VpsQuickProfile(
                    group.Count() == 1 ? match.Profile.SelectionLabel : $"{match.Profile.SelectionLabel} · {match.Profile.ProfileId![^6..]}",
                    match.ClientId,
                    () => OpenInTunnel(model, MainViewModel.RuleProfileKey(match.Profile.ToServerEntry())),
                    () => RemoveVpnProfileAsync(model, match.Profile, entry.VerifiedManagement?.VpnHost)))).ToArray();
        }

        internal void OpenInTunnel(MainViewModel model, string profileKey)
        {
            _openedTunnelProfile = profileKey;
            SetSection("Tunnel");
            RefreshOpenedTunnelProfile(model);
        }

        private void RefreshOpenedTunnelProfile(MainViewModel model)
        {
            var profile = _openedTunnelProfile is { } key
                ? model.SavedClientProfiles.FirstOrDefault(tab => MainViewModel.RuleProfileKey(tab.ToServerEntry()) == key)
                : null;
            OpenedTunnelProfile.Visibility = profile is not null && !ReferenceEquals(profile, model.HomePrimary)
                ? Visibility.Visible : Visibility.Collapsed;
            OpenedTunnelProfile.Text = profile is null ? "" : "Открыто подключение: " + profile.DisplayName;
        }

        private void OpenClientLog_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model) return;
            try
            {
                if (!File.Exists(model.ClientLogPath))
                {
                    _dialogService.ShowInfo("Журнал появится после запуска службы.");
                    return;
                }
                Process.Start(new ProcessStartInfo("notepad.exe") { ArgumentList = { model.ClientLogPath }, UseShellExecute = false })?.Dispose();
            }
            catch (Exception error) when (error is IOException or Win32Exception or InvalidOperationException)
            {
                _dialogService.ShowError("Не удалось открыть журнал клиента.");
            }
        }

        private void OpenHomeDiagnostics_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is MainViewModel { HomePrimary: { } profile })
                new DiagnosticsWindow(profile.ServerIp, profile.ProfileId) { Owner = this }.Show();
        }

        private void ShowVpnServers_Click(object sender, RoutedEventArgs e)
        {
            ManagedServersPane.Visibility = Visibility.Collapsed;
            VpnServersPane.Visibility = Visibility.Visible;
        }

        private async void ShowManagedServers_Click(object sender, RoutedEventArgs e)
        {
            VpnServersPane.Visibility = Visibility.Collapsed;
            ManagedServersPane.Visibility = Visibility.Visible;
            await EnsureAdminPanel().ActivateAsync();
        }

        private AdminPanel EnsureAdminPanel()
        {
            if (_adminPanel is not null) return _adminPanel;
            var notifications = new NotificationCenter();
            _adminPanel = new AdminPanel(new DialogService(notifications), notifications, OpenUserPackageAsync, _adminConfig, FindVpsProfilesAsync,
                OpenUserPackageAsync);
            ManagedServersPane.Content = _adminPanel;
            return _adminPanel;
        }

        private async void OpenProfileFile_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            var dialog = new OpenFileDialog { Title = "Загрузить данные MIGA", Filter = "Данные MIGA (*.miga)|*.miga" };
            if (dialog.ShowDialog(this) != true) return;
            try { await OpenUserPackageAsync(await ClientFileActivation.ReadFileAsync(dialog.FileName)); }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException ? error.Message : "Не удалось импортировать приглашение MIGA.");
            }
        }


        private async void AddVpnServer_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            string? payload = new MigaAddServerWindow(this).Read();
            if (payload != null) await OpenUserPackageAsync(payload);
        }

        private async void ReadInvitationQr_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            string? payload = new MigaQrScanWindow(this).Read();
            if (payload != null) await OpenUserPackageAsync(payload);
        }

        internal Task<bool> OpenUserPackageAsync(string payload) => OpenUserPackageAsync(payload, null);

        internal async Task<bool> OpenUserPackageAsync(string payload, string? profileName)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return false;
            try
            {
                var incoming = MigaIncomingData.Decode(payload);
                var owner = Application.Current.Windows.OfType<Window>().FirstOrDefault(window => window.IsActive) ?? this;
                if (incoming.AdminInvitation is { } admin)
                {
                    bool saved = new ReceiveAdminGrantWindow(owner, admin, grant => EnsureAdminPanel().SaveReceivedGrantAsync(grant)).ShowInvitation();
                    if (saved) _notificationCenter.Show("Административный доступ", "Профиль добавлен в Серверы → Управление VPS по SSH.", NotificationKind.Information);
                    return saved;
                }
                var context = await model.ReadExchangeAsync();
                var package = incoming.Package!;
                if (package.Legacy && !string.IsNullOrWhiteSpace(profileName))
                    package = package with { Servers = [package.Servers[0] with { Name = profileName }] };
                var preview = PackageExchangeWindow.PreviewImport(owner, model, context, package);
                if (preview == null) return false;
                bool applied = await model.ApplyExchangeAsync(context, preview);
                _notificationCenter.Show("Импорт .miga", applied
                    ? model.ExchangeNeedsReload ? "Изменения записаны. Примените конфигурацию к текущему подключению."
                      : "Изменения сохранены."
                    : "Конфигурация уже совпадает с выбранным дополнением.", NotificationKind.Information);
                return true;
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException or InvalidOperationException
                    ? error.Message : "Не удалось импортировать файл .miga.");
                return false;
            }
        }

        private void RefreshShareChoices()
        {
            if (DataContext is not MainViewModel model) return;
            var profiles = model.SavedClientProfiles.ToArray();
            ShareSettingsButton.IsEnabled = profiles.Length > 0;
            ShareAccessButton.IsEnabled = profiles.Any(profile => profile.CanUseForFullRouting);
        }

        private async void ShareUserPackage_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            try
            {
                var context = await model.ReadExchangeAsync();
                bool access = sender is FrameworkElement { Tag: "Access" };
                PackageExchangeWindow.CreateExport(this, model, context.Current, access,
                    () => _notificationCenter.Show("Экспорт .miga", "Пользовательский пакет сохранён.", NotificationKind.Information))
                    .ShowDialog();
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException or InvalidOperationException
                    ? error.Message : "Не удалось подготовить экспорт .miga.");
            }
        }


        private async void HomeProfile_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (DataContext is not MainViewModel model || sender is not ComboBox { SelectedItem: ServerTabViewModel profile } box ||
                ReferenceEquals(profile, model.HomePrimary) || !model.HomeHasMultipleProfiles) return;
            if (!await model.ChooseHomeProfileAsync(profile))
                box.GetBindingExpression(ComboBox.SelectedItemProperty)?.UpdateTarget();
        }

        private async void HomeSplit_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || sender is not ToggleButton toggle) return;
            bool split = toggle.IsChecked == true;
            toggle.GetBindingExpression(ToggleButton.IsCheckedProperty)?.UpdateTarget();
            await model.SetHomeSplitAsync(split);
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

            if (_savingAdminOnClose || _adminPanel?.IsBusy == true)
            {
                e.Cancel = true;
                _dialogService.ShowWarning("Дождитесь завершения операции управления VPS.");
                return;
            }

            if (_adminPanel is { HasPendingChanges: true } admin)
            {
                e.Cancel = true;
                _savingAdminOnClose = true;
                admin.IsEnabled = false;
                try
                {
                    await admin.SaveAsync();
                    _ = Dispatcher.BeginInvoke(new Action(Close));
                }
                catch { _dialogService.ShowError("Не удалось сохранить список VPS. Окно остаётся открытым."); }
                finally { _savingAdminOnClose = false; admin.IsEnabled = true; }
                return;
            }

            // При наличии несохранённых изменений спрашиваем пользователя
            if (DataContext is MainViewModel vm && vm.NeedsCloseConfirmation)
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
