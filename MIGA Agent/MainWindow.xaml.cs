using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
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
        private readonly System.Windows.Threading.DispatcherTimer _homeRefreshTimer = new() { Interval = TimeSpan.FromSeconds(3) };
        private readonly NotificationCenter _notificationCenter;
        private readonly IDialogService _dialogService;

        private readonly AdminConfigService? _adminConfig;

        public MainWindow(MainViewModel viewModel, NotificationCenter notificationCenter, IDialogService dialogService,
            AdminConfigService? adminConfig = null)
        {
            InitializeComponent();
            var assembly = typeof(MainWindow).Assembly;
            var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+', 2)[0]
                ?? assembly.GetName().Version?.ToString(3);
            AppVersionText.Text = $"Версия {version}";
            _notificationCenter = notificationCenter;
            _dialogService = dialogService;
            try { RulesUrl.Text = RuleCatalog.Source; }
            catch (Exception error) { SourceStatus.Text = error.Message; }
            InitializeUpdates();
            ThemeSelection.SelectedValue = ThemePreference.Selected;
            ThemeSelection.SelectionChanged += ThemeSelection_Changed;
            _adminConfig = adminConfig;
            Notifications.UseCenter(notificationCenter);
            SharePanel.Notifications = notificationCenter;
            RoutesPanel.Notifications = notificationCenter;
            DataContext = viewModel;
            viewModel.SaveThemePreference = PersistThemePreference;
            viewModel.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName is nameof(MainViewModel.SavedClientProfiles) or nameof(MainViewModel.HomePrimary))
                {
                    if (_adminPanel != null && ManagedServersPane.IsVisible) _ = _adminPanel.RefreshQuickProfilesAsync();
                }
                if (e.PropertyName is nameof(MainViewModel.SavedClientProfiles) or nameof(MainViewModel.HomePrimary))
                    RefreshOpenedTunnelProfile(viewModel);
                if (e.PropertyName == nameof(MainViewModel.DirectAdminAllowed) && !viewModel.DirectAdminAllowed)
                    _adminPanel?.CloseDirectSessions();
                if (e.PropertyName == nameof(MainViewModel.ServiceStatus) && _adminPanel != null)
                    _ = _adminPanel.RefreshSelectedAdminAccessAsync();
            };
            _homeRefreshTimer.Tick += async (_, _) =>
            {
                if (!viewModel.Initialization.IsCompletedSuccessfully) return;
                if (HomePanel.IsVisible) await viewModel.RefreshHomeAsync();
                else if (ManagedServersPane.IsVisible && _adminPanel != null)
                    await _adminPanel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            };
            Loaded += (_, _) => _homeRefreshTimer.Start();
            Closed += (_, _) =>
            {
                _homeRefreshTimer.Stop();
                _adminPanel?.Dispose();
            };
        }



        private void SetSection(string section)
        {
            HomePanel.Visibility = section == "Tunnel" ? Visibility.Visible : Visibility.Collapsed;
            ServersPanel.Visibility = section == "Servers" ? Visibility.Visible : Visibility.Collapsed;
            SharePanel.Visibility = section == "Share" ? Visibility.Visible : Visibility.Collapsed;
            RoutesPanel.Visibility = section == "Routes" ? Visibility.Visible : Visibility.Collapsed;
            PreferencesPanel.Visibility = section == "Preferences" ? Visibility.Visible : Visibility.Collapsed;
            NavTunnel.IsChecked = section == "Tunnel";
            NavServers.IsChecked = section == "Servers";
            NavShare.IsChecked = section == "Share";
            NavRoutes.IsChecked = section == "Routes";
            NavPreferences.IsChecked = section == "Preferences";
            if (section != "Tunnel" && DataContext is MainViewModel viewModel)
            {
                _openedTunnelProfile = null;
                RefreshOpenedTunnelProfile(viewModel);
            }
            if (section == "Share") _ = SharePanel.RefreshAsync();
            if (section == "Tunnel" && DataContext is MainViewModel model && model.Initialization.IsCompletedSuccessfully)
                _ = model.RefreshHomeAsync();
        }

        private void NavigateSection_Click(object sender, RoutedEventArgs e)
        {
            var section = sender switch
            {
                FrameworkElement { Tag: string tag } => tag,
                FrameworkContentElement { Tag: string tag } => tag,
                _ => null
            };
            if (section is not null) SetSection(section);
        }

        private void SaveSource_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var value = RulesUrl.Text.Trim();
                RulesUrl.Text = RuleCatalog.Save(value);
                _updates.ChangeSource(RulesUrl.Text);
                _updates.Save();
                UpdateStatus.Text = "";
                ShowRelease();
                SourceStatus.Text = value.Length == 0 ? "Выбран источник по умолчанию." : "Источник сохранён.";
            }
            catch (Exception error) { SourceStatus.Text = error.Message; }
        }

        private void ThemeSelection_Changed(object sender, SelectionChangedEventArgs e)
        {
            if (ThemeSelection.SelectedValue is not string selected || DataContext is not MainViewModel model)
                return;

            try { model.SaveThemeImmediately(selected); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                SyncThemeSelection(ThemePreference.Selected);
                _dialogService.ShowError("Не удалось сохранить тему приложения.");
            }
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

        private void OpenVpnRowMenu_Click(object sender, RoutedEventArgs e)
        {
            if (sender is not Button { DataContext: ServerTabViewModel server } button || DataContext is not MainViewModel model) return;
            var menu = new ContextMenu { PlacementTarget = button, Placement = PlacementMode.Bottom };
            var rename = new MenuItem { Header = "Переименовать…", IsEnabled = server.IsNotBusy };
            rename.Click += (_, _) =>
            {
                string? name = _dialogService.ShowInputDialog("Новое название", "Переименовать сервер", server.DisplayName, "Переименовать");
                if (!string.IsNullOrWhiteSpace(name)) server.ConnectionName = name.Trim();
            };
            var invitation = new MenuItem { Header = server.InvitationMenuTitle + "…", IsEnabled = server.IsNotBusy };
            invitation.Click += (_, _) => new InvitationSourceWindow(this, server).Open();
            var routing = new MenuItem { Header = "Посмотреть правила маршрутизации" };
            routing.Click += (_, _) =>
            {
                RoutesPanel.ShowProfile(MainViewModel.RuleProfileKey(server.ToServerEntry()));
                SetSection("Routes");
            };
            var remove = new MenuItem { Header = "Удалить подключение с этого устройства" };
            remove.Click += async (_, _) => await RemoveVpnProfileAsync(model, server);
            var management = new MenuItem { Header = "Открыть управление сервером",
                IsEnabled = !server.RequiresInvitation && server.ProfileId is { Length: 32 } };
            management.Click += async (_, _) =>
            {
                SetSection("Servers");
                ManagedServersTab.IsChecked = true;
                var panel = await ShowManagedServersAsync();
                if (ManagedServersPane.IsVisible && !await panel.OpenProfileCardAsync(server))
                    _dialogService.ShowWarning("Карточка сервера недоступна в «Администрировании».");
            };
            menu.Items.Add(rename);
            menu.Items.Add(invitation);
            menu.Items.Add(new Separator());
            menu.Items.Add(routing);
            menu.Items.Add(management);
            menu.Items.Add(remove);
            button.ContextMenu = menu;
            menu.IsOpen = true;
        }

        private async Task RemoveVpnProfileAsync(MainViewModel model, ServerTabViewModel server)
        {
            try
            {
                Task<string?> ReadFingerprint() => model.ReadProfileServerFingerprintAsync(server);
                string endpoint = server.ServerIp;
                bool admin = _adminPanel is { RecordsLoaded: true } adminPanel
                    ? await adminPanel.HasVerifiedManagementAsync(endpoint, ReadFingerprint)
                    : await (_adminConfig ?? new AdminConfigService()).HasVerifiedManagementAsync(endpoint, ReadFingerprint, SshManager.MatchesPinnedIdentity);
                await model.RemoveLocalProfileAsync(server, admin);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                _dialogService.ShowError("Не удалось прочитать список администрируемых серверов. Подключение и правила маршрутизации сохранены.");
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
                    () => OpenInTunnel(model, MainViewModel.RuleProfileKey(match.Profile.ToServerEntry()))))).ToArray();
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
                ? model.RouteClientProfiles.FirstOrDefault(tab => MainViewModel.RuleProfileKey(tab.ToServerEntry()) == key)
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
                    _dialogService.ShowInfo("Журнал появится после запуска локальной службы.");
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
            if (DataContext is MainViewModel { HomePrimary: { } profile } model)
                new DiagnosticsWindow(model.HomeProfiles, profile) { Owner = this }.Show();
        }

        private void ShowVpnServers_Click(object sender, RoutedEventArgs e)
        {
            ManagedServersPane.Visibility = Visibility.Collapsed;
            VpnServersPane.Visibility = Visibility.Visible;
        }

        private async void ShowManagedServers_Click(object sender, RoutedEventArgs e) => await ShowManagedServersAsync();

        private async Task<AdminPanel> ShowManagedServersAsync()
        {
            VpnServersPane.Visibility = Visibility.Collapsed;
            ManagedServersPane.Visibility = Visibility.Visible;
            var panel = EnsureAdminPanel();
            await panel.ActivateAsync(waitForProfiles: false);
            return panel;
        }

        private AdminPanel EnsureAdminPanel()
        {
            if (_adminPanel is not null) return _adminPanel;
            _adminPanel = new AdminPanel(_dialogService, OpenUserPackageAsync, _adminConfig, FindVpsProfilesAsync,
                ImportDeviceInvitationAsync, showProjectLink: false,
                syncLocalInvitations: (entry, active) => DataContext is MainViewModel model
                    ? model.SyncVpsInvitationsAsync(entry, active, SshManager.MatchesPinnedIdentity)
                    : Task.CompletedTask)
            { AdminModel = DataContext as MainViewModel };
            ManagedServersPane.Content = _adminPanel;
            return _adminPanel;
        }

        private async void AddVpnServer_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            switch (new MigaAddServerWindow(this).Read())
            {
                case (MigaAddServerWindow.Method.Import, string payload):
                    await OpenUserPackageAsync(payload);
                    break;
                case (MigaAddServerWindow.Method.Ssh, _):
                    SetSection("Servers");
                    ManagedServersTab.IsChecked = true;
                    var panel = await ShowManagedServersAsync();
                    if (ManagedServersPane.IsVisible) panel.AddVpsServer();
                    break;
            }
        }

        internal async Task<bool> ImportDeviceInvitationAsync(string payload, string serverName)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return false;
            try
            {
                var context = await model.ReadExchangeAsync();
                var plan = await UserPackageExchange.PlanDeviceInvitationAsync(context.Current, payload, serverName,
                    model.ReadExchangeAccessAsync);
                if (plan != null)
                    await model.StageExchangeAsync(context, plan);
                return true;
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException or InvalidOperationException
                    ? error.Message : "Не удалось добавить сервер на это устройство.");
                return false;
            }
        }

        internal async Task<bool> OpenUserPackageAsync(string payload)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return false;
            try
            {
                var package = MigaIncomingData.Decode(payload);
                var owner = Application.Current.Windows.OfType<Window>().FirstOrDefault(window => window.IsActive) ?? this;
                var context = await model.ReadExchangeAsync();
                var preview = PackageExchangeWindow.PreviewImport(owner, model, context, package);
                if (preview == null) return false;
                _notificationCenter.Show("Импорт .miga", await StagePackageAsync(model, context, preview), NotificationKind.Information);
                return true;
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException or InvalidOperationException
                    ? error.Message : "Не удалось импортировать файл .miga.");
                return false;
            }
        }

        internal async Task<string> StagePackageAsync(MainViewModel model, ExchangeContext context, ExchangePreview preview) =>
            await model.StageExchangeAsync(context, preview)
                ? "Настройки импортированы. Чтобы записать их, нажмите «Применить изменения»."
                : "Конфигурация уже совпадает с файлом.";

        private void PersistThemePreference(string theme)
        {
            ThemePreference.Save(ThemePreference.FilePath, theme);
            ThemePreference.Apply(Application.Current, theme);
            SyncThemeSelection(theme);
        }

        private void SyncThemeSelection(string theme)
        {
            ThemeSelection.SelectionChanged -= ThemeSelection_Changed;
            try { ThemeSelection.SelectedValue = theme; }
            finally { ThemeSelection.SelectionChanged += ThemeSelection_Changed; }
        }

        private async void ShareUserPackage_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully ||
                sender is not Button { DataContext: ServerTabViewModel row }) return;
            try
            {
                var context = await model.ReadExchangeAsync();
                var accessServer = context.Current.Servers.FirstOrDefault(server => server.ProfileId == row.ProfileId &&
                    server.Enabled && !server.RequiresInvitation && !string.IsNullOrWhiteSpace(server.ProfileId));
                if (accessServer == null) return;
                PackageExchangeWindow.ShareAccess(this, model, accessServer,
                    () => _notificationCenter.Show("Экспорт .miga", "Приглашение сохранено.", NotificationKind.Information))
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

        protected override async void OnClosing(CancelEventArgs e)
        {
            base.OnClosing(e);

            if (_forceClose)
                return;

            if (_startingInstaller || DataContext is MainViewModel active && !active.CanInteractWithConfiguration)
            {
                e.Cancel = true;
                return;
            }

            if (_adminPanel?.IsBusy == true)
            {
                e.Cancel = true;
                _dialogService.ShowWarning("Дождитесь завершения операции управления сервером.");
                return;
            }
            if (_adminPanel?.ConfirmClosing() == false)
            {
                e.Cancel = true;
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
