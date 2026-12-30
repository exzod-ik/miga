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

        private readonly AdminConfigService _adminConfig;
        private int _savedServerRevision;

        private sealed record SavedServerChoice(string Title, string Address, ManagedServerEntry? Ssh, AdminCardProfile? Profile)
        {
            public string ActionText => Profile != null ? "Подключить это устройство" : "Продолжить по SSH";
        }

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
            _adminConfig = adminConfig ?? new AdminConfigService();
            Notifications.UseCenter(notificationCenter);
            SharePanel.Notifications = notificationCenter;
            RoutesPanel.Notifications = notificationCenter;
            StartChoices.AttachBackButton(TunnelHeader);
            VpnCard.IsVisibleChanged += ServerCardVisibilityChanged;
            StartChoices.FileChoice.Click += StartChoice_Click;
            StartChoices.PasteChoice.Click += StartChoice_Click;
            StartChoices.QrChoice.Click += StartChoice_Click;
            StartChoices.VpsChoice.Click += StartChoice_Click;
            StartChoices.SavedServers.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler(SavedServer_Click));
            StartChoices.IsVisibleChanged += (_, _) => _ = RefreshSavedServersAsync(viewModel);
            DataContext = viewModel;
            viewModel.SaveThemePreference = PersistThemePreference;
            viewModel.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName is nameof(MainViewModel.SavedClientProfiles) or nameof(MainViewModel.HomePrimary))
                {
                    if (_adminPanel != null && ManagedServersPane.IsVisible) _ = _adminPanel.RefreshQuickProfilesAsync();
                    if (VpnCard.IsVisible && VpnCard.DataContext is ServerTabViewModel server) RefreshVpnCard(viewModel, server);
                }
                if (e.PropertyName is nameof(MainViewModel.SavedClientProfiles) or nameof(MainViewModel.HomePrimary))
                    RefreshOpenedTunnelProfile(viewModel);
                if (e.PropertyName == nameof(MainViewModel.SavedClientProfiles) && StartChoices.IsVisible)
                    _ = RefreshSavedServersAsync(viewModel);
                if (e.PropertyName == nameof(MainViewModel.DirectAdminAllowed) && !viewModel.DirectAdminAllowed)
                    _adminPanel?.CloseDirectSessions();
                if (e.PropertyName == nameof(MainViewModel.ServiceStatus) && _adminPanel != null)
                    _ = _adminPanel.RefreshSelectedAdminAccessAsync();
            };
            VpnServersPane.IsVisibleChanged += (_, _) =>
            {
                if (VpnServersPane.IsVisible && viewModel.Initialization.IsCompletedSuccessfully)
                    _ = viewModel.RefreshHomeAsync();
            };
            _homeRefreshTimer.Tick += async (_, _) =>
            {
                if (!viewModel.Initialization.IsCompletedSuccessfully) return;
                if (HomePanel.IsVisible || VpnServersPane.IsVisible) await viewModel.RefreshHomeAsync();
                else if (ManagedServersPane.IsVisible && _adminPanel != null)
                    await _adminPanel.RefreshSelectedAdminAccessAsync(vpnOnly: true);
            };
            var tunnelWatch = new CancellationTokenSource();
            _ = viewModel.WatchTunnelAsync(tunnelWatch.Token);
            Loaded += (_, _) => _homeRefreshTimer.Start();
            Closed += (_, _) =>
            {
                tunnelWatch.Cancel();
                tunnelWatch.Dispose();
                _homeRefreshTimer.Stop();
                _adminPanel?.Dispose();
            };
        }



        private void SetSection(string section)
        {
            CloseVpnCard();
            HomePanel.Visibility = section == "Tunnel" ? Visibility.Visible : Visibility.Collapsed;
            ServersPanel.Visibility = section == "Servers" ? Visibility.Visible : Visibility.Collapsed;
            SharePanel.Visibility = section == "Share" ? Visibility.Visible : Visibility.Collapsed;
            if (section != "Routes" && DataContext is MainViewModel routing) routing.SplitOnFirstRule = false;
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

        private void RulesUrl_TextChanged(object sender, TextChangedEventArgs e)
        {
            var source = RuleCatalog.ResolveSource(RulesUrl.Text);
            var uri = RuleCatalog.Valid(source) ? new Uri(source) : null;
            PortalLink.NavigateUri = uri;
            PortalLink.IsEnabled = uri != null;
            PortalLink.ToolTip = uri?.AbsoluteUri;
        }

        private void BrowserLink_RequestNavigate(object sender, RequestNavigateEventArgs e)
        {
            e.Handled = true;
            try
            {
                Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true })?.Dispose();
            }
            catch (Win32Exception)
            {
                _notificationCenter.Show(sender == PortalLink ? "Источник правил и обновлений" : "GitHub",
                    "Не удалось открыть ссылку в браузере.", NotificationKind.Error);
            }
        }

        private void CloseVpnCard()
        {
            VpnCard.Visibility = Visibility.Collapsed;
            VpnCard.DataContext = null;
            VpnTable.Visibility = AddVpnServerButton.Visibility = Visibility.Visible;
        }

        private void OpenVpnCard_Click(object sender, RoutedEventArgs e)
        {
            if (sender is not Button { DataContext: ServerTabViewModel server }) return;
            VpnTable.Visibility = AddVpnServerButton.Visibility = Visibility.Collapsed;
            VpnCard.DataContext = server;
            if (DataContext is MainViewModel model) RefreshVpnCard(model, server);
            VpnCard.Visibility = Visibility.Visible;
            VpnCard.ScrollToTop();
        }

        private void RefreshVpnCard(MainViewModel model, ServerTabViewModel server)
        {
            bool primary = model.HomePrimary == server;
            PrimaryStatus.Visibility = primary ? Visibility.Visible : Visibility.Collapsed;
            MakePrimary.Visibility = primary ? Visibility.Collapsed : Visibility.Visible;
            int index = model.SavedClientProfiles.ToList().IndexOf(server);
            var route = index < 0 ? null : model.PlanLists().Routes.ElementAtOrDefault(index);
            int count = route == null ? 0 : route.RedirectProcesses.Count + route.RedirectIps.Count + route.RedirectDomains.Count;
            VpnRulesCount.Text = $"Активных правил · {count}";
        }

        internal async Task OpenManagementAsync(ServerTabViewModel server, bool invitations = false)
        {
            SetSection("Servers");
            ManagedServersTab.IsChecked = true;
            var panel = await ShowManagedServersAsync();
            if (ManagedServersPane.IsVisible && !await panel.OpenProfileCardAsync(server, invitations))
                _dialogService.ShowWarning("Карточка сервера недоступна в «Администрировании».");
        }

        private async void VpnAction_Click(object sender, RoutedEventArgs e)
        {
            if (sender is not FrameworkElement { DataContext: ServerTabViewModel server } action ||
                DataContext is not MainViewModel model || !model.RouteClientProfiles.Contains(server)) return;
            switch (action.Tag)
            {
                case "rename":
                    string? name = _dialogService.ShowInputDialog("Новое название", "Переименовать сервер", server.DisplayName, "Переименовать");
                    if (!string.IsNullOrWhiteSpace(name)) server.ConnectionName = name.Trim();
                    break;
                case "invitation":
                    new InvitationSourceWindow(this, server).Open();
                    break;
                case "tunnel":
                    OpenInTunnel(model, MainViewModel.RuleProfileKey(server.ToServerEntry()));
                    break;
                case "rules":
                    RoutesPanel.ShowProfile(MainViewModel.RuleProfileKey(server.ToServerEntry()));
                    SetSection("Routes");
                    break;
                case "admin":
                    await OpenManagementAsync(server);
                    break;
                case "primary":
                    await model.ChooseHomeProfileAsync(server);
                    break;
                case "remove":
                    await RemoveVpnProfileAsync(model, server);
                    if (!model.RouteClientProfiles.Contains(server)) CloseVpnCard();
                    break;
            }
        }

        private void OpenVpnRowMenu_Click(object sender, RoutedEventArgs e)
        {
            if (sender is not Button { DataContext: ServerTabViewModel server } button || DataContext is not MainViewModel model) return;
            var menu = new ContextMenu { PlacementTarget = button, Placement = PlacementMode.Bottom };
            void Add(string title, string tag, bool enabled = true)
            {
                var item = new MenuItem { Header = title, Tag = tag, IsEnabled = enabled, DataContext = server };
                item.Click += VpnAction_Click;
                menu.Items.Add(item);
            }
            Add("Переименовать…", "rename", server.IsNotBusy);
            Add(server.InvitationMenuTitle + "…", "invitation", server.IsNotBusy);
            menu.Items.Add(new Separator());
            Add("Посмотреть правила маршрутизации", "rules");
            Add("Открыть управление сервером", "admin", !server.RequiresInvitation && server.ProfileId is { Length: 32 });
            Add("Удалить подключение с этого устройства", "remove");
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
                    : await _adminConfig.HasVerifiedManagementAsync(endpoint, ReadFingerprint, SshManager.MatchesPinnedIdentity);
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

        private string? ExistingClientLog()
        {
            if (DataContext is not MainViewModel model) return null;
            var path = model.ClientLogPath;
            if (File.Exists(path)) return path;
            _dialogService.ShowInfo("Журнал появится после запуска локальной службы.");
            return null;
        }

        internal Func<Window, string?> PickLogDestination { get; set; } = owner =>
        {
            var picker = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Скопировать журнал",
                FileName = $"miga-session-{DateTime.Now:yyyyMMdd-HHmmss}.log",
                Filter = "Журнал (*.log)|*.log|Текстовый файл (*.txt)|*.txt|Все файлы (*.*)|*.*",
                DefaultExt = ".log",
                OverwritePrompt = true
            };
            return picker.ShowDialog(owner) == true ? picker.FileName : null;
        };

        private async void CopyClientLog_Click(object sender, RoutedEventArgs e)
        {
            if (ExistingClientLog() is not { } source || PickLogDestination(this) is not { } destination) return;
            CopyDiagnosticsLogButton.IsEnabled = false;
            try
            {
                await Task.Run(() => ClientLog.Copy(source, destination));
                _notificationCenter.Show("Диагностика", $"Журнал скопирован в «{destination}».", NotificationKind.Success);
            }
            catch (InvalidDataException error) { _dialogService.ShowError(error.Message); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                _dialogService.ShowError("Не удалось скопировать журнал. Проверьте, что файл доступен для записи.");
            }
            finally { CopyDiagnosticsLogButton.IsEnabled = true; }
        }

        private void OpenClientLog_Click(object sender, RoutedEventArgs e)
        {
            if (ExistingClientLog() is not { } path) return;
            try
            {
                Process.Start(new ProcessStartInfo("notepad.exe") { ArgumentList = { path }, UseShellExecute = false })?.Dispose();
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

        private void ServerCardVisibilityChanged(object sender, DependencyPropertyChangedEventArgs e)
        {
            bool open = VpnCard.IsVisible || _adminPanel?.VpsDetails.IsVisible == true;
            ServersBack.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
            if (!open) return;
            ServersBack.SetBinding(IsEnabledProperty, new System.Windows.Data.Binding(nameof(IsEnabled))
            {
                Source = VpnCard.IsVisible ? VpnCard : _adminPanel?.VpsDetails
            });
            ServersBack.Focus();
        }

        private void ServersBack_Click(object sender, RoutedEventArgs e)
        {
            if (_adminPanel?.VpsDetails.IsVisible == true) _adminPanel.ShowVpsList();
            else if (VpnCard.IsVisible) CloseVpnCard();
        }

        private void ShowVpnServers_Click(object sender, RoutedEventArgs e)
        {
            CloseVpnCard();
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
            _adminPanel.VpsDetails.IsVisibleChanged += ServerCardVisibilityChanged;
            ManagedServersPane.Content = _adminPanel;
            return _adminPanel;
        }

        internal void ShowTunnel() => SetSection("Tunnel");

        private async void StartChoice_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            try
            {
                switch ((sender as Button)?.Name)
                {
                    case "FileChoice":
                        if (MigaAddServerWindow.PickMigaFile(this) is { } path)
                            await OpenUserPackageAsync(await ClientFileActivation.ReadSelectedFileAsync(path), System.IO.Path.GetExtension(path).Equals(".miga", StringComparison.OrdinalIgnoreCase) ? "Файл .miga" : "Файл");
                        break;
                    case "QrChoice":
                        if (new MigaQrScanWindow(this).Read() is { } code) await OpenUserPackageAsync(code, "QR-код");
                        break;
                    case "PasteChoice":
                        await OpenUserPackageAsync(MigaIncomingData.ValidateQr(Clipboard.GetText()), "Из буфера");
                        break;
                    case "VpsChoice":
                        await StartVpsAsync();
                        break;
                }
            }
            catch (Exception) { _dialogService.ShowError("Не удалось открыть приглашение MIGA. Проверьте источник данных."); }
        }

        private async Task RefreshSavedServersAsync(MainViewModel model)
        {
            var revision = ++_savedServerRevision;
            if (!StartChoices.IsVisible)
            {
                StartChoices.SavedServers.ItemsSource = null;
                StartChoices.SavedSection.Visibility = Visibility.Collapsed;
                return;
            }
            await model.Initialization;
            if (revision != _savedServerRevision || !model.ShowGettingStarted) return;
            var choices = new List<SavedServerChoice>();
            try
            {
                var directory = await _adminConfig.LoadDirectoryAsync(System.IO.Path.Combine(AppContext.BaseDirectory, "config.json"));
                if (revision != _savedServerRevision || !model.ShowGettingStarted) return;
                var profiles = model.CanSaveFirstProfile
                    ? await model.ReadAdminCardProfilesAsync(directory.RemovedProfileIds.ToHashSet(StringComparer.OrdinalIgnoreCase)) : [];
                foreach (var profile in profiles.Where(row => row.Profile.HiddenFromRoutes))
                    choices.Add(new(profile.Profile.DisplayName, profile.Profile.DisplayName == profile.Host
                        ? "Доступ сохранён" : profile.Host, null, profile));
                foreach (var entry in directory.Servers)
                {
                    if (entry.VerifiedManagement is { } binding && profiles.Any(profile =>
                        string.Equals(profile.Fingerprint, binding.VpnFingerprint, StringComparison.OrdinalIgnoreCase)) &&
                        entry.HasManagementContext(binding.VpnHost, SshManager.MatchesPinnedIdentity)) continue;
                    choices.Add(new(string.IsNullOrWhiteSpace(entry.Name) ? entry.Host : entry.Name,
                        $"{entry.User}@{entry.Host}" + (entry.SshCredentialId != null ? " · Пароль сохранён" : ""), entry, null));
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
            {
                if (revision == _savedServerRevision)
                    _notificationCenter.Show("Серверы", "Не удалось прочитать список серверов SSH.", NotificationKind.Error);
            }
            if (revision != _savedServerRevision || !model.ShowGettingStarted) return;
            StartChoices.SavedServers.ItemsSource = choices;
            StartChoices.SavedSection.Visibility = choices.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            StartChoices.VpsChoice.Content = choices.Count > 0 ? "Добавить другой VPS" : "У меня есть VPS";
            StartChoices.InvitationHint.Visibility = StartChoices.NewServerSeparator.Visibility =
                choices.Count > 0 ? Visibility.Collapsed : Visibility.Visible;
            StartChoices.VpsChoice.Margin = choices.Count > 0 ? new Thickness(0, 12, 0, 0) : default;
        }

        private async void SavedServer_Click(object sender, RoutedEventArgs e)
        {
            if (e.OriginalSource is not Button { DataContext: SavedServerChoice choice } ||
                DataContext is not MainViewModel { ShowGettingStarted: true, CanInteractWithConfiguration: true } model) return;
            if (choice.Ssh is { } entry)
            {
                await StartVpsAsync(entry);
                return;
            }
            if (choice.Profile is not { } profile) return;
            try
            {
                if (await model.SaveFirstProfileAsync(null, choice.Title, profile))
                {
                    _notificationCenter.Show("Мои серверы", "Сервер добавлен", NotificationKind.Information);
                    return;
                }
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or System.Text.Json.JsonException)
            {
                _dialogService.ShowError(error.Message);
                return;
            }
            _dialogService.ShowWarning("Не удалось добавить сервер. Проверьте доступ в «Администрировании».");
        }

        private async Task StartVpsAsync(ManagedServerEntry? existing = null)
        {
            SetSection("Servers");
            ManagedServersTab.IsChecked = true;
            var panel = await ShowManagedServersAsync();
            if (!ManagedServersPane.IsVisible || !panel.RecordsLoaded) return;
            if (existing == null) panel.AddVpsServer();
            else panel.ResumeVps(existing);
        }

        internal async Task<bool> ConfirmFirstAsync(MainViewModel model, string value, string? origin = null)
        {
            var source = MigaIncomingData.DecodeInvitation(value);
            string suffix = origin == null ? "" : " · " + origin;
            if (!_dialogService.ShowYesNo($"{source.Name}\n{source.Host} · UDP {source.First}–{source.Last}{suffix}\n\nСервер сразу сохранится в «Моих серверах».", "Добавить сервер?")) return false;
            return await SaveFirstInvitationAsync(model, source.Invitation!, source.Name);
        }

        private async Task<bool> SaveFirstInvitationAsync(MainViewModel model, string invitation, string name)
        {
            if (!await model.SaveFirstProfileAsync(invitation, name))
                throw new InvalidOperationException("Не удалось добавить сервер. Повторите попытку.");
            SetSection("Tunnel");
            _notificationCenter.Show("Мои серверы", "Сервер добавлен", NotificationKind.Information);
            return true;
        }

        private async void AddVpnServer_Click(object sender, RoutedEventArgs e)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return;
            var picker = new MigaAddServerWindow(this);
            switch (picker.Read())
            {
                case (MigaAddServerWindow.Method.Import, string payload):
                    await OpenUserPackageAsync(payload, picker.Origin);
                    break;
                case (MigaAddServerWindow.Method.Ssh, _):
                    await StartVpsAsync();
                    break;
            }
        }

        internal async Task<bool> ImportDeviceInvitationAsync(string payload, string serverName)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return false;
            try
            {
                if (model.CanSaveFirstProfile) return await SaveFirstInvitationAsync(model, payload, serverName);
                var context = await model.ReadExchangeAsync();
                var plan = await UserPackageExchange.PlanDeviceInvitationAsync(context.Current, payload, serverName,
                    model.ReadExchangeAccessAsync);
                if (plan != null)
                {
                    await model.StageExchangeAsync(context, plan);
                    _dialogService.ShowInfo("Сервер добавлен в «Мои серверы». Чтобы сохранить подключение, нажмите «Применить изменения».");
                }
                return true;
            }
            catch (Exception error)
            {
                _dialogService.ShowError(error is InvalidDataException or IOException or InvalidOperationException
                    ? error.Message : "Не удалось добавить сервер на это устройство.");
                return false;
            }
        }

        internal Task<bool> OpenUserPackageAsync(string payload) => OpenUserPackageAsync(payload, "Файл .miga");

        private async Task<bool> OpenUserPackageAsync(string payload, string origin)
        {
            if (DataContext is not MainViewModel model || !model.Initialization.IsCompletedSuccessfully) return false;
            try
            {
                var package = MigaIncomingData.Decode(payload);
                if (model.CanSaveFirstProfile && package.Legacy && package.Servers is [{ Invitation: not null }])
                    return await ConfirmFirstAsync(model, payload, origin: origin);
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
            await ShareAccessAsync(model, row);
        }

        internal async Task ShareAccessAsync(MainViewModel model, ServerTabViewModel row)
        {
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
            if (split && !model.HasRoutingRules)
            {
                if (!model.CanToggleHomeSplit || model.HomePrimary is not { } server) return;
                if (MessageDialog.ChooseFirstRule(this) is not { } source) return;
                model.SplitOnFirstRule = true;
                RoutesPanel.ShowProfile(MainViewModel.RuleProfileKey(server.ToServerEntry(false)));
                SetSection("Routes");
                RoutesPanel.OpenFirstRule(source);
                return;
            }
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
