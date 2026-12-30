using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Linq;
using System.IO;
using System.ServiceProcess;
using System.Threading.Tasks;
using System.Windows;

namespace MIGA_Agent.ViewModels
{
    /// <summary>
    /// Корневая модель главного окна: вкладки серверов, состояние локальной
    /// службы и запись конфига.
    /// </summary>
    public partial class MainViewModel : ObservableValidator
    {
        public Task Initialization { get; }

        private string _savedLogLevel = "none";
        private string _savedMaxProtocolVersion = "auto";

        [ObservableProperty]
        private string _maxProtocolVersion = "auto";

        private string _savedTunnelMaxMss = "1400";
        private bool _savedKernelRules = true;
        private bool _savedDnsResolverEnabled = true;
        private string _savedRoutingMode = "split";
        private string _savedFullRoutingProfileId = "";

        public IReadOnlyList<string> LogLevels { get; } = new[] { "none", "error", "warning", "info", "debug" };

        [ObservableProperty]
        [NotifyDataErrorInfo]
        [Required(ErrorMessage = "Укажите MSS: целое число от 1 до 65535.")]
        [Range(1, 65535, ErrorMessage = "MSS: целое число от 1 до 65535.")]
        private string _tunnelMaxMss = "1400";

        [ObservableProperty]
        private bool _dnsResolverEnabled = true;

        [ObservableProperty]
        private bool _kernelRules = true;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(IsFullRouting))]
        [NotifyPropertyChangedFor(nameof(CanEditRules))]
        private string _routingMode = "split";

        [ObservableProperty]
        private ServerTabViewModel? _fullRoutingServer;

        public bool IsFullRouting => RoutingMode == "full";
        public bool CanEditRules => HasSavedClientProfiles;
        private string FullRoutingProfileId => IsFullRouting ? FullRoutingServer?.ProfileId ?? "" : "";

        public bool IsDirty => MaxProtocolVersion != _savedMaxProtocolVersion || LogLevel != _savedLogLevel || TunnelMaxMss != _savedTunnelMaxMss ||
            KernelRules != _savedKernelRules || DnsResolverEnabled != _savedDnsResolverEnabled || RoutingMode != _savedRoutingMode || FullRoutingProfileId != _savedFullRoutingProfileId || PrimaryProfileId != _savedPrimaryProfileId;

        partial void OnKernelRulesChanged(bool value) => NotifyPendingSettingsChanged();
        partial void OnDnsResolverEnabledChanged(bool value) => NotifyPendingSettingsChanged();
        partial void OnRoutingModeChanged(string value) => NotifyClientSettingsChanged();
        partial void OnFullRoutingServerChanged(ServerTabViewModel? value) => NotifyClientSettingsChanged();

        partial void OnLogLevelChanged(string value) => NotifyPendingSettingsChanged();
        partial void OnMaxProtocolVersionChanged(string value) => NotifyPendingSettingsChanged();
        partial void OnTunnelMaxMssChanged(string value) => NotifyPendingSettingsChanged();

        private void NotifyClientSettingsChanged()
        {
            HomeSelectionChanged();
            OnPropertyChanged(nameof(IsDirty));
            OnPropertyChanged(nameof(HasUnsavedChanges));
            OnPropertyChanged(nameof(WindowTitle));
        }

        private void NotifyPendingSettingsChanged()
        {
            UpdatePendingEdits();
            OnPropertyChanged(nameof(IsDirty));
        }

        private const string BaseWindowTitle = "MIGA";

        private readonly ILocalServiceManager _localService;
        private readonly IClientConfigService _configService;
        private readonly IDialogService _dialogService;

        public MainViewModel(
            ILocalServiceManager localService,
            IClientConfigService configService,
            IDialogService dialogService, IClientProfileAccess? profileAccess = null, AdminConfigService? adminConfig = null)
        {
            _localService = localService;
            _configService = configService;
            _dialogService = dialogService;
            _profileAccess = profileAccess ?? new ClientProfileAccess();
            _profilePreparation = new(_profileAccess, localService);

            Servers = new ObservableCollection<ServerTabViewModel>();

            Servers.CollectionChanged += OnServersCollectionChanged;

            Initialization = Application.Current.Dispatcher.InvokeAsync(() => LoadInitialDataAsync(adminConfig)).Task.Unwrap();
            _ = Services.CatalogImports.DeliverAsync();
        }

        // ========== Публичные свойства ==========

        /// <summary>Вкладки серверов (одна вкладка — один сервер).</summary>
        public ObservableCollection<ServerTabViewModel> Servers { get; }

        [ObservableProperty]
        private ServerTabViewModel? _selectedServer;

        /// <summary>Глобальный уровень логирования клиента.</summary>
        [ObservableProperty]
        private string _logLevel = "none";

        [ObservableProperty]
        private string _serviceStatus = "Неизвестно";

        /// <summary>Есть несохранённые изменения хотя бы на одной вкладке.</summary>
        public bool HasUnsavedChanges => NeedsCloseConfirmation;

        /// <summary>Заголовок окна с индикатором несохранённых изменений.</summary>
        public string WindowTitle =>
            HasUnsavedChanges ? BaseWindowTitle + " (изменено)" : BaseWindowTitle;

        // ========== Команды ==========

        [RelayCommand(CanExecute = nameof(CanRefreshServiceStatus))]
        private async Task RefreshServiceStatus() => await UpdateServiceStatusAsync();

        private bool _serviceTransitionInProgress;
        private bool CanRefreshServiceStatus() => !_serviceTransitionInProgress;

        [RelayCommand(CanExecute = nameof(CanStartLocalService))]
        private async Task StartLocalService() => await StartLocalServiceAsync();
        private bool CanStartLocalService() => !_serviceTransitionInProgress && ServiceStatus == "Остановлена";

        [RelayCommand(CanExecute = nameof(CanStopLocalService))]
        private async Task StopLocalService() => await StopLocalServiceAsync();
        private bool CanStopLocalService() => !_serviceTransitionInProgress && ServiceStatus == "Работает";

        [RelayCommand(CanExecute = nameof(CanApplyConfiguration))]
        private async Task ApplyConfiguration() => await ApplyConfigurationAsync();

        internal bool CanUpdateClient => CanInteractWithConfiguration && !_serviceTransitionInProgress && Servers.All(server => !server.IsBusy);

        private bool CanApplyConfiguration() => CanUpdateClient &&
            (!(HasClientEdits || _exchangeNeedsReload || ReconnectRequired) || _localState is ServiceControllerStatus.Running or ServiceControllerStatus.Stopped) &&
            HasPreparedChanges && !HasBlockingRuleConflicts;

        [RelayCommand]
        private void AddServer()
        {
            var tab = CreateServerTab();
            Servers.Add(tab);
            SelectedServer = tab;

            // Новый сервер ещё не записан в конфигурационный файл
            tab.IsDirty = true;
        }

        // ========== Инициализация ==========

        private async Task LoadInitialDataAsync(AdminConfigService? adminConfig)
        {
            try
            {
                var snapshot = await _configService.ReadSnapshotAsync();
                var config = adminConfig == null ? snapshot.Config : await RemoveExcludedProfilesAsync(snapshot, adminConfig);
                ShowClientConfig(config);
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("не установлена"))
            {
                _dialogService.ShowError(ex.Message);
                Application.Current.Shutdown();
                return;
            }
            catch (Exception ex)
            {
                _dialogService.ShowError($"Ошибка инициализации: {ex.Message}");
                Application.Current.Shutdown();
                return;
            }
            await UpdateServiceStatusAsync();
            if (_localState == ServiceControllerStatus.Running)
            {
                _runningRoutingMode = await _localService.ReadAppliedRoutingModeAsync(_configService.ConfigFilePath);
                NotifyHomeStatus();
                await RefreshHomeSessionAsync();
            }
        }

        private void ShowClientConfig(ClientConfig config, ClientConfig? persisted = null, bool offerSplit = false)
        {
            _restoringEdits = true;
            _effectiveConfig = null;
            foreach (var tab in Servers) UnhookTabHandlers(tab);
            Servers.Clear();
            CatalogImports.Discard();
            RuleLists = [.. config.RuleLists];
            RuleChoices = new(config.RuleChoices);
            _pendingPackageRouting = config.PendingPackageRouting;
            LogLevel = config.LogLevel;
            MaxProtocolVersion = config.MaxProtocolVersion;
            TunnelMaxMss = config.TunnelMaxMss.ToString();

            foreach (var entry in config.Servers)
            {
                var tab = CreateServerTab();
                tab.LoadFrom(entry);
                if (entry.ProfileId is { } id)
                {
                    if (_pendingPortUpdates.ContainsKey(id)) tab.ConnectionStatus = ServerTabViewModel.PendingPortsText;
                    else if (_pendingInvitations.ContainsKey(id)) tab.ConnectionStatus = ServerTabViewModel.PendingInvitationText;
                }
                Servers.Add(tab);
            }

            // Минимум одна вкладка всегда должна существовать
            if (Servers.Count == 0)
                Servers.Add(CreateServerTab());

            SelectedServer = Servers.FirstOrDefault();
            KernelRules = config.KernelRules;
            DnsResolverEnabled = config.DnsResolverEnabled;
            RoutingMode = config.RoutingMode;
            FullRoutingServer = Servers.FirstOrDefault(tab => tab.CanUseForFullRouting && tab.ProfileId == config.FullRoutingProfileId);
            SplitPrimaryServer = Servers.FirstOrDefault(tab => tab.CanUseForFullRouting && tab.ProfileId == config.PrimaryProfileId);
            _restoringEdits = false;
            AcceptActiveConfig(persisted ?? config);
            RefreshEditedRouting(offerSplit);
            UpdatePendingEdits();

            // Подсветка пересечений, сохранённых в конфиге ранее
            RecalculateConflicts();
        }

        // ========== Фабрика вкладок ==========

        private ServerTabViewModel CreateServerTab()
        {
            var tab = new ServerTabViewModel(
                _dialogService,
                StageInvitationForTabAsync, RefreshControlPortsForImportAsync, StagePortUpdate);

            HookTabHandlers(tab);
            return tab;
        }

        private void HookTabHandlers(ServerTabViewModel tab)
        {
            tab.RemoveRequested += OnTabRemoveRequested;
            tab.PropertyChanged += OnTabPropertyChanged;
            tab.RedirectProcesses.CollectionChanged += OnTabItemsChanged;
            tab.RedirectIps.CollectionChanged += OnTabItemsChanged;
            tab.RedirectDomains.CollectionChanged += OnTabItemsChanged;
        }

        private void UnhookTabHandlers(ServerTabViewModel tab)
        {
            _ruleComparisons.Remove(tab);
            tab.RemoveRequested -= OnTabRemoveRequested;
            tab.PropertyChanged -= OnTabPropertyChanged;
            tab.RedirectProcesses.CollectionChanged -= OnTabItemsChanged;
            tab.RedirectIps.CollectionChanged -= OnTabItemsChanged;
            tab.RedirectDomains.CollectionChanged -= OnTabItemsChanged;
        }

        private void OnServersCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
        {
            if (FullRoutingServer != null && !Servers.Contains(FullRoutingServer))
                FullRoutingServer = null;
            if (SplitPrimaryServer != null && !Servers.Contains(SplitPrimaryServer)) SplitPrimaryServer = HomeProfiles.FirstOrDefault();
            if (!_restoringEdits && !_editingRoutingBatch) RefreshEditedRouting(offerSplit: false);
            HomeProfilesChanged();
            OnPropertyChanged(nameof(HasUnsavedChanges));
            OnPropertyChanged(nameof(WindowTitle));
        }

        private void OnTabPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(ServerTabViewModel.CanUseForFullRouting))
            {
                if (!_restoringEdits && !_editingRoutingBatch) RefreshEditedRouting(offerSplit: false);
                HomeProfilesChanged();
            }
            if (e.PropertyName == nameof(ServerTabViewModel.IsBusy)) NotifyHomeStatus();
            if (e.PropertyName == nameof(ServerTabViewModel.IsDirty) || ServerTabViewModel.IsConfigurationProperty(e.PropertyName))
            {
                OnPropertyChanged(nameof(HasUnsavedChanges));
                OnPropertyChanged(nameof(WindowTitle));
            }
            if (ServerTabViewModel.IsConfigurationProperty(e.PropertyName))
                NotifyHomeStatus();
            if (e.PropertyName == nameof(ServerTabViewModel.Enabled))
                RecalculateConflicts();
            if (ReferenceEquals(sender, FullRoutingServer) && e.PropertyName == nameof(ServerTabViewModel.ProfileId))
                NotifyClientSettingsChanged();
        }

        private bool _editingRoutingBatch;

        private void OnTabItemsChanged(object? sender, NotifyCollectionChangedEventArgs e)
        {
            if (_editingRoutingBatch || _restoringEdits) return;
            RecalculateConflicts();
            RefreshEditedRouting(offerSplit: true);
            UpdatePendingEdits();
        }

        /// <summary>Кнопка "Удалить сервер" на вкладке.</summary>
        private void OnTabRemoveRequested(object? sender, EventArgs e)
        {
            if (sender is not ServerTabViewModel tab)
                return;

            if (Servers.Count <= 1)
            {
                _dialogService.ShowWarning("Должен остаться хотя бы один сервер.");
                return;
            }

            if (!_dialogService.ShowYesNo(
                    $"Удалить сервер «{tab.DisplayName}»?\n\nНастройки будут удалены из конфигурации при следующем применении.",
                    "Удаление сервера"))
            {
                return;
            }

            UnhookTabHandlers(tab);
            Servers.Remove(tab);

            if (SelectedServer == null)
                SelectedServer = Servers.FirstOrDefault();

            RecalculateConflicts();

            // Удаление сервера меняет состав конфигурации — помечаем как несохранённое
            foreach (var t in Servers.ToList())
                t.IsDirty = true;
            NotifyHomeStatus();
        }

        // ========== Конфигурация ==========

        private Task StageInvitationForTabAsync(ServerTabViewModel tab, string value)
        {
            var invitation = ProtocolInvitation.Parse(value);
            string id = tab.ProfileId is { } currentId && Servers.Count(server => server.ProfileId == currentId) == 1
                ? currentId : Guid.NewGuid().ToString("N");
            _editingRoutingBatch = true;
            try
            {
                _pendingInvitations[id] = value.Trim();
                _pendingPortUpdates.Remove(id);
                tab.SetInvitationForEditing(id, invitation);
            }
            finally { _editingRoutingBatch = false; }
            DropUnusedPendingInvitations();
            RefreshEditedRouting(offerSplit: false);
            UpdatePendingEdits();
            return Task.CompletedTask;
        }

        private void EnsureProfilesCanBeSaved()
        {
            var unconfigured = Servers.FirstOrDefault(tab => !tab.CanShareProfile &&
                (!string.IsNullOrWhiteSpace(tab.ConnectionName) || tab.RedirectProcesses.Count > 0 ||
                    tab.RedirectIps.Count > 0 || tab.RedirectDomains.Count > 0));
            if (unconfigured == null) return;
            SelectedServer = unconfigured;
            throw new InvalidOperationException($"Для сохранения вкладки «{unconfigured.DisplayName}» добавьте приглашение.");
        }

        private ClientConfig CaptureClientConfig(bool validateMss = true, bool includeRules = true)
        {
            var config = new ClientConfig
            {
                LogLevel = LogLevel,
                MaxProtocolVersion = validateMss ? MaxProtocolVersion : _effectiveConfig?.MaxProtocolVersion ?? "auto",
                TunnelMaxMss = validateMss ? int.Parse(TunnelMaxMss) : _effectiveConfig?.TunnelMaxMss ?? 1400,
                KernelRules = KernelRules,
                DnsResolverEnabled = DnsResolverEnabled,
                RoutingMode = RoutingMode,
                FullRoutingProfileId = FullRoutingProfileId,
                PrimaryProfileId = PrimaryProfileId,
                RuleChoices = includeRules ? new(RuleChoices) : new(),
                RuleLists = includeRules ? [.. RuleLists] : [],
                Servers = SavedClientProfiles.Select(tab => tab.ToServerEntry(includeRules)).ToList()
            };
            if (_pendingPackageRouting is { } pending && config.Servers.Any(tab => tab.SharedId == pending.Primary))
                config.PendingPackageRouting = pending;
            return config;
        }

        /// <summary>
        /// Подтверждение закрытия окна при наличии несохранённых изменений.
        /// Возвращает true, если окно можно закрывать.
        /// </summary>
        public async Task<bool> ConfirmClosingAsync()
        {
            var decision = _dialogService.ShowUnsavedChangesDialog(
                "Изменения ещё не записаны в файл конфигурации.\nСохранить изменения перед закрытием?",
                "Несохранённые изменения");

            switch (decision)
            {
                case UnsavedChangesDecision.Save:
                    _applyingConfiguration = true;
                    NotifyHomeStatus();
                    try
                    {
                        return await CommitSettingsAsync(saveOnly: true);
                    }
                    catch (Exception error)
                    {
                        _dialogService.ShowError($"Не удалось сохранить конфигурацию: {error.Message}");
                        return false;
                    }
                    finally
                    {
                        _applyingConfiguration = false;
                        NotifyHomeStatus();
                    }

                case UnsavedChangesDecision.Discard:
                    return true;

                default:
                    return false;
            }
        }

        /// <summary>
        /// Применение всей конфигурации: проверка пересечений, сохранение,
        /// перезапуск службы.
        /// </summary>
        private async Task ApplyConfigurationAsync() => await SaveAndApplyConfigurationAsync();

        internal async Task<bool> SaveAndApplyConfigurationAsync()
        {
            if (!CanInteractWithConfiguration || _serviceTransitionInProgress || Servers.Any(server => server.IsBusy)) return false;
            _applyingConfiguration = true;
            ApplyPreparedError = "";
            NotifyHomeStatus();
        try { return await CommitSettingsAsync(); }
            catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException or InvalidDataException)
            {
                ApplyPreparedError = error.Message;
                _dialogService.ShowError(error.Message, "Применение изменений");
                return false;
            }
            finally
            {
                _applyingConfiguration = false;
                NotifyHomeStatus();
                await RefreshHomeAsync();
            }
        }

        private bool ValidateClientSettings()
        {
            ValidateAllProperties();
            if (HasErrors)
            {
                _dialogService.ShowError("MSS должен быть целым числом от 1 до 65535.");
                return false;
            }
            var routingError = FullRoutingValidationError();
            if (routingError == null) return true;
            _dialogService.ShowError(routingError);
            return false;
        }

        private string? FullRoutingValidationError()
        {
            if (!IsFullRouting) return null;
            if (FullRoutingServer?.CanUseForFullRouting != true)
                return "Выберите включённое подключение с приглашением для полного перенаправления.";
            if (Servers.Any(server => server.Enabled && server.RequiresInvitation))
                return "Добавьте приглашения для включённых подключений, перенесённых из старой конфигурации, или отключите эти подключения.";
            if (Servers.Count(server => server.Enabled && server.ProfileId == FullRoutingProfileId) != 1)
                return "Выбранное приглашение используется в нескольких подключениях. Удалите дубликаты.";
            return null;
        }

        // ========== Проверка пересечений ==========

        private static string KindName(RedirectKind kind) => kind switch
        {
            RedirectKind.Process => "Процесс",
            RedirectKind.Ip => "IP",
            _ => "Домен"
        };

        private static ObservableCollection<RedirectItemViewModel> ItemsOf(ServerTabViewModel tab, RedirectKind kind) => kind switch
        {
            RedirectKind.Process => tab.RedirectProcesses,
            RedirectKind.Ip => tab.RedirectIps,
            _ => tab.RedirectDomains
        };

        /// <summary>
        /// Пересчитывает признак пересечения и подсказку для каждого элемента перенаправления.
        /// Пересечение — значение встречается минимум у двух серверов.
        /// </summary>
        private void RecalculateConflicts()
        {
            var tabs = Servers.ToList();

            foreach (var tab in tabs)
            {
                foreach (var item in tab.RedirectProcesses.Concat(tab.RedirectIps).Concat(tab.RedirectDomains))
                {
                    item.IsConflicting = false;
                    item.ConflictTooltip = string.Empty;
                }
            }

            var enabledTabs = tabs.Where(tab => tab.Enabled && tab.RuleBinding.Manual).ToList();
            RecalculateCategory(RedirectKind.Process, enabledTabs);
            RecalculateCategory(RedirectKind.Ip, enabledTabs);
            RecalculateCategory(RedirectKind.Domain, enabledTabs);
        }

        private void RecalculateCategory(RedirectKind kind, List<ServerTabViewModel> tabs)
        {
            var map = new Dictionary<string, List<(ServerTabViewModel Tab, RedirectItemViewModel Item)>>(StringComparer.OrdinalIgnoreCase);

            foreach (var tab in tabs)
            {
                foreach (var item in ItemsOf(tab, kind))
                {
                    if (!map.TryGetValue(item.Value, out var list))
                        map[item.Value] = list = new List<(ServerTabViewModel, RedirectItemViewModel)>();
                    list.Add((tab, item));
                }
            }

            foreach (var (value, owners) in map)
            {
                if (owners.Count < 2)
                    continue;

                foreach (var (tab, item) in owners)
                {
                    var others = owners
                        .Where(o => o.Tab != tab)
                        .Select(o => o.Tab.DisplayName)
                        .Distinct()
                        .ToList();
                    if (others.Count == 0)
                        continue;

                    item.IsConflicting = true;
                    item.ConflictTooltip =
                        $"Пересечение: {KindName(kind)} «{item.Value}» также используется на серверах: {string.Join(", ", others)}";
                }
            }
        }

        /// <summary>Список проблем пересечений для показа перед записью конфига.</summary>
        private List<string> GetConflictIssues()
        {
            var issues = new List<string>();
            if (IsFullRouting) return issues;
            issues.AddRange(GetCategoryIssues(RedirectKind.Process));
            issues.AddRange(GetCategoryIssues(RedirectKind.Ip));
            issues.AddRange(GetCategoryIssues(RedirectKind.Domain));
            return issues;
        }

        private IEnumerable<string> GetCategoryIssues(RedirectKind kind)
        {
            var map = new Dictionary<string, List<ServerTabViewModel>>(StringComparer.OrdinalIgnoreCase);

            foreach (var tab in Servers.Where(tab => tab.Enabled))
            {
                foreach (var item in ItemsOf(tab, kind))
                {
                    if (!map.TryGetValue(item.Value, out var list))
                        map[item.Value] = list = new List<ServerTabViewModel>();
                    if (!list.Contains(tab))
                        list.Add(tab);
                }
            }

            foreach (var (value, tabs) in map.Where(kv => kv.Value.Count > 1))
            {
                yield return $"{KindName(kind)} \"{value}\" назначен нескольким серверам: {string.Join(", ", tabs.Select(tab => tab.DisplayName))}";
            }
        }

        // ========== Локальная служба ==========

        private long _serviceStatusRequest;
        private bool _restartingTunnel;

        private async Task UpdateServiceStatusAsync(bool reportError = true)
        {
            var request = ++_serviceStatusRequest;
            try
            {
                var status = await Task.Run(_localService.GetStatus);
                if (request != _serviceStatusRequest) return;
                var previous = _localState;
                _localState = status;
                SetCapture(status == ServiceControllerStatus.Running ? _localService.Capture : CaptureState.Healthy);
                if (_localState != ServiceControllerStatus.Running) ResetHomeSessionStatus();
                ServiceStatus = status switch
                {
                    System.ServiceProcess.ServiceControllerStatus.Running => "Работает",
                    System.ServiceProcess.ServiceControllerStatus.Stopped => "Остановлена",
                    System.ServiceProcess.ServiceControllerStatus.StartPending => "Запускается…",
                    System.ServiceProcess.ServiceControllerStatus.StopPending => "Останавливается…",
                    System.ServiceProcess.ServiceControllerStatus.Paused => "Приостановлена",
                    System.ServiceProcess.ServiceControllerStatus.PausePending => "Приостановка…",
                    System.ServiceProcess.ServiceControllerStatus.ContinuePending => "Возобновляется…",
                    null => "Не найдена",
                    _ => "Неизвестно"
                };
                if (!_restartingTunnel && SyncAdminTunnelAsync is { } sync &&
                    (previous != status || _serviceTransitionInProgress))
                {
                    if (status == ServiceControllerStatus.Stopped) await sync(null, false);
                    else if (status == ServiceControllerStatus.Running && !_serviceTransitionInProgress && _effectiveConfig != null)
                        await sync(_effectiveConfig, false);
                }
            }
            catch (Exception ex)
            {
                if (request != _serviceStatusRequest) return;
                _localState = null;
                SetCapture(CaptureState.Healthy);
                ResetHomeSessionStatus();
                ServiceStatus = "Ошибка";
                if (reportError) _dialogService.ShowError($"Не удалось получить статус локальной службы: {ex.Message}");
            }

            NotifyHomeStatus();
            // Обновляем состояние кнопок "Запустить"/"Остановить"
            (StartLocalServiceCommand as IAsyncRelayCommand)?.NotifyCanExecuteChanged();
            (StopLocalServiceCommand as IAsyncRelayCommand)?.NotifyCanExecuteChanged();
        }

        private Task<bool> StartLocalServiceAsync(string? revision = null, ClientConfig? config = null) => ChangeServiceStateAsync(
            _localService.Start, System.ServiceProcess.ServiceControllerStatus.Running,
            "Запускается…", "Туннель запущен", "Ошибка запуска туннеля", revision, config);

        private Task<bool> StopLocalServiceAsync() => ChangeServiceStateAsync(
            _localService.Stop, System.ServiceProcess.ServiceControllerStatus.Stopped,
            "Останавливается…", "Туннель остановлен", "Ошибка остановки туннеля");

        private async Task<bool> ChangeServiceStateAsync(Action operation,
            System.ServiceProcess.ServiceControllerStatus expectedState, string pending, string success, string failure,
            string? revision = null, ClientConfig? config = null)
        {
            if (_serviceTransitionInProgress) return false;
            _serviceTransitionInProgress = true;
            ++_serviceStatusRequest;
            ResetHomeSessionStatus();
            ServiceStatus = pending;
            RefreshServiceStatusCommand.NotifyCanExecuteChanged();
            StartLocalServiceCommand.NotifyCanExecuteChanged();
            StopLocalServiceCommand.NotifyCanExecuteChanged();

            string? error = null;
            bool revisionUnconfirmed = false;
            ClientConfig? starting = null;
            try
            {
                if (expectedState == ServiceControllerStatus.Running && SyncAdminTunnelAsync is { } prepare)
                {
                    starting = config ?? (await _configService.ReadSnapshotAsync()).Config;
                    await prepare(starting, true);
                }
                await Task.Run(operation);
                if (revision != null && await Task.Run(_localService.GetStatus) == ServiceControllerStatus.Running &&
                    _localService.Capture == CaptureState.Healthy && !await _localService.HasAppliedConfigurationAsync(_configService.ConfigFilePath, revision))
                {
                    revisionUnconfirmed = true;
                    throw new InvalidOperationException("Локальная служба не подтвердила загруженную конфигурацию.");
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }
            finally
            {
                await UpdateServiceStatusAsync();
                if (starting != null && _localState == ServiceControllerStatus.Running && SyncAdminTunnelAsync is { } sync)
                    await sync(starting, false);
                if (revisionUnconfirmed && _localState == System.ServiceProcess.ServiceControllerStatus.Running)
                    _exchangeNeedsReload = true;
                _serviceTransitionInProgress = false;
                NotifyHomeStatus();
                RefreshServiceStatusCommand.NotifyCanExecuteChanged();
                StartLocalServiceCommand.NotifyCanExecuteChanged();
                StopLocalServiceCommand.NotifyCanExecuteChanged();
            }
            if (error == null && _localState != expectedState)
                error = "Туннель не остался в ожидаемом состоянии.";
            if (error == null && _capture != CaptureState.Healthy) return true;
            if (error == null) _dialogService.ShowInfo(success);
            else _dialogService.ShowError(error, failure);
            return error == null;
        }

        private async Task ReloadLocalServiceAsync(ClientConfig config, string revision)
        {
            if (SyncAdminTunnelAsync is { } prepare) await prepare(config, true);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                await _localService.ReloadAndWaitForAppliedConfigurationAsync(_configService.ConfigFilePath, revision, timeout.Token);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
                if (!await _localService.HasAppliedConfigurationAsync(_configService.ConfigFilePath, revision))
                    throw new System.TimeoutException("Служба не подтвердила применение настроек за 10 секунд.");
            }
            if (SyncAdminTunnelAsync is { } sync) await sync(config, false);
        }
    }
}
