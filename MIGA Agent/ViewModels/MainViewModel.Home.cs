using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.IO;
using System.ServiceProcess;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
    [ObservableProperty]
    private ServerTabViewModel? _splitPrimaryServer;

    private string _savedPrimaryProfileId = "";
    private string PrimaryProfileId => SplitPrimaryServer?.CanUseForFullRouting == true ? SplitPrimaryServer.ProfileId! : "";
    private readonly IClientProfileAccess _profileAccess;
    private ServiceControllerStatus? _localState;
    private bool _homePolling;
    private bool _homeBusy;
    private bool _homeApplyingRouting;
    private bool _applyingConfiguration;
    private bool _importingNewProfile;
    private long _homeSequence;
    private string? _homeSessionState;
    private string? _homeCompatibilityAction;
    private string? _homeBusyText;

    public string HomeCompatibilityText => _homeCompatibilityAction == "reset_challenge"
        ? "Попробовать защищённый вход" : "Попробовать совместимый вход";
    public bool HomeShowCompatibility => _homeCompatibilityAction != null && _localState == ServiceControllerStatus.Running &&
        !_exchangeNeedsReload && !HomeSelectionPending;
    private int _unpublishedSessionPolls;

    public IEnumerable<ServerTabViewModel> HomeProfiles => Servers.Where(server => server.CanUseForFullRouting).ToArray();
    public bool CanInteractWithConfiguration => !_importingNewProfile && !_homeBusy && !_exchangeBusy && !_applyingConfiguration;
    public IEnumerable<ServerTabViewModel> SavedClientProfiles => Servers.Where(tab => tab.RequiresInvitation || !string.IsNullOrWhiteSpace(tab.ProfileId));
    public bool HasSavedClientProfiles => SavedClientProfiles.Any();
    public bool HomeHasMultipleProfiles => HomeProfiles.Skip(1).Any();
    public bool HomeSplitEnabled => _savedRoutingMode == "split";
    public bool CanAssignRoutes => HomeHasProfiles && CanEditRules;
    public bool HomeSessionConfirmed => _localState == ServiceControllerStatus.Running && !_exchangeNeedsReload &&
        !_homeApplyingRouting && !_applyingConfiguration && !HomeSelectionPending && _homeSessionState == "ready";
    public bool HomeHasProfiles => HomeProfiles.Any();
    public bool HomeNeedsProfile => !HomeHasProfiles;
    public bool HomeShowTunnelAction => !HomeNeedsProfile;
    public bool HomeSelectionPending => RoutingMode != _savedRoutingMode ||
        (IsFullRouting ? FullRoutingProfileId != _savedFullRoutingProfileId : PrimaryProfileId != _savedPrimaryProfileId);
    public string HomeRoutingLabel => !HomeSplitEnabled ? "Полный режим" : "Раздельное перенаправление";
    public string HomeActionText => ServiceStatus switch
    {
        "Запускается…" or "Останавливается…" => ServiceStatus,
        _ when _localState == ServiceControllerStatus.Running => "Отключиться",
        _ => "Подключиться"
    };

    public ServerTabViewModel? HomePrimary
    {
        get
        {
            var selected = IsFullRouting ? FullRoutingServer : SplitPrimaryServer;
            return selected?.CanUseForFullRouting == true ? selected : HomeProfiles.FirstOrDefault();
        }
        set
        {
            if (value?.CanUseForFullRouting != true || !Servers.Contains(value)) return;
            if (IsFullRouting) FullRoutingServer = value;
            else SplitPrimaryServer = value;
        }
    }

    public string HomeDisplaySessionText
    {
        get
        {
            if (HomeSessionConfirmed)
                return HomeSplitEnabled ? "Подключено · Трафик по правилам" : "Подключено · " + HomePrimary?.DisplayName;
            if (_localState == ServiceControllerStatus.Stopped && !_serviceTransitionInProgress) return "Не подключено";
            return HomeSessionText switch
            {
                "Запускается…" or "Ожидаем ответа сервера" or "Проверяем состояние сессии…" => "Подключение…",
                var status => status
            };
        }
    }

    public string HomeSessionText =>
        _homeApplyingRouting ? "Применяем режим туннелирования…" :
        _applyingConfiguration ? "Применяем изменения…" :
        HomeNeedsProfile ? "Добавьте приглашение для подключения" :
        ServiceStatus is "Запускается…" or "Останавливается…" ? ServiceStatus :
        _localState == ServiceControllerStatus.Stopped ? "Не подключено" :
        _localState != ServiceControllerStatus.Running ? "Подключение недоступно" :
        _exchangeNeedsReload ? "Настройки сохранены. Примените их к текущему подключению." :
        HomeSelectionPending ? "Настройки туннелирования ожидают применения" :
        HomePrimary is null ? "Нет включённых профилей" :
        _homeBusyText is not null ? _homeBusyText :
        _homeSessionState switch
        {
            "ready" => "Сессия подтверждена сервером",
            "connecting" => "Ожидаем ответа сервера",
            "recovering" => "Восстанавливаем сессию",
            "unavailable" => "Сервер не подтвердил сессию",
            "partial" => "Часть маршрутов недоступна",
            "error" => "Не удалось проверить сессию",
            _ => "Проверяем состояние сессии…"
        };

    partial void OnSplitPrimaryServerChanged(ServerTabViewModel? value) => NotifyClientSettingsChanged();
    partial void OnServiceStatusChanged(string value) => NotifyHomeStatus();

    private void HomeProfilesChanged()
    {
        OnPropertyChanged(nameof(HomeProfiles));
        OnPropertyChanged(nameof(SavedClientProfiles));
        OnPropertyChanged(nameof(HasSavedClientProfiles));
        OnPropertyChanged(nameof(HomeHasProfiles));
        OnPropertyChanged(nameof(HomeHasMultipleProfiles));
        HomeSelectionChanged();
    }

    private void HomeSelectionChanged()
    {
        ++_homeSequence;
        _homeSessionState = null;
        _homeBusyText = null;
        _homeCompatibilityAction = null;
        _unpublishedSessionPolls = 0;
        OnPropertyChanged(nameof(HomePrimary));
        OnPropertyChanged(nameof(HomeSelectionPending));
        OnPropertyChanged(nameof(HomeRoutingLabel));
        OnPropertyChanged(nameof(HomeSplitEnabled));
        OnPropertyChanged(nameof(CanAssignRoutes));
        NotifyHomeStatus();
    }

    private void NotifyHomeStatus()
    {
        OnPropertyChanged(nameof(CanInteractWithConfiguration));
        OnPropertyChanged(nameof(HomeShowApply));
        OnPropertyChanged(nameof(ExchangeNeedsReload));
        OnPropertyChanged(nameof(HomeNeedsProfile));
        OnPropertyChanged(nameof(HomeShowTunnelAction));
        OnPropertyChanged(nameof(HomeActionText));
        OnPropertyChanged(nameof(HomeSessionText));
        OnPropertyChanged(nameof(HomeDisplaySessionText));
        OnPropertyChanged(nameof(HomeSessionConfirmed));
        OnPropertyChanged(nameof(HomeShowCompatibility));
        OnPropertyChanged(nameof(HomeCompatibilityText));
        HomeCompatibilityCommand.NotifyCanExecuteChanged();
        HomeToggleCommand.NotifyCanExecuteChanged();
    }

    public async Task RefreshHomeAsync()
    {
        if (_homePolling || _homeBusy || _serviceTransitionInProgress) return;
        _homePolling = true;
        try
        {
            await UpdateServiceStatusAsync(reportError: false);
            await RefreshHomeSessionAsync();
        }
        finally { _homePolling = false; }
    }

    private async Task RefreshHomeSessionAsync()
    {
        if (_localState != ServiceControllerStatus.Running || _serviceTransitionInProgress || _homeApplyingRouting || _exchangeNeedsReload || HomeSelectionPending ||
            HomePrimary?.ProfileId is not { } id) return;

        long sequence = ++_homeSequence;
        var active = _effectiveConfig;
        string[] ids = active is { RoutingMode: "split" }
            ? active.Servers.Where(server => UsesProfile(active, server)).Select(server => server.ProfileId!)
                .Distinct(StringComparer.Ordinal).ToArray()
            : [id];
        if (ids.Length == 0) return;
        bool firstPoll = _homeSessionState == null;
        var statuses = await Task.WhenAll(ids.Select(ReadStateAsync));
        _homeBusyText = statuses.Where(status => status.State == "unavailable" && status.Reason is not null)
            .Select(BusyStatusText).FirstOrDefault();
        if (sequence != _homeSequence || !ReferenceEquals(active, _effectiveConfig) ||
            _localState != ServiceControllerStatus.Running || _serviceTransitionInProgress ||
            HomePrimary?.ProfileId != id || HomeSelectionPending) return;
        var primaryIndex = Array.IndexOf(ids, id);
        _homeCompatibilityAction = primaryIndex >= 0 ? statuses[primaryIndex].CompatibilityAction : null;
        var states = statuses.Select(status => status.State).ToArray();
        if (states.Contains("unpublished"))
        {
            string unpublished = ++_unpublishedSessionPolls < 3 ? "connecting" : "error";
            for (int index = 0; index < states.Length; index++)
                if (states[index] == "unpublished") states[index] = unpublished;
        }
        else _unpublishedSessionPolls = 0;
        _homeSessionState = states.All(state => state == "ready") ? "ready" :
            states.Contains("ready") && states.Any(state => state is "unavailable" or "error") ? "partial" :
            states.Contains("connecting") ? "connecting" :
            states.Contains("recovering") ? "recovering" :
            states.Contains("unavailable") ? "unavailable" : "error";

        async Task<ProfileSessionStatus> ReadStateAsync(string profileId)
        {
            try { return await _profileAccess.GetSessionStatusAsync(profileId); }
            catch (ProfileNotPublishedException) { return new("unpublished"); }
            catch (OperationCanceledException) when (firstPoll) { return new("unpublished"); }
            catch { return new("error"); }
        }
        NotifyHomeStatus();
    }

    private bool CanRequestHomeCompatibility() => HomeShowCompatibility && CanInteractWithConfiguration &&
        !_serviceTransitionInProgress && HomePrimary?.ProfileId != null;

    [RelayCommand(CanExecute = nameof(CanRequestHomeCompatibility))]
    private async Task HomeCompatibility()
    {
        if (!CanRequestHomeCompatibility() || HomePrimary?.ProfileId is not { } id || _homeCompatibilityAction is not { } action) return;
        ++_homeSequence;
        _homeBusy = true;
        _homeCompatibilityAction = null;
        NotifyHomeStatus();
        try
        {
            if (!await _profileAccess.RequestCompatibilityAsync(id, action))
                _dialogService.ShowWarning("Состояние входа изменилось. Проверьте подключение и повторите действие.");
            else _homeSessionState = "connecting";
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or InvalidDataException)
        {
            _dialogService.ShowError("Не удалось передать действие службе MIGA.");
        }
        finally
        {
            _homeBusy = false;
            NotifyHomeStatus();
        }
    }

    private bool CanToggleHome() => CanInteractWithConfiguration && !_serviceTransitionInProgress &&
        !ApplyConfigurationCommand.IsRunning && !Servers.Any(server => server.IsBusy) &&
        (_localState == ServiceControllerStatus.Running ||
         _localState == ServiceControllerStatus.Stopped && HomeHasProfiles);

    [RelayCommand(CanExecute = nameof(CanToggleHome))]
    private async Task HomeToggle()
    {
        if (!CanToggleHome()) return;
        _homeBusy = true;
        NotifyHomeStatus();
        try
        {
            if (_localState == ServiceControllerStatus.Running)
            {
                await StopLocalServiceAsync();
                return;
            }
            if (IsFullRouting && FullRoutingServer?.CanUseForFullRouting != true) FullRoutingServer = HomePrimary;
            if (HasPreparedChanges || HasUnsavedChanges)
            {
                if (!await CommitPreparedConfigurationAsync(starting: true)) return;
            }
            else
            {
                var snapshot = await _configService.ReadSnapshotAsync();
                if (snapshot.Revision == null || _effectiveConfig is not { } effective || !SameConfig(effective, snapshot.Config))
                    throw new IOException("Конфигурация изменилась. Откройте MIGA заново перед подключением.");
                if (!await StartLocalServiceAsync(snapshot.Revision)) return;
            }
            await RefreshHomeSessionAsync();
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException or InvalidDataException)
        {
            _dialogService.ShowError(error.Message, "Подключение");
        }
        finally
        {
            _homeBusy = false;
            NotifyHomeStatus();
        }
    }

    internal Task<bool> ChooseHomeProfileAsync(ServerTabViewModel profile) => SaveHomeRoutingAsync(profile, !HomeSplitEnabled);

    internal Task<bool> SetHomeSplitAsync(bool split) => SaveHomeRoutingAsync(HomePrimary, full: !split);

    private async Task<bool> SaveHomeRoutingAsync(ServerTabViewModel? profile, bool full)
    {
        if (!CanInteractWithConfiguration || _serviceTransitionInProgress || ApplyConfigurationCommand.IsRunning ||
            Servers.Any(server => server.IsBusy) || profile?.CanUseForFullRouting != true || !Servers.Contains(profile)) return false;
        if (HomeSelectionPending)
        {
            _dialogService.ShowWarning("Сначала примените текущие изменения режима и основного профиля.");
            return false;
        }

        _homeBusy = true;
        NotifyHomeStatus();
        try
        {
            var snapshot = await _configService.ReadSnapshotAsync();
            if (_exchangeNeedsReload || _effectiveConfig is { } current && !SameConfig(current, snapshot.Config))
            {
                _dialogService.ShowWarning("Сначала примените изменения состава профилей или откройте MIGA заново.");
                return false;
            }
            var config = snapshot.Config;
            string id = profile.ProfileId!;
            if (!config.Servers.Any(server => server.Enabled && !server.RequiresInvitation && server.ProfileId == id))
            {
                _dialogService.ShowWarning("Сначала сохраните включённый VPN-профиль.");
                return false;
            }
            if (config.RoutingMode != _savedRoutingMode || config.FullRoutingProfileId != _savedFullRoutingProfileId ||
                config.PrimaryProfileId != _savedPrimaryProfileId)
                throw new IOException("Параметры туннеля были изменены. Откройте MIGA заново.");
            string nextMode = full ? "full" : "split";
            string nextFull = full ? id : "";
            bool changesTraffic = config.RoutingMode != nextMode || config.FullRoutingProfileId != nextFull;
            await UpdateServiceStatusAsync(reportError: false);
            bool running = _localState == ServiceControllerStatus.Running;
            if (_localState is ServiceControllerStatus.StartPending or ServiceControllerStatus.StopPending) return false;
            string oldMode = config.RoutingMode;
            string oldFull = config.FullRoutingProfileId;
            string oldPrimary = config.PrimaryProfileId;
            bool confirmAtRuntime = running && changesTraffic;
            if (changesTraffic && _localState is not (ServiceControllerStatus.Running or ServiceControllerStatus.Stopped))
            {
                _dialogService.ShowWarning("Состояние службы неизвестно. Обновите статус и повторите действие.");
                return false;
            }
            if (confirmAtRuntime)
            {
                _homeApplyingRouting = true;
                NotifyHomeStatus();
            }

            config.RoutingMode = nextMode;
            config.FullRoutingProfileId = nextFull;
            config.PrimaryProfileId = id;
            string revision = await _configService.TrySaveWithRevisionAsync(config, snapshot) ??
                throw new IOException("Конфигурация изменилась. Повторите выбор.");

            if (confirmAtRuntime)
            {
                _exchangeNeedsReload = true;
                var written = new ClientConfigSnapshot(config, revision, false);
                if (!await ReloadLocalServiceAsync(expectedRevision: revision, reportOutcome: false))
                {
                    config.RoutingMode = oldMode;
                    config.FullRoutingProfileId = oldFull;
                    config.PrimaryProfileId = oldPrimary;
                    string oldRevision = await _configService.TrySaveWithRevisionAsync(config, written) ??
                        throw new IOException("Настройки изменены другим процессом. Откройте MIGA заново.");
                    _exchangeNeedsReload = !await ReloadLocalServiceAsync(expectedRevision: oldRevision, reportOutcome: false);
                    _dialogService.ShowWarning(_exchangeNeedsReload
                        ? "Прежний режим восстановлен в настройках. Служба пока не подтвердила его применение."
                        : "Смена режима не подтверждена. Сохранён прежний режим.");
                    return false;
                }
                _exchangeNeedsReload = false;
            }
            AcceptActiveConfig(config);
            FullRoutingServer = full ? profile : null;
            SplitPrimaryServer = profile;
            RoutingMode = nextMode;
            HomeSelectionChanged();

            return true;
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException or InvalidDataException)
        {
            _dialogService.ShowError(error.Message, "Настройки туннеля");
            return false;
        }
        finally
        {
            _homeApplyingRouting = false;
            _homeBusy = false;
            NotifyHomeStatus();
            await RefreshHomeAsync();
        }
    }

    public async Task AddInvitationAsync(string value)
    {
        if (_importingNewProfile || _homeBusy || ApplyConfigurationCommand.IsRunning || _serviceTransitionInProgress ||
            Servers.Any(server => server.IsBusy))
        {
            _dialogService.ShowWarning("Дождитесь завершения текущей операции и повторите импорт.");
            return;
        }

        value = value.Trim();
        var invitation = ProtocolV2Invitation.Parse(value);
        _importingNewProfile = true;
        NotifyHomeStatus();
        try
        {
            string prompt = $"Добавить профиль «{invitation.Host}» ({invitation.FirstPort}–{invitation.LastPort})?";
            if (HasUnsavedChanges) prompt += "\nТекущие изменения настроек тоже будут сохранены.";
            if (!_dialogService.ShowYesNo(prompt,
                    "Импорт приглашения MIGA")) return;

            var knownProfiles = Servers.Select(server => server.ProfileId).OfType<string>().Distinct().ToArray();
            var id = await _profileAccess.ImportNewAsync(value, knownProfiles);
            var existing = Servers.FirstOrDefault(server => server.ProfileId == id);
            if (existing != null)
            {
                SelectedServer = existing;
                _dialogService.ShowInfo("Этот профиль уже добавлен. Для другого диапазона используйте обновление профиля.");
                return;
            }

            var previous = SelectedServer;
            var tab = CreateServerTab();
            tab.LoadFrom(new ServerEntry
            {
                ProfileId = id,
                ServerIp = invitation.Host,
                ConnectionName = invitation.Host,
                ControlPorts = new PortRange { Start = invitation.FirstPort, End = invitation.LastPort }
            });
            Servers.Add(tab);
            SelectedServer = tab;
            bool saved = false;
            try
            {
                saved = await SaveValidatedConfigAsync(tab);
                if (!saved) return;
            }
            finally
            {
                if (!saved)
                {
                    UnhookTabHandlers(tab);
                    Servers.Remove(tab);
                    SelectedServer = previous;
                }
            }
            await ReloadLocalServiceAsync(quietWhenStopped: true);
            await RefreshHomeAsync();
        }
        finally
        {
            _importingNewProfile = false;
            NotifyHomeStatus();
        }
    }

    private static string BusyStatusText(ProfileSessionStatus status)
    {
        string cause = status.Reason == "invitation_busy"
            ? "Приглашение уже используется: достигнут лимит одновременных подключений."
            : "Сервер занят: достигнут общий лимит сеансов.";
        int seconds = status.RetryAfterMs > 0 ? Math.Max(1, (int)Math.Ceiling(status.RetryAfterMs / 1000.0)) : 0;
        return seconds > 0 ? $"{cause} Повтор через {seconds} с." : $"{cause} Повторите подключение позже.";
    }
}
