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
    private string? _runningRoutingMode;
    private bool _homePolling;
    private CaptureState _capture;
    private bool _warned;

    private string? DriverError => _capture switch
    {
        CaptureState.Missing => "WinpkFilter недоступен",
        CaptureState.Conflict => "перехват занят другой программой",
        CaptureState.Incompatible => "несовместимая версия WinpkFilter",
        CaptureState.SetupFailed => "не удалось настроить перехват",
        CaptureState.ReaderStopped => "чтение пакетов остановлено",
        CaptureState.Lost => "потерян контроль над перехватом",
        _ => null
    };

    public string HomeIndicator => DriverError != null ? "Red" :
        HomeSessionConfirmed ? "Green" : _localState == ServiceControllerStatus.Stopped ? "White" : "Yellow";

    private void SetCapture(CaptureState state)
    {
        if (_capture != state) ResetHomeSessionStatus();
        _capture = state;
        if (DriverError == null) _warned = false;
        else if (!_warned)
        {
            _warned = true;
            _dialogService.ShowWarning(HomeDisplaySessionText);
        }
    }
    private bool _homeBusy;
    private bool _applyingConfiguration;
    private long _homeSequence;
    private string? _homeSessionState;
    private bool _homeCanTryLegacy;
    private string? _homeBusyText;

    public bool HomeShowCompatibility => _homeCanTryLegacy && _localState == ServiceControllerStatus.Running &&
        !_exchangeNeedsReload && !HomeSelectionPending && !ReconnectRequired;
    private int _unpublishedSessionPolls;

    public IEnumerable<ServerTabViewModel> HomeProfiles => Servers.Where(server => server.CanUseForFullRouting).ToArray();
    public bool CanInteractWithConfiguration => !_homeBusy && !_exchangeBusy && !_applyingConfiguration;
    public IEnumerable<ServerTabViewModel> SavedClientProfiles => Servers.Where(tab => tab.RequiresInvitation || !string.IsNullOrWhiteSpace(tab.ProfileId));
    public IEnumerable<ServerTabViewModel> RouteClientProfiles => SavedClientProfiles.Where(tab => !tab.HiddenFromRoutes);
    public bool IsApplyingConfiguration => _applyingConfiguration;
    public bool ShowGettingStarted => !HasSavedClientProfiles;
    public bool ShowAddDisabledProfile => HasSavedClientProfiles && HomeNeedsProfile;
    public bool HasSavedClientProfiles => RouteClientProfiles.Any();
    public bool HomeHasMultipleProfiles => HomeProfiles.Skip(1).Any();
    public bool HomeSplitEnabled => RoutingMode == "split" && HasRoutingRules && HomeHasProfiles;
    public bool CanToggleHomeSplit => CanInteractWithConfiguration && !_serviceTransitionInProgress &&
        !Servers.Any(server => server.IsBusy) && HomeHasProfiles;
    public bool CanAssignRoutes => HomeHasProfiles && CanEditRules;
    public bool HomeSessionConfirmed => _capture == CaptureState.Healthy && _localState == ServiceControllerStatus.Running && !_exchangeNeedsReload &&
        !_applyingConfiguration && !HomeSelectionPending && !ReconnectRequired && _homeSessionState == "ready";
    public bool HomeHasProfiles => HomeProfiles.Any();
    public bool HomeNeedsProfile => !HomeHasProfiles;
    public bool HomeShowTunnelAction => !HomeNeedsProfile;
    public bool ReconnectRequired => RoutingMode != (_localState == ServiceControllerStatus.Running ? _runningRoutingMode ?? _savedRoutingMode : _savedRoutingMode);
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
            if (DriverError is { } reason) return $"Ошибка драйвера — {reason}. Трафик может идти напрямую.";
            if (_capture == CaptureState.WaitingNetwork) return "Ожидание сети";
            if (IsApplyingConfiguration) return HomeSessionText;
            if (HomeSessionConfirmed)
                return _savedRoutingMode == "split" ? "Подключено · Трафик по правилам" : "Подключено · " + HomePrimary?.DisplayName;
            if (_localState == ServiceControllerStatus.Stopped && !_serviceTransitionInProgress) return "Отключено пользователем";
            return HomeSessionText switch
            {
                "Запускается…" or "Ожидаем ответа сервера" => "Подключение…",
                var status => status
            };
        }
    }

    public string HomeSessionText =>
        _applyingConfiguration ? "Применяем изменения…" :
        HomeNeedsProfile ? "Добавьте сервер для подключения" :
        ServiceStatus is "Запускается…" or "Останавливается…" ? ServiceStatus :
        _localState == ServiceControllerStatus.Stopped ? "Не подключено" :
        _localState != ServiceControllerStatus.Running ? "Подключение недоступно" :
        _exchangeNeedsReload ? "Настройки сохранены. Примените их к текущему подключению." :
        ReconnectRequired ? "Переподключение после применения изменений" :
        HomeSelectionPending ? "Настройки туннелирования ожидают применения" :
        HomePrimary is null ? "Нет включённых серверов" :
        _homeBusyText is not null ? _homeBusyText :
        _homeSessionState switch
        {
            "ready" => "Сессия подтверждена сервером",
            "connecting" => "Ожидаем ответа сервера",
            "recovering" => "Переподключение",
            "unavailable" => "Переподключение",
            "partial" => "Часть маршрутов недоступна",
            "error" => "Не удалось проверить сессию",
            _ => "Проверка состояния…"
        };

    partial void OnSplitPrimaryServerChanged(ServerTabViewModel? value) => NotifyClientSettingsChanged();
    partial void OnServiceStatusChanged(string value) => NotifyHomeStatus();

    private void HomeProfilesChanged()
    {
        OnPropertyChanged(nameof(HomeProfiles));
        OnPropertyChanged(nameof(SavedClientProfiles));
        OnPropertyChanged(nameof(RouteClientProfiles));
        OnPropertyChanged(nameof(HasSavedClientProfiles));
        OnPropertyChanged(nameof(CanEditRules));
        OnPropertyChanged(nameof(HomeHasProfiles));
        OnPropertyChanged(nameof(HomeHasMultipleProfiles));
        HomeSelectionChanged();
    }

    private void HomeSelectionChanged()
    {
        ++_homeSequence;
        OnPropertyChanged(nameof(HomePrimary));
        OnPropertyChanged(nameof(HomeSelectionPending));
        OnPropertyChanged(nameof(HomeRoutingLabel));
        OnPropertyChanged(nameof(HomeSplitEnabled));
        OnPropertyChanged(nameof(CanAssignRoutes));
        NotifyHomeStatus();
    }

    private void ResetHomeSessionStatus()
    {
        ++_homeSequence;
        _homeSessionState = null;
        _homeBusyText = null;
        _homeCanTryLegacy = false;
        _unpublishedSessionPolls = 0;
    }

    public bool HasBlockingRuleConflicts { get; private set; }

    private void NotifyHomeStatus()
    {
        bool blocked = !IsFullRouting && HasPreparedChanges && PlanLists().Warnings.Count > 0;
        if (HasBlockingRuleConflicts != blocked)
        {
            HasBlockingRuleConflicts = blocked;
            OnPropertyChanged(nameof(HasBlockingRuleConflicts));
        }
        OnPropertyChanged(nameof(CanInteractWithConfiguration));
        OnPropertyChanged(nameof(CanToggleHomeSplit));
        OnPropertyChanged(nameof(ReconnectRequired));
        OnPropertyChanged(nameof(HomeSplitEnabled));
        OnPropertyChanged(nameof(ExchangeNeedsReload));
        OnPropertyChanged(nameof(IsApplyingConfiguration));
        OnPropertyChanged(nameof(ShowGettingStarted));
        OnPropertyChanged(nameof(ShowAddDisabledProfile));
        OnPropertyChanged(nameof(HomeNeedsProfile));
        OnPropertyChanged(nameof(HomeShowTunnelAction));
        OnPropertyChanged(nameof(HomeActionText));
        OnPropertyChanged(nameof(HomeSessionText));
        OnPropertyChanged(nameof(HomeDisplaySessionText));
        OnPropertyChanged(nameof(HomeSessionConfirmed));
        OnPropertyChanged(nameof(HomeIndicator));
        OnPropertyChanged(nameof(HomeShowCompatibility));
        HomeCompatibilityCommand.NotifyCanExecuteChanged();
        HomeToggleCommand.NotifyCanExecuteChanged();
        ApplyConfigurationCommand.NotifyCanExecuteChanged();
    }

    internal Task WatchTunnelAsync(CancellationToken cancellation) =>
        _localService is LocalServiceManager ?
            LocalServiceManager.WatchTunnelAsync(() => _serviceTransitionInProgress ?
                Task.CompletedTask : UpdateServiceStatusAsync(reportError: false), cancellation) : Task.CompletedTask;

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
        if (_effectiveConfig is not { } active) return;
        var id = HomePrimary?.ProfileId;
        var ids = active.Servers.Where(server => UsesProfile(active, server)).Select(server => server.ProfileId!)
            .Distinct(StringComparer.Ordinal).ToArray();
        var indices = ids.Select((key, index) => (key, index)).ToDictionary(pair => pair.key, pair => pair.index);
        bool canPoll = _capture == CaptureState.Healthy && _localState == ServiceControllerStatus.Running &&
            !_serviceTransitionInProgress && !_exchangeNeedsReload;
        foreach (var server in Servers)
        {
            if (server.ProfileId == null || !indices.ContainsKey(server.ProfileId))
                server.SessionStatus = new("unused");
            else if (!canPoll)
                server.SessionStatus = _localState == ServiceControllerStatus.Stopped ? new("stopped") : null;
        }
        if (!canPoll || ids.Length == 0) return;
        long sequence = ++_homeSequence;
        bool firstPoll = _homeSessionState == null;
        var statuses = await Task.WhenAll(ids.Select(ReadStateAsync));
        if (sequence != _homeSequence || !ReferenceEquals(active, _effectiveConfig) ||
            _localState != ServiceControllerStatus.Running || _serviceTransitionInProgress ||
            HomePrimary?.ProfileId != id) return;
        foreach (var server in Servers)
            if (server.ProfileId != null && indices.TryGetValue(server.ProfileId, out int index))
                server.SessionStatus = statuses[index];
        if (id == null || HomeSelectionPending || ReconnectRequired) return;
        _homeBusyText = statuses.Where(status => status.State == "unavailable" && status.Reason is not null)
            .Select(BusyStatusText).FirstOrDefault();
        var primaryIndex = Array.IndexOf(ids, id);
        _homeCanTryLegacy = primaryIndex >= 0 && statuses[primaryIndex].CompatibilityAction == "try_legacy";
        var states = statuses.Select(status => status.State).ToArray();
        if (states.Contains("unpublished"))
        {
            if (++_unpublishedSessionPolls >= 3)
                for (int index = 0; index < states.Length; index++)
                    if (states[index] == "unpublished") states[index] = "error";
        }
        else _unpublishedSessionPolls = 0;
        _homeSessionState = states.All(state => state == "ready") ? "ready" :
            states.Contains("ready") && states.Any(state => state is "unavailable" or "error") ? "partial" :
            states.Contains("connecting") ? "connecting" :
            states.Contains("recovering") ? "recovering" :
            states.Contains("unpublished") ? "unpublished" :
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
        if (!CanRequestHomeCompatibility() || HomePrimary?.ProfileId is not { } id) return;
        ++_homeSequence;
        _homeBusy = true;
        _homeCanTryLegacy = false;
        NotifyHomeStatus();
        try
        {
            if (!await _profileAccess.RequestCompatibilityAsync(id, "try_legacy"))
                _dialogService.ShowWarning("Состояние входа изменилось. Проверьте подключение и повторите действие.");
            else _homeSessionState = "connecting";
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or InvalidDataException)
        {
            _dialogService.ShowError("Не удалось передать действие локальной службе.");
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
            if (HasClientEdits || _exchangeNeedsReload)
            {
                _dialogService.ShowWarning("Перед подключением нажмите «Применить изменения».");
                return;
            }
            var snapshot = await _configService.ReadSnapshotAsync();
            ObserveNegotiatedProtocols(snapshot.Config);
            if (snapshot.Revision == null || _effectiveConfig is not { } effective || !SameConfig(effective, snapshot.Config))
                throw new IOException("Конфигурация изменилась. Откройте MIGA заново перед подключением.");
            if (!await StartLocalServiceAsync(snapshot.Revision, snapshot.Config)) return;
            _runningRoutingMode = snapshot.Config.RoutingMode;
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

    internal Task<bool> ChooseHomeProfileAsync(ServerTabViewModel profile) =>
        Task.FromResult(EditHomeRouting(profile, IsFullRouting));

    internal Task<bool> SetHomeSplitAsync(bool split) =>
        Task.FromResult((!split || CanToggleHomeSplit && HasRoutingRules) && EditHomeRouting(HomePrimary, full: !split));

    private bool EditHomeRouting(ServerTabViewModel? profile, bool full)
    {
        if (!CanInteractWithConfiguration || _serviceTransitionInProgress || ApplyConfigurationCommand.IsRunning ||
            Servers.Any(server => server.IsBusy) || profile?.CanUseForFullRouting != true || !Servers.Contains(profile)) return false;
        SetRoutingSelection(profile, full);
        return true;
    }

    private void SetRoutingSelection(ServerTabViewModel? profile, bool full)
    {
        FullRoutingServer = full ? profile : null;
        SplitPrimaryServer = profile;
        RoutingMode = full ? "full" : "split";
    }

    public async Task AddInvitationAsync(string value)
    {
        value = value.Trim();
        var invitation = ProtocolInvitation.Parse(value);
        if (!_dialogService.ShowYesNo($"Добавить сервер «{invitation.Host}» ({invitation.FirstPort}–{invitation.LastPort})?",
            "Импорт приглашения MIGA")) return;
        if (CanSaveFirstProfile)
        {
            if (!await SaveFirstProfileAsync(value, invitation.Host))
                throw new InvalidOperationException("Не удалось добавить сервер. Повторите попытку.");
            return;
        }
        var context = await ReadExchangeAsync();
        var plan = await UserPackageExchange.PlanDeviceInvitationAsync(context.Current, value, invitation.Host, ReadExchangeAccessAsync);
        if (plan != null)
            await StageExchangeAsync(context, plan);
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
