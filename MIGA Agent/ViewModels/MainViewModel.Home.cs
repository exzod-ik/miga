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
    private bool _importingNewProfile;
    private long _homeSequence;
    private string? _homeSessionState;
    private int _unpublishedSessionPolls;

    public IEnumerable<ServerTabViewModel> HomeProfiles => Servers.Where(server => server.CanUseForFullRouting).ToArray();
    public bool CanInteractWithConfiguration => !_importingNewProfile && !_homeBusy && !_exchangeBusy;
    public IEnumerable<ServerTabViewModel> SavedClientProfiles => Servers.Where(tab => tab.RequiresInvitation || !string.IsNullOrWhiteSpace(tab.ProfileId));
    public bool HasSavedClientProfiles => SavedClientProfiles.Any();
    public bool ShowSplitBadge => HomeHasProfiles && !IsFullRouting;
    public bool CanAssignRoutes => HomeHasProfiles && CanEditRules;
    public bool HomeSessionConfirmed => _localState == ServiceControllerStatus.Running && !_exchangeNeedsReload &&
        !HomeSelectionPending && _homeSessionState == "ready";
    public bool HomeHasProfiles => HomeProfiles.Any();
    public bool HomeNeedsProfile => !HomeHasProfiles && _localState is null or ServiceControllerStatus.Stopped;
    public bool HomeShowTunnelAction => !HomeNeedsProfile;
    public bool HomeSelectionPending => RoutingMode != _savedRoutingMode ||
        (IsFullRouting ? FullRoutingProfileId != _savedFullRoutingProfileId : PrimaryProfileId != _savedPrimaryProfileId);
    public string HomeRoutingLabel => IsFullRouting ? "Полный режим" : "Раздельное перенаправление";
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

    public string HomeSessionText =>
        HomeNeedsProfile ? "Добавьте приглашение для подключения" :
        ServiceStatus is "Запускается…" or "Останавливается…" ? ServiceStatus :
        _localState == ServiceControllerStatus.Stopped ? "Не подключено" :
        _localState != ServiceControllerStatus.Running ? "Подключение недоступно" :
        _exchangeNeedsReload ? "Настройки сохранены. Примените их к текущему подключению." :
        HomeSelectionPending ? "Выбор основного профиля ожидает применения" :
        HomePrimary is null ? "Нет включённых профилей" :
        _homeSessionState switch
        {
            "ready" => "Сессия подтверждена сервером",
            "connecting" => "Ожидаем ответа сервера",
            "recovering" => "Восстанавливаем сессию",
            "unavailable" => "Сервер не подтвердил сессию",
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
        HomeSelectionChanged();
    }

    private void HomeSelectionChanged()
    {
        ++_homeSequence;
        _homeSessionState = null;
        _unpublishedSessionPolls = 0;
        OnPropertyChanged(nameof(HomePrimary));
        OnPropertyChanged(nameof(HomeSelectionPending));
        OnPropertyChanged(nameof(HomeRoutingLabel));
        OnPropertyChanged(nameof(ShowSplitBadge));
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
        OnPropertyChanged(nameof(HomeSessionConfirmed));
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
        if (_localState != ServiceControllerStatus.Running || _serviceTransitionInProgress || HomeSelectionPending ||
            HomePrimary?.ProfileId is not { } id) return;

        long sequence = ++_homeSequence;
        string state;
        try { state = await _profileAccess.GetStatusAsync(id); }
        catch (ProfileNotPublishedException) { state = "unpublished"; }
        catch (OperationCanceledException) when (_homeSessionState == null) { state = "unpublished"; }
        catch { state = "error"; }
        if (sequence != _homeSequence || _localState != ServiceControllerStatus.Running ||
            _serviceTransitionInProgress || HomePrimary?.ProfileId != id || HomeSelectionPending) return;
        if (state == "unpublished")
            state = ++_unpublishedSessionPolls < 3 ? "connecting" : "error";
        else
            _unpublishedSessionPolls = 0;
        _homeSessionState = state;
        OnPropertyChanged(nameof(HomeSessionText));
        OnPropertyChanged(nameof(HomeSessionConfirmed));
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
            if (HasUnsavedChanges && !await SaveValidatedConfigAsync()) return;
            await StartLocalServiceAsync();
            if (_localState == ServiceControllerStatus.Running) _exchangeNeedsReload = false;
            await RefreshHomeSessionAsync();
        }
        finally
        {
            _homeBusy = false;
            NotifyHomeStatus();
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
                saved = await SaveValidatedConfigAsync();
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
}
