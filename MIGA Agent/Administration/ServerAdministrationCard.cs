using CommunityToolkit.Mvvm.ComponentModel;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent;

internal sealed record AdminCardProfile(ServerTabViewModel Profile, string Id, string Fingerprint, string ClientId, string Host);

internal sealed class ServerAdministrationCard : ObservableObject
{
    private ManagedServerViewModel? ssh;
    private IReadOnlyList<ManagedServerViewModel> sshRecords = [];
    private IReadOnlyList<AdminCardProfile> profiles = [];
    private const string NoProfiles = "Сохранённых VPN-профилей нет.";
    private string vpnStatus = NoProfiles;
    private ServerAdministrationCard? vpnAtSameHost;
    private AdminCardProfile? confirmedVpn;
    private ServerAdminChannel? confirmedSsh;
    private long vpnCheck;
    private bool busy;
    internal IDirectServerAdminSession? DirectSession { get; private set; }
    internal AdminCardProfile? DirectProfile { get; private set; }
    private string? directCredential;

    internal ServerAdministrationCard(string? fingerprint)
    {
        Fingerprint = fingerprint;
        Operations = new(fingerprint);
        Operations.Changed += () =>
        {
            OnPropertyChanged(nameof(PendingStatus));
            OnPropertyChanged(nameof(HasPending));
            OnPropertyChanged(nameof(HasSeveralPending));
            OnPropertyChanged(nameof(PendingAction));
        };
    }

    internal string? Fingerprint { get; }
    internal ServerAdminOperations Operations { get; }
    internal IReadOnlyList<AdminCardProfile> Profiles => profiles;
    internal ServerAdministrationCard? VpnAtSameHost
    {
        get => vpnAtSameHost;
        set
        {
            if (SetProperty(ref vpnAtSameHost, value)) OnPropertyChanged(nameof(HasSeparateVpn));
        }
    }
    public bool HasSeparateVpn => VpnAtSameHost is not null;
    public IReadOnlyList<ManagedServerViewModel> SshRecords => sshRecords;
    public ManagedServerViewModel? Ssh
    {
        get => ssh;
        set
        {
            if (!CanSelectSsh || value == null || !sshRecords.Contains(value)) return;
            if (SetProperty(ref ssh, value)) Notify();
        }
    }
    public string DisplayName => Ssh?.DisplayName ?? profiles.FirstOrDefault()?.Profile.DisplayName ?? "";
    public string ServerIp => Ssh?.ServerIp ?? profiles.FirstOrDefault()?.Profile.ServerIp ?? "";
    public bool HasSeveralSshRecords => sshRecords.Count > 1;
    public bool CanSelectSsh => IsAvailable && !sshRecords.Any(record => record.IsSshConnected);
    public bool HasIdentity => Fingerprint != null;
    public bool LegacyActions => !HasIdentity;
    public bool ShowOperations => HasIdentity && (HasConfirmedSsh || IsDirectConnected || HasConfirmedVpn);
    private bool HasConfirmedVpn => confirmedVpn is { } profile && profiles.Contains(profile) &&
        profile.Profile.Enabled && profile.Profile.ProfileId == profile.Id;
    public ManagedServerViewModel? SshActionServer => OrderedSshRecords.FirstOrDefault(record => record.IsSshConnected) ?? Ssh;
    public bool ShowSshSession => SshActionServer is { } server &&
        (server.IsSshConnected || !IsDirectConnected && !HasConfirmedVpn);
    internal IEnumerable<AdminCardProfile> DirectProfiles => profiles.Where(profile =>
        HasIdentity && string.Equals(profile.Fingerprint, Fingerprint, StringComparison.OrdinalIgnoreCase) &&
        profile.Profile.ProfileId == profile.Id && !profile.Profile.RequiresInvitation);
    public bool IsDirectConnected => DirectSession?.IsAlive == true && DirectProfile is { } profile &&
        DirectProfiles.Contains(profile) && profile.Profile.StoredCredentialId == directCredential;
    internal (AdminCardProfile Profile, string Credential)? PausedDirect { get; set; }
    internal bool CanStartDirectSession => PausedDirect == null && DirectProfiles.Any() &&
        SshActionServer?.IsSshConnected != true && !HasConfirmedVpn && !IsDirectConnected;
    public bool ShowDirectSession => IsDirectConnected || CanStartDirectSession;
    public string DirectSessionAction => IsDirectConnected ? "Отключить MIGA" : "Подключиться по MIGA";

    internal void SetDirectSession(IDirectServerAdminSession? session, AdminCardProfile? profile = null)
    {
        DirectSession?.Dispose();
        DirectSession = session;
        DirectProfile = profile;
        directCredential = profile?.Profile.StoredCredentialId;
        Notify();
    }
    public bool ShowLegacySshSettings => LegacyActions ||
        HasConfirmedSsh && ReferenceEquals(confirmedSsh?.Ssh, Ssh) && confirmedSsh?.Supports("management") == false;
    public bool ShowModernSettings => !ShowLegacySshSettings;

    internal bool HasConfirmedSsh => Fingerprint is { } fingerprint && confirmedSsh?.Ssh is { } server &&
        sshRecords.Contains(server) && server.HasLiveCardBinding(fingerprint);
    public bool HasHiddenRouteProfiles => profiles.Any(row => row.Profile.HiddenFromRoutes);
    public bool HasSsh => Ssh is not null;
    public bool HasNoSsh => Ssh is null;
    public string SshStatus => SshActionServer?.SshRowStatus ?? "SSH не настроен";
    public string VpnStatus
    {
        get => vpnStatus;
        internal set
        {
            if (SetProperty(ref vpnStatus, value)) OnPropertyChanged(nameof(ListStatus));
        }
    }
    public string ListStatus => HasConfirmedSsh ? "SSH · права подтверждены" :
        HasConfirmedVpn ? "Туннель MIGA · Администратор" : profiles.Count > 0 ? VpnStatus :
        Ssh?.ManagementCheckStatus ?? "";
    public string AccessStatus => HasConfirmedSsh
        ? "SSH подключён · права на управление подтверждены · повторная проверка перед командой."
        : SshActionServer is { IsSshConnected: true } active ? "SSH подключён · " + active.ManagementCheckStatus
        : HasSsh ? "SSH: требуется действующее подключение и подтверждённая привязка." : "SSH не настроен.";
    public string PendingStatus => Operations.PendingLabel;
    public string PendingAction => Operations.SelectedInvitation != null ? "Открыть приглашение" :
        Operations.CanRecoverIssuance ? "Продолжить выдачу" : "Проверить исход";
    public bool HasPending => Operations.HasPending;
    public bool HasSeveralPending => Operations.HasSeveralPending;
    public bool IsAvailable => CanCheckAccess(null);
    internal bool CanCheckAccess(ManagedServerViewModel? connecting) =>
        !busy && sshRecords.All(record => record.IsNotBusy || record == connecting);
    internal bool Busy
    {
        get => busy;
        set
        {
            if (SetProperty(ref busy, value))
            {
                OnPropertyChanged(nameof(IsAvailable));
                OnPropertyChanged(nameof(CanSelectSsh));
            }
        }
    }

    internal IEnumerable<ManagedServerViewModel> OrderedSshRecords =>
        sshRecords.OrderByDescending(row => ReferenceEquals(row, Ssh));

    internal long BeginVpnCheck() => ++vpnCheck;

    internal void ObserveVpnAccess(long check, AdminCardProfile? profile, string status)
    {
        if (check != vpnCheck) return;
        confirmedVpn = profile != null && profiles.Contains(profile) ? profile : null;
        VpnStatus = status;
        OnPropertyChanged(nameof(ShowOperations));
        OnPropertyChanged(nameof(ShowSshSession));
        OnPropertyChanged(nameof(ShowDirectSession));
    }

    internal void ObserveSshAccess(ServerAdminChannel? channel)
    {
        confirmedSsh = channel;
        Notify();
    }

    internal void Update(IReadOnlyList<ManagedServerViewModel> records, IReadOnlyList<AdminCardProfile> matchingProfiles)
    {
        sshRecords = records;
        if (!profiles.SequenceEqual(matchingProfiles))
        {
            BeginVpnCheck();
            confirmedVpn = null;
            VpnStatus = matchingProfiles.Count switch
            {
                0 => NoProfiles,
                1 => "VPN-профиль сохранён. Права не проверены.",
                _ => "VPN-профили сохранены. Права не проверены."
            };
        }
        profiles = matchingProfiles;
        if (PausedDirect is { } paused && (!DirectProfiles.Contains(paused.Profile) ||
            paused.Profile.Profile.StoredCredentialId != paused.Credential)) PausedDirect = null;
        if (DirectSession is not null && !IsDirectConnected) SetDirectSession(null);
        if (ssh is null || !records.Contains(ssh)) ssh = records.FirstOrDefault();
        if (ssh?.IsSshConnected != true)
            ssh = records.FirstOrDefault(row => row.IsSshConnected) ?? ssh;
        OnPropertyChanged(nameof(Ssh));
        OnPropertyChanged(nameof(SshRecords));
        Notify();
    }

    internal void Notify()
    {
        OnPropertyChanged(nameof(DisplayName));
        OnPropertyChanged(nameof(HasHiddenRouteProfiles));
        OnPropertyChanged(nameof(IsDirectConnected));
        OnPropertyChanged(nameof(SshActionServer));
        OnPropertyChanged(nameof(ShowSshSession));
        OnPropertyChanged(nameof(ShowDirectSession));
        OnPropertyChanged(nameof(DirectSessionAction));
        OnPropertyChanged(nameof(ServerIp));
        OnPropertyChanged(nameof(HasSeveralSshRecords));
        OnPropertyChanged(nameof(CanSelectSsh));
        OnPropertyChanged(nameof(ShowOperations));
        OnPropertyChanged(nameof(ShowLegacySshSettings));
        OnPropertyChanged(nameof(ShowModernSettings));
        OnPropertyChanged(nameof(HasSsh));
        OnPropertyChanged(nameof(HasNoSsh));
        OnPropertyChanged(nameof(SshStatus));
        OnPropertyChanged(nameof(ListStatus));
        OnPropertyChanged(nameof(IsAvailable));
    }
}
