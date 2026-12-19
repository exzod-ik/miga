using System.IO;
using System.ServiceProcess;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty]
    private string _applyPreparedError = "";

    private ClientConfig? _effectiveConfig;
    private bool _restoringEdits;
    private PendingEdits? _pendingOptions;
    private readonly Dictionary<string, ServerEntry> _ruleProfilesById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ServerEntry> _ruleProfilesByKey = new(StringComparer.Ordinal);
    private readonly Dictionary<ServerTabViewModel, (RuleProfileVersion Version, bool Changed)> _ruleComparisons = new();

    private readonly record struct RuleProfileVersion(long Rules, string? ProfileId, string? SharedId,
        string ServerIp, int PortStart, int PortEnd, string ConnectionName);

    internal string ClientLogPath => Path.Combine(Path.GetDirectoryName(Path.GetFullPath(_configService.ConfigFilePath))!, "session.log");

    private sealed record OptionBases(int? Mss, string? Log, bool? Dns, string? Maximum);
    private sealed record PendingEdits(bool RulesChanged, string? Mss, string? Log, bool? Dns, OptionBases? Bases = null, string? Maximum = null)
    {
        public bool IsEmpty => !RulesChanged && Mss is null && Log is null && Dns is null && Maximum is null;
    }

    internal static string RuleProfileKey(ServerEntry entry) => !string.IsNullOrEmpty(entry.SharedId) ? "shared:" + entry.SharedId :
        !string.IsNullOrEmpty(entry.ProfileId) ? "vpn:" + entry.ProfileId :
        $"placeholder:{entry.ServerIp}:{entry.ControlPorts.Start}:{entry.ControlPorts.End}:{entry.ConnectionName}";

    private ServerEntry? FindRuleProfile(ServerEntry row)
    {
        if (row.ProfileId is { Length: > 0 } id && _ruleProfilesById.TryGetValue(id, out var profile))
            return profile;
        return _ruleProfilesByKey.GetValueOrDefault(RuleProfileKey(row));
    }

    private bool HasRuleChanges(ServerTabViewModel tab)
    {
        var version = new RuleProfileVersion(tab.RulesVersion, tab.ProfileId, tab.SharedId,
            tab.ServerIp, tab.ControlPortsStart, tab.ControlPortsEnd, tab.ConnectionName);
        if (_ruleComparisons.TryGetValue(tab, out var comparison) && comparison.Version == version)
            return comparison.Changed;

        var entry = tab.ToServerEntry();
        bool changed = FindRuleProfile(entry) is { } previous &&
            (!RulesEqual(previous.RedirectProcesses, entry.RedirectProcesses) ||
             !RulesEqual(previous.RedirectDomains, entry.RedirectDomains) ||
             !RulesEqual(previous.RedirectIps, entry.RedirectIps));
        _ruleComparisons[tab] = (version, changed);
        return changed;
    }

    private static bool RulesEqual(IReadOnlyCollection<string> left, IReadOnlyCollection<string> right) =>
        left.Count == right.Count && left.Order(StringComparer.OrdinalIgnoreCase)
            .SequenceEqual(right.Order(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);

    private PendingEdits GetPendingEdits()
    {
        if (_effectiveConfig is not { } active) return new(false, null, null, null);
        bool libraryChanged = !RuleLists.SequenceEqual(active.RuleLists) &&
            !SameConfig(new() { RuleLists = RuleLists }, new() { RuleLists = active.RuleLists });
        bool rulesChanged = libraryChanged || !RuleChoices.OrderBy(x => x.Key).SequenceEqual(active.RuleChoices.OrderBy(x => x.Key)) || SavedClientProfiles.Any(tab =>
            HasRuleChanges(tab) || FindRuleProfile(tab.ToServerEntry(false)) is { } original &&
            (original.Binding.Manual != tab.RuleBinding.Manual || !original.Binding.Lists.OrderBy(x => x.Key)
                .SequenceEqual(tab.RuleBinding.Lists.OrderBy(x => x.Key))));
        string mss = TunnelMaxMss;
        string log = LogLevel;
        bool dns = DnsResolverEnabled;
        string? pendingMss = int.TryParse(mss, out int value) && value == active.TunnelMaxMss ? null : mss;
        string? pendingLog = log == active.LogLevel ? null : log;
        bool? pendingDns = dns == active.DnsResolverEnabled ? null : dns;
        string? maximum = MaxProtocolVersion == active.MaxProtocolVersion ? null : MaxProtocolVersion;
        var bases = new OptionBases(
            pendingMss is null ? null : _pendingOptions?.Mss != null ? _pendingOptions.Bases?.Mss : active.TunnelMaxMss,
            pendingLog is null ? null : _pendingOptions?.Log != null ? _pendingOptions.Bases?.Log : active.LogLevel,
            pendingDns is null ? null : _pendingOptions?.Dns != null ? _pendingOptions.Bases?.Dns : active.DnsResolverEnabled,
            maximum is null ? null : _pendingOptions?.Maximum != null ? _pendingOptions.Bases?.Maximum : active.MaxProtocolVersion);
        return new(rulesChanged, pendingMss, pendingLog, pendingDns, bases, maximum);
    }

    private IReadOnlyList<string> PendingOptionConflicts(PendingEdits edits)
    {
        if (_effectiveConfig is not { } active) return [];
        var conflicts = new List<string>();
        if (edits.Maximum is { } maximum && edits.Bases?.Maximum != active.MaxProtocolVersion)
            conflicts.Add(Describe("Версия протокола", active.MaxProtocolVersion, maximum, edits.Bases?.Maximum));
        if (edits.Mss is { } mss && edits.Bases?.Mss != active.TunnelMaxMss)
            conflicts.Add(Describe("TCP MSS", active.TunnelMaxMss.ToString(), mss, edits.Bases?.Mss?.ToString()));
        if (edits.Log is { } log && edits.Bases?.Log != active.LogLevel)
            conflicts.Add(Describe("Уровень журнала", LogLabel(active.LogLevel), LogLabel(log),
                edits.Bases?.Log is { } oldLog ? LogLabel(oldLog) : null));
        if (edits.Dns is { } dns && edits.Bases?.Dns != active.DnsResolverEnabled)
            conflicts.Add(Describe("Встроенный DNS", OnOff(active.DnsResolverEnabled), OnOff(dns),
                edits.Bases?.Dns is { } oldDns ? OnOff(oldDns) : null));
        return conflicts;

        static string Describe(string name, string current, string edited, string? basis) =>
            $"{name} · действует: {current} · новое значение: {edited} · исходное: {basis ?? "не сохранено"}";
        static string OnOff(bool value) => value ? "включён" : "выключен";
        static string LogLabel(string value) => value switch
        {
            "none" => "Выключено", "error" => "Ошибки", "warning" => "Предупреждения",
            "info" => "Информация", "debug" => "Отладка", _ => value
        };
    }

    private void UpdatePendingEdits()
    {
        if (_restoringEdits || _effectiveConfig is null) return;
        var edits = GetPendingEdits();
        _pendingOptions = edits with { RulesChanged = false };
        OnPropertyChanged(nameof(HasUnsavedChanges));
        OnPropertyChanged(nameof(WindowTitle));
        NotifyHomeStatus();
    }


    private bool HasProfileEdits => _effectiveConfig is { } effective &&
        !SameConfig(ProfileMetadata(CaptureClientConfig(validateMss: false, includeRules: false)), ProfileMetadata(effective));

    private static ClientConfig ProfileMetadata(ClientConfig source) => new()
    {
        PendingPackageRouting = source.PendingPackageRouting,
        Servers = source.Servers.Select(entry => new ServerEntry
        {
            Protocol = entry.Protocol, ProfileId = entry.ProfileId, CredentialId = entry.CredentialId,
            SharedId = entry.SharedId, RequiresInvitation = entry.RequiresInvitation,
            PackageImportSources = entry.PackageImportSources?.ToList(),
            Enabled = entry.Enabled, HiddenFromRoutes = entry.HiddenFromRoutes, ConnectionName = entry.ConnectionName, ServerIp = entry.ServerIp,
            ControlPorts = entry.ControlPorts
        }).ToList()
    };

    private bool HasClientEdits => HasProfileEdits || _pendingInvitations.Count != 0 || HomeSelectionPending || !GetPendingEdits().IsEmpty ||
        Servers.Any(tab => tab.IsDirty && !tab.CanShareProfile);
    private bool HasPreparedChanges => !_restoringEdits && (NeedsCloseConfirmation || ReconnectRequired || _exchangeNeedsReload);
    internal bool NeedsCloseConfirmation => HasClientEdits || _pendingThemePreference != null;

    private async Task<bool> CommitSettingsAsync(bool saveOnly = false)
    {
        if ((HasClientEdits || !saveOnly && (_exchangeNeedsReload || ReconnectRequired)) && !await CommitPreparedConfigurationAsync(saveOnly)) return false;
        CommitThemePreference();
        return true;
    }

    private void AcceptActiveConfig(ClientConfig config)
    {
        _effectiveConfig = config;
        _ruleProfilesById.Clear();
        _ruleProfilesByKey.Clear();
        _ruleComparisons.Clear();
        foreach (var entry in config.Servers)
        {
            if (entry.ProfileId is { Length: > 0 } id) _ruleProfilesById.TryAdd(id, entry);
            _ruleProfilesByKey.TryAdd(RuleProfileKey(entry), entry);
        }
        _savedLogLevel = config.LogLevel;
        if (_savedMaxProtocolVersion != config.MaxProtocolVersion)
        {
            _savedMaxProtocolVersion = config.MaxProtocolVersion;
            OnPropertyChanged(nameof(DirectAdminAllowed));
        }
        _savedTunnelMaxMss = config.TunnelMaxMss.ToString();
        _savedDnsResolverEnabled = config.DnsResolverEnabled;
        _savedRoutingMode = config.RoutingMode;
        _savedFullRoutingProfileId = config.FullRoutingProfileId;
        _savedPrimaryProfileId = config.PrimaryProfileId;
        NotifyClientSettingsChanged();
    }

    private void ObserveNegotiatedProtocols(ClientConfig current)
    {
        var upgraded = current.Servers.Where(server => ProtocolCatalog.Current.IsUpgrade(server.Protocol) && server.ProfileId != null)
            .GroupBy(server => server.ProfileId!, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.First().Protocol, StringComparer.Ordinal);
        if (upgraded.Count == 0) return;
        foreach (var tab in Servers)
            if (tab.ProfileId is { } id && upgraded.TryGetValue(id, out var negotiated) && !_pendingInvitations.ContainsKey(id))
                tab.ObserveNegotiatedProtocol(negotiated);
        foreach (var server in _effectiveConfig?.Servers ?? [])
            if (server.ProfileId is { } profile && upgraded.TryGetValue(profile, out var version)) server.Protocol = version;
    }

    private void RebaseExternalOptions(ClientConfig current)
    {
        ObserveNegotiatedProtocols(current);
        if (_effectiveConfig is not { } effective || SameConfig(effective, current)) return;
        if (!SameConfig(WithoutOptions(effective), WithoutOptions(current)))
            throw new IOException("Действующая конфигурация изменилась. Правки остались в открытом окне.");

        var pending = GetPendingEdits();
        _restoringEdits = true;
        try
        {
            AcceptActiveConfig(current);
            MaxProtocolVersion = pending.Maximum ?? current.MaxProtocolVersion;
            TunnelMaxMss = pending.Mss ?? current.TunnelMaxMss.ToString();
            LogLevel = pending.Log ?? current.LogLevel;
            DnsResolverEnabled = pending.Dns ?? current.DnsResolverEnabled;
            _pendingOptions = pending with { RulesChanged = false };
        }
        finally { _restoringEdits = false; }
        UpdatePendingEdits();

        static ClientConfig WithoutOptions(ClientConfig config) => new()
        {
            ConfigVersion = config.ConfigVersion,
            RoutingMode = config.RoutingMode,
            FullRoutingProfileId = config.FullRoutingProfileId,
            PrimaryProfileId = config.PrimaryProfileId,
            PendingPackageRouting = config.PendingPackageRouting,
            RuleChoices = config.RuleChoices,
            RuleLists = config.RuleLists,
            Servers = config.Servers
        };
    }

    private async Task<bool> CommitPreparedConfigurationAsync(bool saveOnly = false)
    {
        var previous = await _configService.ReadSnapshotAsync();
        RebaseExternalOptions(previous.Config);
        if (!ValidateClientSettings()) return false;
        RefreshEditedRouting(offerSplit: false);
        var conflictingOptions = PendingOptionConflicts(GetPendingEdits());
        if (conflictingOptions.Count > 0 && !_dialogService.ShowIssuesConfirmation("Общие настройки требуют подтверждения",
            "Заменить указанные значения текущими правками?", conflictingOptions)) return false;
        var desired = CaptureClientConfig();
        bool hasPendingChoices = _pendingInvitations.Count > 0 && desired.RuleChoices.Count > 0;
        var plan = !IsFullRouting || hasPendingChoices ? RulePlan.Create(desired) : null;
        if (!IsFullRouting && plan is { Warnings.Count: > 0 })
        {
            _dialogService.ShowError("Разрешите конфликты в разделе «Списки правил».", "Конфликт маршрутов");
            return false;
        }
        EnsureProfilesCanBeSaved();

        ClientConfigCodec.Validate(desired);
        bool applyToService = !saveOnly || previous.Config.Servers.Any(old => old.ProfileId != null &&
            !desired.Servers.Any(entry => entry.ProfileId == old.ProfileId && entry.HiddenFromRoutes == old.HiddenFromRoutes));
        var imported = new Dictionary<string, string>(StringComparer.Ordinal);
        bool committed = false;
        try
        {
            await PrepareEditedAccessAsync(desired, previous.Config, imported);
            if (hasPendingChoices) plan!.RebindChoices(desired);

            bool changed = previous.RequiresMigration || !SameConfig(previous.Config, desired);
            if (!changed && previous.Revision == null && !_exchangeNeedsReload)
            {
                return true;
            }
            var revision = (changed || previous.Revision == null
                ? await _configService.TrySaveWithRevisionAsync(desired, previous) : previous.Revision) ??
                throw new IOException("Конфигурация изменилась во время сохранения. Правки остались в открытом окне.");
            var written = new ClientConfigSnapshot(desired, revision, false);

            if (applyToService)
            {
                await UpdateServiceStatusAsync(reportError: false);
                bool reconnect = _localState == ServiceControllerStatus.Running && ReconnectRequired &&
                    previous.Config.Servers.Any(HasVpnAccess);
                bool stopWithoutRoute = _localState == ServiceControllerStatus.Running &&
                    previous.Config.Servers.Any(HasVpnAccess) && !desired.Servers.Any(HasVpnAccess) &&
                    previous.Config.Servers.Where(HasVpnAccess).All(old =>
                        !desired.Servers.Any(entry => entry.ProfileId == old.ProfileId && !entry.HiddenFromRoutes));
                bool success = stopWithoutRoute ? await StopLocalServiceAsync() : reconnect
                    ? await RestartTunnelAsync(revision, desired)
                    : _localState == ServiceControllerStatus.Stopped || _localState == ServiceControllerStatus.Running &&
                        await ReloadLocalServiceAsync(desired, expectedRevision: revision, reportOutcome: false);
                if (!success)
                {
                    if (changed)
                    {
                        var priorRevision = await _configService.TryRestoreAsync(previous, written) ??
                            throw new IOException("Не удалось восстановить действующую конфигурацию. Правки остались в открытом окне.");
                        if (reconnect || stopWithoutRoute && _localState == ServiceControllerStatus.Stopped)
                            _exchangeNeedsReload = !await RestartTunnelAsync(priorRevision, previous.Config);
                        else if (_localState == ServiceControllerStatus.Running)
                            _exchangeNeedsReload = !await ReloadLocalServiceAsync(previous.Config, expectedRevision: priorRevision, reportOutcome: false);
                    }
                    ApplyPreparedError = "Локальная служба не подтвердила применение. Правки остались в открытом окне.";
                    _dialogService.ShowWarning(ApplyPreparedError);
                    UpdatePendingEdits();
                    return false;
                }
                _runningRoutingMode = _localState == ServiceControllerStatus.Running ? desired.RoutingMode : null;
                ResetHomeSessionStatus();
            }

            committed = true;
            await CatalogImports.EnqueueAsync(desired.RuleLists);
            _restoringEdits = true;
            try
            {
                foreach (var tab in Servers)
                {
                    if (tab.ProfileId is { } id && imported.TryGetValue(id, out var actual))
                    {
                        var saved = desired.Servers.FirstOrDefault(entry => entry.ProfileId == id);
                        tab.CredentialId = saved?.CredentialId;
                        tab.ProfileId = saved?.ProfileId ?? actual;
                        tab.ConnectionStatus = "Подключение не проверено";
                    }
                    tab.MarkClean();
                }
                RuleChoices = new(desired.RuleChoices);
                AcceptActiveConfig(desired);
            }
            finally { _restoringEdits = false; }
            foreach (var id in imported.Keys)
            {
                _pendingInvitations.Remove(id);
                _pendingPortUpdates.Remove(id);
            }
            DropUnusedPendingInvitations();
            _exchangeNeedsReload = false;
            _pendingOptions = null;
            ApplyPreparedError = "";
            UpdatePendingEdits();

            if (applyToService || _localState == ServiceControllerStatus.Stopped)
                await RemoveUnusedAccessAsync(desired, previous.Config.Servers.Select(entry => entry.StoredCredentialId).ToArray());
            return true;
        }
        finally
        {
            if (!committed)
                await RemoveUnusedAccessAsync(previous.Config, imported.Values.ToArray());
        }
    }

    private async Task<bool> RestartTunnelAsync(string revision, ClientConfig config)
    {
        _restartingTunnel = true;
        try
        {
            if (_localState != ServiceControllerStatus.Stopped && !await StopLocalServiceAsync()) return false;
        }
        finally { _restartingTunnel = false; }
        return await StartLocalServiceAsync(revision, config);
    }

    private async Task PrepareEditedAccessAsync(ClientConfig desired, ClientConfig previous, Dictionary<string, string> imported)
    {
        var existingIds = previous.Servers.Select(entry => entry.ProfileId).ToHashSet(StringComparer.Ordinal);
        bool stopped = _pendingPortUpdates.Count != 0 &&
            await Task.Run(_localService.GetStatus) == ServiceControllerStatus.Stopped;
        try
        {
            if (stopped) await Task.Run(_localService.Start);
            foreach (var entry in desired.Servers)
            {
                if (entry.ProfileId is not { } id ||
                    !_pendingInvitations.ContainsKey(id) && !_pendingPortUpdates.ContainsKey(id)) continue;
                if (!imported.TryGetValue(id, out var actual))
                {
                    var invitation = await ReadExchangeAccessAsync(id);
                    actual = await _profileAccess.ImportNewAsync(invitation, []);
                    imported.Add(id, actual);
                    if (_pendingPortUpdates.TryGetValue(id, out var updates))
                        foreach (var update in updates) await _profileAccess.UpdateControlPortsAsync(actual, update);
                }
                if (existingIds.Contains(id))
                    entry.CredentialId = actual;
                else
                {
                    UserPackageExchange.RemapProfileId(desired, id, actual);
                    entry.ProfileId = actual;
                }
            }
        }
        finally
        {
            if (stopped) await Task.Run(_localService.Stop);
        }
    }
}
