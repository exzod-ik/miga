using System.IO;
using System.ServiceProcess;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty]
    private string _applyPreparedError = "";

    private readonly ProfileAccessPreparation _profilePreparation;
    private ClientConfig? _effectiveConfig;
    private bool _restoringEdits;
    private PendingEdits? _pendingOptions;
    private readonly Dictionary<string, ServerEntry> _ruleProfilesById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ServerEntry> _ruleProfilesByKey = new(StringComparer.Ordinal);
    private readonly Dictionary<ServerTabViewModel, (RuleProfileVersion Version, bool Changed)> _ruleComparisons = new();

    private readonly record struct RuleProfileVersion(long Rules, string? ProfileId, string? SharedId,
        string ServerIp, int PortStart, int PortEnd, string ConnectionName);

    internal string ClientLogPath => Path.Combine(Path.GetDirectoryName(Path.GetFullPath(_configService.ConfigFilePath))!, "session.log");

    private sealed record OptionBases(int? Mss, string? Log, bool? Dns, string? Maximum, bool? KernelRules);
    private sealed record PendingEdits(bool RulesChanged, string? Mss, string? Log, bool? Dns, OptionBases? Bases = null, string? Maximum = null, bool? KernelRules = null)
    {
        public bool IsEmpty => !RulesChanged && Mss is null && Log is null && Dns is null && Maximum is null && KernelRules is null;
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
        bool? kernel = KernelRules == active.KernelRules ? null : KernelRules;
        var bases = new OptionBases(
            pendingMss is null ? null : _pendingOptions?.Mss != null ? _pendingOptions.Bases?.Mss : active.TunnelMaxMss,
            pendingLog is null ? null : _pendingOptions?.Log != null ? _pendingOptions.Bases?.Log : active.LogLevel,
            pendingDns is null ? null : _pendingOptions?.Dns != null ? _pendingOptions.Bases?.Dns : active.DnsResolverEnabled,
            maximum is null ? null : _pendingOptions?.Maximum != null ? _pendingOptions.Bases?.Maximum : active.MaxProtocolVersion,
            kernel is null ? null : _pendingOptions?.KernelRules != null ? _pendingOptions.Bases?.KernelRules : active.KernelRules);
        return new(rulesChanged, pendingMss, pendingLog, pendingDns, bases, maximum, kernel);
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
        if (edits.KernelRules is { } kernel && edits.Bases?.KernelRules != active.KernelRules)
            conflicts.Add(Describe("Правила уровня ядра", OnOff(active.KernelRules), OnOff(kernel),
                edits.Bases?.KernelRules is { } oldKernel ? OnOff(oldKernel) : null));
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
        _savedKernelRules = config.KernelRules;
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
            KernelRules = pending.KernelRules ?? current.KernelRules;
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
            var edits = _pendingInvitations.Keys.Union(_pendingPortUpdates.Keys, StringComparer.Ordinal)
                .ToDictionary(id => id, id => new ProfileAccessEdit(
                    _pendingInvitations.GetValueOrDefault(id),
                    Servers.FirstOrDefault(tab => tab.ProfileId == id)?.StoredCredentialId ?? id,
                    _pendingPortUpdates.GetValueOrDefault(id)?.ToArray() ?? []), StringComparer.Ordinal);
            await _profilePreparation.PrepareAsync(desired, previous.Config, edits, imported);
            if (hasPendingChoices) plan!.RebindChoices(desired);

            bool changed = previous.RequiresMigration || !SameConfig(previous.Config, desired);
            if (!changed && previous.Revision == null && !_exchangeNeedsReload)
            {
                return true;
            }
            bool reconnect = false, stopWithoutRoute = false;
            var transaction = new ConfigurationTransaction(_configService, previous);
            var result = await transaction.CommitAsync(desired, changed, Apply, Restore);
            if (!result.Applied)
            {
                _exchangeNeedsReload = result.NeedsReload;
                ApplyPreparedError = $"{result.Failure} Правки остались в открытом окне.";
                _dialogService.ShowWarning(ApplyPreparedError);
                UpdatePendingEdits();
                return false;
            }

            async Task<string?> Apply(string revision)
            {
                if (!applyToService) return null;
                await UpdateServiceStatusAsync(reportError: false);
                bool running = _localState == ServiceControllerStatus.Running;
                bool hadAccess = previous.Config.Servers.Any(HasVpnAccess);
                reconnect = running && ReconnectRequired && hadAccess;
                stopWithoutRoute = running && hadAccess && !desired.Servers.Any(HasVpnAccess) &&
                    previous.Config.Servers.Where(HasVpnAccess).All(old =>
                        !desired.Servers.Any(entry => entry.ProfileId == old.ProfileId && !entry.HiddenFromRoutes));
                if (stopWithoutRoute)
                {
                    if (!await StopLocalServiceAsync()) return "Не удалось остановить туннель.";
                }
                else if (reconnect)
                {
                    if (!await RestartTunnelAsync(revision, desired)) return "Не удалось перезапустить туннель.";
                }
                else if (running) await ReloadLocalServiceAsync(desired, revision);
                else if (_localState != ServiceControllerStatus.Stopped) return "Служба меняет состояние.";
                _runningRoutingMode = _localState == ServiceControllerStatus.Running ? desired.RoutingMode : null;
                ResetHomeSessionStatus();
                return null;
            }

            async Task<bool> Restore(string prior)
            {
                try
                {
                    if (reconnect || stopWithoutRoute && _localState == ServiceControllerStatus.Stopped)
                        return await RestartTunnelAsync(prior, previous.Config);
                    if (_localState == ServiceControllerStatus.Running)
                        await ReloadLocalServiceAsync(previous.Config, prior);
                    return true;
                }
                catch (Exception) { return false; }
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
}
