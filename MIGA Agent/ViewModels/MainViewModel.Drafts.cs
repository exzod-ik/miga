using System.IO;
using System.ServiceProcess;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
    [CommunityToolkit.Mvvm.ComponentModel.ObservableProperty]
    private string _applyPreparedError = "";

    private ClientConfig? _effectiveConfig;
    private bool _restoringDraft;
    private bool _draftWriteFailed;
    private ClientDraft? _optionDraft;
    private readonly Dictionary<(string Profile, RedirectKind Kind), string[]> _draftBases = new();

    internal string ClientLogPath => Path.Combine(Path.GetDirectoryName(Path.GetFullPath(_configService.ConfigFilePath))!, "session.log");

    private string DraftPath => _configService.ConfigFilePath + ".draft.json";

    private sealed record RuleChange(string[] Base, string[] Desired);
    private sealed record ProfileRuleDraft(string Key, RuleChange? Applications, RuleChange? Domains, RuleChange? Addresses);
    private sealed record OptionBases(int? Mss, string? Log, bool? Dns);
    private sealed record ClientDraft(ProfileRuleDraft[] Rules, string? Mss, string? Log, bool? Dns, OptionBases? Bases = null)
    {
        public bool IsEmpty => Rules.Length == 0 && Mss is null && Log is null && Dns is null;
    }

    internal static string RuleProfileKey(ServerEntry entry) => !string.IsNullOrEmpty(entry.SharedId) ? "shared:" + entry.SharedId :
        !string.IsNullOrEmpty(entry.ProfileId) ? "vpn:" + entry.ProfileId :
        $"placeholder:{entry.ServerIp}:{entry.ControlPorts.Start}:{entry.ControlPorts.End}:{entry.ConnectionName}";

    private static ServerEntry? FindRuleProfile(ClientConfig config, ServerEntry row)
    {
        if (row.ProfileId is { Length: > 0 } id && config.Servers.FirstOrDefault(server => server.ProfileId == id) is { } byAccess)
            return byAccess;
        string key = RuleProfileKey(row);
        return config.Servers.FirstOrDefault(server => RuleProfileKey(server) == key);
    }

    private static bool RulesEqual(IReadOnlyCollection<string> left, IReadOnlyCollection<string> right) =>
        left.Count == right.Count && left.Order(StringComparer.OrdinalIgnoreCase)
            .SequenceEqual(right.Order(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);

    private ClientDraft BuildPreparedDraft() => _effectiveConfig is { } active
        ? BuildDraft(active, SavedClientProfiles.Select(tab => tab.ToServerEntry()), TunnelMaxMss, LogLevel, DnsResolverEnabled)
        : new([], null, null, null);

    private ClientDraft BuildDraft(ClientConfig active, IEnumerable<ServerEntry> desired, string mss, string log, bool dns)
    {
        var rules = new List<ProfileRuleDraft>();
        foreach (var entry in desired)
        {
            if (FindRuleProfile(active, entry) is not { } previous) continue;
            string key = RuleProfileKey(previous);
            var applications = Difference(RedirectKind.Process, previous.RedirectProcesses, entry.RedirectProcesses);
            var domains = Difference(RedirectKind.Domain, previous.RedirectDomains, entry.RedirectDomains);
            var addresses = Difference(RedirectKind.Ip, previous.RedirectIps, entry.RedirectIps);
            if (applications != null || domains != null || addresses != null)
                rules.Add(new(key, applications, domains, addresses));

            RuleChange? Difference(RedirectKind kind, List<string> applied, List<string> edited) =>
                RulesEqual(applied, edited) ? null : new(_draftBases.GetValueOrDefault((key, kind)) ?? applied.ToArray(), edited.ToArray());
        }
        string? pendingMss = int.TryParse(mss, out int value) && value == active.TunnelMaxMss ? null : mss;
        string? pendingLog = log == active.LogLevel ? null : log;
        bool? pendingDns = dns == active.DnsResolverEnabled ? null : dns;
        // A restored 1.3.4 draft had no baseline. Keep it unknown until the user resolves or reverts that field.
        var bases = new OptionBases(
            pendingMss is null ? null : _optionDraft?.Mss != null ? _optionDraft.Bases?.Mss : active.TunnelMaxMss,
            pendingLog is null ? null : _optionDraft?.Log != null ? _optionDraft.Bases?.Log : active.LogLevel,
            pendingDns is null ? null : _optionDraft?.Dns != null ? _optionDraft.Bases?.Dns : active.DnsResolverEnabled);
        return new(rules.ToArray(), pendingMss, pendingLog, pendingDns, bases);
    }

    private IReadOnlyList<string> DraftConflicts(ClientDraft draft)
    {
        if (_effectiveConfig is not { } active) return [];
        var conflicts = new List<string>();
        foreach (var rule in draft.Rules)
        {
            var server = active.Servers.FirstOrDefault(server => RuleProfileKey(server) == rule.Key);
            if (server is null) continue;
            Check(rule.Applications, server.RedirectProcesses, "Приложения");
            Check(rule.Domains, server.RedirectDomains, "Домены");
            Check(rule.Addresses, server.RedirectIps, "IP");

            void Check(RuleChange? change, List<string> current, string kind)
            {
                if (change is null || change.Base != null && RulesEqual(change.Base, current)) return;
                var name = string.IsNullOrWhiteSpace(server.ConnectionName) ? server.ServerIp : server.ConnectionName;
                var extra = current.Except(change.Desired, StringComparer.OrdinalIgnoreCase).Take(4).ToArray();
                conflicts.Add(extra.Length == 0 ? $"{name} · {kind}" : $"{name} · {kind} · будут заменены: {string.Join(", ", extra)}");
            }
        }
        return conflicts;
    }

    private IReadOnlyList<string> OptionDraftConflicts(ClientDraft draft)
    {
        if (_effectiveConfig is not { } active) return [];
        var conflicts = new List<string>();
        if (draft.Mss is { } mss && draft.Bases?.Mss != active.TunnelMaxMss)
            conflicts.Add(Describe("TCP MSS", active.TunnelMaxMss.ToString(), mss, draft.Bases?.Mss?.ToString()));
        if (draft.Log is { } log && draft.Bases?.Log != active.LogLevel)
            conflicts.Add(Describe("Уровень журнала", LogLabel(active.LogLevel), LogLabel(log),
                draft.Bases?.Log is { } oldLog ? LogLabel(oldLog) : null));
        if (draft.Dns is { } dns && draft.Bases?.Dns != active.DnsResolverEnabled)
            conflicts.Add(Describe("Встроенный DNS", OnOff(active.DnsResolverEnabled), OnOff(dns),
                draft.Bases?.Dns is { } oldDns ? OnOff(oldDns) : null));
        return conflicts;

        static string Describe(string name, string current, string edited, string? basis) =>
            $"{name} · действует: {current} · черновик: {edited} · исходное: {basis ?? "не сохранено"}";
        static string OnOff(bool value) => value ? "включён" : "выключен";
        static string LogLabel(string value) => value switch
        {
            "none" => "Выключено", "error" => "Ошибки", "warning" => "Предупреждения",
            "info" => "Информация", "debug" => "Отладка", _ => value
        };
    }

    private void PersistPreparedDraft()
    {
        if (_restoringDraft || _effectiveConfig is null) return;
        try
        {
            var draft = BuildPreparedDraft();
            _optionDraft = draft with { Rules = [] };
            var retained = new HashSet<(string, RedirectKind)>();
            foreach (var rule in draft.Rules)
            {
                if (rule.Applications != null) retained.Add((rule.Key, RedirectKind.Process));
                if (rule.Domains != null) retained.Add((rule.Key, RedirectKind.Domain));
                if (rule.Addresses != null) retained.Add((rule.Key, RedirectKind.Ip));
            }
            foreach (var key in _draftBases.Keys.Where(key => !retained.Contains(key)).ToArray()) _draftBases.Remove(key);
            if (draft.IsEmpty) File.Delete(DraftPath);
            else
            {
                string temporary = DraftPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    File.WriteAllText(temporary, JsonSerializer.Serialize(draft));
                    File.Move(temporary, DraftPath, overwrite: true);
                }
                finally { File.Delete(temporary); }
            }
            _draftWriteFailed = false;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            if (!_draftWriteFailed) _dialogService.ShowError("Не удалось записать черновик. Правки пока доступны в открытом окне.");
            _draftWriteFailed = true;
        }
        NotifyHomeStatus();
    }

    private void RestorePreparedDraft()
    {
        ClientDraft? draft;
        try
        {
            draft = File.Exists(DraftPath) ? JsonSerializer.Deserialize<ClientDraft>(File.ReadAllText(DraftPath)) : null;
        }
        catch (Exception error) when (error is IOException or JsonException or UnauthorizedAccessException)
        {
            _dialogService.ShowWarning("Черновик маршрутов недоступен. Действующая конфигурация сохранена.");
            return;
        }
        if (draft?.Rules is null) return;
        RestoreDesiredRules(draft);
        var pending = BuildPreparedDraft();
        _optionDraft = pending with { Rules = [] };
        if (draft.Mss != pending.Mss || draft.Log != pending.Log || draft.Dns != pending.Dns)
            PersistPreparedDraft();
        if (DraftConflicts(pending).Count > 0 || OptionDraftConflicts(pending).Count > 0)
            _dialogService.ShowWarning("Перед применением MIGA покажет различия между действующей конфигурацией и черновиком.");
    }

    private void RestoreDesiredRules(ClientDraft draft)
    {
        _optionDraft = draft with { Rules = [] };
        _restoringDraft = true;
        try
        {
            var byKey = draft.Rules.Where(rule => rule?.Key != null).ToLookup(rule => rule.Key);
            foreach (var tab in SavedClientProfiles)
            {
                if (_effectiveConfig is null || FindRuleProfile(_effectiveConfig, tab.ToServerEntry()) is not { } effective ||
                    byKey[RuleProfileKey(effective)].FirstOrDefault() is not { } rules) continue;
                Restore(RedirectKind.Process, rules.Applications);
                Restore(RedirectKind.Domain, rules.Domains);
                Restore(RedirectKind.Ip, rules.Addresses);

                void Restore(RedirectKind kind, RuleChange? change)
                {
                    var values = change?.Desired;
                    if (values is null || values.Length > ClientConfigCodec.MaxRuleCount || values.Any(string.IsNullOrWhiteSpace)) return;
                    if (change?.Base is { } basis) _draftBases[(rules.Key, kind)] = basis;
                    var items = ItemsOf(tab, kind);
                    items.Clear();
                    foreach (string value in values) items.Add(new(value));
                }
            }
            if (draft.Mss != null) TunnelMaxMss = draft.Mss;
            if (draft.Log != null && LogLevels.Contains(draft.Log)) LogLevel = draft.Log;
            if (draft.Dns is { } dns) DnsResolverEnabled = dns;
        }
        finally
        {
            _restoringDraft = false;
            RecalculateConflicts();
            NotifyHomeStatus();
        }
    }

    private bool HasProfileEdits => _effectiveConfig is { } effective &&
        !SameConfig(ProfileMetadata(CaptureClientConfig(validateMss: false)), ProfileMetadata(effective));

    private static ClientConfig ProfileMetadata(ClientConfig source) => new()
    {
        Servers = source.Servers.Select(entry => new ServerEntry
        {
            ProfileId = entry.ProfileId, SharedId = entry.SharedId, RequiresInvitation = entry.RequiresInvitation,
            PackageImportSources = entry.PackageImportSources?.ToList(),
            Enabled = entry.Enabled, ConnectionName = entry.ConnectionName, ServerIp = entry.ServerIp,
            ControlPorts = entry.ControlPorts
        }).ToList()
    };

    private bool HasPreparedChanges => !_restoringDraft &&
        (!BuildPreparedDraft().IsEmpty || HasProfileEdits || HomeSelectionPending || _exchangeNeedsReload);

    internal bool NeedsCloseConfirmation => HasProfileEdits || HomeSelectionPending || _draftWriteFailed ||
        Servers.Any(tab => tab.IsDirty && !tab.CanShareProfile);

    private static void KeepEffectiveRulesAndOptions(ClientConfig intended, ClientConfig active)
    {
        intended.TunnelMaxMss = active.TunnelMaxMss;
        intended.LogLevel = active.LogLevel;
        intended.DnsResolverEnabled = active.DnsResolverEnabled;
        foreach (var entry in intended.Servers)
        {
            var prior = FindRuleProfile(active, entry);
            entry.RedirectProcesses = prior?.RedirectProcesses.ToList() ?? [];
            entry.RedirectDomains = prior?.RedirectDomains.ToList() ?? [];
            entry.RedirectIps = prior?.RedirectIps.ToList() ?? [];
        }
    }

    private void AcceptActiveConfig(ClientConfig config)
    {
        if (!_exchangeNeedsReload) _exchangeAppliedBase = null;
        _effectiveConfig = config;
        _savedLogLevel = config.LogLevel;
        _savedTunnelMaxMss = config.TunnelMaxMss.ToString();
        _savedDnsResolverEnabled = config.DnsResolverEnabled;
        _savedRoutingMode = config.RoutingMode;
        _savedFullRoutingProfileId = config.FullRoutingProfileId;
        _savedPrimaryProfileId = config.PrimaryProfileId;
        NotifyClientSettingsChanged();
    }

    private void RebaseExternalOptions(ClientConfig current)
    {
        if (_effectiveConfig is not { } effective || SameConfig(effective, current)) return;
        if (!SameConfig(WithoutOptions(effective), WithoutOptions(current)))
            throw new IOException("Действующая конфигурация изменилась. Откройте MIGA заново. Черновик сохранён.");

        var pending = BuildPreparedDraft();
        _restoringDraft = true;
        try
        {
            AcceptActiveConfig(current);
            TunnelMaxMss = pending.Mss ?? current.TunnelMaxMss.ToString();
            LogLevel = pending.Log ?? current.LogLevel;
            DnsResolverEnabled = pending.Dns ?? current.DnsResolverEnabled;
            _optionDraft = pending with { Rules = [] };
        }
        finally { _restoringDraft = false; }
        PersistPreparedDraft();

        static ClientConfig WithoutOptions(ClientConfig config) => new()
        {
            Protocol = config.Protocol,
            KeepSplitAfterLastProfile = config.KeepSplitAfterLastProfile,
            RoutingMode = config.RoutingMode,
            FullRoutingProfileId = config.FullRoutingProfileId,
            PrimaryProfileId = config.PrimaryProfileId,
            PendingPackageRouting = config.PendingPackageRouting,
            Servers = config.Servers
        };
    }

    private async Task<bool> CommitPreparedConfigurationAsync(bool starting)
    {
        var previous = await _configService.ReadSnapshotAsync();
        RebaseExternalOptions(previous.Config);
        if (!ValidateClientSettings()) return false;
        var pending = BuildPreparedDraft();
        var conflictingOptions = OptionDraftConflicts(pending);
        if (conflictingOptions.Count > 0 && !_dialogService.ShowIssuesConfirmation("Общие настройки требуют подтверждения",
            "Заменить указанные действующие значения значениями из черновика?", conflictingOptions)) return false;
        var conflictingDraft = DraftConflicts(pending);
        if (conflictingDraft.Count > 0 && !_dialogService.ShowIssuesConfirmation("Действующие правила изменились",
            "Применить черновик поверх текущих правил указанных категорий?", conflictingDraft)) return false;
        var issues = GetConflictIssues();
        if (issues.Count > 0 && !_dialogService.ShowIssuesConfirmation("Обнаружены пересечения настроек",
            "Правила пересекаются между серверами. Применить конфигурацию?", issues)) return false;
        EnsureProfilesCanBeSaved();

        var desired = CaptureClientConfig();
        bool changed = !SameConfig(previous.Config, desired);
        if (changed && !await _configService.TrySaveAsync(desired, previous))
            throw new IOException("Конфигурация изменилась. Черновик сохранён.");
        var written = changed ? await _configService.ReadSnapshotAsync() : previous;
        if (!SameConfig(written.Config, desired) || written.Revision is not { } revision)
            throw new IOException("Конфигурация изменилась до применения. Черновик сохранён.");

        bool success;
        if (starting)
        {
            await StartLocalServiceAsync();
            success = _localState == ServiceControllerStatus.Running;
        }
        else
        {
            await UpdateServiceStatusAsync(reportError: false);
            success = _localState == ServiceControllerStatus.Stopped ||
                _localState == ServiceControllerStatus.Running && await ReloadLocalServiceAsync(expectedRevision: revision, reportOutcome: false);
        }

        if (!success)
        {
            if (changed && !await _configService.TrySaveAsync(previous.Config, written))
                throw new IOException("Не удалось восстановить действующую конфигурацию. Черновик сохранён.");
            if (!starting && changed && _localState == ServiceControllerStatus.Running)
            {
                var restored = await _configService.ReadSnapshotAsync();
                _exchangeNeedsReload |= restored.Revision is not { } priorRevision ||
                    !await ReloadLocalServiceAsync(expectedRevision: priorRevision, reportOutcome: false);
            }
            ApplyPreparedError = "Служба не подтвердила применение. Черновик сохранён.";
            _dialogService.ShowWarning(ApplyPreparedError);
            PersistPreparedDraft();
            return false;
        }

        _exchangeNeedsReload = false;
        _draftBases.Clear();
        _optionDraft = null;
        ApplyPreparedError = "";
        BindSavedProfileRows(desired);
        AcceptActiveConfig(desired);
        foreach (var tab in Servers) tab.MarkClean();
        PersistPreparedDraft();
        return true;
    }
}
