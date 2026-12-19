using System.IO;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

internal sealed record ExchangeContext(ClientConfigSnapshot Disk, ClientConfig Current, bool HasPendingEdits);

public partial class MainViewModel
{
    private PackageRoutingPreference? _pendingPackageRouting;
    private readonly Dictionary<string, string> _pendingInvitations = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<JsonElement>> _pendingPortUpdates = new(StringComparer.Ordinal);
    private string _savedThemePreference = ThemePreference.Selected;
    private string? _pendingThemePreference;
    internal Action<string>? SaveThemePreference { get; set; }
    private bool _exchangeBusy;
    private bool _exchangeNeedsReload;
    public bool ExchangeNeedsReload => _exchangeNeedsReload;

    internal async Task<ExchangeContext> ReadExchangeAsync()
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning ||
            _serviceTransitionInProgress || Servers.Any(tab => tab.IsBusy))
            throw new InvalidOperationException("Дождитесь завершения текущей операции.");
        var disk = await _configService.ReadSnapshotAsync();
        ObserveNegotiatedProtocols(disk.Config);
        if (_effectiveConfig is not { } effective || !SameConfig(effective, disk.Config))
            throw new IOException("Действующая конфигурация изменилась. Откройте MIGA заново.");
        bool dirty = HasClientEdits;
        var current = dirty ? CaptureClientConfig() : disk.Config;
        ClientConfigCodec.Validate(current);
        return new(disk, current, dirty);
    }

    internal Task<string> ReadExchangeAccessAsync(string id) =>
        _pendingInvitations.TryGetValue(id, out var invitation) ? Task.FromResult(invitation) :
        _profileAccess.ExportAccessAsync(Servers.FirstOrDefault(tab => tab.ProfileId == id)?.StoredCredentialId ?? id);

    internal bool CanSaveFirstProfile => !HasSavedClientProfiles &&
        _effectiveConfig != null && !_effectiveConfig.Servers.Any(row => !row.HiddenFromRoutes);

    internal async Task<bool> SaveFirstProfileAsync(string? invitation, string name, AdminCardProfile? restore = null)
    {
        if (!CanSaveFirstProfile || !CanInteractWithConfiguration || _serviceTransitionInProgress ||
            ApplyConfigurationCommand.IsRunning || Servers.Any(tab => tab.IsBusy)) return false;
        _exchangeBusy = true;
        NotifyHomeStatus();
        try
        {
            var previous = await _configService.ReadSnapshotAsync();
            ObserveNegotiatedProtocols(previous.Config);
            if (_effectiveConfig == null || !SameConfig(previous.Config, _effectiveConfig) || !CanSaveFirstProfile)
                throw new IOException("Настройки изменились. Откройте приглашение заново.");
            ClientConfig desired;
            ServerEntry entry;
            if (restore != null)
            {
                if (!Servers.Contains(restore.Profile) || !restore.Profile.HiddenFromRoutes ||
                    restore.Profile.ProfileId != restore.Id || restore.Profile.RequiresInvitation ||
                    _pendingInvitations.ContainsKey(restore.Id)) return false;
                desired = ClientConfigCodec.Decode(JsonSerializer.Serialize(previous.Config), out _);
                entry = desired.Servers.Single(row => row.ProfileId == restore.Id && row.HiddenFromRoutes);
                entry.HiddenFromRoutes = false;
                entry.Enabled = true;
            }
            else
            {
                var plan = await UserPackageExchange.PlanDeviceInvitationAsync(previous.Config,
                    invitation!, name, ReadExchangeAccessAsync);
                if (plan == null) throw new InvalidOperationException("Этот доступ уже сохранён. Подключите устройство в администрировании сервера.");
                desired = plan.Config;
                entry = plan.Access.Single().Target;
            }
            if (!CanSaveFirstProfile) return false;
            string? credential = null;
            try
            {
                if (restore == null)
                {
                    credential = await _profileAccess.ImportNewAsync(invitation!, []);
                    UserPackageExchange.RemapProfileId(desired, entry.ProfileId!, credential);
                    entry.ProfileId = credential;
                }
                desired.PrimaryProfileId = desired.FullRoutingProfileId = entry.ProfileId!;
                desired.RoutingMode = "full";
                desired.PendingPackageRouting = null;
                ClientConfigCodec.Validate(desired);
                if (await _configService.TrySaveWithRevisionAsync(desired, previous) == null)
                    throw new IOException("Настройки изменились. Сервер не добавлен.");
            }
            catch
            {
                if (credential != null) await RemoveUnusedAccessAsync((await _configService.ReadSnapshotAsync()).Config, credential);
                throw;
            }
            _restoringEdits = true;
            _editingRoutingBatch = true;
            try
            {
                var tab = restore?.Profile ?? CreateServerTab();
                if (restore == null)
                {
                    foreach (var empty in Servers.Where(v => !v.IsDirty && !v.RequiresInvitation && string.IsNullOrEmpty(v.ProfileId)).ToArray())
                        DiscardProfileTab(empty);
                    tab.LoadFrom(entry);
                    Servers.Add(tab);
                }
                else
                {
                    tab.HiddenFromRoutes = false;
                    tab.Enabled = true;
                }
                SelectedServer = tab;
                _pendingPackageRouting = null;
                SetRoutingSelection(tab, true);
                AcceptActiveConfig(desired);
            }
            finally { _restoringEdits = false; _editingRoutingBatch = false; }
            RefreshEditedRouting(offerSplit: false);
            RecalculateConflicts();
            UpdatePendingEdits();
            return true;
        }
        finally { _exchangeBusy = false; NotifyHomeStatus(); }
    }

    internal async Task<bool> StageExchangeAsync(ExchangeContext context, ExchangePreview preview)
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning || _serviceTransitionInProgress ||
            Servers.Any(tab => tab.IsBusy)) throw new InvalidOperationException("Дождитесь завершения текущей операции.");
        _exchangeBusy = true;
        NotifyHomeStatus();
        try
        {
            if ((await _configService.ReadSnapshotAsync()).Revision != context.Disk.Revision)
                throw new IOException("Конфигурация изменилась. Откройте файл и подтвердите новый предпросмотр.");
            if (HasClientEdits != context.HasPendingEdits ||
                context.HasPendingEdits && !SameConfig(context.Current, CaptureClientConfig()))
                throw new IOException("Настройки были изменены. Откройте файл и подтвердите новый предпросмотр.");
            bool configChanged = preview.Access.Count != 0 || !SameConfig(context.Current, preview.Config);
            bool themeChanged = preview.Theme is { } theme && theme != (_pendingThemePreference ?? _savedThemePreference);
            if (themeChanged) StageThemePreference(preview.Theme!);
            if (!configChanged)
            {
                UpdatePendingEdits();
                return themeChanged;
            }

            var unconfiguredTabs = Servers.Where(tab => tab.IsDirty && !tab.CanShareProfile).ToArray();
            var selectedUnconfiguredTab = unconfiguredTabs.FirstOrDefault(tab => tab == SelectedServer);
            foreach (var access in preview.Access)
                _pendingInvitations[access.Target.ProfileId!] = access.Invitation;
            RulePlan.Migrate(preview.Config);
            ShowClientConfig(preview.Config, context.Disk.Config, offerSplit: !preview.IncludesRoutingMode);
            if (unconfiguredTabs.Length > 0 && Servers.Count == 1 && !Servers[0].CanShareProfile)
            {
                UnhookTabHandlers(Servers[0]);
                Servers.Clear();
            }
            foreach (var tab in unconfiguredTabs)
            {
                HookTabHandlers(tab);
                Servers.Add(tab);
            }
            SelectedServer = selectedUnconfiguredTab ?? SelectedServer ?? Servers.FirstOrDefault();
            DropUnusedPendingInvitations();
            UpdatePendingEdits();
            return true;
        }
        finally
        {
            _exchangeBusy = false;
            NotifyHomeStatus();
        }
    }

    private void DropUnusedPendingInvitations()
    {
        foreach (var id in _pendingInvitations.Keys.Where(id => !Servers.Any(tab => tab.ProfileId == id)).ToArray())
            _pendingInvitations.Remove(id);
        foreach (var id in _pendingPortUpdates.Keys.Where(id => !Servers.Any(tab => tab.ProfileId == id)).ToArray())
            _pendingPortUpdates.Remove(id);
    }

    private void StagePortUpdate(string id, JsonElement update)
    {
        if (!_pendingPortUpdates.TryGetValue(id, out var updates)) _pendingPortUpdates.Add(id, updates = []);
        updates.Add(update);
    }

    internal async Task CheckOnlineControlPortsTargetAsync(string profileId, string host)
    {
        var previous = await _configService.ReadSnapshotAsync();
        RebaseExternalOptions(previous.Config);
        var credential = ControlPortsCredential(previous.Config, profileId, host, requireEnabled: true);
        await _profileAccess.CheckOnlineControlPortsTargetAsync(profileId, credential, host);
    }

    internal async Task ApplyOnlineControlPortsAsync(string profileId, string host, JsonElement update)
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning || _serviceTransitionInProgress ||
            Servers.Any(tab => tab.IsBusy)) throw new InvalidOperationException("Дождитесь завершения текущей операции.");
        var (_, ports) = ServerTabViewModel.ReadControlPortUpdate(update, host);
        _exchangeBusy = true;
        NotifyHomeStatus();
        try
        {
            var previous = await _configService.ReadSnapshotAsync();
            RebaseExternalOptions(previous.Config);
            var credential = ControlPortsCredential(previous.Config, profileId, host, requireEnabled: true);
            await _profileAccess.UpdateOnlineControlPortsAsync(profileId, credential, host, update);
            await SaveControlPortsMetadataAsync(previous, credential, host, ports, update);
        }
        finally
        {
            _exchangeBusy = false;
            NotifyHomeStatus();
        }
    }

    private async Task RefreshControlPortsForImportAsync(ServerTabViewModel tab)
    {
        if (!CanInteractWithConfiguration || ApplyConfigurationCommand.IsRunning || _serviceTransitionInProgress ||
            !Servers.Contains(tab) || Servers.Any(other => other != tab && other.IsBusy) || tab.ProfileId is not { } profileId)
            throw new ControlPortsProfileException("Дождитесь завершения текущей операции и повторите импорт.");
        if (_pendingInvitations.ContainsKey(profileId) || _pendingPortUpdates.ContainsKey(profileId)) return;

        string host = tab.ServerIp;
        _exchangeBusy = true;
        NotifyHomeStatus();
        try
        {
            var previous = await _configService.ReadSnapshotAsync();
            RebaseExternalOptions(previous.Config);
            var credential = ControlPortsCredential(previous.Config, profileId, host, requireEnabled: false);
            if (credential != tab.StoredCredentialId)
                throw new ControlPortsProfileException("Сохранённое приглашение изменилось. Откройте настройки заново.");

            ProtocolInvitation invitation;
            try { invitation = ProtocolInvitation.Parse(await _profileAccess.ExportAccessAsync(credential)); }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                throw new ControlPortsProfileException("Не удалось прочитать управляющие порты из сохранённого приглашения.", error);
            }
            if (invitation.Host != host)
                throw new ControlPortsProfileException("Сохранённое приглашение относится к другому серверу.");

            await SaveControlPortsMetadataAsync(previous, credential, host, (invitation.FirstPort, invitation.LastPort));
        }
        finally
        {
            _exchangeBusy = false;
            NotifyHomeStatus();
        }
    }

    private async Task SaveControlPortsMetadataAsync(ClientConfigSnapshot previous, string credential, string host,
        (int Start, int End) ports, JsonElement? appliedUpdate = null)
    {
        var desired = previous.Config;
        var aliases = desired.Servers.Where(row => row.StoredCredentialId == credential && row.ServerIp == host).ToArray();
        try
        {
            if (aliases.Any(row => (row.ControlPorts.Start, row.ControlPorts.End) != ports))
            {
                desired = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(previous.Config))!;
                foreach (var row in desired.Servers.Where(row => row.StoredCredentialId == credential && row.ServerIp == host))
                    row.ControlPorts = new() { Start = ports.Start, End = ports.End };
                if (await _configService.TrySaveWithRevisionAsync(desired, previous) == null)
                    throw new IOException("Изменилась ревизия настроек.");
            }
            else if ((await _configService.ReadSnapshotAsync()).Revision != previous.Revision)
                throw new IOException("Изменилась ревизия настроек.");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new ControlPortsProfileException("Не удалось согласовать диапазон портов с сохранённым приглашением. Повторите действие.", error);
        }

        _restoringEdits = true;
        try
        {
            AcceptActiveConfig(desired);
            foreach (var tab in Servers)
            {
                if (tab.ProfileId is not { } id || tab.StoredCredentialId != credential || tab.ServerIp != host ||
                    !aliases.Any(row => row.ProfileId == id) || _pendingInvitations.ContainsKey(id)) continue;
                if (_pendingPortUpdates.TryGetValue(id, out var updates))
                {
                    if (appliedUpdate is { } update && JsonElement.DeepEquals(updates[0], update)) updates.RemoveAt(0);
                    if (updates.Count != 0) continue;
                    _pendingPortUpdates.Remove(id);
                }
                tab.ObserveControlPorts(ports.Start, ports.End);
            }
        }
        finally { _restoringEdits = false; }
        UpdatePendingEdits();
    }

    private static string ControlPortsCredential(ClientConfig config, string profileId, string host, bool requireEnabled)
    {
        var matches = config.Servers.Where(server => !server.RequiresInvitation && server.ProfileId == profileId)
            .Take(2).ToArray();
        if (matches.Length != 1 || requireEnabled && !matches[0].Enabled || matches[0].ServerIp != host ||
            matches[0].StoredCredentialId is not { } credential)
            throw new ControlPortsProfileException("Сначала примените настройки VPN-подключения для выбранного сервера.");
        return credential;
    }

    internal void StageThemePreference(string theme)
    {
        _pendingThemePreference = theme == _savedThemePreference ? null : theme;
        UpdatePendingEdits();
    }

    private void CommitThemePreference()
    {
        if (_pendingThemePreference is { } theme) SaveThemeImmediately(theme);
    }

    internal void SaveThemeImmediately(string theme)
    {
        if (theme != _savedThemePreference) SaveThemePreference?.Invoke(theme);
        _savedThemePreference = theme;
        _pendingThemePreference = null;
        UpdatePendingEdits();
    }

    private static bool SameConfig(ClientConfig left, ClientConfig right) =>
        System.Text.Json.JsonSerializer.Serialize(left) == System.Text.Json.JsonSerializer.Serialize(right);
}
