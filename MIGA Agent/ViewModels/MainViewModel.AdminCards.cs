using System.IO;
using System.ServiceProcess;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
    internal async Task<IReadOnlyList<AdminCardProfile>> ReadAdminCardProfilesAsync(IReadOnlySet<string>? excludedIds = null)
    {
        var primary = HomePrimary;
        var profiles = SavedClientProfiles.Where(tab => !tab.RequiresInvitation &&
                tab.ProfileId is { Length: 32 } id && excludedIds?.Contains(id) != true)
            .OrderByDescending(tab => ReferenceEquals(tab, primary))
            .Select(tab => (Tab: tab, Id: tab.ProfileId!, Pending: _pendingInvitations.GetValueOrDefault(tab.ProfileId!)))
            .ToArray();
        using var parallel = new SemaphoreSlim(4);
        var results = await Task.WhenAll(profiles.Select(profile => Task.Run(() => ReadProfileAsync(profile))));
        return results.OfType<AdminCardProfile>().Where(row => Servers.Contains(row.Profile) && row.Profile.ProfileId == row.Id)
            .ToArray();

        async Task<AdminCardProfile?> ReadProfileAsync((ServerTabViewModel Tab, string Id, string? Pending) profile)
        {
            await parallel.WaitAsync();
            try
            {
                var invitation = ProtocolInvitation.Parse(profile.Pending ?? await _profileAccess.ExportAccessAsync(profile.Id));
                return invitation.ServerKeyFingerprint is { } fingerprint && invitation.ClientId is { } clientId
                    ? new(profile.Tab, profile.Id, fingerprint, clientId, invitation.Host)
                    : null;
            }
            catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or
                UnauthorizedAccessException or System.ComponentModel.Win32Exception or OperationCanceledException)
            {
                return null;
            }
            finally { parallel.Release(); }
        }
    }

    internal bool StageRouteVisibility(AdminCardProfile target, bool hidden)
        => StageRouteVisibility(target.Profile, target.Id, hidden);

    internal async Task<string> ReadHiddenAdminInvitationAsync(AdminCardProfile target)
    {
        var profile = target.Profile;
        var credential = profile.StoredCredentialId;
        bool IsCurrent() => SavedClientProfiles.Contains(profile) && profile.ProfileId == target.Id &&
            profile.StoredCredentialId == credential && profile.HiddenFromRoutes && !profile.RequiresInvitation;
        if (!IsCurrent()) throw new IOException("Скрытый профиль изменился.");
        var value = await ReadExchangeAccessAsync(target.Id);
        var invitation = ProtocolInvitation.Parse(value);
        if (!IsCurrent() || !string.Equals(invitation.ServerKeyFingerprint, target.Fingerprint, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(invitation.ClientId, target.ClientId, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Скрытое приглашение изменилось.");
        return value;
    }

    internal async Task<IReadOnlySet<string>> RemoveAdministrationInvitationsAsync(IReadOnlyList<AdminCardProfile> profiles)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!profiles.Any(profile => profile.Profile.HiddenFromRoutes)) return ids;
        if (!CanInteractWithConfiguration || _serviceTransitionInProgress || Servers.Any(row => row.IsBusy))
            throw new IOException("Дождитесь завершения изменений конфигурации.");
        _exchangeBusy = true;
        try
        {
            NotifyHomeStatus();
            var previous = await _configService.ReadSnapshotAsync();
            RebaseExternalOptions(previous.Config);
            var draft = CaptureClientConfig(validateMss: false);
            var candidates = profiles.Where(target => Servers.Contains(target.Profile) && target.Profile.ProfileId == target.Id &&
                draft.Servers.Any(row => row.ProfileId == target.Id && HiddenInvitation(draft, row)) &&
                previous.Config.Servers.Where(row => row.ProfileId == target.Id).All(row =>
                    row.StoredCredentialId == target.Profile.StoredCredentialId && !_pendingInvitations.ContainsKey(target.Id))).ToArray();
            if (candidates.Length == 0) return ids;
            ids.UnionWith(candidates.Select(target => target.Id));
            var deleted = previous.Config.Servers.Where(row => row.ProfileId is { } id && ids.Contains(id) &&
                HiddenInvitation(previous.Config, row)).ToArray();
            var desired = await SaveWithoutInvitationsAsync(previous, deleted);
            ids.ExceptWith(desired.Servers.Select(row => row.ProfileId).OfType<string>());
            _restoringEdits = true;
            try
            {
                foreach (var target in candidates)
                {
                    if (_pendingPackageRouting?.Primary == target.Profile.SharedId) _pendingPackageRouting = null;
                    DiscardProfileTab(target.Profile);
                }
                DropUnusedPendingInvitations();
                AcceptActiveConfig(desired);
            }
            finally { _restoringEdits = false; }
            await RemoveUnusedAccessAsync(desired, deleted.Select(row => row.StoredCredentialId).ToArray());
            UpdatePendingEdits();
            return ids;
        }
        finally
        {
            _exchangeBusy = false;
            NotifyHomeStatus();
        }
    }

    private async Task<ClientConfig> RemoveExcludedProfilesAsync(ClientConfigSnapshot snapshot, AdminConfigService admin)
    {
        var config = snapshot.Config;
        if (!config.Servers.Any(row => HiddenInvitation(config, row))) return config;
        try
        {
            using var editor = admin.AcquireEditorLock();
            var directory = await admin.ReadDirectoryAsync();
            if (directory == null || directory.RemovedProfileIds.Length == 0) return config;
            var removed = directory.RemovedProfileIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var deleted = config.Servers.Where(row => row.ProfileId is { } id && removed.Contains(id) &&
                HiddenInvitation(config, row)).ToArray();
            if (deleted.Length == 0) return config;
            var desired = await SaveWithoutInvitationsAsync(snapshot, deleted);
            await RemoveUnusedAccessAsync(desired, deleted.Select(row => row.StoredCredentialId).ToArray());
            removed.ExceptWith(deleted.Select(row => row.ProfileId!));
            await admin.SaveAsync(directory.Servers, removed);
            return desired;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or JsonException)
        {
            _dialogService.ShowWarning("Не удалось завершить удаление сохранённых подключений.");
            return (await _configService.ReadSnapshotAsync()).Config;
        }
    }

    private async Task<ClientConfig> SaveWithoutInvitationsAsync(ClientConfigSnapshot previous, ServerEntry[] deleted)
    {
        if (deleted.Length == 0) return previous.Config;
        var desired = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(previous.Config))!;
        var ids = deleted.Select(row => row.ProfileId).ToHashSet(StringComparer.Ordinal);
        desired.Servers.RemoveAll(row => ids.Contains(row.ProfileId));
        if (desired.PendingPackageRouting is { } pending && deleted.Any(row => row.SharedId == pending.Primary))
            desired.PendingPackageRouting = null;
        if (await _configService.TrySaveWithRevisionAsync(desired, previous) == null)
            throw new IOException("Конфигурация изменилась во время удаления приглашений.");
        return desired;
    }

    private static bool HiddenInvitation(ClientConfig config, ServerEntry row) => row.HiddenFromRoutes && !row.Enabled &&
        !row.RequiresInvitation && row.ProfileId != config.PrimaryProfileId && row.ProfileId != config.FullRoutingProfileId;

    private static bool AdministrationOnly(ClientConfig config, ServerEntry row) => HiddenInvitation(config, row) &&
        (config.PendingPackageRouting is not { } pending || row.SharedId != pending.Primary) &&
        row.Binding.Lists.Count == 0 && row.RedirectProcesses.Count == 0 && row.RedirectIps.Count == 0 && row.RedirectDomains.Count == 0;

    private bool StageRouteVisibility(ServerTabViewModel tab, string profileId, bool hidden)
    {
        if (!CanInteractWithConfiguration || _serviceTransitionInProgress || Servers.Any(row => row.IsBusy) ||
            !Servers.Contains(tab) || tab.ProfileId != profileId || tab.RequiresInvitation || tab.HiddenFromRoutes == hidden)
            return false;
        var primary = HomePrimary;
        bool full = IsFullRouting;
        _editingRoutingBatch = true;
        try
        {
            tab.HiddenFromRoutes = hidden;
            tab.Enabled = !hidden;
            if (ReferenceEquals(primary, tab) && hidden)
                SetRoutingSelection(HomeProfiles.FirstOrDefault(), full && HomeProfiles.Any());
        }
        finally { _editingRoutingBatch = false; }
        RefreshEditedRouting(offerSplit: false);
        RecalculateConflicts();
        UpdatePendingEdits();
        return true;
    }

    internal async Task<bool> SaveHiddenAdminInvitationAsync(string value, string name, bool replaceObsolete)
    {
        if (!CanInteractWithConfiguration || _serviceTransitionInProgress) return false;
        var invitation = ProtocolInvitation.Parse(value);
        if (invitation.ClientId == null || invitation.ServerKeyFingerprint == null) throw new InvalidDataException();
        _exchangeBusy = true;
        NotifyHomeStatus();
        try
        {
            var previous = await _configService.ReadSnapshotAsync();
            RebaseExternalOptions(previous.Config);
            var draft = CaptureClientConfig(validateMss: false);
            if (draft.Servers.Any(row => row.ProfileId is { } id && _pendingInvitations.TryGetValue(id, out var pending) &&
                ProtocolInvitation.Parse(pending) is var candidate && candidate.ServerKeyFingerprint == invitation.ServerKeyFingerprint &&
                candidate.ClientId == invitation.ClientId))
                throw new InvalidDataException("Это приглашение уже добавлено в несохранённые изменения.");
            var obsolete = new HashSet<string>(StringComparer.Ordinal);
            bool alreadySaved = false;
            foreach (var entry in previous.Config.Servers.Where(row => !row.RequiresInvitation && row.StoredCredentialId != null && row.ServerIp == invitation.Host))
            {
                ProtocolInvitation current;
                try { current = ProtocolInvitation.Parse(await _profileAccess.ExportAccessAsync(entry.StoredCredentialId!)); }
                catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
                {
                    continue;
                }
                if (current.Host != invitation.Host) continue;
                if (current.ServerKeyFingerprint == invitation.ServerKeyFingerprint)
                {
                    alreadySaved |= current.ClientId == invitation.ClientId;
                    continue;
                }
                if (!replaceObsolete || current.ServerKeyFingerprint == null || current.ClientId == null ||
                    current.FirstPort != invitation.FirstPort || current.LastPort != invitation.LastPort ||
                    entry.ControlPorts.Start != invitation.FirstPort || entry.ControlPorts.End != invitation.LastPort ||
                    entry.ProfileId is not { Length: 32 } id || _pendingInvitations.ContainsKey(id) || _pendingPortUpdates.ContainsKey(id) ||
                    !AdministrationOnly(previous.Config, entry) ||
                    !draft.Servers.Any(row => row.ProfileId == id && row.StoredCredentialId == entry.StoredCredentialId &&
                        row.ServerIp == entry.ServerIp && row.ControlPorts.Start == entry.ControlPorts.Start &&
                        row.ControlPorts.End == entry.ControlPorts.End && AdministrationOnly(draft, row))) continue;
                obsolete.Add(id);
            }

            if (alreadySaved && obsolete.Count == 0) return true;
            string? credential = alreadySaved ? null : await _profileAccess.ImportNewAsync(value, []);
            var desired = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(previous.Config))!;
            var removedCredentials = desired.Servers.Where(row => row.ProfileId is { } id && obsolete.Contains(id))
                .Select(row => row.StoredCredentialId).ToArray();
            desired.Servers.RemoveAll(row => row.ProfileId is { } id && obsolete.Contains(id));
            var imported = credential == null ? null : new ServerEntry
            {
                ProfileId = credential,
                Protocol = invitation.Protocol,
                ConnectionName = name,
                ServerIp = invitation.Host,
                Enabled = false,
                HiddenFromRoutes = true,
                ControlPorts = new() { Start = invitation.FirstPort, End = invitation.LastPort }
            };
            if (imported != null) desired.Servers.Add(imported);
            try
            {
                if (await _configService.TrySaveWithRevisionAsync(desired, previous) == null)
                    throw new IOException("Конфигурация изменилась во время сохранения.");
            }
            catch
            {
                if (credential != null)
                    await RemoveUnusedAccessAsync((await _configService.ReadSnapshotAsync()).Config, credential);
                throw;
            }
            _restoringEdits = true;
            try
            {
                foreach (var tab in Servers.Where(row => row.ProfileId is { } id && obsolete.Contains(id)).ToArray())
                    DiscardProfileTab(tab);
                if (imported != null)
                {
                    var tab = CreateServerTab();
                    tab.LoadFrom(imported);
                    Servers.Add(tab);
                }
                DropUnusedPendingInvitations();
                AcceptActiveConfig(desired);
            }
            finally { _restoringEdits = false; }
            await RemoveUnusedAccessAsync(desired, removedCredentials);
            UpdatePendingEdits();
            return true;
        }
        finally
        {
            _exchangeBusy = false;
            NotifyHomeStatus();
        }
    }

    internal bool AdminLocalServiceRunning() => _localService.GetStatus() == ServiceControllerStatus.Running;

    internal bool DirectAdminAllowed => ProtocolCatalog.Current.AllowsDirectAdministration(_savedMaxProtocolVersion);

    internal Func<ClientConfig?, bool, Task>? SyncAdminTunnelAsync { get; set; }

    internal Task<IDirectServerAdminSession> OpenDirectAdminSessionAsync(AdminCardProfile profile)
    {
        if (!DirectAdminAllowed)
            throw new ServerAdminAccessException("Для управления сервером через MIGA нужна версия протокола не ниже 2.1.");
        return DirectServerAdminSession.OpenAsync(_configService.ConfigFilePath, profile.Profile.StoredCredentialId ?? profile.Id,
            profile.Fingerprint, profile.ClientId);
    }

    internal ServerAdminRequest AdminCardRequest(AdminCardProfile profile) =>
        ServerAdministration.ViaProfile(_profileAccess, profile.Id, profile.Fingerprint, profile.ClientId);

    internal Task<ProfileSessionStatus> ReadAdminCardProfileStatusAsync(string profileId) =>
        _profileAccess.GetSessionStatusAsync(profileId);
}
