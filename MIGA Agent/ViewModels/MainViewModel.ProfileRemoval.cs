using System.IO;
using System.ServiceProcess;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
    private readonly Dictionary<ServerTabViewModel, int> _savedProfileRows = new();
    private IReadOnlyList<ServerEntry> _boundProfileRows = [];

    private void BindSavedProfileRows(ClientConfig config)
    {
        _savedProfileRows.Clear();
        int index = 0;
        foreach (var tab in SavedClientProfiles) _savedProfileRows.Add(tab, index++);
        _boundProfileRows = config.Servers;
    }

    internal async Task<string?> ReadProfileServerFingerprintAsync(ServerTabViewModel tab)
    {
        if (tab.ProfileId is not { Length: 32 } access || tab.RequiresInvitation) return null;
        try { return ProtocolV2Invitation.Parse(await _profileAccess.ExportAccessAsync(access)).ServerKeyFingerprint; }
        catch (Exception error) when (error is IOException or InvalidDataException or NotSupportedException) { return null; }
    }

    internal async Task<IReadOnlyList<(ServerTabViewModel Profile, string? ClientId)>?> FindVpsProfilesAsync(
        ManagedServerEntry entry, Func<string, int, string, bool> verifyPin)
    {
        if (entry.VerifiedManagement is not { } evidence || !entry.HasManagementContext(evidence.VpnHost, verifyPin))
            return null;
        var profiles = SavedClientProfiles.Where(tab => !tab.RequiresInvitation && tab.ProfileId is { Length: 32 }).ToArray();
        var results = await Task.WhenAll(profiles.Select(async profile =>
        {
            try
            {
                string access = await _profileAccess.ExportAccessAsync(profile.ProfileId!);
                return (Profile: profile, Invitation: ProtocolV2Invitation.Parse(access));
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or NotSupportedException)
            {
                return (Profile: profile, Invitation: (ProtocolV2Invitation?)null);
            }
        }));
        var matched = results.Where(row => string.Equals(row.Invitation?.ServerKeyFingerprint, evidence.VpnFingerprint, StringComparison.OrdinalIgnoreCase))
            .Select(row => (row.Profile, row.Invitation!.ClientId)).ToArray();
        return matched.Length == 0 && results.Any(row => row.Invitation == null) ? null : matched;
    }

    internal async Task<bool> RemoveLocalProfileAsync(ServerTabViewModel tab, bool hasManagement)
    {
        if (!CanInteractWithConfiguration || _serviceTransitionInProgress || Servers.Any(server => server.IsBusy) || !Servers.Contains(tab)) return false;
        _homeBusy = true;
        NotifyHomeStatus();
        try
        {
            var before = await _configService.ReadSnapshotAsync();
            if (!_savedProfileRows.TryGetValue(tab, out int selectedRow))
            {
                if (!ConfirmRemoval(tab, hasManagement, disconnect: false)) return false;
                DiscardProfileTab(tab);
                if (ReferenceEquals(FullRoutingServer, tab)) FullRoutingServer = ResolveSavedTab(before.Config.FullRoutingProfileId);
                if (ReferenceEquals(SplitPrimaryServer, tab)) SplitPrimaryServer = ResolveSavedTab(before.Config.PrimaryProfileId);
                PersistPreparedDraft();
                await RemoveUnusedAccessAsync(before.Config, tab.ProfileId);
                return true;
            }

            // A rule key may change in the editor or belong to multiple rows sharing a VPN credential.
            // Use the original row and reject an externally changed or reordered list.
            if (_effectiveConfig is not { } known || !SameConfig(known, before.Config) ||
                JsonSerializer.Serialize(_boundProfileRows) != JsonSerializer.Serialize(before.Config.Servers) ||
                selectedRow >= before.Config.Servers.Count)
                throw new IOException("Действующая конфигурация изменилась. Откройте MIGA заново.");
            var next = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(before.Config))!;
            var removing = next.Servers[selectedRow];

            await UpdateServiceStatusAsync(reportError: false);
            var serviceState = _localState;
            if (serviceState is not (ServiceControllerStatus.Running or ServiceControllerStatus.Stopped))
                throw new InvalidOperationException("Состояние VPN неизвестно. Обновите статус и повторите удаление.");
            bool running = serviceState == ServiceControllerStatus.Running;
            ClientConfig? activeBeforeImport = null;
            if (running && _exchangeNeedsReload)
            {
                var applied = _exchangeAppliedBase;
                if (applied?.Revision is not { } appliedRevision ||
                    applied.Config.Servers.Any(row => RuleProfileKey(row) == RuleProfileKey(removing) ||
                        removing.ProfileId is { Length: > 0 } && row.ProfileId == removing.ProfileId) ||
                    !await ConfirmAppliedRevisionAsync(appliedRevision))
                    throw new IOException("Служба ещё не подтвердила импорт. Примените конфигурацию или остановите VPN перед удалением этого профиля.");
                activeBeforeImport = applied.Config;
            }
            bool disconnect = running && activeBeforeImport == null && UsesProfile(next, removing);
            if (!ConfirmRemoval(tab, hasManagement, disconnect)) return false;

            if (await Task.Run(_localService.GetStatus) != serviceState)
                throw new InvalidOperationException("Состояние VPN изменилось. Повторите удаление, чтобы увидеть актуальное предупреждение.");
            if (activeBeforeImport != null && !await ConfirmAppliedRevisionAsync(_exchangeAppliedBase!.Revision!))
                throw new IOException("Служба применила другой профиль. Проверьте текущее подключение и повторите удаление.");
            next.Servers.RemoveAt(selectedRow);
            if (next.Servers.Count == 0 && removing.ProfileId is { Length: > 0 })
                next.KeepSplitAfterLastProfile = next.RoutingMode == "split";
            if (removing.SharedId != null && next.PendingPackageRouting?.Primary == removing.SharedId) next.PendingPackageRouting = null;
            if (removing.ProfileId is { Length: > 0 } id && !next.Servers.Any(server => HasVpnAccess(server) && server.ProfileId == id))
            {
                if (next.PrimaryProfileId == id)
                    next.PrimaryProfileId = next.Servers.FirstOrDefault(server => HasVpnAccess(server) &&
                        server.ProfileId == activeBeforeImport?.PrimaryProfileId)?.ProfileId ??
                        next.Servers.FirstOrDefault(HasVpnAccess)?.ProfileId ?? "";
                if (next.FullRoutingProfileId == id)
                {
                    string? activeFull = activeBeforeImport?.FullRoutingProfileId;
                    bool keepFull = activeFull is { Length: > 0 } && next.Servers.Count(server =>
                        HasVpnAccess(server) && server.ProfileId == activeFull) == 1;
                    next.RoutingMode = keepFull ? "full" : "split";
                    next.FullRoutingProfileId = keepFull ? activeFull! : "";
                }
            }
            ClientConfigCodec.Validate(next);
            if (disconnect)
            {
                await StopLocalServiceAsync();
                if (_localState != ServiceControllerStatus.Stopped) return false;
            }

            if (!await _configService.TrySaveAsync(next, before))
                throw new IOException("Конфигурация изменилась. Подключение сохранено.");
            if (running && !disconnect && activeBeforeImport == null)
            {
                var written = await _configService.ReadSnapshotAsync();
                if (!SameConfig(next, written.Config) || written.Revision is not { } revision)
                    throw new IOException("Конфигурация изменилась во время удаления. Откройте MIGA заново.");
                if (!await ReloadLocalServiceAsync(expectedRevision: revision, reportOutcome: false))
                {
                    if (!await _configService.TrySaveAsync(before.Config, written))
                        throw new IOException("Не удалось восстановить исходную конфигурацию. Откройте MIGA заново.");
                    var restored = await _configService.ReadSnapshotAsync();
                    _exchangeNeedsReload = restored.Revision is not { } previousRevision ||
                        !await ReloadLocalServiceAsync(expectedRevision: previousRevision, reportOutcome: false);
                    throw new IOException("Служба не подтвердила удаление. Подключение и его черновик сохранены.");
                }
            }

            _pendingPackageRouting = next.PendingPackageRouting;
            _savedProfileRows.Remove(tab);
            foreach (var other in _savedProfileRows.Where(pair => pair.Value > selectedRow).ToArray())
                _savedProfileRows[other.Key] = other.Value - 1;
            _boundProfileRows = next.Servers;
            DiscardProfileTab(tab);
            if (activeBeforeImport != null && SameConfig(activeBeforeImport, next)) _exchangeNeedsReload = false;
            FullRoutingServer = Servers.FirstOrDefault(server => server.ProfileId == next.FullRoutingProfileId && server.CanUseForFullRouting);
            SplitPrimaryServer = Servers.FirstOrDefault(server => server.ProfileId == next.PrimaryProfileId && server.CanUseForFullRouting);
            RoutingMode = next.RoutingMode;
            AcceptActiveConfig(next);
            RecalculateConflicts();
            PersistPreparedDraft();

            await RemoveUnusedAccessAsync(next, removing.ProfileId, tab.ProfileId);
            return true;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or UnauthorizedAccessException)
        {
            _dialogService.ShowError(error.Message, "Удалить подключение с этого устройства");
            return false;
        }
        finally
        {
            _homeBusy = false;
            NotifyHomeStatus();
            await RefreshHomeAsync();
        }
    }

    private void DiscardProfileTab(ServerTabViewModel tab)
    {
        UnhookTabHandlers(tab);
        Servers.Remove(tab);
        if (ReferenceEquals(SelectedServer, tab)) SelectedServer = Servers.FirstOrDefault();
        RecalculateConflicts();
    }

    private ServerTabViewModel? ResolveSavedTab(string id) => Servers.FirstOrDefault(server =>
        _savedProfileRows.ContainsKey(server) && server.ProfileId == id && server.CanUseForFullRouting);

    private bool ConfirmRemoval(ServerTabViewModel tab, bool hasManagement, bool disconnect)
    {
        if (!hasManagement) return true;
        string warning = $"Удалить подключение «{tab.DisplayName}» с этого устройства?\n\n" +
            "С устройства удалятся подключение и его правила маршрутизации, включая связанные черновые правила. MIGA на VPS и административный доступ сохранятся.";
        if (disconnect) warning += "\n\nVPN отключится.";
        return _dialogService.ShowYesNo(warning, "Удалить подключение с этого устройства");
    }

    private async Task RemoveUnusedAccessAsync(ClientConfig config, params string?[] ids)
    {
        foreach (var id in ids.Distinct())
        {
            if (id is not { Length: 32 } || config.Servers.Any(row => row.ProfileId == id) ||
                Servers.Any(tab => tab.ProfileId == id)) continue;
            try { await _profileAccess.RemoveUnreferencedAccessAsync(id); }
            catch (Exception) { _dialogService.ShowWarning("Подключение удалено. Очистка его сохранённых данных доступа не подтверждена."); }
        }
    }

    private static bool HasVpnAccess(ServerEntry entry) => entry.Enabled && !entry.RequiresInvitation && entry.ProfileId is { Length: > 0 };

    private static bool UsesProfile(ClientConfig config, ServerEntry entry)
    {
        if (!HasVpnAccess(entry)) return false;
        if (config.RoutingMode == "full") return config.FullRoutingProfileId == entry.ProfileId;
        string? primary = config.PrimaryProfileId.Length == 0 ? config.Servers.FirstOrDefault(HasVpnAccess)?.ProfileId : config.PrimaryProfileId;
        return primary == entry.ProfileId || entry.RedirectProcesses.Count != 0 || entry.RedirectDomains.Count != 0 || entry.RedirectIps.Count != 0;
    }
}
