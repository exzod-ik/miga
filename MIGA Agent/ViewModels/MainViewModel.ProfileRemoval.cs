using System.IO;
using System.ServiceProcess;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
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
            if (_exchangeNeedsReload || _effectiveConfig is { } known && !SameConfig(known, before.Config))
                throw new IOException("Действующая конфигурация изменилась. Примените изменения или откройте MIGA заново.");
            var next = System.Text.Json.JsonSerializer.Deserialize<ClientConfig>(
                System.Text.Json.JsonSerializer.Serialize(before.Config))!;
            string key = RuleProfileKey(tab.ToServerEntry());
            var matches = next.Servers.Where(row => RuleProfileKey(row) == key).ToArray();
            if (matches.Length != 1) throw new InvalidOperationException("Подключение изменилось или имеет неоднозначный идентификатор.");
            var removing = matches[0];

            await UpdateServiceStatusAsync(reportError: false);
            var serviceState = _localState;
            if (serviceState is not (ServiceControllerStatus.Running or ServiceControllerStatus.Stopped))
                throw new InvalidOperationException("Состояние VPN неизвестно. Обновите статус и повторите удаление.");
            bool running = serviceState == ServiceControllerStatus.Running;
            bool disconnect = running && UsesProfile(next, removing);
            var label = tab.DisplayName;
            string warning = $"Удалить подключение «{label}» с этого устройства?\n\n" +
                "С устройства удалятся подключение и его правила маршрутизации, включая связанные черновые правила. MIGA на VPS и административный доступ сохранятся.";
            if (disconnect) warning += "\n\nVPN отключится.";
            if (hasManagement && !_dialogService.ShowYesNo(warning, "Удалить подключение с этого устройства")) return false;

            if (await Task.Run(_localService.GetStatus) != serviceState)
                throw new InvalidOperationException("Состояние VPN изменилось. Повторите удаление, чтобы увидеть актуальное предупреждение.");
            next.Servers.Remove(removing);
            if (next.Servers.Count == 0 && removing.ProfileId is { Length: > 0 })
                next.KeepSplitAfterLastProfile = next.RoutingMode == "split";
            if (removing.SharedId != null && next.PendingPackageRouting?.Primary == removing.SharedId) next.PendingPackageRouting = null;
            if (removing.ProfileId is { } id && !next.Servers.Any(server => server.ProfileId == id))
            {
                if (next.PrimaryProfileId == id)
                    next.PrimaryProfileId = next.Servers.FirstOrDefault(HasVpnAccess)?.ProfileId ?? "";
                if (next.FullRoutingProfileId == id)
                {
                    next.RoutingMode = "split";
                    next.FullRoutingProfileId = "";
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
            if (running && !disconnect)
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
            UnhookTabHandlers(tab);
            Servers.Remove(tab);
            if (ReferenceEquals(SelectedServer, tab)) SelectedServer = Servers.FirstOrDefault();
            FullRoutingServer = Servers.FirstOrDefault(server => server.ProfileId == next.FullRoutingProfileId && server.CanUseForFullRouting);
            SplitPrimaryServer = Servers.FirstOrDefault(server => server.ProfileId == next.PrimaryProfileId && server.CanUseForFullRouting);
            RoutingMode = next.RoutingMode;
            AcceptActiveConfig(next);
            RecalculateConflicts();
            PersistPreparedDraft();

            if (removing.ProfileId is { Length: 32 } access && !next.Servers.Any(server => server.ProfileId == access))
            {
                try { await _profileAccess.RemoveUnreferencedAccessAsync(access); }
                catch (Exception) { _dialogService.ShowWarning("Подключение удалено. Очистка его сохранённых данных доступа не подтверждена."); }
            }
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

    private static bool HasVpnAccess(ServerEntry entry) => entry.Enabled && !entry.RequiresInvitation && entry.ProfileId is { Length: > 0 };

    private static bool UsesProfile(ClientConfig config, ServerEntry entry)
    {
        if (!HasVpnAccess(entry)) return false;
        if (config.RoutingMode == "full") return config.FullRoutingProfileId == entry.ProfileId;
        string? primary = config.PrimaryProfileId.Length == 0 ? config.Servers.FirstOrDefault(HasVpnAccess)?.ProfileId : config.PrimaryProfileId;
        return primary == entry.ProfileId || entry.RedirectProcesses.Count != 0 || entry.RedirectDomains.Count != 0 || entry.RedirectIps.Count != 0;
    }
}
