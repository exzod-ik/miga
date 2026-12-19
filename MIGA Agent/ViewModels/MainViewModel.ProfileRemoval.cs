using System.IO;
using System.ServiceProcess;
using System.Text.Json;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class MainViewModel
{
    internal async Task<string?> ReadProfileServerFingerprintAsync(ServerTabViewModel tab)
    {
        if (tab.ProfileId is not { Length: 32 } access || tab.RequiresInvitation) return null;
        try { return ProtocolInvitation.Parse(await ReadExchangeAccessAsync(access)).ServerKeyFingerprint; }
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
                string access = await ReadExchangeAccessAsync(profile.ProfileId!);
                return (Profile: profile, Invitation: ProtocolInvitation.Parse(access));
            }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or NotSupportedException)
            {
                return (Profile: profile, Invitation: (ProtocolInvitation?)null);
            }
        }));
        var matched = results.Where(row => row.Invitation?.Host == evidence.VpnHost &&
            string.Equals(row.Invitation.ServerKeyFingerprint, evidence.VpnFingerprint, StringComparison.OrdinalIgnoreCase))
            .Select(row => (row.Profile, row.Invitation!.ClientId)).ToArray();
        return matched.Length == 0 && results.Any(row => row.Invitation == null) ? null : matched;
    }

    internal async Task SyncVpsInvitationsAsync(ManagedServerEntry entry, IReadOnlySet<string> activeClientIds,
        Func<string, int, string, bool> verifyPin)
    {
        var context = await ReadExchangeAsync();
        var profiles = await FindVpsProfilesAsync(entry, verifyPin);
        var revoked = profiles?.Where(match => match.ClientId is { } id && !activeClientIds.Contains(id))
            .Select(match => match.Profile.ProfileId!).ToHashSet(StringComparer.Ordinal);
        if (revoked is not { Count: > 0 }) return;

        var config = JsonSerializer.Deserialize<ClientConfig>(JsonSerializer.Serialize(context.Current))!;
        bool restoreFullRouting = config.RoutingMode == "full" && revoked.Contains(config.FullRoutingProfileId);
        string restorePrimary = restoreFullRouting ? config.FullRoutingProfileId : config.PrimaryProfileId;
        foreach (var server in config.Servers.Where(server => server.ProfileId is { } id && revoked.Contains(id)))
        {
            server.SharedId ??= Guid.NewGuid().ToString("D");
            if (server.ProfileId == restorePrimary)
                config.PendingPackageRouting ??= new() { Primary = server.SharedId, Split = !restoreFullRouting };
            server.ProfileId = null;
            server.CredentialId = null;
            server.RequiresInvitation = true;
            server.HiddenFromRoutes = false;
            server.Enabled = false;
        }
        if (restoreFullRouting)
        {
            config.RoutingMode = "split";
            config.FullRoutingProfileId = "";
        }
        if (revoked.Contains(config.PrimaryProfileId))
            config.PrimaryProfileId = config.Servers.FirstOrDefault(HasVpnAccess)?.ProfileId ?? "";

        ClientConfigCodec.Validate(config);
        await StageExchangeAsync(context, new ExchangePreview(config, [], [], 0));
    }

    internal Task<bool> RemoveLocalProfileAsync(ServerTabViewModel tab, bool hasManagement)
    {
        if (!CanInteractWithConfiguration || _serviceTransitionInProgress || Servers.Any(server => server.IsBusy) || !Servers.Contains(tab))
            return Task.FromResult(false);

        bool inUse = _effectiveConfig is { } active && _localState == ServiceControllerStatus.Running &&
            FindRuleProfile(tab.ToServerEntry(includeRules: false)) is { } saved && UsesProfile(active, saved);
        if (!ConfirmRemoval(tab, hasManagement, inUse)) return Task.FromResult(false);
        if (hasManagement)
            return Task.FromResult(tab.ProfileId is { } id && StageRouteVisibility(tab, id, hidden: true));
        if (_pendingPackageRouting?.Primary == tab.SharedId) _pendingPackageRouting = null;
        DiscardProfileTab(tab);
        DropUnusedPendingInvitations();
        UpdatePendingEdits();
        return Task.FromResult(true);
    }

    private void DiscardProfileTab(ServerTabViewModel tab)
    {
        UnhookTabHandlers(tab);
        Servers.Remove(tab);
        if (ReferenceEquals(SelectedServer, tab)) SelectedServer = Servers.FirstOrDefault();
        RecalculateConflicts();
    }

    private bool ConfirmRemoval(ServerTabViewModel tab, bool hasManagement, bool disconnect)
    {
        if (!hasManagement) return true;
        string warning = $"Удалить подключение «{tab.DisplayName}» с этого устройства?\n\n" +
            "Подключение будет скрыто из списка маршрутов при применении изменений. Приглашение, правила и данные SSH сохранятся.";
        if (disconnect) warning += "\n\nТекущий туннель изменится при применении конфигурации.";
        return _dialogService.ShowYesNo(warning, "Удалить подключение с этого устройства");
    }

    private async Task RemoveUnusedAccessAsync(ClientConfig config, params string?[] ids)
    {
        foreach (var id in ids.Distinct())
        {
            if (id is not { Length: 32 } || config.Servers.Any(row => row.StoredCredentialId == id) ||
                Servers.Any(tab => tab.StoredCredentialId == id)) continue;
            try { await _profileAccess.RemoveUnreferencedAccessAsync(id); }
            catch (Exception) { _dialogService.ShowWarning("Подключение удалено. Очистка его сохранённых данных доступа не подтверждена."); }
        }
    }

    private static bool HasVpnAccess(ServerEntry entry) => entry.Enabled && !entry.RequiresInvitation && entry.ProfileId is { Length: > 0 };

    internal static bool UsesProfile(ClientConfig config, ServerEntry entry)
    {
        if (!HasVpnAccess(entry)) return false;
        if (config.RoutingMode == "full") return config.FullRoutingProfileId == entry.ProfileId;
        string? primary = config.PrimaryProfileId.Length == 0 ? config.Servers.FirstOrDefault(HasVpnAccess)?.ProfileId : config.PrimaryProfileId;
        return primary == entry.ProfileId || entry.Binding.Lists.ContainsValue(true) || entry.RedirectProcesses.Count != 0 || entry.RedirectDomains.Count != 0 || entry.RedirectIps.Count != 0;
    }
}
