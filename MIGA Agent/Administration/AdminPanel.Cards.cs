using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using MIGA_Agent.Views;
using MIGA_Agent.Views.Dialogs;

namespace MIGA_Agent;

public partial class AdminPanel
{
    private Task? accessCheck;
    private long cardSelection;
    private bool directSessionsDisposed;
    private MainViewModel? adminModel;
    internal MainViewModel? AdminModel
    {
        get => adminModel;
        set
        {
            if (adminModel?.SyncAdminTunnelAsync == SyncAdminTunnelAsync) adminModel.SyncAdminTunnelAsync = null;
            adminModel = value;
            if (value != null) value.SyncAdminTunnelAsync = SyncAdminTunnelAsync;
        }
    }
    internal Func<AdminCardProfile, Task<IDirectServerAdminSession>>? OpenDirectSession { get; set; }
    internal Func<string, int, string, bool>? CardPinCheck { get; set; }

    private ServerAdministrationCard GetSshCard(ManagedServerViewModel server)
    {
        if (server.CardFingerprint is { } fingerprint) return GetIdentityCard(fingerprint);
        var anchor = server.IsDraft ? server : servers.FirstOrDefault(candidate =>
            candidate.ServerSshUser == server.ServerSshUser &&
            candidate.VerifiedManagement == server.VerifiedManagement && candidate.AcceptedManagement == server.AcceptedManagement &&
            candidate.ManagementInspectionOnly == server.ManagementInspectionOnly &&
            ManagedServerEntry.SameHost(candidate.ServerIp, server.ServerIp)) ?? server;
        if (!sshCards.TryGetValue(anchor, out var card))
        {
            sshCards.Add(anchor, card = new(null));
            card.Update([server], []);
        }
        return card;
    }

    private ServerAdministrationCard GetIdentityCard(string fingerprint)
    {
        if (!identityCards.TryGetValue(fingerprint, out var card))
            identityCards.Add(fingerprint, card = new(fingerprint));
        return card;
    }

    private void RefreshCards()
    {
        var selected = VpsTable.SelectedItem as ServerAdministrationCard;
        var opened = VpsDetails.Content as ServerAdministrationCard;
        var openedSsh = opened?.Ssh;
        var entries = servers.Select(server => (Server: server, Card: GetSshCard(server))).ToArray();
        var next = entries.Select(item => item.Card).Concat(cardProfiles.Where(item => !removedProfileIds.Contains(item.Id))
                .Select(item => GetIdentityCard(item.Fingerprint)))
            .Distinct().ToArray();
        foreach (var card in next)
            card.Update(entries.Where(item => ReferenceEquals(item.Card, card)).Select(item => item.Server).ToArray(),
                cardProfiles.Where(row => string.Equals(row.Fingerprint, card.Fingerprint, StringComparison.OrdinalIgnoreCase)).ToArray());
        foreach (var removed in cards.Except(next))
        {
            removed.VpnAtSameHost = null;
            removed.PausedDirect = null;
            if (removed.DirectSession is not null) removed.SetDirectSession(null);
        }
        cards = next;
        RefreshServerRows();
        if (openedSsh is { IsDraft: false } &&
            entries.FirstOrDefault(item => ReferenceEquals(item.Server, openedSsh)).Card is { } replacement &&
            !ReferenceEquals(replacement, opened))
        {
            SetDetailsCard(replacement);
        }
        else if (opened != null && openedSsh?.IsDraft != true && !cards.Contains(opened)) ShowVpsList();
        if (VpsDetails.Content is ServerAdministrationCard current && cards.Contains(current))
            VpsTable.SelectedItem = RowFor(current);
        else if (selected != null && cards.Contains(selected))
            VpsTable.SelectedItem = RowFor(selected);
        else if (selected?.Ssh is { } selectedSsh && cards.Contains(GetSshCard(selectedSsh)))
            VpsTable.SelectedItem = GetSshCard(selectedSsh);
    }

    private ServerAdministrationCard RowFor(ServerAdministrationCard card) =>
        serverRows.FirstOrDefault(row => ReferenceEquals(row.VpnAtSameHost, card)) ?? card;

    private void RefreshServerRows()
    {
        var paired = new HashSet<ServerAdministrationCard>();
        foreach (var row in cards)
        {
            var vpn = FindSeparateVpn(row);
            row.VpnAtSameHost = vpn;
            if (vpn != null) paired.Add(vpn);
        }
        var visible = cards.Where(card => !paired.Contains(card)).ToArray();
        for (int index = serverRows.Count - 1; index >= 0; index--)
            if (!visible.Contains(serverRows[index])) serverRows.RemoveAt(index);
        for (int index = 0; index < visible.Length; index++)
        {
            int prior = serverRows.IndexOf(visible[index]);
            if (prior < 0) serverRows.Insert(index, visible[index]);
            else if (prior != index) serverRows.Move(prior, index);
        }
    }

    private ServerAdministrationCard? FindSeparateVpn(ServerAdministrationCard row)
    {
        if (row.HasIdentity || row.Ssh is not { IsDraft: false } ssh) return null;
        bool Matches(string host) => ManagedServerEntry.SameHost(host, ssh.ServerIp);
        if (cards.Any(other => other != row && other.SshRecords.Any(record => Matches(record.ServerIp))))
            return null;
        var matches = cards.Where(card => card.Profiles.Any(profile => Matches(profile.Host))).Take(2).ToArray();
        return matches is [{ HasNoSsh: true } vpn] && vpn.Profiles.All(profile =>
            Matches(profile.Host) && Matches(profile.Profile.ServerIp)) ? vpn : null;
    }

    internal async Task<bool> OpenProfileCardAsync(ServerTabViewModel profile, bool invitations = false)
    {
        if (!ready) return false;
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var item = cardProfiles.FirstOrDefault(row => ReferenceEquals(row.Profile, profile) && row.Id == profile.ProfileId);
            if (item != null && identityCards.TryGetValue(item.Fingerprint, out var card) && cards.Contains(card))
            {
                if (!invitations)
                {
                    ShowDetails(card);
                    return true;
                }
                var ready = ShowDetailsAsync(card);
                long selection = cardSelection;
                await ready;
                if (selection == cardSelection && VpsDetails.IsVisible && ReferenceEquals(VpsDetails.Content, card) &&
                    card.IsAvailable && card.ShowOperations && card.Profiles.Contains(item) && profile.ProfileId == item.Id)
                    await OpenAdminSectionAsync(card, "clients");
                return true;
            }
            if (attempt == 0) await RefreshQuickProfilesAsync();
        }
        return false;
    }

    private async Task<ServerAdminChannel?> FindVpnChannelAsync(ServerAdministrationCard card, string? requiredInitiator = null,
        Func<ServerAdminChannel, bool>? supported = null, Func<bool>? isCurrent = null)
    {
        if (isCurrent?.Invoke() == false || !card.HasIdentity || AdminModel is not { } model || card.Profiles.Count == 0) return null;
        if (card.DirectSession is not null && !card.IsDirectConnected) card.SetDirectSession(null);
        long check = card.BeginVpnCheck();
        if (card.IsDirectConnected && card.DirectSession is { } direct && card.DirectProfile is { } target &&
            (requiredInitiator == null || requiredInitiator == "vpn:" + target.ClientId))
        {
            try
            {
                var channel = await ReadDirectChannelAsync(card, direct, target, () =>
                    ReferenceEquals(card.DirectSession, direct) && card.IsDirectConnected && isCurrent?.Invoke() != false);
                if (supported?.Invoke(channel) != false) return channel;
            }
            catch (Exception error) when (IsChannelUnavailable(error) || error is ServerAdminAccessException or SshCommandFailure)
            {
                if (ReferenceEquals(card.DirectSession, direct) && isCurrent?.Invoke() != false)
                    card.SetDirectSession(null);
            }
        }
        if (card.HasNoSsh && card.CanStartDirectSession &&
            card.Profiles.All(item => item.Profile.HiddenFromRoutes && !item.Profile.Enabled))
        {
            card.ObserveVpnAccess(check, null, "Сеанс управления MIGA не открыт.");
            return null;
        }
        if (!model.AdminLocalServiceRunning())
        {
            card.ObserveVpnAccess(check, null, "M.I.G.A.: локальная служба отключена.");
            return null;
        }

        AdminCardProfile? verified = null;
        var reasons = new List<string>();
        foreach (var candidate in card.Profiles.OrderByDescending(item => ReferenceEquals(item.Profile, model.HomePrimary)))
        {
            if (isCurrent?.Invoke() == false) return null;
            var initiator = "vpn:" + candidate.ClientId;
            if (requiredInitiator != null && requiredInitiator != initiator) continue;
            if (!candidate.Profile.Enabled || candidate.Profile.ProfileId != candidate.Id)
            {
                reasons.Add("профиль отключён");
                continue;
            }
            try
            {
                var session = await model.ReadAdminCardProfileStatusAsync(candidate.Id);
                if (isCurrent?.Invoke() == false) return null;
                if (session.State != "ready" || !session.AdminReady)
                {
                    var reason = session.State == "ready" ? "канал администрирования недоступен" : "сеанс ещё не готов";
                    reasons.Add(session.Protocol is { } version ? $"{version} · {reason}" :
                        session.State == "ready" ? "согласованная версия недоступна" : reason);
                    continue;
                }
                string profileId = candidate.Id;
                string host = candidate.Profile.ServerIp;
                var request = model.AdminCardRequest(candidate);
                var capabilities = await request(Guid.Empty, "client", "capabilities", null);
                if (isCurrent?.Invoke() == false) return null;
                if (capabilities.ValueKind != JsonValueKind.Object || !model.AdminLocalServiceRunning() ||
                    !card.Profiles.Contains(candidate) || !candidate.Profile.Enabled || candidate.Profile.ProfileId != profileId)
                    continue;
                var channel = new ServerAdminChannel($"M.I.G.A. {session.Protocol}", initiator, host, capabilities, request,
                    ProfileId: profileId, CheckPortTarget: () => model.CheckOnlineControlPortsTargetAsync(profileId, host));
                if (!channel.Supports("management"))
                {
                    reasons.Add("недостаточно прав администратора");
                    continue;
                }
                if (supported?.Invoke(channel) == false)
                {
                    verified ??= candidate;
                    reasons.Add($"{session.Protocol} · команда не поддерживается");
                    continue;
                }
                card.ObserveVpnAccess(check, candidate,
                    $"Администратор сервера · Управление доступно через туннель MIGA {session.Protocol} ({candidate.Profile.DisplayName})");
                return channel;
            }
            catch (SshCommandFailure error) when (error.ServerErrorCode == "permission_denied")
            {
                reasons.Add("недостаточно прав администратора");
            }
            catch (Exception error) when (IsChannelUnavailable(error))
            {
                reasons.Add("не удалось подтвердить сеанс и права");
            }
        }
        if (isCurrent?.Invoke() != false && (requiredInitiator is null || verified != null))
            card.ObserveVpnAccess(check, verified, "M.I.G.A.: " + (reasons.Count == 0 ? "административный сеанс недоступен"
                : string.Join(" · ", reasons.Distinct())) + ".");
        return null;
    }

    private static async Task<ServerAdminChannel> ReadDirectChannelAsync(ServerAdministrationCard card,
        IDirectServerAdminSession session, AdminCardProfile target, Func<bool> current)
    {
        var request = ServerAdministration.ViaVpn((id, command) => session.RequestAsync(id, command, current));
        JsonElement capabilities;
        try { capabilities = await request(Guid.Empty, "client", "capabilities", null); }
        catch (ServerAdminOutcomeUnknownException)
        {
            throw new ServerAdminAccessException("Сеанс MIGA прервался при проверке прав администратора. Подключитесь повторно.");
        }
        var channel = new ServerAdminChannel("MIGA", "vpn:" + target.ClientId, target.Host,
            capabilities, request, Direct: true);
        if (!current() || !card.Profiles.Contains(target) || !channel.Supports("management"))
            throw new ServerAdminAccessException("Сервер не подтвердил права администратора по этому приглашению.");
        return channel;
    }

    private async void ToggleDirectAdmin_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card } button || AdminModel is not { } model ||
            directSessionsDisposed || !card.IsAvailable || !ReferenceEquals(VpsDetails.Content, card)) return;
        if (card.IsDirectConnected)
        {
            card.SetDirectSession(null);
            await RefreshCardStatusAsync(card, vpnOnly: true);
            return;
        }
        if (!card.CanStartDirectSession) return;
        var candidates = card.DirectProfiles.ToArray();
        if (candidates.Length == 1) await ConnectAsync(candidates[0]);
        else if (candidates.Length > 1)
        {
            var menu = new ContextMenu { PlacementTarget = button };
            foreach (var profile in candidates)
            {
                var item = new MenuItem { Header = $"{profile.Profile.SelectionLabel} · {profile.Id[^6..]}" };
                item.Click += async (_, _) => await ConnectAsync(profile);
                menu.Items.Add(item);
            }
            button.ContextMenu = menu;
            menu.IsOpen = true;
        }

        async Task ConnectAsync(AdminCardProfile target) => await WithCardAsync(card, () =>
            ConnectDirectAsync(card, target, model, () => ReferenceEquals(VpsDetails.Content, card)), viaMiga: true);
    }

    private async Task ConnectDirectAsync(ServerAdministrationCard card, AdminCardProfile target,
        MainViewModel model, Func<bool> current)
    {
        var credential = target.Profile.StoredCredentialId;
        bool Current() => !directSessionsDisposed && current() && model.DirectAdminAllowed &&
            card.CanStartDirectSession && card.SshRecords.All(record => record.IsNotBusy) &&
            card.DirectProfiles.Contains(target) && target.Profile.StoredCredentialId == credential;
        if (!model.DirectAdminAllowed)
            throw new ServerAdminAccessException("Для управления сервером через MIGA нужна версия протокола не ниже 2.1.");
        if (!Current()) return;
        var session = await (OpenDirectSession ?? model.OpenDirectAdminSessionAsync)(target);
        try
        {
            await ReadDirectChannelAsync(card, session, target, Current);
            if (!Current()) return;
            card.SetDirectSession(session, target);
            card.VpnStatus = "MIGA · Администратор сервера";
        }
        finally
        {
            if (!ReferenceEquals(card.DirectSession, session)) await session.DisconnectAsync();
        }
    }

    private async Task SyncAdminTunnelAsync(ClientConfig? config, bool preparing)
    {
        if (directSessionsDisposed || AdminModel is not { } model) return;
        var active = config?.Servers.Where(entry => MainViewModel.UsesProfile(config, entry))
            .Select(entry => entry.StoredCredentialId).ToHashSet(StringComparer.Ordinal);
        await Task.WhenAll(identityCards.Values.ToArray().Select(async card =>
        {
            if (card.IsDirectConnected && card.DirectSession is { } session && card.DirectProfile is { } profile &&
                profile.Profile.StoredCredentialId is { } credential && active?.Contains(credential) == true)
            {
                card.PausedDirect = (profile, credential);
                card.SetDirectSession(null);
                card.ObserveVpnAccess(card.BeginVpnCheck(), null, "Проверяем управление через туннель MIGA…");
                await session.DisconnectAsync();
            }
            if (preparing || card.PausedDirect is not { } paused || active?.Contains(paused.Credential) == true) return;
            card.PausedDirect = null;
            card.ObserveVpnAccess(card.BeginVpnCheck(), null, "Сеанс управления MIGA не открыт.");
            if (!model.DirectAdminAllowed || !card.IsAvailable || !card.CanStartDirectSession ||
                !model.SavedClientProfiles.Contains(paused.Profile.Profile) ||
                paused.Profile.Profile.StoredCredentialId != paused.Credential || !card.DirectProfiles.Contains(paused.Profile)) return;
            card.Busy = true;
            try
            {
                await ConnectDirectAsync(card, paused.Profile, model, () =>
                    cards.Contains(card) && model.SavedClientProfiles.Contains(paused.Profile.Profile));
            }
            catch (Exception error)
            {
                card.VpnStatus = "Не удалось восстановить управление по MIGA. " +
                    SshCommandErrors.UserMessage(error, useSshFallback: false);
            }
            finally { card.Busy = false; }
        }));
    }

    private async Task<(ServerAdminChannel? Channel, string? Failure)> FindSshChannelAsync(ServerAdministrationCard card,
        Func<ServerAdminChannel, bool>? supported = null, bool onlinePorts = false, Func<bool>? isCurrent = null)
    {
        if (card.Fingerprint is not { } fingerprint || isCurrent?.Invoke() == false) return (null, null);
        string? failure = null;
        ServerAdminChannel? verified = null;
        foreach (var server in card.OrderedSshRecords)
        {
            if (isCurrent?.Invoke() == false) return (null, null);
            if (!server.HasLiveCardBinding(fingerprint)) continue;
            try
            {
                var channel = await server.ReadLiveCardChannelAsync(fingerprint);
                if (isCurrent?.Invoke() == false) return (null, null);
                if (channel != null)
                {
                    verified ??= channel;
                    if (supported?.Invoke(channel) != false && (!onlinePorts ||
                        await IsOnlinePortsAvailableAsync(channel)))
                    {
                        card.ObserveSshAccess(channel);
                        return (channel, null);
                    }
                }
                failure = channel == null ? "SSH: не подтверждены права или ключ службы." : "SSH: команда недоступна.";
            }
            catch (Exception error) when (IsChannelUnavailable(error))
            {
                failure = "SSH: не удалось подтвердить права и привязку.";
            }
        }
        if (isCurrent?.Invoke() != false) card.ObserveSshAccess(verified);
        return (null, failure);
    }

    private async Task<ServerAdminChannel> FindChannelAsync(ServerAdministrationCard card,
        Func<ServerAdminChannel, bool>? supported = null, string? requiredInitiator = null, bool onlinePorts = false)
    {
        var ssh = requiredInitiator is null or "ssh" ? await FindSshChannelAsync(card, supported, onlinePorts) : default;
        return ssh.Channel ?? (requiredInitiator != "ssh" ? await FindVpnChannelAsync(card, requiredInitiator, supported) : null)
            ?? throw new ServerAdminAccessException(card.HasNoSsh || requiredInitiator?.StartsWith("vpn:", StringComparison.Ordinal) == true
                ? card.VpnStatus : $"{ssh.Failure ?? card.AccessStatus} {card.VpnStatus}");
    }

    private static bool IsChannelUnavailable(Exception error) => error is IOException or JsonException or
        InvalidDataException or OperationCanceledException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or
        Renci.SshNet.Common.SshException or NotSupportedException;

    private void SetDetailsCard(ServerAdministrationCard? card)
    {
        if (ReferenceEquals(VpsDetails.Content, card)) return;
        cardSelection++;
        VpsDetails.Content = card;
    }

    private async Task RefreshCardStatusAsync(ServerAdministrationCard card, bool vpnOnly = false,
        ManagedServerViewModel? connecting = null)
    {
        long selection = cardSelection;
        bool IsCurrent() => cardSelection == selection && VpsDetails.IsVisible &&
            ReferenceEquals(VpsDetails.Content, card) && card.CanCheckAccess(connecting) &&
            (connecting == null || connecting.IsSshConnected && card.SshActionServer == connecting);
        if (!IsCurrent()) return;
        if (accessCheck is { } active)
        {
            if (vpnOnly) return;
            await active;
            if (!IsCurrent() || accessCheck != null) return;
        }
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        accessCheck = completed.Task;
        try { await ProbeCardAccessAsync(card, IsCurrent, vpnOnly); }
        finally
        {
            accessCheck = null;
            completed.SetResult();
        }
    }

    internal Task RefreshSelectedAdminAccessAsync(bool vpnOnly = false) =>
        VpsDetails.Content is ServerAdministrationCard card && card.HasIdentity && !card.Busy && (!vpnOnly || card.Profiles.Count > 0)
            ? RefreshCardStatusAsync(card, vpnOnly) : Task.CompletedTask;

    internal async Task ProbeCardAccessAsync(ServerAdministrationCard card, Func<bool>? isCurrent = null, bool vpnOnly = false)
    {
        if (!vpnOnly)
        {
            await FindSshChannelAsync(card, isCurrent: isCurrent);
            if (isCurrent?.Invoke() != false && card.Ssh is { CanIssueDevice: true } server)
                await server.RefreshQuickProfilesAsync();
        }
        try { await FindVpnChannelAsync(card, isCurrent: isCurrent); }
        catch (Exception error) when (IsChannelUnavailable(error))
        {
            if (isCurrent?.Invoke() != false)
                card.ObserveVpnAccess(card.BeginVpnCheck(), null, "M.I.G.A.: состояние локальной службы недоступно.");
        }
    }

    private async void ShareCardInvitation_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card } button || AdminModel is not { } model ||
            !card.IsAvailable || !ReferenceEquals(VpsDetails.Content, card)) return;
        await ChooseHiddenInvitationAsync(button, card, target =>
        {
            if (Window.GetWindow(this) is { } owner)
                PackageExchangeWindow.ShareAccess(owner, model, target.Profile.ToServerEntry(),
                    () => dialogs.ShowInfo("Приглашение сохранено.", "Экспорт .miga"),
                    () => model.ReadHiddenAdminInvitationAsync(target)).ShowDialog();
            return Task.CompletedTask;
        });
    }

    private async void ImportAdminInvitation_Click(object sender, RoutedEventArgs e)
    {
        if (!ready || AdminModel is not { } model || Window.GetWindow(this) is not { } owner) return;
        if (new MigaAddServerWindow(owner, PickAdministrativeInvitationFile, administration: true).Read()
            is not (MigaAddServerWindow.Method.Import, string payload)) return;
        try
        {
            var source = MigaIncomingData.DecodeInvitation(payload);
            if (!dialogs.ShowYesNo($"Добавить «{source.Name}» в администрирование?", "Импорт приглашения")) return;
            if (!await model.SaveHiddenAdminInvitationAsync(source.Invitation!, source.Name, replaceObsolete: false))
            {
                dialogs.ShowWarning("Дождитесь завершения изменений конфигурации.", "Импорт приглашения");
                return;
            }
            await RefreshQuickProfilesAsync();
            dialogs.ShowInfo("Приглашение сохранено в администрировании.");
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            System.ComponentModel.Win32Exception or OperationCanceledException or NotSupportedException)
        {
            dialogs.ShowWarning(error is InvalidDataException ? error.Message : "Не удалось сохранить приглашение на этом устройстве.",
                "Импорт приглашения");
        }
    }

    private async Task RestoreRouteProfileAsync(object sender)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card } button || AdminModel is not { } model) return;
        await ChooseHiddenInvitationAsync(button, card, async target =>
        {
            var current = await model.ReadAdminCardProfilesAsync();
            if (current.Contains(target) && model.CanSaveFirstProfile)
            {
                if (await model.SaveFirstProfileAsync(null, target.Profile.DisplayName, target))
                {
                    await RefreshQuickProfilesAsync();
                    (Window.GetWindow(this) as MainWindow)?.ShowTunnel();
                }
                return;
            }
            if (current.Contains(target) && model.StageRouteVisibility(target, hidden: false))
            {
                await RefreshQuickProfilesAsync();
                dialogs.ShowInfo("Чтобы изменить маршрутизацию, нажмите «Применить изменения».");
            }
        });
    }

    private async Task ChooseHiddenInvitationAsync(Button button, ServerAdministrationCard card, Func<AdminCardProfile, Task> action)
    {
        var candidates = card.Profiles.Where(item => item.Profile.HiddenFromRoutes).ToArray();
        if (candidates.Length == 1)
        {
            await SelectAsync(candidates[0]);
            return;
        }
        if (candidates.Length == 0) return;
        var menu = new ContextMenu { PlacementTarget = button };
        foreach (var candidate in candidates)
        {
            var item = new MenuItem { Header = $"{candidate.Profile.SelectionLabel} · {candidate.Id[^6..]}" };
            item.Click += async (_, _) => await SelectAsync(candidate);
            menu.Items.Add(item);
        }
        button.ContextMenu = menu;
        menu.IsOpen = true;

        async Task SelectAsync(AdminCardProfile target) => await WithCardAsync(card, async () =>
        {
            if (card.Profiles.Contains(target) && target.Profile.HiddenFromRoutes) await action(target);
        });
    }

    private async void ConnectCardDevice_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card } ||
            !ReferenceEquals(VpsDetails.Content, card)) return;
        if (card.HasHiddenRouteProfiles)
        {
            await RestoreRouteProfileAsync(sender);
            return;
        }
        if (card.Ssh is not { ShowConnectThisDevice: true } server) return;
        if (!card.HasIdentity)
        {
            await server.ConnectThisDeviceCommand.ExecuteAsync(null);
            return;
        }
        await WithCardAsync(card, async () =>
        {
            await FindChannelAsync(card, channel => ReferenceEquals(channel.Ssh, server) &&
                channel.Supports("add_request_id"), requiredInitiator: "ssh");
            await server.ConnectThisDeviceCommand.ExecuteAsync(null);
        });
    }

    private async void ApplyCardLegacySettings_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ManagedServerViewModel server } ||
            VpsDetails.Content is not ServerAdministrationCard card) return;
        if (!card.HasIdentity)
        {
            await server.ApplyServerSettingsCommand.ExecuteAsync(null);
            return;
        }
        await WithCardAsync(card, async () =>
        {
            await FindChannelAsync(card, channel => ReferenceEquals(channel.Ssh, server), requiredInitiator: "ssh");
            await server.ApplyServerSettingsCommand.ExecuteAsync(null);
        });
    }

    private async void OpenAdminSection_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card, Tag: string section }) return;
        if (card.LegacyActions)
        {
            if (card.Ssh is not { ShowVpsActions: true } server) return;
            var command = section switch
            {
                "clients" => server.ManageClientsCommand,
                "diagnostics" => server.OpenDiagnosticsCommand,
                "ports" => server.OpenControlPortsCommand,
                _ => null
            };
            if (command?.CanExecute(null) == true) await command.ExecuteAsync(null);
            return;
        }
        if (card.ShowOperations) await OpenAdminSectionAsync(card, section);
    }

    private async Task OpenAdminSectionAsync(ServerAdministrationCard card, string section)
    {
        await WithCardAsync(card, async () =>
        {
            var owner = Window.GetWindow(this);
            var channel = await FindChannelAsync(card, candidate => section switch
            {
                "settings" => candidate.Ssh != null || candidate.Supports("management"),
                "ports" => candidate.Supports("control_ports") || candidate.Ssh != null,
                _ => true
            }, section == "ports" ? card.Operations.PendingPortInitiator : null);
            if (section == "settings" && channel.Ssh is { } legacySsh && !channel.Supports("management"))
            {
                card.Ssh = legacySsh;
                return;
            }

            Window? editor = null;
            string? editorTitle = null;
            var activeChannel = channel;
            string? portOperationInitiator = card.Operations.PendingPortInitiator;
            ServerAdminRequest request = (id, scope, operation, fields) =>
                RequestAsync(card, id, scope, operation, fields, section == "ports"
                    ? card.Operations.PendingPortInitiator ?? (operation == "begin" ? null :
                        portOperationInitiator ?? (operation is "status" or "package" ? activeChannel.Initiator : null))
                    : null,
                    selected =>
                    {
                        if (section == "ports" && operation == "begin") portOperationInitiator = selected.Initiator;
                        ShowChannel(selected);
                    });
            if (section == "clients")
            {
                Show(new ServerClientsWindow(request, ImportAsync, server: card.DisplayName,
                    syncLocalInvitations: channel.Ssh?.SyncLocalInvitations, ssh: channel.Ssh?.CardSshManager,
                    managedByCard: true, invitationDisplayed: card.Operations.AcknowledgeInvitation));
            }
            else if (section == "ports")
            {
                if (channel.Ssh is { } ssh && !await IsOnlinePortsAvailableAsync(channel))
                {
                    if (portOperationInitiator != null) throw new ServerAdminOutcomeUnknownException();
                    await ssh.OpenControlPortsCommand.ExecuteAsync(null);
                    return;
                }
                Func<JsonElement, Task>? apply = AdminModel is { } model ? update =>
                    activeChannel.ProfileId is { } profileId
                        ? model.ApplyOnlineControlPortsAsync(profileId, activeChannel.Host, update)
                        : throw new ServerAdminAccessException("Для обновления профиля требуется готовый канал администрирования.") : null;
                Show(new OnlineControlPortsWindow(request, channel.Host, apply, channel.ProfileId,
                    () => card.Operations.GetPendingPortId(activeChannel.Initiator),
                    () => (activeChannel.Host, activeChannel.ProfileId)));
            }
            else if (section == "diagnostics" && !channel.Supports("management") && channel.Ssh != null)
            {
                Show(new ServerDiagnosticsWindow(channel.Ssh.CardSshManager, channel.Host));
            }
            else
            {
                Show(new ServerManagementWindow(request, channel.Host, card.DisplayName, ImportAsync,
                    section: section == "settings" ? ServerManagementSection.Settings : ServerManagementSection.Diagnostics,
                    routingReport: channel.Ssh == null ? null : CollectRoutingReportAsync,
                    canDisconnectClient: clientId => !activeChannel.IsOwnVpnClient(clientId),
                    disconnectSession: (id, sessionId, clientId) => RequestAsync(card, id, "session", "disconnect",
                        new Dictionary<string, object?> { ["id"] = sessionId }, null, ShowChannel, clientId)));
            }

            async Task<string> CollectRoutingReportAsync()
            {
                var ssh = await FindChannelAsync(card, requiredInitiator: "ssh");
                ShowChannel(ssh);
                return await ServerRoutingWindow.CollectAsync(ssh.Ssh!.CardSshManager);
            }

            void ShowChannel(ServerAdminChannel selected)
            {
                activeChannel = selected;
                if (editor != null) editor.Title = $"{editorTitle} · {selected.Label}";
                if (editor is ServerClientsWindow clientsWindow) clientsWindow.ObserveChannel(selected);
            }

            void Show(Window window)
            {
                editor = window;
                editorTitle = window.Title;
                window.Title = $"{editorTitle} · {channel.Label}";
                window.Owner = owner;
                ShowChannel(channel);
                window.ShowDialog();
            }

            Task ImportAsync(string invitation) => ImportCardInvitationAsync(card, invitation);
        });
    }

    private async Task ImportCardInvitationAsync(ServerAdministrationCard card, string invitation)
    {
        if (card.Fingerprint is not { } fingerprint ||
            ProtocolInvitation.Parse(invitation).ServerKeyFingerprint != fingerprint)
            throw new InvalidDataException("Ключ службы в приглашении изменился.");
        var imported = importNamedQuickProfile is { } import
            ? await import(invitation, card.DisplayName)
            : await importInvitation(invitation);
        if (!imported) throw new OperationCanceledException();
    }

    internal static Task<bool> IsOnlinePortsAvailableAsync(ServerAdminChannel channel) =>
        channel.Ssh != null ? ManagedServerViewModel.OnlineControlPortsSupported(channel.Request, channel.Capabilities)
            : Task.FromResult(channel.Supports("control_ports"));

    private async Task<JsonElement> RequestAsync(ServerAdministrationCard card, Guid id, string scope, string operation,
        IReadOnlyDictionary<string, object?>? fields, string? initiator, Action<ServerAdminChannel> showChannel,
        string? sessionClientId = null)
    {
        var channel = await FindChannelAsync(card, candidate =>
            scope == "client" || (scope == "control_ports" ? candidate.Supports("control_ports") :
                candidate.Supports("management") ||
                scope == "settings" && candidate.Ssh != null &&
                    (operation == "get" || fields?.Keys.All(key => key == "max_sessions") == true)), initiator,
            onlinePorts: scope == "control_ports");
        showChannel(channel);
        if (sessionClientId != null && channel.IsOwnVpnClient(sessionClientId))
            throw new ServerAdminAccessException("Сеансы этого приглашения можно отключить по SSH или из другого административного VPN-профиля.");
        if (scope == "control_ports" && operation == "begin" && channel.CheckPortTarget is { } checkPortTarget)
            await checkPortTarget();
        return await card.Operations.ExecuteAsync(channel, id, scope, operation, fields);
    }

    private void NextAdminOutcome_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ServerAdministrationCard card }) card.Operations.SelectNext();
    }

    private async void CheckAdminOutcome_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card }) return;
        await WithCardAsync(card, async () =>
        {
            var issued = card.Operations.SelectedInvitation;
            if (issued is null)
            {
                bool recover = card.Operations.CanRecoverIssuance;
                var channel = await FindChannelAsync(card, requiredInitiator: card.Operations.RequiredCheckInitiator);
                var result = await card.Operations.CheckAsync(channel, recover);
                issued = result.Invitation;
                if (issued is null)
                {
                    if (result.ReviewedTimeSync is { } timeSync)
                    {
                        if (dialogs.ShowYesNo(result.Message + "\n\nРазрешить запуск новой синхронизации?",
                            "Проверить исход")) card.Operations.AcknowledgeReviewedTimeSync(timeSync);
                    }
                    else dialogs.ShowInfo(result.Message);
                    return;
                }
            }
            string value = ProtocolInvitation.ReadIssuedInvitation(issued.Result);
            var invitation = new InvitationWindow(payload => ImportCardInvitationAsync(card, payload),
                true, value, true, issued.AdminRole) { Owner = Window.GetWindow(this) };
            invitation.ContentRendered += (_, _) => card.Operations.AcknowledgeInvitation(issued.Id);
            invitation.ShowDialog();
        });
    }

    private async Task WithCardAsync(ServerAdministrationCard card, Func<Task> action, bool viaMiga = false)
    {
        if (card.Busy) return;
        card.Busy = true;
        try
        {
            if (accessCheck is { } check) await check;
            if (VpsDetails.IsVisible && ReferenceEquals(VpsDetails.Content, card)) await action();
        }
        catch (OperationCanceledException) { }
        catch (Exception error) { dialogs.ShowWarning(SshCommandErrors.UserMessage(error, useSshFallback: !viaMiga && card.HasSsh)); }
        finally
        {
            card.Busy = false;
            card.Notify();
        }
    }
}
