using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Navigation;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent;

public sealed record VpsQuickProfile(string Label, string? ClientId, Action Open);

public partial class AdminPanel : UserControl, IDisposable
{
    private readonly IDialogService dialogs;
    private readonly AdminConfigService config;
    private readonly ObservableCollection<ManagedServerViewModel> servers = new();
    private IReadOnlyList<ServerAdministrationCard> cards = [];
    private readonly ObservableCollection<ServerAdministrationCard> serverRows = new();
    private readonly Dictionary<string, ServerAdministrationCard> identityCards = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<ManagedServerViewModel, ServerAdministrationCard> sshCards = new();
    private IReadOnlyList<AdminCardProfile> cardProfiles = [];
    private HashSet<string> removedProfileIds = new(StringComparer.OrdinalIgnoreCase);
    private Task? profileRefresh;
    private bool profileRefreshPending;
    private readonly Dictionary<ManagedServerViewModel, ManagedServerEntry> savedEntries = new();
    private readonly SemaphoreSlim saveLock = new(1);
    private int pendingWrites;
    private readonly SshPasswordStore sshPasswords;
    private readonly Func<string, Task<bool>> importInvitation;
    private readonly Func<string, string, Task<bool>>? importNamedQuickProfile;
    private readonly Func<ManagedServerEntry, Task<IReadOnlyList<VpsQuickProfile>?>>? findProfiles;
    private readonly Func<ManagedServerEntry, IReadOnlySet<string>, Task>? syncLocalInvitations;
    private FileStream? editorLock;
    private bool ready;
    private bool loading;
    private Task? activation;

    internal Func<ISshManager> CreateSshManager { get; set; } = static () => new SshManager();
    internal Func<Window, string?>? PickAdministrativeInvitationFile { get; set; }

    internal bool IsBusy => loading || pendingWrites != 0 || servers.Any(server => !server.IsNotBusy) || cards.Any(card => card.Busy);
    internal bool ConfirmClosing() => !servers.Any(server => server.IsDirty) ||
        dialogs.ShowYesNo("Закрыть приложение без сохранения правок в карточках SSH-серверов?", "Настройки SSH-серверов");
    internal bool RecordsLoaded => ready;
    internal async Task<bool> HasVerifiedManagementAsync(string endpoint, Func<Task<string?>> readVpnFingerprint)
    {
        await config.ReadExistingAsync();
        return await AdminConfigService.MatchesManagementAsync(savedEntries.Values, endpoint, readVpnFingerprint, SshManager.MatchesPinnedIdentity);
    }
    private static ManagedServerEntry Entry(ManagedServerViewModel server) =>
        new(server.ConnectionName, server.ServerIp, server.ServerSshUser, server.VerifiedManagement, server.SshCredentialId, server.AcceptedManagement, server.ManagementInspectionOnly);

    public AdminPanel(IDialogService dialogs, Func<string, Task<bool>> importInvitation,
        AdminConfigService? config = null,
        Func<ManagedServerEntry, Task<IReadOnlyList<VpsQuickProfile>?>>? findProfiles = null,
        Func<string, string, Task<bool>>? importNamedQuickProfile = null,
        bool showProjectLink = true,
        Func<ManagedServerEntry, IReadOnlySet<string>, Task>? syncLocalInvitations = null)
    {
        InitializeComponent();
        VpsDetails.IsVisibleChanged += (_, _) => cardSelection++;
        if (!showProjectLink)
            ProjectLinkFooter.Visibility = Visibility.Collapsed;
        this.dialogs = dialogs;
        this.importInvitation = importInvitation;
        this.findProfiles = findProfiles;
        this.importNamedQuickProfile = importNamedQuickProfile;
        this.syncLocalInvitations = syncLocalInvitations;
        this.config = config ?? new AdminConfigService();
        sshPasswords = new SshPasswordStore(Path.GetFullPath(this.config.FilePath) + ".ssh-passwords", SshManager.MatchesPinnedIdentity);
        VpsTable.ItemsSource = serverRows;
    }

    internal async Task ActivateAsync(bool waitForProfiles = true)
    {
        if (!ready) await (activation ??= LoadPanelAsync());
        if (!ready) return;
        var refresh = RefreshQuickProfilesAsync();
        if (waitForProfiles) await refresh;
    }

    private async Task LoadPanelAsync()
    {
        loading = true;
        IsEnabled = false;
        await Task.Yield();
        try
        {
            editorLock = config.AcquireEditorLock();
            await LoadAsync();
            IsEnabled = true;
            RefreshCards();
        }
        catch (IOException error) when ((error.HResult & 0xffff) == 32 && editorLock is null)
        {
            dialogs.ShowWarning("Список серверов открыт в другом окне. Закройте другое окно и снова откройте администрирование серверов.");
        }
        catch
        {
            editorLock?.Dispose();
            editorLock = null;
            dialogs.ShowError("Список серверов повреждён или недоступен. Файл сохранён без изменений.");
        }
        finally
        {
            activation = null;
            loading = false;
        }
    }

    private async Task LoadAsync()
    {
        string legacy = Path.Combine(AppContext.BaseDirectory, "config.json");
        var directory = await config.LoadDirectoryAsync(legacy);
        removedProfileIds.UnionWith(directory.RemovedProfileIds);
        foreach (var entry in directory.Servers)
        {
            var server = CreateServer(entry.SshCredentialId);
            server.ConnectionName = entry.Name;
            server.ServerIp = entry.Host;
            server.ServerSshUser = entry.User;
            server.LoadManagementBinding(entry);
            server.MarkClean();
            TrackServer(server);
            savedEntries.Add(server, entry);
        }
        ready = true;
    }

    private ManagedServerViewModel CreateServer(Guid? credentialId = null)
    {
        var server = new ManagedServerViewModel(dialogs, CreateSshManager(), importInvitation);
        server.IsCardCurrent = () => VpsDetails.Content is ServerAdministrationCard card && ReferenceEquals(card.Ssh, server) && VpsDetails.IsVisible;
        server.RefreshCardAccessAsync = force => GetSshCard(server) is { HasIdentity: true } current && (force || !current.HasConfirmedSsh)
            ? RefreshCardStatusAsync(current, connecting: server) : Task.CompletedTask;
        if (CardPinCheck != null) server.VerifyCardPin = CardPinCheck;
        server.ConfigureSshPasswords(sshPasswords, credentialId);
        server.SaveHiddenAdminInvitation = (invitation, name, replaceObsolete) =>
            AdminModel?.SaveHiddenAdminInvitationAsync(invitation, name, replaceObsolete) ?? Task.FromResult(false);
        server.ConfigureQuickDevice(config.FilePath, findProfiles is null ? null : () => findProfiles(Entry(server)), importNamedQuickProfile);
        if (syncLocalInvitations is { } sync)
            server.SyncLocalInvitations = active => sync(Entry(server), active);
        return server;
    }

    private void TrackServer(ManagedServerViewModel server)
    {
        server.PropertyChanged += ServerChanged;
        servers.Add(server);
    }

    private async void ServerChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!ready || sender is not ManagedServerViewModel server) return;
        if (e.PropertyName is nameof(ManagedServerViewModel.VerifiedManagement) or nameof(ManagedServerViewModel.AcceptedManagement) or
            nameof(ManagedServerViewModel.ManagementInspectionOnly) or nameof(ManagedServerViewModel.ServerIp) or nameof(ManagedServerViewModel.ServerSshUser))
            RefreshCards();
        if (e.PropertyName == nameof(ManagedServerViewModel.VerifiedManagement))
            _ = server.RefreshQuickProfilesAsync();
        foreach (var card in cards.Where(card => ReferenceEquals(card.Ssh, server) || card.SshRecords.Contains(server)))
            card.Notify();
        if (e.PropertyName == nameof(ManagedServerViewModel.IsNotBusy) && server.IsNotBusy && !server.IsDirty &&
            savedEntries.TryGetValue(server, out var previous) && previous != Entry(server))
        {
            if (!await SaveRecordAsync(server)) server.IsDirty = true;
        }
    }

    internal Task RefreshQuickProfilesAsync()
    {
        if (!ready) return Task.CompletedTask;
        profileRefreshPending = true;
        return profileRefresh is { IsCompleted: false } ? profileRefresh : profileRefresh = RefreshProfilesAsync();
    }

    private async Task RefreshProfilesAsync()
    {
        await Task.Yield();
        while (profileRefreshPending)
        {
            profileRefreshPending = false;
            var profiles = AdminModel is { } model && model.Initialization.IsCompletedSuccessfully
                ? await model.ReadAdminCardProfilesAsync() : [];
            if (profileRefreshPending) continue;
            cardProfiles = profiles;
            RefreshCards();
            if (VpsDetails.Content is ServerAdministrationCard card && VpsDetails.IsVisible && !card.Busy)
            {
                if (card.HasIdentity) await RefreshCardStatusAsync(card);
                else if (card.Ssh is { } server) await server.RefreshQuickProfilesAsync();
            }
        }
    }

    private void ProjectLink_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        e.Handled = true;
        try
        {
            Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true })?.Dispose();
        }
        catch (Win32Exception)
        {
            dialogs.ShowError("Не удалось открыть ссылку в браузере.", "GitHub");
        }
    }

    private void VpsTable_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (!e.WidthChanged) return;
        double total = Math.Max(0, e.NewSize.Width - SystemParameters.VerticalScrollBarWidth - 4);
        VpsActionsColumn.Width = Math.Clamp(total - 378, 186, 200);
        double available = Math.Max(0, total - VpsActionsColumn.Width);
        VpsUserColumn.Width = Math.Min(available, Math.Clamp(Math.Floor(available * 0.20), 96, 108));
        double flexible = available - VpsUserColumn.Width;
        VpsServerColumn.Width = Math.Min(flexible, Math.Max(124, Math.Floor(flexible * 0.34)));
        VpsSshColumn.Width = Math.Floor((flexible - VpsServerColumn.Width) * 0.45);
        VpsManagementColumn.Width = flexible - VpsServerColumn.Width - VpsSshColumn.Width;
    }

    private void ShowDetails(ServerAdministrationCard card) => _ = ShowDetailsAsync(card);

    private async Task ShowDetailsAsync(ServerAdministrationCard card)
    {
        var row = RowFor(card);
        if (VpsTable.Items.Contains(row)) VpsTable.SelectedItem = row;
        SetDetailsCard(card);
        VpsDetails.Visibility = Visibility.Visible;
        AddVps.Visibility = VpsTable.Visibility = Visibility.Collapsed;
        if (card.HasIdentity) await RefreshCardStatusAsync(card);
        else if (card.Ssh is { IsDraft: false } server) await server.RefreshQuickProfilesAsync();
    }

    internal void ShowVpsList()
    {
        var server = VpsTable.SelectedItem;
        if (VpsDetails.Content is ServerAdministrationCard { Ssh: { } current }) current.IsSetup = false;
        if (VpsDetails.Content is ServerAdministrationCard { Ssh: { IsDraft: true } draft })
            sshCards.Remove(draft);
        SetDetailsCard(null);
        VpsDetails.Visibility = Visibility.Collapsed;
        AddVps.Visibility = VpsTable.Visibility = Visibility.Visible;
        if (server is null)
        {
            AddVps.Focus();
            return;
        }
        VpsTable.ScrollIntoView(server);
        _ = Dispatcher.InvokeAsync(() =>
        {
            if (VpsTable.IsVisible && ReferenceEquals(VpsTable.SelectedItem, server) &&
                VpsTable.ItemContainerGenerator.ContainerFromItem(server) is ListViewItem row)
                row.Focus();
        }, System.Windows.Threading.DispatcherPriority.Loaded);
    }

    private void VpsRowHover(object sender, MouseEventArgs e)
    {
        var row = (ListViewItem)sender;
        if (row.IsMouseOver)
        {
            var brush = row.FindResource("MigaServerRowHoverBrush");
            row.Resources["ListViewItemBackgroundPointerOver"] = brush;
            row.Resources["ListViewItemBackgroundSelectedPointerOver"] = brush;
        }
        else
        {
            row.Resources.Remove("ListViewItemBackgroundPointerOver");
            row.Resources.Remove("ListViewItemBackgroundSelectedPointerOver");
        }
    }

    private void VpsTable_Click(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left) return;
        for (var hit = e.OriginalSource as DependencyObject; hit != null && !ReferenceEquals(hit, VpsTable);
            hit = hit is Visual ? VisualTreeHelper.GetParent(hit) : (hit as FrameworkContentElement)?.Parent)
        {
            if (hit is ButtonBase or System.Windows.Documents.Hyperlink) return;
            if (hit is ListViewItem { Content: ServerAdministrationCard card })
            {
                e.Handled = true;
                ShowDetails(card);
                return;
            }
        }
    }

    private void OpenSeparateVpn_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkContentElement { DataContext: ServerAdministrationCard { VpnAtSameHost: { } vpn } } &&
            cards.Contains(vpn)) ShowDetails(vpn);
    }

    private async void VpsRowSsh_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card }) return;
        ShowDetails(card);
        if (card.Ssh is not { } server) return;
        if (server.CanInstallFromSsh)
        {
            await server.ExecuteServiceActionCommand.ExecuteAsync(null);
            return;
        }
        if (server.IsSshConnected || card.HasIdentity) return;
        if (server.ShowSavedSshPassword || !string.IsNullOrEmpty(server.ServerSshPassword))
        {
            await ToggleCardSshAsync(server);
            return;
        }
        _ = Dispatcher.InvokeAsync(() =>
        {
            if (VpsDetails.IsVisible && ReferenceEquals(VpsDetails.Content, card))
                FindPasswordBox(VpsDetails)?.Focus();
        }, System.Windows.Threading.DispatcherPriority.Loaded);
    }

    private static PasswordBox? FindPasswordBox(DependencyObject parent)
    {
        for (int index = 0; index < System.Windows.Media.VisualTreeHelper.GetChildrenCount(parent); index++)
        {
            var child = System.Windows.Media.VisualTreeHelper.GetChild(parent, index);
            if (child is PasswordBox { Name: "VpsSshPassword" } password) return password;
            if (FindPasswordBox(child) is { } descendant) return descendant;
        }
        return null;
    }

    private async void VpsRowMenu_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ServerAdministrationCard card } row) return;
        var server = card.Ssh;
        if (server != null) await server.RefreshQuickProfilesAsync();
        if (!cards.Contains(card) || !row.IsVisible) return;
        var menu = new ContextMenu { PlacementTarget = row, Placement = PlacementMode.Bottom };
        var vpn = card.VpnAtSameHost;
        var edit = new MenuItem { Header = vpn == null ? "Открыть управление" : "Открыть управление по SSH" };
        edit.Click += (_, _) => ShowDetails(card);
        menu.Items.Add(edit);
        if (vpn != null)
        {
            var openVpn = new MenuItem { Header = "Открыть управление по MIGA" };
            openVpn.Click += (_, _) => { if (card.VpnAtSameHost == vpn) ShowDetails(vpn); };
            menu.Items.Add(openVpn);
        }
        if (server?.ShowConnectThisDevice == true && !card.HasIdentity)
            menu.Items.Add(new MenuItem { Header = "Подключить это устройство", Command = server.ConnectThisDeviceCommand,
                IsEnabled = server.IsNotBusy });
        AddOpenInTunnel();
        AddRemove(card, vpn == null ? "Удалить сервер" : "Удалить запись SSH");
        if (vpn != null) AddRemove(vpn, "Убрать из администрирования MIGA");
        row.ContextMenu = menu;
        menu.IsOpen = true;

        void AddRemove(ServerAdministrationCard target, string label)
        {
            var remove = new MenuItem { Header = label, IsEnabled = CanRemoveCard(target) };
            remove.Click += async (_, _) =>
            {
                if (card.VpnAtSameHost == vpn) await RemoveCardAsync(target);
            };
            menu.Items.Add(remove);
        }

        void AddOpenInTunnel()
        {
            var profiles = server?.QuickProfiles ?? [];
            if (profiles.Count == 0) return;
            var item = new MenuItem { Header = "Открыть в Туннеле" };
            menu.Items.Add(item);
            if (profiles.Count == 1)
            {
                item.Click += (_, _) => profiles[0].Open();
                return;
            }
            foreach (var profile in profiles)
            {
                var pick = new MenuItem { Header = profile.Label };
                pick.Click += (_, _) => profile.Open();
                item.Items.Add(pick);
            }
        }
    }

    private void Add_Click(object sender, RoutedEventArgs e) => AddVpsServer();

    internal void AddVpsServer()
    {
        if (!ready || !IsEnabled || VpsDetails.Content is ServerAdministrationCard { Ssh.IsDraft: true }) return;
        var server = CreateServer();
        server.IsDraft = true;
        server.IsSetup = true;
        ShowDetails(GetSshCard(server));
    }

    internal void ResumeVps(ManagedServerEntry entry)
    {
        var server = savedEntries.FirstOrDefault(row => row.Value == entry).Key;
        if (server == null || !IsEnabled || !server.IsNotBusy || server.IsDirty)
        {
            dialogs.ShowWarning("Запись сервера изменилась или занята. Проверьте её в «Администрировании».");
            return;
        }
        if (VpsDetails.Content is ServerAdministrationCard { Ssh: { IsDraft: true } draft })
        {
            if (draft.IsDirty && !dialogs.ShowYesNo("Закрыть новую запись без сохранения и открыть сохранённый сервер?", "Открыть сервер?")) return;
            sshCards.Remove(draft);
        }
        var card = GetSshCard(server);
        card.Ssh = server;
        if (ReferenceEquals(card.Ssh, server)) server.IsSetup = true;
        ShowDetails(card);
    }

    private void ShowManagement_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ServerAdministrationCard { Ssh: { } server } }) server.IsSetup = false;
    }

    private void ServerNameEditor_IsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (sender is TextBox { IsVisible: true } editor)
        {
            editor.Focus();
            editor.SelectAll();
        }
    }

    private async void SaveServer_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ManagedServerViewModel server } button &&
            await ConfirmServerAsync(server) && button.Tag is ToggleButton rename)
            rename.IsChecked = false;
    }

    private async void CardSsh_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ServerAdministrationCard { SshActionServer: { } server } })
            await ToggleCardSshAsync(server);
    }

    private async Task ToggleCardSshAsync(ManagedServerViewModel server)
    {
        bool CanToggle() => GetSshCard(server) is { IsAvailable: true, ShowSshSession: true } card &&
            ReferenceEquals(card.SshActionServer, server);
        if (!CanToggle() || server.ToggleSshCommand.IsRunning) return;
        if (!server.IsSshConnected && (server.IsDraft || server.IsDirty))
        {
            if (server.IsDraft && string.IsNullOrEmpty(server.ServerSshPassword))
            {
                dialogs.ShowWarning("Введите пароль SSH.");
                return;
            }
            if (!await ConfirmServerAsync(server) || !CanToggle()) return;
        }
        await server.ToggleSshCommand.ExecuteAsync(null);
        if (!server.IsSshConnected) await RefreshSelectedAdminAccessAsync();
    }

    internal async Task<bool> ConfirmServerAsync(ManagedServerViewModel server)
    {
        if (string.IsNullOrWhiteSpace(server.ServerIp) || string.IsNullOrWhiteSpace(server.ServerSshUser))
        {
            dialogs.ShowWarning("Укажите адрес сервера и пользователя SSH.");
            return false;
        }
        var previous = savedEntries.GetValueOrDefault(server);
        bool endpointChanged = previous == null || !ManagedServerEntry.SameHost(previous.Host, server.ServerIp) ||
            previous.User != server.ServerSshUser;
        if (endpointChanged)
        {
            var others = savedEntries.Where(row => !ReferenceEquals(row.Key, server)).Select(row => row.Value);
            var existing = others.FirstOrDefault(row => row.User.Trim() == server.ServerSshUser.Trim() &&
                ManagedServerEntry.SameHost(row.Host, server.ServerIp));
            if (existing != null)
            {
                if (!server.IsDraft)
                    dialogs.ShowWarning("Сервер с таким адресом и пользователем SSH уже есть в списке.");
                else if (dialogs.ShowYesNo($"Сервер «{existing.Name}» ({existing.User}@{existing.Host}) уже сохранён.\n\nОткрыть его без сохранения введённых данных?", "Открыть сохранённый сервер?"))
                {
                    ShowVpsList();
                    ResumeVps(existing);
                }
                return false;
            }
            var matches = others.Where(row => !string.IsNullOrWhiteSpace(server.ConnectionName) &&
                string.Equals(row.Name.Trim(), server.ConnectionName.Trim(), StringComparison.OrdinalIgnoreCase) &&
                !ManagedServerEntry.SameHost(row.Host, server.ServerIp)).ToArray();
            if (matches.Length != 0)
            {
                var addresses = string.Join("\n", matches.Select(row => $"{row.User}@{row.Host}"));
                var action = server.IsDraft ? "Добавить отдельный сервер?" : "Сохранить изменения?";
                if (!dialogs.ShowYesNo($"Имя «{server.ConnectionName}» уже используется для другого адреса.\n\nСохранено\n{addresses}\n\nВведено\n{server.ServerSshUser}@{server.ServerIp}\n\n{action}",
                    "Проверьте адрес сервера")) return false;
            }
        }
        if (!await SaveRecordAsync(server)) return false;
        if (server.IsDraft)
        {
            TrackServer(server);
            server.IsDraft = false;
            RefreshCards();
            VpsTable.SelectedItem = GetSshCard(server);
        }
        return true;
    }

    private async Task<bool> SaveRecordAsync(ManagedServerViewModel server)
    {
        pendingWrites++;
        IsEnabled = false;
        await saveLock.WaitAsync();
        Guid? createdPassword = null;
        try
        {
            var previous = savedEntries.GetValueOrDefault(server);
            if (previous is null && !server.IsDraft) return false;
            var entry = Entry(server);
            if (previous != entry)
            {
                var next = servers.Select(row => row == server ? entry : savedEntries[row]).ToList();
                if (previous is null) next.Add(entry);
                if (entry.SshCredentialId is { } id && server.PendingSshPassword is { } password)
                {
                    sshPasswords.Save(id, password);
                    createdPassword = id;
                }
                await config.SaveAsync(next, removedProfileIds);
                createdPassword = null;
                savedEntries[server] = entry;
                if (previous?.SshCredentialId is { } oldId && oldId != entry.SshCredentialId)
                    RemoveUnusedPassword(oldId);
            }
            server.AcceptSavedSshPassword();
            server.MarkClean();
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            dialogs.ShowError("Не удалось сохранить список серверов.");
            return false;
        }
        finally
        {
            if (createdPassword is { } id) RemoveUnusedPassword(id);
            saveLock.Release();
            if (--pendingWrites == 0) IsEnabled = true;
        }
    }

    private void RemoveUnusedPassword(Guid id)
    {
        try { sshPasswords.Remove(id); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            dialogs.ShowWarning("Не удалось удалить старый пароль SSH из локального хранилища.");
        }
    }

    private bool CanRemoveCard(ServerAdministrationCard card) => ready && cards.Contains(card) &&
        !card.Busy && !card.HasPending && card.SshRecords.All(server => server.IsNotBusy);

    internal async Task RemoveCardAsync(ServerAdministrationCard card)
    {
        if (!CanRemoveCard(card)) return;
        var message = card.HasSeparateVpn
            ? $"Удалить запись SSH «{card.DisplayName}»? VPN-профили сохранятся."
            : RowFor(card) != card
                ? $"Убрать «{card.DisplayName}» из администрирования MIGA? Приглашения только для администрирования будут удалены. Запись SSH и профили маршрутизации сохранятся."
                : $"Удалить сервер «{card.DisplayName}»?\n\nЗаписи SSH и приглашения только для администрирования будут удалены с устройства. Приглашения для маршрутизации и правила сохранятся.";
        if (!dialogs.ShowYesNo(message, "Удалить сервер")) return;
        pendingWrites++;
        IsEnabled = false;
        await saveLock.WaitAsync();
        try
        {
            if (!CanRemoveCard(card)) return;
            var records = card.SshRecords.ToHashSet();
            var remaining = servers.Where(server => !records.Contains(server)).Select(server => savedEntries[server]);
            var removed = new HashSet<string>(removedProfileIds, StringComparer.OrdinalIgnoreCase);
            removed.UnionWith(card.Profiles.Select(profile => profile.Id));
            if (AdminModel is { } model)
            {
                var deleted = await model.RemoveAdministrationInvitationsAsync(card.Profiles);
                removed.ExceptWith(deleted);
                cardProfiles = cardProfiles.Where(profile => !deleted.Contains(profile.Id)).ToArray();
            }
            await config.SaveAsync(remaining, removed);
            removedProfileIds = removed;
            foreach (var server in records)
            {
                server.PropertyChanged -= ServerChanged;
                server.DisconnectSsh();
                servers.Remove(server);
                sshCards.Remove(server);
                if (savedEntries.Remove(server, out var entry) && entry.SshCredentialId is { } id)
                    RemoveUnusedPassword(id);
            }
            await RefreshQuickProfilesAsync();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            dialogs.ShowError("Не удалось сохранить список серверов.");
        }
        finally
        {
            saveLock.Release();
            if (--pendingWrites == 0) IsEnabled = true;
        }
    }

    internal void CloseDirectSessions()
    {
        foreach (var card in identityCards.Values)
        {
            card.PausedDirect = null;
            if (card.DirectSession is not null) card.SetDirectSession(null);
            else card.Notify();
        }
    }

    public void Dispose()
    {
        directSessionsDisposed = true;
        AdminModel = null;
        CloseDirectSessions();
        foreach (var server in servers) server.DisconnectSsh();
        editorLock?.Dispose();
        editorLock = null;
    }
}
