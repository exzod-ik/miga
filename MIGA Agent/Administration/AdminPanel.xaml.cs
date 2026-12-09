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

public sealed record VpsQuickProfile(string Label, string? ClientId, Action Open, Func<Task> Remove);

public partial class AdminPanel : UserControl, IDisposable
{
    private readonly IDialogService dialogs;
    private readonly AdminConfigService config;
    private readonly ObservableCollection<ManagedServerViewModel> servers = new();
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

    internal bool IsBusy => loading || pendingWrites != 0 || servers.Any(server => !server.IsNotBusy);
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

    public AdminPanel(IDialogService dialogs, NotificationCenter notifications, Func<string, Task<bool>> importInvitation,
        AdminConfigService? config = null,
        Func<ManagedServerEntry, Task<IReadOnlyList<VpsQuickProfile>?>>? findProfiles = null,
        Func<string, string, Task<bool>>? importNamedQuickProfile = null,
        bool showProjectLink = true,
        Func<ManagedServerEntry, IReadOnlySet<string>, Task>? syncLocalInvitations = null)
    {
        InitializeComponent();
        if (!showProjectLink)
            ProjectLinkFooter.Visibility = Visibility.Collapsed;
        this.dialogs = dialogs;
        this.importInvitation = importInvitation;
        this.findProfiles = findProfiles;
        this.importNamedQuickProfile = importNamedQuickProfile;
        this.syncLocalInvitations = syncLocalInvitations;
        this.config = config ?? new AdminConfigService();
        sshPasswords = new SshPasswordStore(Path.GetFullPath(this.config.FilePath) + ".ssh-passwords", SshManager.MatchesPinnedIdentity);
        VpsTable.ItemsSource = servers;
        Notifications.ItemsSource = notifications.Items;
    }

    internal async Task ActivateAsync()
    {
        if (ready || loading) return;
        loading = true;
        IsEnabled = false;
        try
        {
            editorLock = config.AcquireEditorLock();
            await LoadAsync();
            IsEnabled = true;
            await RefreshQuickProfilesAsync();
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
        finally { loading = false; }
    }

    private async Task LoadAsync()
    {
        string legacy = Path.Combine(AppContext.BaseDirectory, "config.json");
        var existing = await config.ReadExistingAsync();
        foreach (var entry in existing ?? await config.LoadAsync(legacy))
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
        var server = new ManagedServerViewModel(dialogs, new SshManager(), importInvitation);
        server.IsCardCurrent = () => ReferenceEquals(VpsDetails.Content, server) && VpsDetails.IsVisible;
        server.ConfigureSshPasswords(sshPasswords, credentialId);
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
        if (e.PropertyName == nameof(ManagedServerViewModel.VerifiedManagement))
            _ = server.RefreshQuickProfilesAsync();
        if (e.PropertyName == nameof(ManagedServerViewModel.IsNotBusy) && server.IsNotBusy && !server.IsDirty &&
            savedEntries.TryGetValue(server, out var previous) && previous != Entry(server))
        {
            if (!await SaveRecordAsync(server)) server.IsDirty = true;
        }
    }

    internal Task RefreshQuickProfilesAsync() => Task.WhenAll(servers.Select(server => server.RefreshQuickProfilesAsync()));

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
        double available = Math.Max(0, e.NewSize.Width - SystemParameters.VerticalScrollBarWidth - 12 - VpsActionsColumn.Width);
        VpsUserColumn.Width = Math.Min(available, Math.Clamp(Math.Floor(available * 0.20), 96, 108));
        double flexible = available - VpsUserColumn.Width;
        VpsServerColumn.Width = Math.Floor(flexible * 0.34);
        VpsSshColumn.Width = Math.Floor(flexible * 0.30);
        VpsManagementColumn.Width = flexible - VpsServerColumn.Width - VpsSshColumn.Width;
    }

    private void ShowDetails(ManagedServerViewModel server)
    {
        if (!server.IsDraft) VpsTable.SelectedItem = server;
        VpsDetails.Content = server;
        VpsDetails.Visibility = BackToVpsHost.Visibility = Visibility.Visible;
        AddVps.Visibility = VpsTable.Visibility = Visibility.Collapsed;
        BackToVps.Focus();
    }

    private void BackToVps_Click(object sender, RoutedEventArgs e) => ShowVpsList();

    private void ShowVpsList()
    {
        var server = VpsTable.SelectedItem;
        VpsDetails.Content = null;
        VpsDetails.Visibility = BackToVpsHost.Visibility = Visibility.Collapsed;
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

    private void VpsTable_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left) return;
        for (var hit = e.OriginalSource as DependencyObject; hit != null && !ReferenceEquals(hit, VpsTable);
            hit = hit is Visual ? VisualTreeHelper.GetParent(hit) : (hit as FrameworkContentElement)?.Parent)
        {
            if (hit is ButtonBase) return;
            if (hit is ListViewItem { Content: ManagedServerViewModel server })
            {
                e.Handled = true;
                ShowDetails(server);
                return;
            }
        }
    }

    private async void VpsRowSsh_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ManagedServerViewModel server }) return;
        ShowDetails(server);
        if (server.CanInstallFromSsh)
        {
            await server.DynamicDemoCommand.ExecuteAsync(null);
            return;
        }
        if (server.IsSshConnected) return;
        if (server.ShowSavedSshPassword || !string.IsNullOrEmpty(server.ServerSshPassword))
        {
            await ToggleCardSshAsync(server);
            return;
        }
        _ = Dispatcher.InvokeAsync(() =>
        {
            if (VpsDetails.IsVisible && ReferenceEquals(VpsDetails.Content, server))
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
        if (sender is not Button { DataContext: ManagedServerViewModel server } row) return;
        await server.RefreshQuickProfilesAsync();
        if (!servers.Contains(server) || !row.IsVisible) return;
        var menu = new ContextMenu { PlacementTarget = row, Placement = PlacementMode.Bottom };
        var edit = new MenuItem { Header = "Открыть управление" };
        edit.Click += (_, _) => ShowDetails(server);
        menu.Items.Add(edit);
        if (server.ShowConnectThisDevice)
            menu.Items.Add(new MenuItem { Header = "Подключить это устройство", Command = server.ConnectThisDeviceCommand,
                IsEnabled = server.IsNotBusy });
        AddProfileAction("Открыть в Туннеле", profile => { profile.Open(); return Task.CompletedTask; });
        AddProfileAction("Удалить подключение с этого устройства", profile => profile.Remove());
        var remove = new MenuItem { Header = "Убрать из списка", IsEnabled = server.IsNotBusy };
        remove.Click += async (_, _) => await RemoveAsync(server);
        menu.Items.Add(remove);
        row.ContextMenu = menu;
        menu.IsOpen = true;

        void AddProfileAction(string header, Func<VpsQuickProfile, Task> execute)
        {
            var profiles = server.QuickProfiles;
            if (profiles.Count == 0) return;
            var item = new MenuItem { Header = header };
            menu.Items.Add(item);
            if (profiles.Count == 1)
            {
                item.Click += async (_, _) => await execute(profiles[0]);
                return;
            }
            foreach (var profile in profiles)
            {
                var pick = new MenuItem { Header = profile.Label };
                pick.Click += async (_, _) => await execute(profile);
                item.Items.Add(pick);
            }
        }
    }

    private void Add_Click(object sender, RoutedEventArgs e) => AddVpsServer();

    internal void AddVpsServer()
    {
        if (!ready || !IsEnabled || VpsDetails.Content is ManagedServerViewModel { IsDraft: true }) return;
        var server = CreateServer();
        server.IsDraft = true;
        ShowDetails(server);
    }

    private async void SaveServer_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ManagedServerViewModel server }) await ConfirmServerAsync(server);
    }

    private async void CardSsh_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ManagedServerViewModel server }) await ToggleCardSshAsync(server);
    }

    private async Task ToggleCardSshAsync(ManagedServerViewModel server)
    {
        if (!server.IsSshConnected && (server.IsDraft || server.IsDirty))
        {
            if (server.IsDraft && string.IsNullOrEmpty(server.ServerSshPassword))
            {
                dialogs.ShowWarning("Введите пароль SSH.");
                return;
            }
            if (!await ConfirmServerAsync(server)) return;
        }
        await server.ToggleSshCommand.ExecuteAsync(null);
    }

    internal async Task<bool> ConfirmServerAsync(ManagedServerViewModel server)
    {
        if (string.IsNullOrWhiteSpace(server.ServerIp) || string.IsNullOrWhiteSpace(server.ServerSshUser))
        {
            dialogs.ShowWarning("Укажите адрес сервера и пользователя SSH.");
            return false;
        }
        if (!await SaveRecordAsync(server)) return false;
        if (server.IsDraft)
        {
            TrackServer(server);
            server.IsDraft = false;
            VpsTable.SelectedItem = server;
        }
        return true;
    }

    private async Task<bool> SaveRecordAsync(ManagedServerViewModel server, bool remove = false)
    {
        pendingWrites++;
        IsEnabled = false;
        await saveLock.WaitAsync();
        Guid? createdPassword = null;
        try
        {
            var previous = savedEntries.GetValueOrDefault(server);
            var entry = remove ? null : Entry(server);
            if (previous != entry)
            {
                var next = servers.Where(row => row != server || !remove)
                    .Select(row => row == server ? entry! : savedEntries[row]).ToList();
                if (previous is null && entry is not null) next.Add(entry);
                if (entry is { SshCredentialId: { } id } && server.PendingSshPassword is { } password)
                {
                    sshPasswords.Save(id, password);
                    createdPassword = id;
                }
                await config.SaveAsync(next);
                createdPassword = null;
                if (entry is null) savedEntries.Remove(server);
                else savedEntries[server] = entry;
                if (previous?.SshCredentialId is { } oldId && oldId != entry?.SshCredentialId)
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

    private async Task RemoveAsync(ManagedServerViewModel server)
    {
        if (!ready || !servers.Contains(server) || !server.IsNotBusy ||
            !dialogs.ShowYesNo("Убрать запись из списка серверов на этом ПК? Служба и подключения на сервере продолжат работать.", "Убрать из списка")) return;
        if (!await SaveRecordAsync(server, remove: true)) return;
        server.PropertyChanged -= ServerChanged;
        server.DisconnectSsh();
        servers.Remove(server);
    }

    public void Dispose()
    {
        foreach (var server in servers) server.DisconnectSsh();
        editorLock?.Dispose();
        editorLock = null;
    }
}
