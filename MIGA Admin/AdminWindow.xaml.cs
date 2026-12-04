using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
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
    private readonly AdminServerAutosave autosave;
    private readonly SshPasswordStore sshPasswords;
    private readonly Func<string, Task<bool>> importInvitation;
    private readonly Func<string, string, Task<bool>>? importNamedQuickProfile;
    private readonly Func<ManagedServerEntry, Task<IReadOnlyList<VpsQuickProfile>?>>? findProfiles;
    private FileStream? editorLock;
    private bool ready;
    private bool loading;

    internal bool IsBusy => loading || servers.Any(server => !server.IsNotBusy);
    internal bool HasPendingChanges => ready && autosave.HasPending;
    internal bool RecordsLoaded => ready;
    internal async Task<bool> HasVerifiedManagementAsync(string endpoint, Func<Task<string?>> readVpnFingerprint)
    {
        // Keep the current editor state, but refuse local deletion if the list on disk cannot be read.
        await config.ReadExistingAsync();
        return await AdminConfigService.MatchesManagementAsync(servers.Select(Entry), endpoint, readVpnFingerprint, SshManager.MatchesPinnedIdentity);
    }
    private static ManagedServerEntry Entry(ManagedServerViewModel server) =>
        new(server.ConnectionName, server.ServerIp, server.ServerSshUser, server.VerifiedManagement, server.SshCredentialId, server.AcceptedManagement, server.AdminGrant, server.ManagementInspectionOnly);

    public AdminPanel(IDialogService dialogs, NotificationCenter notifications, Func<string, Task<bool>> importInvitation,
        AdminConfigService? config = null,
        Func<ManagedServerEntry, Task<IReadOnlyList<VpsQuickProfile>?>>? findProfiles = null,
        Func<string, string, Task<bool>>? importNamedQuickProfile = null)
    {
        InitializeComponent();
        this.dialogs = dialogs;
        this.importInvitation = importInvitation;
        this.findProfiles = findProfiles;
        this.importNamedQuickProfile = importNamedQuickProfile;
        this.config = config ?? new AdminConfigService();
        sshPasswords = new SshPasswordStore(Path.GetFullPath(this.config.FilePath) + ".ssh-passwords", SshManager.MatchesPinnedIdentity);
        autosave = new AdminServerAutosave(entries => this.config.SaveAsync(entries), () =>
        {
            RetrySave.Visibility = Visibility.Collapsed;
            foreach (var server in servers) server.MarkClean();
        }, _ =>
        {
            RetrySave.Visibility = Visibility.Visible;
            dialogs.ShowError("Не удалось сохранить список серверов. Изменения остаются в окне. Нажмите «Повторить сохранение».");
        });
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
            dialogs.ShowWarning("Список VPS открыт в другом окне. Закройте его и снова откройте управление VPS.");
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
        foreach (var entry in await config.LoadAsync(legacy))
        {
            var server = CreateServer(entry.SshCredentialId);
            server.ConnectionName = entry.Name;
            server.ServerIp = entry.Host;
            server.ServerSshUser = entry.User;
            server.LoadManagementBinding(entry);
            server.AdminGrant = entry.AdminGrant;
            server.MarkClean();
        }
        ready = true;
    }

    private ManagedServerViewModel CreateServer(Guid? credentialId = null)
    {
        var server = new ManagedServerViewModel(dialogs, new SshManager(), importInvitation);
        server.IsCardCurrent = () => ReferenceEquals(VpsDetails.Content, server) && VpsDetails.IsVisible;
        server.ReturnToVpsList = () => { if (ReferenceEquals(VpsDetails.Content, server)) ShowVpsList(); };
        server.ConfigureSshPasswords(sshPasswords, credentialId);
        server.ConfigureQuickDevice(config.FilePath, findProfiles is null ? null : () => findProfiles(Entry(server)), importNamedQuickProfile);
        server.PropertyChanged += ServerChanged;
        servers.Add(server);
        return server;
    }

    private void ServerChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ManagedServerViewModel.ConnectionName) or nameof(ManagedServerViewModel.ServerIp) or nameof(ManagedServerViewModel.ServerSshUser) or nameof(ManagedServerViewModel.VerifiedManagement) or nameof(ManagedServerViewModel.SshCredentialId) or nameof(ManagedServerViewModel.AcceptedManagement) or nameof(ManagedServerViewModel.AdminGrant) or nameof(ManagedServerViewModel.ManagementInspectionOnly)) ScheduleSave();
        if (ready && sender is ManagedServerViewModel server && e.PropertyName == nameof(ManagedServerViewModel.VerifiedManagement))
            _ = server.RefreshQuickProfilesAsync();
    }

    internal async Task SaveReceivedGrantAsync(AdminGrantAccess grant)
    {
        await ActivateAsync();
        if (!ready || IsBusy) throw new IOException("Список VPS недоступен для записи.");
        var existing = servers.Where(server => server.AdminGrant?.Installation == grant.Installation).ToArray();
        if (existing.Length > 1 || existing.Length == 1 && existing[0].AdminGrant!.Pin != grant.Pin)
            throw new InvalidDataException("Локальная привязка этого VPS отличается от ключа приглашения.");
        var target = existing.SingleOrDefault();
        if (target == null)
        {
            target = CreateServer();
            target.ConnectionName = grant.Host;
            target.ServerIp = grant.Host;
            target.ServerSshUser = "";
        }
        target.AdminGrant = grant;
        ScheduleSave();
        await SaveAsync();
    }

    internal Task RefreshQuickProfilesAsync() => Task.WhenAll(servers.Select(server => server.RefreshQuickProfilesAsync()));

    private void ScheduleSave()
    {
        if (ready) autosave.Schedule(servers.Select(Entry));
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
        // Reserve room for the vertical scroll bar and themed list and cell padding.
        double available = Math.Max(0, e.NewSize.Width - SystemParameters.VerticalScrollBarWidth - 12 - VpsActionsColumn.Width);
        VpsUserColumn.Width = Math.Min(available, Math.Clamp(Math.Floor(available * 0.20), 96, 108));
        double flexible = available - VpsUserColumn.Width;
        VpsServerColumn.Width = Math.Floor(flexible * 0.34);
        VpsSshColumn.Width = Math.Floor(flexible * 0.30);
        VpsManagementColumn.Width = flexible - VpsServerColumn.Width - VpsSshColumn.Width;
    }

    private void ShowDetails(ManagedServerViewModel server)
    {
        VpsTable.SelectedItem = server;
        VpsDetails.Content = server;
        VpsDetailsFrame.Visibility = BackToVps.Visibility = Visibility.Visible;
        AddVps.Visibility = VpsTable.Visibility = Visibility.Collapsed;
        BackToVps.Focus();
    }

    private void BackToVps_Click(object sender, RoutedEventArgs e) => ShowVpsList();

    private void ShowVpsList()
    {
        var server = VpsDetails.Content;
        VpsDetails.Content = null;
        VpsDetailsFrame.Visibility = BackToVps.Visibility = Visibility.Collapsed;
        AddVps.Visibility = VpsTable.Visibility = Visibility.Visible;
        if (server is null) return;
        VpsTable.SelectedItem = server;
        VpsTable.ScrollIntoView(server);
        _ = Dispatcher.InvokeAsync(() =>
        {
            if (VpsTable.IsVisible && ReferenceEquals(VpsTable.SelectedItem, server) &&
                VpsTable.ItemContainerGenerator.ContainerFromItem(server) is ListViewItem row)
                row.Focus();
        }, System.Windows.Threading.DispatcherPriority.Loaded);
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
            await server.ToggleSshCommand.ExecuteAsync(null);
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
            menu.Items.Add(new MenuItem { Header = server.QuickDeviceActionText, Command = server.ConnectThisDeviceCommand,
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

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        var server = CreateServer();
        server.IsDirty = true;
        ScheduleSave();
        ShowDetails(server);
    }

    internal async Task SaveAsync()
    {
        try { await autosave.FlushAsync(); }
        catch
        {
            RetrySave.Visibility = Visibility.Visible;
            throw;
        }
    }

    private async void Save_Click(object sender, RoutedEventArgs e)
    {
        if (!ready) return;
        try { await SaveAsync(); }
        catch { dialogs.ShowError("Не удалось сохранить список серверов."); }
    }

    private async Task RemoveAsync(ManagedServerViewModel server)
    {
        if (!ready || !servers.Contains(server) || !server.IsNotBusy ||
            !dialogs.ShowYesNo("Убрать запись из списка Admin на этом ПК? Служба и подключения на VPS продолжат работать.", "Убрать из списка")) return;
        if (!server.RemoveSavedSshPassword()) return;
        server.DisconnectSsh();
        server.PropertyChanged -= ServerChanged;
        servers.Remove(server);
        ScheduleSave();
        try { await SaveAsync(); }
        catch { dialogs.ShowError("Не удалось сохранить список серверов."); }
    }

    public void Dispose()
    {
        foreach (var server in servers) server.DisconnectSsh();
        editorLock?.Dispose();
        editorLock = null;
    }
}
