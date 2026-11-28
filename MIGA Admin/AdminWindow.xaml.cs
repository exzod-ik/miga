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

public partial class AdminPanel : UserControl, IDisposable
{
    private readonly IDialogService dialogs;
    private readonly AdminConfigService config;
    private readonly ObservableCollection<ManagedServerViewModel> servers = new();
    private readonly AdminServerAutosave autosave;
    private readonly Func<string, Task<bool>> importInvitation;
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
        new(server.ConnectionName, server.ServerIp, server.ServerSshUser, server.VerifiedManagement);

    public AdminPanel(IDialogService dialogs, NotificationCenter notifications, Func<string, Task<bool>> importInvitation,
        AdminConfigService? config = null)
    {
        InitializeComponent();
        this.dialogs = dialogs;
        this.importInvitation = importInvitation;
        this.config = config ?? new AdminConfigService();
        autosave = new AdminServerAutosave(entries => this.config.SaveAsync(entries), () => { foreach (var server in servers) server.MarkClean(); }, _ => dialogs.ShowError("Не удалось сохранить список серверов. Изменения остаются в окне; повторите сохранение."));
        Tabs.ItemsSource = servers;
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

    private void Tabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.OriginalSource != Tabs) return;
        _ = Dispatcher.InvokeAsync(() =>
        {
            if (Tabs.SelectedItem is { } item && Tabs.ItemContainerGenerator.ContainerFromItem(item) is TabItem tab)
                tab.BringIntoView();
        }, System.Windows.Threading.DispatcherPriority.Loaded);
    }

    private async Task LoadAsync()
    {
        string legacy = Path.Combine(AppContext.BaseDirectory, "config.json");
        foreach (var entry in await config.LoadAsync(legacy))
        {
            var server = CreateServer();
            server.ConnectionName = entry.Name;
            server.ServerIp = entry.Host;
            server.ServerSshUser = entry.User;
            server.VerifiedManagement = entry.VerifiedManagement;
            server.MarkClean();
        }
        Tabs.SelectedIndex = 0;
        ready = true;
    }

    private ManagedServerViewModel CreateServer()
    {
        var server = new ManagedServerViewModel(dialogs, new SshManager(), importInvitation);
        server.PropertyChanged += ServerChanged;
        servers.Add(server);
        Tabs.SelectedItem = server;
        return server;
    }

    private void ServerChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ManagedServerViewModel.ConnectionName) or nameof(ManagedServerViewModel.ServerIp) or nameof(ManagedServerViewModel.ServerSshUser) or nameof(ManagedServerViewModel.VerifiedManagement)) ScheduleSave();
    }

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

    private void ShowDetails(ManagedServerViewModel server)
    {
        Tabs.SelectedItem = server;
        Tabs.Visibility = BackToVps.Visibility = Visibility.Visible;
        VpsTable.Visibility = Visibility.Collapsed;
    }

    private void BackToVps_Click(object sender, RoutedEventArgs e)
    {
        Tabs.Visibility = BackToVps.Visibility = Visibility.Collapsed;
        VpsTable.Visibility = Visibility.Visible;
    }

    private void VpsRowMenu_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ManagedServerViewModel server } row) return;
        var menu = new ContextMenu { PlacementTarget = row, Placement = PlacementMode.Bottom };
        var edit = new MenuItem { Header = "Открыть управление" };
        edit.Click += (_, _) => ShowDetails(server);
        menu.Items.Add(edit);
        var remove = new MenuItem { Header = "Убрать из списка", IsEnabled = server.IsNotBusy };
        remove.Click += async (_, _) => await RemoveAsync(server);
        menu.Items.Add(remove);
        row.ContextMenu = menu;
        menu.IsOpen = true;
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
        await autosave.FlushAsync();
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
