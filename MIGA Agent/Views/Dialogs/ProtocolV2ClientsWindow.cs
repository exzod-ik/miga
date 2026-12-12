using System.IO;
using System.Globalization;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

public sealed class ProtocolV2ClientsWindow : Window
{
    private readonly ISshManager? ssh;
    private readonly bool managedByCard;
    private readonly Action<Guid>? invitationDisplayed;
    private bool running;
    private bool issuanceInFlight;
    private bool closed;
    private readonly ServerAdminRequest request;
    private readonly Func<string, Task> applyInvitation;
    private readonly Func<IReadOnlySet<string>, Task>? syncLocalInvitations;
    private readonly ListBox clients = new()
    {
        HorizontalContentAlignment = HorizontalAlignment.Stretch,
        MaxHeight = double.PositiveInfinity
    };
    private readonly TextBlock emptyList = new()
    {
        Text = "Приглашений пока нет", HorizontalAlignment = HorizontalAlignment.Center,
        VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false, Visibility = Visibility.Collapsed
    };
    private readonly TextBox maxSessions = new() { Text = "64", Width = 80 };
    private readonly TextBox name = new();
    private readonly TextBox limit = new() { Text = "1", Width = 96, HorizontalAlignment = HorizontalAlignment.Left };
    private readonly CheckBox role = new() { Content = "Администратор сервера", IsChecked = false };
    private readonly StackPanel roleField = new() { Margin = new Thickness(0, 8, 0, 0), Visibility = Visibility.Collapsed };
    private readonly TextBlock roleHint = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) };
    private ServerAdminChannel? observedChannel;
    private string? roleRestriction;
    private readonly TextBlock clientIdentity = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8) };
    private bool supportsClientRoles;
    private ulong? settingsRevision;
    private bool modern;
    private bool idempotentIssuance;
    private readonly NotificationCenter notifications;
    private readonly Grid root = new() { Margin = new Thickness(16) };
    private readonly WrapPanel actions = new() { Margin = new Thickness(0, 8, 0, 4) };
    private readonly List<Button> selectedActions = [];
    private Button create = null!;
    private readonly TextBlock editorTitle = new() {Text = "Новое приглашение", FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 6)};
    private sealed record ClientRow(string Id, string Name, uint Limit, int Sessions, string Role, ulong? Revision, bool HasDetails = true)
    {
        public string Display => !HasDetails ? $"ID {Id} — сведения недоступны" : $"{Name} — подключений: {Sessions}, лимит: {(Limit == 0 ? "общий лимит сервера" : Limit.ToString(CultureInfo.InvariantCulture))}" +
            (Role == "admin" ? " · Администратор сервера" : " · Пользователь");
    }

    public ProtocolV2ClientsWindow(ISshManager ssh, Func<string, Task> applyInvitation, bool sharing = false, string? server = null, Func<Task>? connectThisDevice = null,
        Func<IReadOnlySet<string>, Task>? syncLocalInvitations = null)
        : this(ServerAdministration.ViaSsh(ssh), applyInvitation, sharing, server, connectThisDevice, syncLocalInvitations, ssh)
    {
    }

    internal ProtocolV2ClientsWindow(ServerAdminRequest request, Func<string, Task> applyInvitation, bool sharing = false, string? server = null,
        Func<Task>? connectThisDevice = null, Func<IReadOnlySet<string>, Task>? syncLocalInvitations = null,
        ISshManager? ssh = null, bool managedByCard = false, Action<Guid>? invitationDisplayed = null)
    {
        this.ssh = ssh;
        this.managedByCard = managedByCard;
        this.invitationDisplayed = invitationDisplayed;
        Closing += (_, args) => args.Cancel |= issuanceInFlight;
        Closed += (_, _) => closed = true;
        this.request = managedByCard ? request : ServerAdministration.WithMutationRetries(request);
        this.applyInvitation = applyInvitation;
        this.syncLocalInvitations = syncLocalInvitations;
        Title = sharing ? "Поделиться — создать приглашение для устройства" : "Приглашения" + (string.IsNullOrWhiteSpace(server) ? "" : " — " + server);
        Width = 960;
        Height = 430;
        MinWidth = 850;
        MinHeight = 365;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition());
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Content = root;

        var settings = new WrapPanel { Margin = new Thickness(0, 0, 0, 12) };
        settings.Children.Add(new Label { Content = "Максимум подключений сервера (1–512)", Target = maxSessions, VerticalAlignment = VerticalAlignment.Center, Padding = new Thickness(0, 0, 8, 0) });
        maxSessions.Margin = new Thickness(0, 0, 8, 0);
        settings.Children.Add(maxSessions);
        var saveSettings = new Button { Content = "Сохранить лимит сервера", Padding = new Thickness(12, 5, 12, 5) };
        saveSettings.Click += async (_, _) => await RunAsync(SaveSettingsAsync);
        settings.Children.Add(saveSettings);
        root.Children.Add(settings);

        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(5, GridUnitType.Star) });
        Grid.SetRow(columns, 1);
        root.Children.Add(columns);
        var list = new DockPanel { Margin = new Thickness(0, 0, 14, 0) };
        columns.Children.Add(list);
        var listHeader = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
        DockPanel.SetDock(listHeader, Dock.Top);
        list.Children.Add(listHeader);
        listHeader.Children.Add(new TextBlock
        {
            Text = "Список приглашений", FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center
        });
        var refresh = new Button { ToolTip = "Обновить список" };
        refresh.SetResourceReference(StyleProperty, "CompactRefreshButtonStyle");
        AutomationProperties.SetName(refresh, "Обновить список");
        refresh.Click += async (_, _) => await RunAsync(RefreshAsync);
        listHeader.Children.Add(refresh);
        var clientText = new FrameworkElementFactory(typeof(TextBlock));
        clientText.SetBinding(TextBlock.TextProperty, new Binding(nameof(ClientRow.Display)));
        clientText.SetValue(TextBlock.TextWrappingProperty, TextWrapping.Wrap);
        clients.ItemTemplate = new DataTemplate { VisualTree = clientText };
        var clientStyle = new Style(typeof(ListBoxItem), TryFindResource(typeof(ListBoxItem)) as Style);
        clientStyle.Setters.Add(new Setter(HorizontalContentAlignmentProperty, HorizontalAlignment.Stretch));
        clients.ItemContainerStyle = clientStyle;
        ScrollViewer.SetHorizontalScrollBarVisibility(clients, ScrollBarVisibility.Disabled);
        ScrollViewer.SetVerticalScrollBarVisibility(clients, ScrollBarVisibility.Auto);
        ScrollViewer.SetCanContentScroll(clients, true);
        VirtualizingPanel.SetScrollUnit(clients, ScrollUnit.Pixel);
        if (connectThisDevice != null)
        {
            var listActions = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
            DockPanel.SetDock(listActions, Dock.Bottom);
            list.Children.Add(listActions);
            AddButton("Подключить это устройство", connectThisDevice, listActions);
        }
        var listContent = new Grid();
        listContent.Children.Add(clients);
        emptyList.SetResourceReference(TextBlock.ForegroundProperty, "TextFillColorSecondaryBrush");
        listContent.Children.Add(emptyList);
        list.Children.Add(listContent);
        clients.SelectionChanged += (_, _) =>
        {
            if (clients.SelectedItem is ClientRow row)
            {
                editorTitle.Text = row.HasDetails ? "Изменить приглашение" : "Сведения недоступны";
                name.Text = row.Name;
                limit.Text = row.HasDetails ? row.Limit.ToString(CultureInfo.InvariantCulture) : "";
                role.IsChecked = row.Role == "admin";
                clientIdentity.Text = row.Revision is { } revision ? $"ID {row.Id} · ревизия {revision}" : $"ID {row.Id}";
            }
            else
            {
                editorTitle.Text = "Новое приглашение";
                clientIdentity.Text = "";
                name.Clear();
                limit.Text = "1";
                role.IsChecked = false;
            }
            UpdateRoleEditor();
            bool editable = clients.SelectedItem is not ClientRow { HasDetails: false };
            name.IsEnabled = limit.IsEnabled = editable;
            foreach (var button in selectedActions) button.IsEnabled = clients.SelectedItem is ClientRow { HasDetails: true };
            create.Content = clients.SelectedItem == null ? "Выдать доступ" : "Новое приглашение";
        };
        var fields = new StackPanel();
        Grid.SetColumn(fields, 1);
        columns.Children.Add(fields);
        fields.Children.Add(editorTitle);
        fields.Children.Add(clientIdentity);
        var identity = new Grid();
        identity.ColumnDefinitions.Add(new ColumnDefinition());
        identity.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var nameField = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
        nameField.Children.Add(new Label { Content = "Имя устройства или получателя", Target = name, Padding = new Thickness(0, 0, 0, 4) });
        nameField.Children.Add(name);
        identity.Children.Add(nameField);
        var limitField = new StackPanel();
        limitField.Children.Add(new Label { Content = "Лимит подключений (0 — общий)", Target = limit, Padding = new Thickness(0, 0, 0, 4) });
        limit.ToolTip = "Если указан 0, действует только общий лимит сервера.";
        limitField.Children.Add(limit);
        Grid.SetColumn(limitField, 1);
        identity.Children.Add(limitField);
        fields.Children.Add(identity);
        roleField.Children.Add(role);
        roleField.Children.Add(roleHint);
        role.Checked += (_, _) => UpdateRoleEditor();
        role.Unchecked += (_, _) => UpdateRoleEditor();
        fields.Children.Add(roleField);
        fields.Children.Add(actions);
        create = AddButton("Выдать доступ", () =>
        {
            if (clients.SelectedItem == null) return AddAsync();
            clients.SelectedItem = null;
            name.Focus();
            return Task.CompletedTask;
        });
        selectedActions.Add(AddButton("Сохранить изменения", UpdateAsync));
        selectedActions.Add(AddButton("Отключить текущие сеансы…", () => SelectedAsync("disconnect")));
        selectedActions.Add(AddButton("Отозвать доступ…", () => SelectedAsync("revoke")));
        foreach (var button in selectedActions) button.IsEnabled = false;

        notifications = NotificationHost.Attach(this);
        Loaded += async (_, _) => await RunAsync(async () =>
        {
            try
            {
                var features = await this.request(Guid.Empty, "client", "capabilities", null);
                modern = features.TryGetProperty("management", out var management) && management.GetInt32() == 1;
                idempotentIssuance = features.TryGetProperty("add_request_id", out var issuance) && issuance.GetBoolean();
                if (observedChannel == null)
                {
                    supportsClientRoles = features.TryGetProperty("client_roles", out var roles) && roles.ValueKind == JsonValueKind.True;
                    if (supportsClientRoles && ssh != null)
                    {
                        try
                        {
                            var service = await this.request(Guid.Empty, "server", "status", null);
                            if (!service.GetProperty("running").GetBoolean())
                                roleRestriction = "Изменение роли по SSH доступно при запущенной службе MIGA.";
                        }
                        catch (SshCommandFailure)
                        {
                            roleRestriction = "Не удалось подтвердить доступность изменения роли по SSH.";
                        }
                    }
                    UpdateRoleEditor();
                }
            }
            catch (SshCommandFailure) when (ssh != null) { }
            settings.Visibility = modern || ssh != null ? Visibility.Visible : Visibility.Collapsed;
            await RefreshAsync();
        });
    }

    internal void ObserveChannel(ServerAdminChannel channel)
    {
        observedChannel = channel;
        supportsClientRoles = channel.Supports("client_roles");
        roleRestriction = channel.ClientRoleRestriction;
        UpdateRoleEditor();
    }

    private void UpdateRoleEditor()
    {
        bool canClearDraft = (role.IsChecked == true) != (clients.SelectedItem is ClientRow { Role: "admin" });
        roleField.Visibility = supportsClientRoles || canClearDraft ? Visibility.Visible : Visibility.Collapsed;
        role.IsEnabled = clients.SelectedItem is not ClientRow { HasDetails: false } && (roleRestriction == null || canClearDraft);
        roleHint.Text = roleRestriction ?? "";
        roleHint.Visibility = roleRestriction != null ? Visibility.Visible : Visibility.Collapsed;
    }

    private Button AddButton(string text, Func<Task> action, Panel? panel = null)
    {
        var button = new Button { Content = text, Margin = new Thickness(0, 0, 6, 4), Padding = new Thickness(10, 5, 10, 5) };
        button.Click += async (_, _) => await RunAsync(action);
        (panel ?? actions).Children.Add(button);
        return button;
    }

    private async Task RunAsync(Func<Task> action)
    {
        if (running) return;
        running = true;
        root.IsEnabled = false;
        var progress = notifications.ShowProgress("Приглашения");
        try { await action(); }
        catch (Exception error) { notifications.Show("Приглашения", SshCommandErrors.UserMessage(error), NotificationKind.Error); }
        finally
        {
            notifications.Dismiss(progress);
            running = false;
            root.IsEnabled = true;
        }
    }

    private async Task RefreshAsync()
    {
        await RefreshClientsAsync();
        if (modern || ssh != null)
        {
            var configuration = await request(Guid.Empty, "settings", "get", null);
            settingsRevision = configuration.TryGetProperty("revision", out var currentRevision) ? currentRevision.GetUInt64() : null;
            maxSessions.Text = configuration.GetProperty("max_sessions").GetInt32().ToString(CultureInfo.InvariantCulture);
        }
    }

    private async Task RefreshClientsAsync(bool syncInvitations = true)
    {
        var rows = new List<ClientRow>();
        var activeIds = syncInvitations && syncLocalInvitations != null ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) : null;
        var cursors = new HashSet<string>(StringComparer.Ordinal);
        string? cursor = null;
        do
        {
            var response = await request(Guid.Empty, "client", "list",
                cursor is null ? null : new Dictionary<string, object?> { ["after"] = cursor });
            bool legacy = cursor is null && response.ValueKind == JsonValueKind.Array;
            var page = legacy ? response : response.GetProperty("clients");
            foreach (var item in page.EnumerateArray())
            {
                string id = item.GetProperty("id").GetString() ?? "";
                activeIds?.Add(ProtocolV2Invitation.ParseClientId(id));
                if (item.TryGetProperty("name_unavailable", out _))
                {
                    rows.Add(new(id, "", 0, 0, "", null, HasDetails: false));
                    continue;
                }
                string label = item.TryGetProperty("name", out var clientName) ? clientName.GetString() ?? "" :
                    System.Text.Encoding.UTF8.GetString(ServerAdministration.DecodeBase64Url(item.GetProperty("name_b64").GetString() ?? ""));
                rows.Add(new(id, label, item.GetProperty("limit").GetUInt32(),
                    item.GetProperty("sessions").GetInt32(),
                    item.TryGetProperty("role", out var clientRole) ? clientRole.GetString() ?? "user" : "user",
                    item.TryGetProperty("revision", out var revision) ? revision.GetUInt64() : null));
            }
            cursor = legacy ? null : response.GetProperty("next").GetString();
            if (cursor is not null && !cursors.Add(cursor)) throw new InvalidDataException();
        }
        while (cursor is not null);
        rows = rows.OrderBy(row => row.Name, StringComparer.Ordinal).ToList();
        string? selectedId = (clients.SelectedItem as ClientRow)?.Id;
        clients.ItemsSource = rows;
        emptyList.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (selectedId != null) clients.SelectedItem = rows.FirstOrDefault(row => row.Id == selectedId);
        if (syncLocalInvitations is { } sync && activeIds != null) await sync(activeIds);
    }

    private async Task SaveSettingsAsync()
    {
        if (!int.TryParse(maxSessions.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int count) || count is < 1 or > 512)
            throw new InvalidDataException();
        var patch = new Dictionary<string, object?> { ["max_sessions"] = count };
        if (settingsRevision.HasValue) patch["revision"] = settingsRevision.Value;
        await request(modern ? Guid.NewGuid() : Guid.Empty, "settings", "set", patch);
        await RefreshAsync();
    }

    private Dictionary<string, object?> Options(ClientRow? row = null)
    {
        if (string.IsNullOrWhiteSpace(name.Text) || name.Text.Length > 256 || name.Text.Contains('\0') ||
            !uint.TryParse(limit.Text, NumberStyles.None, CultureInfo.InvariantCulture, out uint count))
            throw new InvalidDataException();
        var fields = new Dictionary<string, object?>();
        if (row is null || row.Name != name.Text) fields["name"] = name.Text;
        if (row is null || row.Limit != count) fields["limit"] = count;
        string selectedRole = role.IsChecked == true ? "admin" : "user";
        if ((row is null && selectedRole == "admin") || (row is not null && row.Role != selectedRole))
        {
            if (roleRestriction != null) throw new ServerAdminAccessException(roleRestriction);
            fields["role"] = selectedRole;
        }
        return fields;
    }

    private async Task AddAsync()
    {
        Guid id = managedByCard || modern || idempotentIssuance || ssh == null ? Guid.NewGuid() : Guid.Empty;
        bool administrative = role.IsChecked == true;
        var options = Options();
        JsonElement result;
        issuanceInFlight = true;
        try { result = await request(id, "client", "add", options); }
        finally { issuanceInFlight = false; }
        string value = ProtocolV2Invitation.ReadIssuedInvitation(result);
        ProtocolV2Invitation.Parse(value);
        if (closed) return;

        clients.SelectedItem = null;
        var invitation = new InvitationWindow(applyInvitation, true, value, true, administrative) { Owner = this };
        invitation.ContentRendered += (_, _) => invitationDisplayed?.Invoke(id);
        invitation.ShowDialog();
        await RefreshAsync();
    }

    private async Task UpdateAsync()
    {
        if (clients.SelectedItem is not ClientRow { HasDetails: true } row) return;
        var patch = Options(row);
        if (patch.Count == 0) return;
        patch["id"] = row.Id;
        if (row.Revision.HasValue) patch["revision"] = row.Revision.Value;
        await MutateSelectionAsync("update", patch, patch);
    }

    private async Task SelectedAsync(string operation)
    {
        if (clients.SelectedItem is not ClientRow { HasDetails: true } row) return;
        if (!MessageDialog.Confirm(this, operation == "revoke"
            ? "Отозвать доступ и закрыть все его подключения? Повторный вход по этому приглашению станет невозможен."
            : "Отключить текущие сеансы? Устройство сможет подключиться снова.", Title)) return;
        var fields = new Dictionary<string, object?> { ["id"] = row.Id };
        if (operation == "revoke" && row.Revision.HasValue) fields["revision"] = row.Revision.Value;
        await MutateSelectionAsync(operation, fields, OptionsForDraft(row));
    }

    private Dictionary<string, object?> OptionsForDraft(ClientRow row)
    {
        var draft = new Dictionary<string, object?>();
        if (name.Text != row.Name) draft["name"] = name.Text;
        if (limit.Text != row.Limit.ToString(CultureInfo.InvariantCulture)) draft["limit"] = limit.Text;
        if ((role.IsChecked == true) != (row.Role == "admin"))
            draft["role"] = role.IsChecked == true ? "admin" : "user";
        return draft;
    }

    private async Task MutateSelectionAsync(string operation, Dictionary<string, object?> fields,
        IReadOnlyDictionary<string, object?> draft)
    {
        try
        {
            await request(modern || ssh == null ? Guid.NewGuid() : Guid.Empty, "client", operation, fields);
        }
        catch (SshCommandFailure error) when (error.ServerErrorCode == "revision_conflict")
        {
            await RefreshClientsAsync(syncInvitations: false);
            if (clients.SelectedItem is not ClientRow { HasDetails: true } latest)
            {
                notifications.Show("Приглашения", "Приглашение больше недоступно. Проверьте обновлённый список.", NotificationKind.Warning);
                return;
            }
            if (draft.TryGetValue("name", out var editedName)) name.Text = editedName?.ToString() ?? "";
            if (draft.TryGetValue("limit", out var editedLimit)) limit.Text = Convert.ToString(editedLimit, CultureInfo.InvariantCulture) ?? "";
            if (draft.TryGetValue("role", out var editedRole)) role.IsChecked = editedRole as string == "admin";
            notifications.Show("Приглашения", $"На сервере изменилось приглашение. Актуальная ревизия {latest.Revision}. {latest.Display}. " +
                "Ваши правки сохранены в полях. Проверьте их перед повторным сохранением.", NotificationKind.Warning);
            return;
        }
        await RefreshAsync();
    }
}
