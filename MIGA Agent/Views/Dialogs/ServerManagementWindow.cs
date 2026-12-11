using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal enum ServerManagementSection { All, Diagnostics, Settings }

internal sealed class ServerManagementWindow : Window
{
    private readonly ServerAdminRequest request;
    private readonly StackPanel body = new() { Margin = new Thickness(16) };
    private readonly NotificationCenter notifications;
    private readonly TextBlock details = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 8) };
    private readonly TextBox dns = new();
    private readonly TextBox limit = new() { Width = 72, HorizontalAlignment = HorizontalAlignment.Left };
    private readonly ComboBox log = new() { ItemsSource = new[] { "none", "error", "warning", "info", "debug" } };
    private readonly ListBox sessions = new() { DisplayMemberPath = nameof(SessionRow.Display), MinHeight = 96, MaxHeight = 160 };
    private JsonElement settings;

    private sealed record SessionRow(string Id, string Client, string ClientKey, string Protocol, bool Active)
    {
        public string Display => $"{Client} · {Protocol} · {(Active ? "активен" : "ожидает подключения")}";
    }

    internal ServerManagementWindow(ServerAdminRequest request, string host, string server, Func<string, Task>? import = null,
                                    Func<JsonElement, Task>? applyPorts = null, string? profileId = null,
                                    ServerManagementSection section = ServerManagementSection.All,
                                    Func<string, bool>? canDisconnectClient = null,
                                    Func<Guid, string, string, Task<JsonElement>>? disconnectSession = null)
    {
        this.request = section == ServerManagementSection.All ? ServerAdministration.WithMutationRetries(request) : request;
        Title = (section switch
        {
            ServerManagementSection.Diagnostics => "Диагностика сервера — ",
            ServerManagementSection.Settings => "Настройки службы — ",
            _ => "Управление службой MIGA — "
        }) + server;
        Width = 640;
        Height = 650;
        MinWidth = 430;
        MinHeight = 390;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Content = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        var tools = new WrapPanel();
        body.Children.Add(tools);
        var invitations = Add(tools, "Приглашения", () =>
        {
            new ProtocolV2ClientsWindow(this.request, import ?? (_ => Task.CompletedTask), server: server) { Owner = this }.ShowDialog();
            return Task.CompletedTask;
        });
        invitations.Visibility = section == ServerManagementSection.All ? Visibility.Visible : Visibility.Collapsed;
        Add(tools, "Состояние", () => ShowDetails("status"));
        Add(tools, "Сеть", () => ShowDetails("network"));
        Add(tools, "Время", () => ShowDetails("time"));
        Add(tools, "Синхронизировать время…", async () =>
        {
            if (!MessageDialog.Confirm(this, "Запустить синхронизацию часов на сервере?", Title)) return;
            await this.request(Guid.NewGuid(), "server", "sync_time", null);
            details.Text = "Запрос синхронизации принят. Результат доступен в разделе «Время».";
        });
        Add(tools, "Проверить UDP", async () =>
        {
            var ticket = await this.request(Guid.NewGuid(), "udp_probe", "prepare", null);
            details.Text = await ServerAdministration.CheckUdpAsync(host, ticket)
                ? "Сервер подтвердил получение UDP-пакета, клиент получил проверенный ответ."
                : "Ответ UDP не получен.";
        });
        var ports = Add(tools, "Управляющие порты…", () =>
        {
            new OnlineControlPortsWindow(this.request, host, applyPorts, profileId) { Owner = this }.ShowDialog();
            return Task.CompletedTask;
        });
        ports.Visibility = Visibility.Collapsed;
        body.Children.Add(details);

        var sessionHeading = new TextBlock { Text = "Сеансы", FontWeight = FontWeights.SemiBold };
        body.Children.Add(sessionHeading);
        body.Children.Add(sessions);
        var sessionActions = new WrapPanel();
        body.Children.Add(sessionActions);
        Add(sessionActions, "Обновить сеансы", ReadSessions);
        var disconnect = Add(sessionActions, "Отключить сеанс…", async () =>
        {
            if (sessions.SelectedItem is not SessionRow row || !CanDisconnect(row) ||
                !MessageDialog.Confirm(this, "Отключить выбранный сеанс?", Title)) return;
            Guid id = Guid.NewGuid();
            if (disconnectSession != null) await disconnectSession(id, row.Id, row.ClientKey);
            else await this.request(id, "session", "disconnect", new Dictionary<string, object?> { ["id"] = row.Id });
            await ReadSessions();
        });
        disconnect.IsEnabled = false;
        disconnect.ToolTip = "Сеансы этого приглашения можно отключить по SSH или из другого административного VPN-профиля.";
        ToolTipService.SetShowOnDisabled(disconnect, true);
        sessions.SelectionChanged += (_, _) =>
        {
            bool hasSelection = sessions.SelectedItem is SessionRow;
            disconnect.IsEnabled = sessions.SelectedItem is SessionRow row && CanDisconnect(row);
            ToolTipService.SetIsEnabled(disconnect, hasSelection && !disconnect.IsEnabled);
        };

        bool CanDisconnect(SessionRow row) => canDisconnectClient?.Invoke(row.ClientKey) != false;

        int settingsStart = body.Children.Count;
        body.Children.Add(new TextBlock { Text = "Настройки службы", FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 10, 0, 0) });
        Field("Сервер DNS (IPv4)", dns);
        Field("Уровень журналирования", log);
        Field("Максимум сеансов", limit);
        var settingActions = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
        body.Children.Add(settingActions);
        Add(settingActions, "Обновить настройки", ReadSettings);
        Add(settingActions, "Применить настройки", SaveSettings);
        if (section == ServerManagementSection.Diagnostics)
            foreach (UIElement field in body.Children.Cast<UIElement>().Skip(settingsStart)) field.Visibility = Visibility.Collapsed;
        if (section == ServerManagementSection.Settings)
            foreach (var field in new UIElement[] { tools, sessionHeading, sessions, sessionActions }) field.Visibility = Visibility.Collapsed;
        notifications = NotificationHost.Attach(this);
        Loaded += async (_, _) => await Run(async () =>
        {
            var capabilities = await this.request(Guid.Empty, "client", "capabilities", null);
            if (!capabilities.TryGetProperty("management", out _))
            {
                foreach (UIElement item in body.Children)
                    if (item != tools && item != details) item.Visibility = Visibility.Collapsed;
                foreach (UIElement item in tools.Children.Cast<UIElement>().Skip(1)) item.Visibility = Visibility.Collapsed;
                details.Text = "Эта версия сервера поддерживает управление приглашениями.";
                return;
            }
            if (section == ServerManagementSection.All && capabilities.TryGetProperty("control_ports", out var feature) && feature.GetInt32() == 1)
                ports.Visibility = Visibility.Visible;
            if (section != ServerManagementSection.Settings) await ShowDetails("status");
            if (section != ServerManagementSection.Diagnostics) await ReadSettings();
        });
    }

    private Button Add(Panel panel, string label, Func<Task> action)
    {
        var button = new Button { Content = label, Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(0, 0, 6, 4) };
        panel.Children.Add(button);
        button.Click += async (_, _) => await Run(action);
        return button;
    }

    private void Field(string label, Control input)
    {
        body.Children.Add(new Label { Content = label, Target = input });
        body.Children.Add(input);
    }

    private async Task Run(Func<Task> operation)
    {
        body.IsEnabled = false;
        var progress = notifications.ShowProgress("Управление сервером");
        try { await operation(); }
        catch (Exception error) { notifications.Show("Управление сервером", SshCommandErrors.UserMessage(error), NotificationKind.Error); }
        finally
        {
            notifications.Dismiss(progress);
            body.IsEnabled = true;
        }
    }

    private async Task ShowDetails(string operation)
    {
        var result = await request(Guid.Empty, "server", operation, null);
        details.Text = operation switch
        {
            "status" => $"Служба {(result.GetProperty("running").GetBoolean() ? "запущена" : "остановлена")}. " +
                $"Версия {result.GetProperty("version").GetString()}. Сеансов {result.GetProperty("sessions")} из {result.GetProperty("max_sessions")}.",
            "network" => $"Интерфейс {result.GetProperty("interface").GetString()}\n" +
                $"Ошибки UDP (приём / отправка): {result.GetProperty("udp_receive_errors")} / {result.GetProperty("udp_send_errors")}\n" +
                $"Ошибки TUN (чтение / запись): {result.GetProperty("tun_read_errors")} / {result.GetProperty("tun_write_errors")}",
            "time" => $"Время сервера: {DateTimeOffset.FromUnixTimeSeconds(result.GetProperty("unix_time").GetInt64()):u}\n" +
                $"Синхронизация NTP: {result.GetProperty("ntp_synchronized").ValueKind switch
                {
                    JsonValueKind.True => "подтверждена",
                    JsonValueKind.False => "не подтверждена",
                    _ => "состояние недоступно"
                }}. {result.GetProperty("sync_request").GetString() switch
                {
                    "running" => "Запрос выполняется.",
                    "requested" => "Команда синхронизации выполнена.",
                    "failed" => "Команда синхронизации завершилась с ошибкой.",
                    _ => ""
                }}",
            _ => throw new InvalidDataException()
        };
    }

    private async Task ReadSessions()
    {
        var rows = new List<SessionRow>();
        var cursors = new HashSet<string>(StringComparer.Ordinal);
        string? cursor = null;
        do
        {
            var fields = cursor is null ? null : new Dictionary<string, object?> { ["after"] = cursor };
            var result = await request(Guid.Empty, "session", "list", fields);
            foreach (var row in result.GetProperty("sessions").EnumerateArray())
            {
                string client = row.GetProperty("client_id").GetString() ?? "";
                rows.Add(new(row.GetProperty("id").GetString() ?? "", client, ProtocolV2Invitation.ParseClientId(client),
                    row.GetProperty("protocol").GetString() ?? "", row.GetProperty("state").GetString() == "active"));
            }
            cursor = result.GetProperty("next").GetString();
            if (cursor is not null && (!cursors.Add(cursor) || cursors.Count > 512)) throw new InvalidDataException();
        } while (cursor is not null);
        sessions.ItemsSource = rows;
        details.Text = rows.Count == 0 ? "Открытых сеансов нет." : $"Сеансов: {rows.Count}.";
    }

    private void DisplaySettings(JsonElement result)
    {
        settings = result;
        dns.Text = settings.GetProperty("dns_server").GetString() ?? "";
        log.SelectedItem = settings.GetProperty("log_level").GetString();
        limit.Text = settings.GetProperty("max_sessions").GetInt32().ToString(CultureInfo.InvariantCulture);
    }

    private async Task ReadSettings()
    {
        DisplaySettings(await request(Guid.Empty, "settings", "get", null));
        details.Text = settings.TryGetProperty("dns_reconcile_pending", out var pending) && pending.ValueKind == JsonValueKind.True
            ? "Сервер ещё не подтвердил применение DNS." : "";
    }

    private async Task SaveSettings()
    {
        if (settings.ValueKind != JsonValueKind.Object || log.SelectedItem is not string level ||
            !int.TryParse(limit.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int count) || count is < 1 or > 512)
            throw new InvalidDataException("Укажите лимит сеансов от 1 до 512 и уровень журналирования.");
        var changes = new Dictionary<string, object?> { ["revision"] = settings.GetProperty("revision").GetUInt64() };
        if (settings.GetProperty("dns_server").GetString() != dns.Text.Trim()) changes["dns_server"] = dns.Text.Trim();
        if (settings.GetProperty("log_level").GetString() != level) changes["log_level"] = level;
        if (settings.GetProperty("max_sessions").GetInt32() != count) changes["max_sessions"] = count;
        if (changes.Count == 1) return;
        DisplaySettings(await request(Guid.NewGuid(), "settings", "set", changes));
        details.Text = "Настройки сохранены и применены.";
    }
}
