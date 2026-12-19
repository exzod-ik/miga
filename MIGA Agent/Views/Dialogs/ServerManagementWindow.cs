using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal enum ServerManagementSection { All, Diagnostics, Settings }

internal sealed partial class ServerManagementWindow : Window
{
    private readonly ServerAdminRequest request;
    private readonly NotificationCenter notifications;
    private JsonElement settings;

    private sealed record SessionRow(string Id, string Client, string ClientKey, string Protocol, bool Active)
    {
        public string State => Active ? "Активен" : "Ожидает подключения";
    }

    internal ServerManagementWindow(ServerAdminRequest request, string host, string server, Func<string, Task>? import = null,
                                    Func<JsonElement, Task>? applyPorts = null, string? profileId = null,
                                    ServerManagementSection section = ServerManagementSection.All,
                                    Func<string, bool>? canDisconnectClient = null,
                                    Func<Guid, string, string, Task<JsonElement>>? disconnectSession = null,
                                    Func<Task<string>>? routingReport = null)
    {
        InitializeComponent();
        this.request = section == ServerManagementSection.All ? ServerAdministration.WithMutationRetries(request) : request;
        Title = (section switch
        {
            ServerManagementSection.Diagnostics => "Диагностика сервера — ",
            ServerManagementSection.Settings => "Настройки службы — ",
            _ => "Управление службой MIGA — "
        }) + server;
        notifications = NotificationHost.Attach(this);
        log.ItemsSource = new[] { "none", "error", "warning", "info", "debug" };
        if (section == ServerManagementSection.Settings)
        {
            settingsTab.Content = null;
            body.Children.Remove(tabs);
            settingsBody.Margin = new Thickness(0);
            body.Children.Add(settingsPage);
        }
        else
        {
            if (section == ServerManagementSection.Diagnostics) tabs.Items.Remove(settingsTab);
            else tools.Visibility = Visibility.Visible;
            routingTab.Content = ServerRoutingWindow.CreatePanel(routingReport, notifications, body);
            tabs.SelectionChanged += async (_, args) =>
            {
                if (args.Source == tabs && sessionsTab.IsSelected && sessions.ItemsSource == null)
                    await Run(ReadSessions, "Обновление сеансов");
            };
        }

        invitations.Click += (_, _) =>
            new ServerClientsWindow(this.request, import ?? (_ => Task.CompletedTask), server: server) { Owner = this }.ShowDialog();
        ports.Click += (_, _) =>
            new OnlineControlPortsWindow(this.request, host, applyPorts, profileId) { Owner = this }.ShowDialog();
        refresh.Click += async (_, _) => await Run(ReadOverview, "Обновление сводки");
        synchronize.Click += async (_, _) =>
        {
            if (!MessageDialog.Confirm(this, "Запустить синхронизацию часов на сервере?", Title)) return;
            await Run(async () =>
            {
                await this.request(Guid.NewGuid(), "server", "sync_time", null);
                syncResult.Text = "Запрос синхронизации принят. Обновите сводку, чтобы проверить результат.";
                syncResult.Visibility = Visibility.Visible;
            }, "Синхронизация времени");
        };
        probe.Click += async (_, _) => await Run(async () =>
        {
            udpResult.Text = "Выполняется…";
            try
            {
                var ticket = await this.request(Guid.NewGuid(), "udp_probe", "prepare", null);
                udpResult.Text = await ServerAdministration.CheckUdpAsync(host, ticket)
                    ? "Пакеты доставлены в обоих направлениях."
                    : "Ответ UDP не получен.";
            }
            catch
            {
                udpResult.Text = "Проверка не завершена.";
                throw;
            }
        }, "Проверка UDP");
        reloadSessions.Click += async (_, _) => await Run(ReadSessions, "Обновление сеансов");
        disconnect.Click += async (_, _) =>
        {
            if (sessions.SelectedItem is not SessionRow row || !CanDisconnect(row) ||
                !MessageDialog.Confirm(this, "Отключить выбранный сеанс?", Title)) return;
            await Run(async () =>
            {
                Guid id = Guid.NewGuid();
                if (disconnectSession != null) await disconnectSession(id, row.Id, row.ClientKey);
                else await this.request(id, "session", "disconnect", new Dictionary<string, object?> { ["id"] = row.Id });
                await ReadSessions();
            }, "Отключение сеанса");
        };
        sessions.SelectionChanged += (_, _) =>
        {
            disconnect.IsEnabled = sessions.SelectedItem is SessionRow row && CanDisconnect(row);
            ToolTipService.SetIsEnabled(disconnect, sessions.SelectedItem != null && !disconnect.IsEnabled);
        };
        bool CanDisconnect(SessionRow row) => canDisconnectClient?.Invoke(row.ClientKey) != false;

        reloadSettings.Click += async (_, _) => await Run(ReadSettings, "Обновление настроек");
        applySettings.Click += async (_, _) => await Run(SaveSettings, "Применение настроек");
        Loaded += async (_, _) => await Run(async () =>
        {
            var capabilities = await this.request(Guid.Empty, "client", "capabilities", null);
            if (!capabilities.TryGetProperty("management", out _))
            {
                tabs.Visibility = settingsPage.Visibility = Visibility.Collapsed;
                unsupported.Visibility = Visibility.Visible;
                return;
            }
            if (section == ServerManagementSection.All && capabilities.TryGetProperty("control_ports", out var feature) && feature.GetInt32() == 1)
                ports.Visibility = Visibility.Visible;
            if (section != ServerManagementSection.Settings) await ReadOverview();
            if (section != ServerManagementSection.Diagnostics) await ReadSettings();
        }, "Загрузка данных сервера");
    }

    private async Task Run(Func<Task> operation, string title)
    {
        if (!body.IsEnabled) return;
        body.IsEnabled = false;
        var progress = notifications.ShowProgress(title);
        try { await operation(); }
        catch (Exception error) { notifications.Show(title, SshCommandErrors.UserMessage(error), NotificationKind.Error); }
        finally
        {
            notifications.Dismiss(progress);
            body.IsEnabled = true;
        }
    }

    private async Task ReadOverview()
    {
        await ReadSection("status", "Служба", result =>
        {
            serviceState.Text = result.GetProperty("running").GetBoolean() ? "Запущена" : "Остановлена";
            version.Text = result.GetProperty("version").GetString();
            sessionCount.Text = $"{result.GetProperty("sessions")} из {result.GetProperty("max_sessions")}";
        }, serviceState, version, sessionCount);
        await ReadSection("network", "Сеть", result =>
        {
            networkInterface.Text = result.GetProperty("interface").GetString();
            udpErrors.Text = $"Приём — {result.GetProperty("udp_receive_errors")}, отправка — {result.GetProperty("udp_send_errors")}";
            tunErrors.Text = $"Чтение — {result.GetProperty("tun_read_errors")}, запись — {result.GetProperty("tun_write_errors")}";
        }, networkInterface, udpErrors, tunErrors);
        syncResult.Visibility = Visibility.Collapsed;
        await ReadSection("time", "Время сервера", result =>
        {
            serverTime.Text = DateTimeOffset.FromUnixTimeSeconds(result.GetProperty("unix_time").GetInt64())
                .ToString("dd.MM.yyyy  HH:mm:ss", CultureInfo.InvariantCulture);
            ntp.Text = result.GetProperty("ntp_synchronized").ValueKind switch
            {
                JsonValueKind.True => "Подтверждена",
                JsonValueKind.False => "Не подтверждена",
                _ => "Состояние недоступно"
            };
            syncResult.Text = result.GetProperty("sync_request").GetString() switch
            {
                "running" => "Запрос выполняется.",
                "requested" => "Команда синхронизации выполнена.",
                "failed" => "Команда синхронизации завершилась с ошибкой.",
                _ => ""
            };
            syncResult.Visibility = syncResult.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        }, serverTime, ntp);
    }

    private async Task ReadSection(string operation, string title, Action<JsonElement> display, params TextBlock[] values)
    {
        if (!IsVisible) return;
        try { display(await request(Guid.Empty, "server", operation, null)); }
        catch (Exception error)
        {
            foreach (var value in values) value.Text = "—";
            values[0].Text = "Нет данных";
            notifications.Show(title, SshCommandErrors.UserMessage(error), NotificationKind.Error);
        }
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
                rows.Add(new(row.GetProperty("id").GetString() ?? "", client, ProtocolInvitation.ParseClientId(client),
                    row.GetProperty("protocol").GetString() ?? "", row.GetProperty("state").GetString() == "active"));
            }
            cursor = result.GetProperty("next").GetString();
            if (cursor is not null && (!cursors.Add(cursor) || cursors.Count > 512)) throw new InvalidDataException();
        } while (cursor is not null);
        sessions.ItemsSource = rows;
        sessionHeading.Text = $"Открытые сеансы ({rows.Count})";
        emptySessions.Text = "Открытых сеансов нет.";
        emptySessions.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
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
