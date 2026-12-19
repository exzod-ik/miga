using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class OnlineControlPortsWindow : Window
{
    private const string Scope = "control_ports";
    private readonly StackPanel body = new() { Margin = new Thickness(16) };
    private readonly TextBox firstPort = new() { Width = 74 };
    private readonly TextBox lastPort = new() { Width = 74 };
    private readonly TextBlock current = new() { TextWrapping = TextWrapping.Wrap };
    private readonly NotificationCenter notifications;
    private NotificationEntry? progress;
    private readonly Button save;
    private readonly Button? apply;
    private readonly Func<JsonElement, Task>? applyProfile;
    private readonly ServerAdminRequest request;
    private readonly Func<Guid?>? readPendingOperation;
    private readonly Func<(string Host, string? ProfileId)> controlEntryTarget;
    private long revision;
    private Guid? pendingId;
    private Dictionary<string, object?>? pendingCommand;
    private string? packageId;

    internal OnlineControlPortsWindow(ServerAdminRequest request, string host, Func<JsonElement, Task>? applyProfile,
        string? profileId = null, Func<Guid?>? readPendingOperation = null,
        Func<(string Host, string? ProfileId)>? readControlEntryTarget = null)
    {
        this.request = request;
        this.readPendingOperation = readPendingOperation;
        controlEntryTarget = readControlEntryTarget ?? (() => (host, profileId));
        this.applyProfile = applyProfile;
        Title = "Управляющие порты MIGA — " + host;
        Width = 520;
        MinWidth = 440;
        MaxHeight = SystemParameters.WorkArea.Height;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        Content = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        notifications = NotificationHost.Attach(this);
        body.Children.Add(current);
        var range = new WrapPanel { Margin = new Thickness(0, 10, 0, 10) };
        range.Children.Add(new Label { Content = "Первый порт", Target = firstPort, VerticalAlignment = VerticalAlignment.Center });
        range.Children.Add(firstPort);
        range.Children.Add(new Label { Content = "Последний порт", Target = lastPort, VerticalAlignment = VerticalAlignment.Center });
        range.Children.Add(lastPort);
        body.Children.Add(range);
        var actions = new WrapPanel();
        body.Children.Add(actions);
        Add(actions, "Обновить", Refresh);
        Add(actions, "Проверить", async () =>
        {
            var result = await request(Guid.Empty, Scope, "check", ReadRange());
            Notify($"Диапазон доступен. Резерв портов для сеансов: {result.GetProperty("available")}.");
        });
        Add(actions, "Сменить диапазон…", async () =>
        {
            var fields = ReadRange();
            fields["revision"] = revision;
            if (!MessageDialog.Confirm(this, "Сменить управляющие порты после проверки входа через новый диапазон?", Title))
                return;
            if (pendingCommand == null || !pendingCommand.SequenceEqual(fields))
            {
                pendingCommand = fields;
                pendingId = Guid.NewGuid();
            }
            var response = await request(pendingId!.Value, Scope, "begin", fields);
            if (response.TryGetProperty("ticket", out var ticket))
            {
                if (progress is { } active)
                    notifications.UpdateProgress(active, "Управляющие порты", "Проверяется вход через новый диапазон…");
                var target = controlEntryTarget();
                await ServerAdministration.CheckUdpAsync(target.Host, ticket, confirmControlEntry: true, profileId: target.ProfileId);
            }
            await WaitForResult(response.GetProperty("id").GetString()!, response);
        });
        Add(actions, "Проверить исход", async () =>
        {
            if (pendingId is not Guid id)
            {
                await Refresh();
                if (pendingId is not Guid found)
                    return;
                id = found;
            }
            await WaitForResult(id.ToString("N"), await ReadStatus(id.ToString("N")));
        });
        save = Add(actions, "Сохранить пакет…", async () =>
        {
            var picker = new SaveFileDialog
            {
                FileName = "miga-control-ports.miga-ports", DefaultExt = ".miga-ports",
                Filter = "Обновление портов MIGA (*.miga-ports)|*.miga-ports"
            };
            if (picker.ShowDialog(this) == true)
                await File.WriteAllTextAsync(picker.FileName, (await ReadPackage()).GetRawText());
        });
        save.IsEnabled = false;
        if (applyProfile != null)
        {
            apply = Add(actions, "Обновить профиль", ApplyProfile);
            apply.IsEnabled = false;
        }
        Loaded += async (_, _) => await Run(Refresh);
    }

    private async Task<JsonElement> ReadPackage() => await request(Guid.Empty, Scope, "package",
        new Dictionary<string, object?> { ["id"] = packageId ?? throw new InvalidDataException() });

    private async Task ApplyProfile()
    {
        if (applyProfile == null || controlEntryTarget().ProfileId == null) return;
        await applyProfile(await ReadPackage());
        Notify("Новый диапазон сохранён в VPN-профиле.");
    }

    private async Task<JsonElement> ReadStatus(string id) => await request(Guid.Empty, Scope, "status",
        new Dictionary<string, object?> { ["id"] = id });

    private async Task Refresh()
    {
        var result = await request(Guid.Empty, Scope, "get", null);
        var range = result.GetProperty("control_ports");
        revision = result.GetProperty("revision").GetInt64();
        current.Text = $"Действующий диапазон: {range[0]}–{range[1]}";
        firstPort.Text = range[0].GetInt32().ToString(CultureInfo.InvariantCulture);
        lastPort.Text = range[1].GetInt32().ToString(CultureInfo.InvariantCulture);
        if (result.TryGetProperty("pending_id", out var pending))
            pendingId = Guid.ParseExact(pending.GetString()!, "N");
        else if (readPendingOperation != null)
            pendingId = readPendingOperation();
        packageId = result.TryGetProperty("package_id", out var package) ? package.GetString() : null;
        save.IsEnabled = packageId != null;
        if (apply != null) apply.IsEnabled = save.IsEnabled && controlEntryTarget().ProfileId != null;
    }

    private async Task WaitForResult(string id, JsonElement result)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        while (result.GetProperty("state").GetString() is "pending" or "confirmed")
        {
            if (watch.Elapsed >= TimeSpan.FromSeconds(35))
            {
                Notify("Смена ещё обрабатывается. Проверьте исход операции.", NotificationKind.Warning);
                return;
            }
            await Task.Delay(600);
            result = await ReadStatus(id);
        }
        pendingId = null;
        pendingCommand = null;
        await Refresh();
        if (result.GetProperty("state").GetString() == "committed")
        {
            packageId = id;
            save.IsEnabled = true;
            if (apply != null) apply.IsEnabled = controlEntryTarget().ProfileId != null;
            Notify("Новый диапазон подтверждён. Подписанный пакет готов.");
            await ApplyProfile();
        }
        else
            Notify("Смена отменена. Прежний диапазон действует.");
    }

    private Dictionary<string, object?> ReadRange()
    {
        if (!ushort.TryParse(firstPort.Text, NumberStyles.None, CultureInfo.InvariantCulture, out ushort first) ||
            !ushort.TryParse(lastPort.Text, NumberStyles.None, CultureInfo.InvariantCulture, out ushort last) ||
            first < 1024 || last < first)
            throw new InvalidDataException("Введите диапазон портов от 1024 до 65535.");
        return new() { ["first_port"] = first, ["last_port"] = last };
    }

    private Button Add(Panel panel, string label, Func<Task> operation)
    {
        var button = new Button { Content = label, Margin = new Thickness(0, 0, 6, 6), Padding = new Thickness(8, 4, 8, 4) };
        panel.Children.Add(button);
        button.Click += async (_, _) => await Run(operation);
        return button;
    }

    private async Task Run(Func<Task> operation)
    {
        if (progress != null) return;
        body.IsEnabled = false;
        var notification = notifications.ShowProgress("Управляющие порты");
        progress = notification;
        try { await operation(); }
        catch (ControlPortsProfileException error) { Notify(error.Message, NotificationKind.Error); }
        catch (Exception error) { Notify(SshCommandErrors.UserMessage(error), NotificationKind.Error); }
        finally
        {
            progress = null;
            notifications.Dismiss(notification);
            body.IsEnabled = true;
        }
    }

    private void Notify(string message, NotificationKind kind = NotificationKind.Information) =>
        notifications.Show("Управляющие порты", message, kind);
}
