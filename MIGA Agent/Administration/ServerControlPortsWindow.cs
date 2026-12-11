using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Services;
using Microsoft.Win32;
using static MIGA_Agent.Services.ServerControlPorts;
using PortRange = MIGA_Agent.Services.ServerControlPorts.Range;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class ServerControlPortsWindow : Window
{
    private readonly ISshManager ssh;
    private readonly ComboBox mode = new() { ItemsSource = new[] { "По умолчанию (10000–15000)", "Один порт", "Диапазон" } };
    private readonly TextBox start = new() { MaxLength = 5, MinWidth = 130 };
    private readonly TextBox end = new() { MaxLength = 5, MinWidth = 130 };
    private readonly StackPanel startBox;
    private readonly StackPanel endBox;
    private readonly TextBlock current = Paragraph("");
    private readonly NotificationCenter notifications;
    private readonly Button read = MakeButton("Перечитать"),
        check = MakeButton("Проверить порты"), apply = MakeButton("Применить"), close = MakeButton("Закрыть");
    private readonly Button recover = MakeButton("Восстановить"), local = MakeButton("Проверить с сервера"),
        external = MakeButton("Проверить из Windows"), export = MakeButton("Сохранить пакет обновления");
    private Result? loaded;
    private PortRange? checkedRange;
    private JsonElement? update;
    private bool pendingRecovery;
    private bool busy;

    internal bool ApplyAttempted { get; private set; }

    internal ServerControlPortsWindow(ISshManager manager, string server)
    {
        ssh = manager;
        Title = "Порты службы — " + server;
        Width = 560;
        SizeToContent = SizeToContent.Height;
        MaxHeight = SystemParameters.WorkArea.Height;
        ResizeMode = ResizeMode.CanMinimize;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var pane = new StackPanel { Margin = new Thickness(18) };
        pane.Children.Add(new TextBlock { Text = "Управляющий UDP", FontSize = 22, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 9) });
        pane.Children.Add(current);
        pane.Children.Add(Labeled("Предлагаемые управляющие UDP-порты", mode));
        startBox = Labeled("Порт / начало диапазона", start);
        endBox = Labeled("Конец диапазона", end);
        var range = new WrapPanel();
        range.Children.Add(startBox);
        range.Children.Add(endBox);
        pane.Children.Add(range);
        pane.Children.Add(Paragraph("Допустимый диапазон UDP-портов 1024–65535. Порты сессий выделяются из свободных портов вне управляющего диапазона. Порты SSH и диагностики настраиваются отдельно."));
        pane.Children.Add(Paragraph("Для записи или восстановления сначала остановите службу. Активные клиенты потеряют соединение. Просмотр и проверка не меняют состояние службы."));
        var actions = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
        foreach (Button button in new[] { read, check, apply, recover, local, external, export, close }) actions.Children.Add(button);
        pane.Children.Add(actions);
        Content = new ScrollViewer { Content = pane, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        notifications = NotificationHost.Attach(this);

        mode.SelectionChanged += (_, _) => InvalidateCheck();
        start.TextChanged += (_, _) => InvalidateCheck();
        end.TextChanged += (_, _) => InvalidateCheck();
        read.Click += async (_, _) => await LoadAsync();
        check.Click += async (_, _) => await CheckAsync();
        apply.Click += async (_, _) => await ApplyAsync();
        recover.Click += async (_, _) => await RecoverAsync();
        local.Click += async (_, _) => await ProbeAsync(false);
        external.Click += async (_, _) => await ProbeAsync(true);
        export.Click += async (_, _) => await ExportAsync();
        close.Click += (_, _) => Close();
        Closing += (_, args) => args.Cancel = busy;
        Loaded += async (_, _) => await LoadAsync();
        UpdateButtons();
    }

    private static TextBlock Paragraph(string text) => new() { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
    private static Button MakeButton(string text) => new() { Content = text, Padding = new Thickness(11, 6, 11, 6), Margin = new Thickness(0, 0, 6, 5) };

    private static StackPanel Labeled(string label, Control control)
    {
        var caption = new Label { Content = label, Target = control, Padding = new Thickness(0, 0, 0, 4) };
        var stack = new StackPanel { Margin = new Thickness(0, 0, 10, 10) };
        stack.Children.Add(caption);
        stack.Children.Add(control);
        return stack;
    }

    private void UpdateButtons()
    {
        startBox.Visibility = mode.SelectedIndex > 0 ? Visibility.Visible : Visibility.Collapsed;
        endBox.Visibility = mode.SelectedIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
        mode.IsEnabled = start.IsEnabled = end.IsEnabled = !busy && loaded?.CanChange == true;
        read.IsEnabled = close.IsEnabled = !busy;
        check.IsEnabled = !busy && loaded?.CanChange == true;
        apply.IsEnabled = !busy && checkedRange.HasValue && loaded is { Active: false, CanChange: true } && !pendingRecovery;
        recover.Visibility = pendingRecovery ? Visibility.Visible : Visibility.Collapsed;
        recover.IsEnabled = !busy;
        local.IsEnabled = external.IsEnabled = !busy && loaded?.Active == true;
        export.IsEnabled = !busy && !pendingRecovery && update.HasValue;
    }

    private void InvalidateCheck()
    {
        checkedRange = null;
        UpdateButtons();
    }

    private async Task WithStatusAsync(string message, Func<Task> work, string? transportFailure = null)
    {
        busy = true;
        const string title = "Управляющие порты";
        var progress = notifications.ShowProgress(title);
        notifications.UpdateProgress(progress, title, message);
        UpdateButtons();
        try { await work(); }
        catch (Exception error)
        {
            checkedRange = null;
            if (transportFailure is not null) { loaded = null; update = null; current.Text = "Текущее состояние сервера не подтверждено."; }
            Notify((transportFailure ?? "Операция по SSH не завершилась.") + "\n" + error.Message, NotificationKind.Error);
        }
        finally
        {
            notifications.Dismiss(progress);
            busy = false;
            UpdateButtons();
        }
    }

    private void Notify(string message, NotificationKind kind = NotificationKind.Information) =>
        notifications.Show("Управляющие порты", message, kind);

    private async Task LoadAsync()
    {
        current.Text = "Фактические управляющие UDP-порты ещё не подтверждены.";
        loaded = null;
        checkedRange = null;
        pendingRecovery = false;
        update = null;
        await WithStatusAsync("Читаем настройки сервера…", async () =>
        {
            Result reply = await ExecuteAsync(ssh, "read");
            if (reply.Status == "pending")
            {
                pendingRecovery = true;
                current.Text = "Незавершённое изменение портов. Служба " + (reply.Active ? "работает." : "остановлена.");
                Notify("Восстановление выполняется при остановленной службе. Журнал сохранён в " + reply.Backup);
                return;
            }
            if (reply.Status != "loaded") { Notify(Failure(reply), NotificationKind.Error); return; }
            loaded = reply;
            update = reply.Update is { ValueKind: JsonValueKind.Object } value ? value : null;
            var ports = new PortRange(reply.Start, reply.End);
            current.Text = $"Текущие порты UDP {ports}. Служба {(reply.Active ? "работает" : "остановлена")}. " +
                $"Для сессий требуется резерв из {reply.Required} портов.";
            start.Text = reply.Start.ToString(CultureInfo.InvariantCulture);
            end.Text = reply.End.ToString(CultureInfo.InvariantCulture);
            mode.SelectedIndex = ports == Default ? 0 : ports.Start == ports.End ? 1 : 2;
            if (!reply.CanChange) Notify(Failure(new Result("error", "upgrade_required")), NotificationKind.Warning);
        });
    }

    private PortRange Proposal()
    {
        if (mode.SelectedIndex == 0) return Default;
        int.TryParse(start.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int first);
        int last = first;
        if (mode.SelectedIndex == 2)
            int.TryParse(end.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out last);
        return new PortRange(first, last);
    }

    private async Task CheckAsync()
    {
        if (loaded is not { CanChange: true } selected) return;
        checkedRange = null;
        PortRange ports = Proposal();
        if (!ports.IsValid)
        {
            Notify(Failure(new Result("error", "range")), NotificationKind.Warning);
            UpdateButtons();
            return;
        }
        await WithStatusAsync("Проверяем занятость UDP-портов и резерв…", async () =>
        {
            Result reply = await ExecuteAsync(ssh, "check", selected.Digest, ports);
            if (reply.Status != "checked") { Notify(Failure(reply), NotificationKind.Error); return; }
            loaded = selected with { Active = reply.Active };
            if (ports != new PortRange(selected.Start, selected.End)) checkedRange = ports;
            Notify($"UDP {ports} свободен. Вне диапазона доступно {reply.Free} портов при требуемом резерве {reply.Required}." +
                (checkedRange is null ? " Диапазон уже настроен." : reply.Active ? " Для применения дождитесь выхода пользователей и остановите службу." : ""));
        });
    }

    private async Task ApplyAsync()
    {
        if (checkedRange is not { } ports || loaded is not { Active: false, CanChange: true } selected) return;
        if (!MessageDialog.Confirm(this, $"Изменить управляющие порты на UDP {ports}?\n\n" +
            "Служба останется остановленной. Существующие профили используют прежний диапазон. " +
            "Перед запуском сохраните пакет обновления портов и передайте его владельцам профилей. " +
            "Пакет сохранит идентификаторы, ключи и правила профилей.\n\nПроверки с сервера и из Windows доступны отдельно после запуска.",
            "Подтвердить изменение портов", defaultYes: false)) return;

        checkedRange = null;
        ApplyAttempted = true;
        update = null;
        await WithStatusAsync("Повторно проверяем порты. Применяем конфигурацию…", async () =>
        {
            Result reply = await ExecuteAsync(ssh, "apply", selected.Digest, ports);
            loaded = null;
            pendingRecovery = reply.Status == "rollback_failed" || reply.Reason == "journal";
            switch (reply.Status)
            {
                case "applied":
                    current.Text = $"Текущие порты UDP {ports}.";
                    update = reply.Update;
                    Notify("Конфигурация сохранена. Служба осталась остановленной. Сохраните пакет обновления портов.");
                    break;
                case "rolled_back":
                    Notify(Failure(reply) + "\nПрежняя конфигурация и исходное состояние службы проверены.", NotificationKind.Warning);
                    break;
                case "rollback_failed":
                    Notify(Failure(reply) + "\nОткат не подтверждён. Проверьте службу перед повтором." +
                        (reply.Backup is null ? "" : "\nРезервная копия сохранена в " + reply.Backup), NotificationKind.Error);
                    break;
                default:
                    if (reply.Status == "unchanged") Notify("Диапазон уже настроен.");
                    else Notify(Failure(reply), NotificationKind.Error);
                    break;
            }
        }, "Результат не получен по SSH. Перечитайте настройки сервера перед повтором.");
    }

    private async Task RecoverAsync()
    {
        await WithStatusAsync("Восстанавливаем прежнюю конфигурацию…", async () =>
        {
            Result reply = await ExecuteAsync(ssh, "recover");
            if (reply.Status is "rolled_back" or "nothing_to_recover")
            {
                pendingRecovery = false;
                Notify("Состояние подтверждено. Перечитайте конфигурацию сервера.");
            }
            else Notify(Failure(reply), NotificationKind.Error);
        });
    }

    private async Task ProbeAsync(bool fromWindows)
    {
        if (loaded is not { Active: true, Host: { } host } selected) return;
        await WithStatusAsync(fromWindows ? "Проверяем UDP из Windows…" : "Проверяем UDP с самого сервера…", async () =>
        {
            if (fromWindows)
            {
                await ProbeFromWindowsAsync(ssh, host, selected.Start);
                Notify("Получен UDP-ответ с этого ПК. VPN-сессия и подключение клиентов отдельно не проверены.");
            }
            else
            {
                Result reply = await ExecuteAsync(ssh, "probe");
                if (reply.Status == "verified_local")
                    Notify("Получен локальный UDP-ответ с самого сервера. Для проверки внешнего пути запустите проверку из Windows.");
                else Notify(Failure(reply), NotificationKind.Error);
            }
        });
    }

    private async Task ExportAsync()
    {
        if (update is not { ValueKind: JsonValueKind.Object } package) return;
        var picker = new SaveFileDialog { FileName = "miga-control-ports.miga-ports", DefaultExt = ".miga-ports",
            Filter = "Обновление портов MIGA (*.miga-ports)|*.miga-ports" };
        if (picker.ShowDialog(this) != true) return;
        await WithStatusAsync("Сохраняем пакет…", async () =>
        {
            await File.WriteAllTextAsync(picker.FileName, package.GetRawText() + "\n");
            Notify("Пакет сохранён. Откройте его в настройках нужного сервера в MIGA для Windows.");
        });
    }
}
