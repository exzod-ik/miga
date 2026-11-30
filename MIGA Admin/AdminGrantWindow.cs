using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using MIGA_Agent.Services;
using QRCoder;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class AdminGrantWindow : Window
{
    private readonly AdminGrantClient client;
    private readonly AdminGrantAccess grant;
    private readonly string journal;
    private readonly string server;
    private readonly Action returnToVps;
    private readonly StackPanel page = new();
    private readonly TextBlock status = Paragraph("");
    private AdminGrantMutation? issueMutation;
    private AdminGrantInvitation? invitation;
    private bool busy;

    internal AdminGrantWindow(string server, AdminGrantAccess grant, AdminGrantClient client, string journal, bool issue, Action returnToVps)
    {
        this.server = server;
        this.grant = grant;
        this.client = client;
        this.journal = journal;
        this.returnToVps = returnToVps;
        Width = 580;
        Height = 490;
        MinWidth = 425;
        MinHeight = 345;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        Content = new ScrollViewer { Content = page, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(20) };
        Closing += (_, args) => args.Cancel = busy;
        if (issue) ShowIssue();
        else Loaded += async (_, _) => await RunAsync(ShowAdministratorsAsync);
    }

    private static TextBlock Paragraph(string text) => new() { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 9) };

    private void ShowPage(string title, string description)
    {
        Title = title + " — " + server;
        page.Children.Clear();
        page.Children.Add(new TextBlock { Text = title, FontSize = 23, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 7) });
        page.Children.Add(Paragraph(server));
        page.Children.Add(Paragraph(description));
        status.Text = "";
        page.Children.Add(status);
    }

    private void Button(string caption, Func<Task> action, Panel? panel = null)
    {
        var button = new Button
        {
            Content = caption, HorizontalAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(0, 0, 6, 6)
        };
        button.Click += async (_, _) => await RunAsync(action);
        (panel ?? page).Children.Add(button);
    }

    private Grid AddDeviceTable(bool showCode)
    {
        var table = new Grid { Margin = new Thickness(0, 0, 0, 12) };
        table.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        if (showCode)
            table.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        table.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        int row = AddDeviceTableRow(table);
        AddDeviceTableCell(table, row, 0, "Устройство", heading: true);
        if (showCode)
            AddDeviceTableCell(table, row, 1, "Код", heading: true);
        AddDeviceTableCell(table, row, table.ColumnDefinitions.Count - 1, "Действия", heading: true);
        page.Children.Add(table);
        return table;
    }

    private static int AddDeviceTableRow(Grid table)
    {
        int row = table.RowDefinitions.Count;
        table.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var separator = new Border { BorderThickness = new Thickness(0, 0, 0, 1) };
        separator.SetResourceReference(Border.BorderBrushProperty, SystemColors.ControlDarkBrushKey);
        Grid.SetRow(separator, row);
        Grid.SetColumnSpan(separator, table.ColumnDefinitions.Count);
        table.Children.Add(separator);
        return row;
    }

    private static void AddDeviceTableCell(Grid table, int row, int column, string value, bool heading = false)
    {
        var cell = new TextBlock
        {
            Text = value, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 7, 12, 7),
            FontWeight = heading ? FontWeights.SemiBold : FontWeights.Normal
        };
        Grid.SetRow(cell, row);
        Grid.SetColumn(cell, column);
        table.Children.Add(cell);
    }

    private static Panel AddDeviceActions(Grid table, int row)
    {
        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 5, 2, 0)
        };
        Grid.SetRow(actions, row);
        Grid.SetColumn(actions, table.ColumnDefinitions.Count - 1);
        table.Children.Add(actions);
        return actions;
    }

    private async Task RunAsync(Func<Task> work)
    {
        if (busy) return;
        busy = true;
        page.IsEnabled = false;
        status.Text = "Выполняется…";
        try { await work(); if (status.Text == "Выполняется…") status.Text = ""; }
        catch (AdminGrantRefusedException error) when (error.Code == "access_denied") { ShowRevoked(); }
        catch (AdminGrantRefusedException error) when (error.Code == "installation_removed")
        {
            ShowRevoked("Установка MIGA на этом VPS удалена. Для новой установки потребуется новый административный доступ.");
        }
        catch (AdminGrantRefusedException error)
        {
            status.Text = error.Code switch
            {
                "invitation_expired" or "request_expired" => "Срок приглашения или запроса истёк.",
                "operation_conflict" => "Сначала выясните результат предыдущей операции.",
                _ => "VPS отклонил действие. Проверьте состояние приглашения или администратора."
            };
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException or
            InvalidOperationException or JsonException or UnauthorizedAccessException or ArgumentException)
        {
            status.Text = "Не удалось подтвердить результат. Повтор действия использует тот же запрос.";
        }
        finally { busy = false; page.IsEnabled = true; }
    }

    private void ShowIssue()
    {
        ShowPage("Поделиться админкой", "Вы даёте полное управление MIGA на этом VPS. Получатель сможет остановить или удалить MIGA, приглашать администраторов и отозвать ваш административный доступ.");
        Button("Создать приглашение", IssueAsync);
        Button("Администраторы", ShowAdministratorsAsync);
    }

    private async Task IssueAsync()
    {
        issueMutation = Mutation("invite", "invite_issue", new { actor = grant.Actor });
        var issued = await issueMutation.ExecuteAsync();
        if (Text(issued, "installation") != grant.Installation)
            throw new InvalidDataException();
        invitation = new AdminGrantInvitation(grant.Endpoint, Text(issued, "id"), Text(issued, "token"),
            issued.GetProperty("expires").GetInt64());
        ShowInvitation(false);
    }

    private void ShowInvitation(bool showQr)
    {
        if (invitation is not { } ready) { ShowIssue(); return; }
        ShowPage("Приглашение готово", "Передайте приглашение своему телефону. После отправки запроса сравните код на двух устройствах.");
        var transmit = new WrapPanel();
        page.Children.Add(transmit);
        Button("Сохранить файл…", async () =>
        {
            var picker = new SaveFileDialog { FileName = "miga-admin.miga", Filter = "Приглашение MIGA (*.miga)|*.miga" };
            if (picker.ShowDialog(this) == true) await File.WriteAllTextAsync(picker.FileName, ready.Encode());
        }, transmit);
        Button("Копировать текст", () => { Clipboard.SetText(ready.Encode()); status.Text = "Приглашение скопировано."; return Task.CompletedTask; }, transmit);
        Button(showQr ? "Скрыть QR-код" : "Показать QR-код", () => { ShowInvitation(!showQr); return Task.CompletedTask; }, transmit);
        if (showQr)
        {
            using var generator = new QRCodeGenerator();
            using var data = generator.CreateQrCode(ready.Encode(), QRCodeGenerator.ECCLevel.M);
            using var qr = new PngByteQRCode(data);
            using var stream = new MemoryStream(qr.GetGraphic(6));
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.StreamSource = stream;
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.EndInit();
            bmp.Freeze();
            var image = new Image { Source = bmp, Width = 230, Height = 230, HorizontalAlignment = HorizontalAlignment.Left };
            RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.NearestNeighbor);
            page.Children.Add(image);
        }
        Button("Проверить запросы", ShowRequestsAsync);
        Button("Отменить приглашение…", async () =>
        {
            if (!Confirm("Закрыть это приглашение и все его ожидающие запросы?", "Отмена приглашения")) return;
            var operation = Mutation(ready.Id, "invite_cancel", new { actor = grant.Actor, invitation = ready.Id });
            await operation.ExecuteAsync();
            operation.Complete();
            CompleteInvitation();
            ShowIssue();
            status.Text = "Приглашение отменено.";
        });
    }

    private async Task ShowRequestsAsync()
    {
        if (invitation is not { } ready) return;
        var requests = await CallAsync("invite_pending", new { actor = grant.Actor, invitation = ready.Id });
        ShowPage("Запросы устройств", "Сравните код с кодом на телефоне через известный вам канал связи.");
        if (requests.GetArrayLength() == 0)
            page.Children.Add(Paragraph("Ожидающих запросов пока нет."));
        else
        {
            var table = AddDeviceTable(showCode: true);
            foreach (var request in requests.EnumerateArray())
            {
                string id = Text(request, "id"), device = Text(request, "device"), code = Text(request, "code"), label = Text(request, "label");
                int row = AddDeviceTableRow(table);
                AddDeviceTableCell(table, row, 0, label);
                AddDeviceTableCell(table, row, 1, code);
                var actions = AddDeviceActions(table, row);
                Button("Подтвердить…", () => DecideAsync(id, device, label, code, true), actions);
                Button("Отклонить…", () => DecideAsync(id, device, label, code, false), actions);
            }
        }
        Button("Обновить запросы", ShowRequestsAsync);
        Button("К приглашению", () => { ShowInvitation(false); return Task.CompletedTask; });
    }

    private async Task DecideAsync(string request, string device, string label, string code, bool approve)
    {
        if (!Confirm(approve
                ? $"Вы сверили на устройстве «{label}» код {code}? Подтверждение даст этому устройству полное управление MIGA."
                : $"Отклонить запрос устройства «{label}» с кодом {code}? Приглашение останется доступным.",
                approve ? "Подтвердить устройство" : "Отклонить запрос")) return;
        var mutation = Mutation(request, "invite_decide", new { actor = grant.Actor, request, device, approve });
        var reply = await mutation.ExecuteAsync();
        if (approve && !IsId(Text(reply, "grant_id"))) throw new InvalidDataException();
        mutation.Complete();
        if (approve)
        {
            CompleteInvitation();
            await ShowAdministratorsAsync();
            status.Text = "Права выданы устройству «" + label + "».";
        }
        else await ShowRequestsAsync();
    }

    private async Task ShowAdministratorsAsync()
    {
        var administrators = await CallAsync("grant_list", new { actor = grant.Actor });
        ShowPage("Администраторы MIGA", "Полное управление этим VPS имеют следующие устройства.");
        var table = AddDeviceTable(showCode: false);
        foreach (var administrator in administrators.EnumerateArray())
        {
            string id = Text(administrator, "id"), label = Text(administrator, "label");
            bool isCurrentDevice = id == grant.Actor;
            int row = AddDeviceTableRow(table);
            AddDeviceTableCell(table, row, 0, label + (isCurrentDevice ? " · Это устройство" : ""));
            if (!isCurrentDevice)
                Button("Отозвать доступ…", () => RevokeAsync(id, label), AddDeviceActions(table, row));
        }
        Button("Обновить список", ShowAdministratorsAsync);
        Button("Поделиться админкой", () => { ShowIssue(); return Task.CompletedTask; });
    }

    private async Task RevokeAsync(string target, string label)
    {
        if (!Confirm($"Отозвать управление MIGA у «{label}» на VPS «{server}»? Отзыв действует и в уже открытом сеансе.",
            "Отозвать доступ администратора")) return;
        var mutation = Mutation(target, "grant_revoke", new { actor = grant.Actor, target });
        await mutation.ExecuteAsync();
        mutation.Complete();
        await ShowAdministratorsAsync();
        status.Text = "Доступ устройства отозван.";
    }

    internal void ShowRevoked(string message = "Административный доступ этого устройства отозван.")
    {
        ShowPage("Доступ к управлению закрыт", message);
        var back = new Button { Content = "К списку", Width = 112, HorizontalAlignment = HorizontalAlignment.Left };
        back.Click += (_, _) => { Close(); returnToVps(); };
        page.Children.Add(back);
    }

    private void CompleteInvitation()
    {
        issueMutation?.Complete();
        issueMutation = null;
        invitation = null;
    }

    private bool Confirm(string text, string title) => MessageBox.Show(this, text, title,
        MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
    private AdminGrantMutation Mutation(string slot, string operation, object body) =>
        client.OpenMutation(journal, grant.Actor + ":" + slot, operation, JsonSerializer.SerializeToUtf8Bytes(body));
    private Task<JsonElement> CallAsync(string operation, object body) =>
        client.ExecuteAsync(operation, Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)), JsonSerializer.SerializeToUtf8Bytes(body));
    private static string Text(JsonElement row, string name) => row.GetProperty(name).GetString() ?? throw new InvalidDataException();
    internal static bool IsId(string value) => value.Length == 32 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
