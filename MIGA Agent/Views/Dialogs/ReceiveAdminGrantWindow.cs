using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class ReceiveAdminGrantWindow : Window
{
    private bool saved;
    internal ReceiveAdminGrantWindow(Window owner, AdminGrantInvitation invitation, Func<AdminGrantAccess, Task> save)
    {
        var endpoint = invitation.Endpoint;
        Owner = owner;
        Title = "Административное приглашение MIGA";
        Width = 530;
        MinWidth = 380;
        SizeToContent = SizeToContent.Height;
        MaxHeight = SystemParameters.WorkArea.Height;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var body = new StackPanel { Margin = new Thickness(18) };
        TextBlock AddText(string text)
        {
            var result = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8) };
            body.Children.Add(result);
            return result;
        }
        AddText($"{endpoint.Host}:{endpoint.Port}").FontWeight = FontWeights.SemiBold;
        AddText("Приглашение даёт полное управление MIGA на этом VPS после подтверждения устройства. Сверьте адрес с пригласившим администратором.");
        var label = new TextBox { Text = "Мой ПК", MaxLength = 64, Margin = new Thickness(0, 0, 0, 8) };
        body.Children.Add(new Label { Content = "Как подписать это устройство", Target = label, Padding = new Thickness(0, 0, 0, 3) });
        body.Children.Add(label);
        var status = AddText("После отправки свяжитесь с пригласившим администратором и сверяйте код по известному каналу.");
        var actions = new WrapPanel();
        body.Children.Add(actions);
        var action = new Button { Content = "Отправить запрос", Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(0, 0, 8, 0) };
        actions.Children.Add(action);
        actions.Children.Add(new Button { Content = "Закрыть", IsCancel = true, Padding = new Thickness(10, 5, 10, 5) });
        Content = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        bool busy = false;
        string? request = null;
        AdminGrantMutation? submission = null;
        string? submittedLabel = null;
        Closing += (_, args) => args.Cancel = busy;
        action.Click += async (_, _) =>
        {
            string deviceLabel = submittedLabel ?? label.Text.Trim();
            if (deviceLabel.Length == 0 || deviceLabel.Any(char.IsControl))
            {
                status.Text = "Введите видимое имя устройства.";
                return;
            }
            busy = true;
            body.IsEnabled = false;
            try
            {
                var key = AdminDeviceKey.LoadOrCreate(ManagedServerViewModel.GrantKeyPath(endpoint));
                using var client = new AdminGrantClient(endpoint.Address, endpoint.Pin, endpoint.Installation, key);
                JsonElement response;
                if (request == null)
                {
                    string labelId = Convert.ToHexString(SHA256.HashData(UserPackageCodec.Utf8.GetBytes(deviceLabel)));
                    submission = client.OpenMutation(ManagedServerViewModel.GrantJournalPath, $"receive:{invitation.Id}:{labelId}",
                        "invite_submit", JsonSerializer.SerializeToUtf8Bytes(new { invitation = invitation.Id, token = invitation.Token, label = deviceLabel }));
                    submittedLabel = deviceLabel;
                    label.IsReadOnly = true;
                    response = await submission.ExecuteAsync();
                }
                else
                {
                    response = await client.ExecuteAsync("invite_status", Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)),
                        JsonSerializer.SerializeToUtf8Bytes(new { request }));
                }
                string id = response.GetProperty("id").GetString() ?? "";
                if (!AdminGrantWindow.IsId(id) || request != null && request != id)
                    throw new InvalidDataException("VPS вернул неверный идентификатор запроса.");
                request = id;
                string? state = response.GetProperty("state").GetString();
                if (state == "pending")
                {
                    string? code = response.GetProperty("code").GetString();
                    if (code is not { Length: 8 } || !code.All(char.IsAsciiDigit)) throw new InvalidDataException();
                    status.Text = $"Ожидает подтверждения. Код {code}. Сверьте код с администратором, затем проверьте состояние.";
                    action.Content = "Проверить подтверждение";
                }
                else if (state == "approved")
                {
                    string? actor = response.GetProperty("grant_id").GetString();
                    if (actor == null || !AdminGrantWindow.IsId(actor)) throw new InvalidDataException();
                    await save(new(endpoint.Host, endpoint.Port, endpoint.Installation, endpoint.Pin, actor));
                    submission?.Complete();
                    saved = true;
                }
                else if (state is "rejected" or "expired" or "closed" or "revoked")
                {
                    submission?.Complete();
                    action.IsEnabled = false;
                    status.Text = state switch
                    {
                        "expired" => "Срок запроса истёк.",
                        "revoked" => "Административный доступ отозван.",
                        _ => "Запрос закрыт администратором."
                    };
                }
                else throw new InvalidDataException("Состояние запроса не распознано.");
            }
            catch (AdminGrantRefusedException error) when (error.Code is "invalid_invitation" or "invitation_unavailable" or "installation_removed")
            {
                action.IsEnabled = false;
                status.Text = "Приглашение недоступно. Попросите администратора проверить его или выдать новое.";
            }
            catch (Exception)
            {
                status.Text = "Не удалось подтвердить результат. Проверьте доступность VPS и повторите действие с тем же приглашением.";
            }
            finally
            {
                busy = false;
                body.IsEnabled = true;
                if (saved) DialogResult = true;
            }
        };
    }

    internal bool ShowInvitation() => ShowDialog() == true && saved;
}
