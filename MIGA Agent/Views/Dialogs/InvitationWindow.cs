using Microsoft.Win32;
using MIGA_Agent.Models;
using MIGA_Agent.Services;
using QRCoder;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace MIGA_Agent.Views.Dialogs;

public sealed class InvitationWindow : Window
{
    private readonly TextBox invitation = new() { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxLength = 4096 };
    private readonly Image image = new() { MaxWidth = 304, MaxHeight = 304, Stretch = Stretch.Uniform, Margin = new Thickness(0, 8, 0, 0) };

    public InvitationWindow(Func<string, Task>? apply, bool sharing, string value = "", bool openInClient = false,
        bool administrative = false)
    {
        Title = sharing ? "Поделиться приглашением MIGA" : "Применить приглашение MIGA";
        Width = sharing ? 560 : 520;
        MinWidth = 390;
        MinHeight = 255;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var instructions = new TextBlock { Text = administrative
            ? "Приглашение даёт сетевой доступ и право администрировать сервер через MIGA. Передавайте его только получателю."
            : sharing
            ? "Это приглашение даёт сетевой доступ своему владельцу, без административных прав. Для другого устройства создайте отдельное приглашение в разделе «Серверы» при наличии доступа к серверу. Правила перенаправления в приглашение не входят. Передавайте его только получателю."
            : "Вставьте приглашение для текущего подключения. Правила перенаправления сохранятся.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        invitation.Text = value;
        invitation.IsReadOnly = sharing && value.Length > 0;
        var actions = new WrapPanel();
        Panel panel;
        if (sharing)
        {
            MaxHeight = Math.Max(MinHeight, SystemParameters.WorkArea.Height);
            SizeToContent = SizeToContent.Height;
            invitation.Height = 100;
            actions.Margin = new Thickness(0, 8, 0, 0);
            instructions.Margin = new Thickness(0, 0, 0, 12);
            var sharePanel = new StackPanel { Margin = new Thickness(16) };
            sharePanel.Children.Add(instructions);
            sharePanel.Children.Add(invitation);
            sharePanel.Children.Add(actions);
            panel = sharePanel;
            Content = new ScrollViewer { Content = sharePanel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, PanningMode = PanningMode.VerticalOnly };
        }
        else
        {
            Height = 255;
            invitation.Padding = new Thickness(8, 5, 8, 5);
            var importPanel = new Grid { Margin = new Thickness(16, 14, 16, 14) };
            importPanel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            importPanel.RowDefinitions.Add(new RowDefinition());
            importPanel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            importPanel.Children.Add(instructions);
            Grid.SetRow(invitation, 1);
            importPanel.Children.Add(invitation);
            var footer = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
            actions.VerticalAlignment = VerticalAlignment.Top;
            DockPanel.SetDock(actions, Dock.Left);
            footer.Children.Add(actions);
            Grid.SetRow(footer, 2);
            importPanel.Children.Add(footer);
            panel = importPanel;
            Content = importPanel;
        }
        var notifications = NotificationHost.Attach(this);
        void Notify(string message, NotificationKind kind = NotificationKind.Success) =>
            notifications.Show("Приглашение", message, kind);
        void Add(string caption, Func<Task> action)
        {
            var button = new Button { Content = caption, Padding = new Thickness(11, 5, 11, 5), Margin = sharing ? new Thickness(0, 0, 6, 6) : new Thickness(0, 0, 6, 0) };
            button.Click += async (_, _) =>
            {
                panel.IsEnabled = false;
                try { await action(); }
                catch (Exception error)
                {
                    Notify(error is InvalidDataException or FileNotFoundException or OperationCanceledException || openInClient && error is IOException
                        ? error.Message : "Не удалось выполнить действие. Проверьте файл, локальную службу и права администратора.", NotificationKind.Error);
                }
                finally { panel.IsEnabled = true; }
            };
            actions.Children.Add(button);
        }
        if (apply != null) Add(openInClient ? "Добавить сервер" : "Применить", async () =>
        {
            await apply(Validated());
            Notify(openInClient ? "Действие выполнено. Результат показан в MIGA." : "Приглашение сохранено, правила сохранены. Результат подключения показан в главном окне.");
        });
        if (sharing)
        {
            Add("Копировать", () => { Clipboard.SetText(Validated()); Notify("Приглашение скопировано."); return Task.CompletedTask; });
            Add("Сохранить файл…", async () =>
            {
                string payload = Validated();
                var dialog = new SaveFileDialog
                {
                    Title = "Сохранить приглашение",
                    FileName = "invitation.miga",
                    DefaultExt = ".miga",
                    Filter = "Приглашение MIGA (*.miga)|*.miga"
                };
                if (dialog.ShowDialog(this) == true)
                {
                    await File.WriteAllTextAsync(dialog.FileName, payload, new UTF8Encoding(false));
                    Notify("Приглашение сохранено. Получатель может загрузить файл или отсканировать QR.");
                }
            });
            image.Source = CreateQrBitmap(invitation.Text.Trim());
            RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.NearestNeighbor);
            panel.Children.Add(image);
        }
        invitation.TextChanged += (_, _) => image.Source = null;
        Closed += (_, _) => { invitation.Clear(); image.Source = null; };
    }

    internal static BitmapImage CreateQrBitmap(string value)
    {
        ProtocolV2Invitation.Parse(value);
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(value, QRCodeGenerator.ECCLevel.M);
        using var qr = new PngByteQRCode(data);
        using var stream = new MemoryStream(qr.GetGraphic(8));
        var bitmap = new BitmapImage();
        bitmap.BeginInit();
        bitmap.CacheOption = BitmapCacheOption.OnLoad;
        bitmap.StreamSource = stream;
        bitmap.EndInit();
        bitmap.Freeze();
        return bitmap;
    }

    private string Validated()
    {
        string value = invitation.Text.Trim();
        ProtocolV2Invitation.Parse(value);
        return value;
    }
}
