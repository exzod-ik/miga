using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class MigaAddServerWindow : Window
{
    internal enum Method { Import, Ssh }

    private (Method Method, string? Payload)? selection;
    internal string Origin { get; private set; } = "Файл .miga";

    internal MigaAddServerWindow(Window owner, Func<Window, string?>? pickFile = null, bool administration = false)
    {
        Owner = owner;
        Title = administration ? "Импорт административного приглашения" : "Добавить сервер";
        SizeToContent = SizeToContent.WidthAndHeight;
        ResizeMode = ResizeMode.NoResize;
        MaxHeight = SystemParameters.WorkArea.Height;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var actions = new ConnectionChoices { Width = 440, Margin = new Thickness(22) };
        actions.AttachBackButton(actions.GuideHeader);
        var file = actions.FileChoice;
        var paste = administration ? null : actions.PasteChoice;
        var qr = actions.QrChoice;
        var vps = administration ? null : actions.VpsChoice;
        if (administration)
        {
            actions.OwnServer.Visibility = actions.PasteChoice.Visibility = Visibility.Collapsed;
            ((System.Windows.Controls.Primitives.UniformGrid)file.Parent).Columns = 2;
        }
        Content = new ScrollViewer { Content = actions, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var notifications = NotificationHost.Attach(this);
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key != Key.Escape) return;
            e.Handled = true;
            Close();
        };

        void Finish(Method method, string? value = null, string origin = "Файл .miga")
        {
            Origin = origin;
            selection = (method, value);
            DialogResult = true;
        }

        if (paste != null) paste.Click += (_, _) =>
        {
            try { Finish(Method.Import, MigaIncomingData.ValidateQr(Clipboard.GetText()), "Из буфера"); }
            catch (Exception) { notifications.Show("Приглашение", "В буфере нет действующего приглашения MIGA.", NotificationKind.Error); }
        };
        if (vps != null) vps.Click += (_, _) => Finish(Method.Ssh);
        file.Click += async (_, _) =>
        {
            string? path = (pickFile ?? PickMigaFile)(this);
            if (path == null) return;
            actions.IsEnabled = false;
            try
            {
                string value = await ClientFileActivation.ReadSelectedFileAsync(path);
                if (IsVisible) Finish(Method.Import, value, System.IO.Path.GetExtension(path).Equals(".miga", StringComparison.OrdinalIgnoreCase) ? "Файл .miga" : "Файл");
            }
            catch (Exception error)
            {
                notifications.Show("Приглашение", error is InvalidDataException ? error.Message :
                    "Не удалось открыть данные MIGA или изображение QR-кода.", NotificationKind.Error);
            }
            finally { actions.IsEnabled = true; }
        };
        qr.Click += (_, _) =>
        {
            if (new MigaQrScanWindow(this).Read() is { } data) Finish(Method.Import, data, "QR-код");
        };
    }

    internal static string? PickMigaFile(Window owner)
    {
        var picker = new OpenFileDialog
        {
            Title = "Открыть файл с данными MIGA или QR-кодом",
            Filter = "Данные MIGA и изображения (*.miga;*.png;*.jpg;*.jpeg;*.bmp)|*.miga;*.png;*.jpg;*.jpeg;*.bmp"
        };
        return picker.ShowDialog(owner) == true ? picker.FileName : null;
    }

    internal (Method Method, string? Payload)? Read() => ShowDialog() == true ? selection : null;
}
