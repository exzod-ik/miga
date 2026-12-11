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

    internal MigaAddServerWindow(Window owner, Func<Window, string?>? pickFile = null, bool administration = false)
    {
        Owner = owner;
        Title = administration ? "Импорт административного приглашения" : "Добавить сервер";
        SizeToContent = SizeToContent.WidthAndHeight;
        ResizeMode = ResizeMode.NoResize;
        MaxHeight = SystemParameters.WorkArea.Height;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var body = new StackPanel { Margin = new Thickness(18) };
        var actions = new StackPanel { HorizontalAlignment = HorizontalAlignment.Left };
        body.Children.Add(actions);
        Button Add(string title, int spacing = 6)
        {
            var button = new Button
            {
                Content = title,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Center,
                Padding = new Thickness(20, 6, 20, 6),
                Margin = new Thickness(0, 0, 0, spacing)
            };
            actions.Children.Add(button);
            return button;
        }
        var vps = administration ? null : Add("Новый сервер");
        var file = Add("Приглашение");
        var qr = Add("Добавить по QR", 0);
        Content = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var notifications = NotificationHost.Attach(this);
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key != Key.Escape) return;
            e.Handled = true;
            Close();
        };

        void Finish(Method method, string? value = null)
        {
            selection = (method, value);
            DialogResult = true;
        }

        if (vps != null) vps.Click += (_, _) => Finish(Method.Ssh);
        file.Click += async (_, _) =>
        {
            string? path = (pickFile ?? PickMigaFile)(this);
            if (path == null) return;
            actions.IsEnabled = false;
            try
            {
                string value = await ClientFileActivation.ReadSelectedFileAsync(path);
                if (IsVisible) Finish(Method.Import, value);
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
            if (new MigaQrScanWindow(this).Read() is { } data) Finish(Method.Import, data);
        };
    }

    private static string? PickMigaFile(Window owner)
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
