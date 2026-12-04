using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class MigaQrScanWindow : Window
{
    private string? payload;
    private CancellationTokenSource? scan;

    internal MigaQrScanWindow(Window owner, bool startCamera = false)
    {
        Owner = owner;
        Title = "Считать QR-код";
        Width = 530;
        MinWidth = 390;
        SizeToContent = SizeToContent.Height;
        MaxHeight = SystemParameters.WorkArea.Height;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var body = new StackPanel { Margin = new Thickness(18) };
        body.Children.Add(new TextBlock
        {
            Text = "Наведите камеру на VPN- или административное приглашение MIGA либо откройте изображение QR-кода.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10)
        });
        var image = new Image { Height = 235, Stretch = Stretch.Uniform, Visibility = Visibility.Collapsed };
        body.Children.Add(image);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 6) };
        body.Children.Add(status);
        var buttons = new WrapPanel();
        body.Children.Add(buttons);
        Button Add(string caption)
        {
            var button = new Button { Content = caption, Padding = new Thickness(9, 5, 9, 5), Margin = new Thickness(0, 0, 7, 6) };
            buttons.Children.Add(button);
            return button;
        }
        var camera = Add("Считать с камеры");
        var file = Add("Открыть изображение…");
        Add("Закрыть").IsCancel = true;
        void Finish(string value)
        {
            payload = value;
            DialogResult = true;
        }

        async Task ScanAsync()
        {
            using var cancellation = new CancellationTokenSource();
            scan = cancellation;
            camera.IsEnabled = false;
            file.IsEnabled = false;
            status.Text = "Наведите камеру на QR-код MIGA.";
            try
            {
                string value = await QrCamera.ScanAsync(frame =>
                {
                    image.Source = frame;
                    image.Visibility = Visibility.Visible;
                }, cancellation.Token);
                if (!cancellation.IsCancellationRequested) Finish(value);
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
            catch (IOException error) { status.Text = error.Message; }
            catch (Exception) { status.Text = "Камера недоступна. Откройте изображение QR-кода."; }
            finally
            {
                scan = null;
                image.Source = null;
                image.Visibility = Visibility.Collapsed;
                camera.IsEnabled = file.IsEnabled = true;
            }
        }
        camera.Click += async (_, _) => await ScanAsync();
        if (startCamera) Loaded += async (_, _) => await ScanAsync();
        file.Click += async (_, _) =>
        {
            var picker = new OpenFileDialog
            {
                Title = "Открыть изображение QR-кода",
                Filter = "Изображения (*.png;*.jpg;*.jpeg;*.bmp)|*.png;*.jpg;*.jpeg;*.bmp"
            };
            if (picker.ShowDialog(this) != true) return;
            camera.IsEnabled = file.IsEnabled = false;
            try
            {
                string value = await Task.Run(() => ReadInvitationImage(picker.FileName));
                if (IsVisible) Finish(value);
            }
            catch (Exception error)
            {
                status.Text = error is InvalidDataException ? error.Message : "Не удалось прочитать изображение QR-кода.";
            }
            finally { camera.IsEnabled = file.IsEnabled = true; }
        };
        Closing += (_, _) => scan?.Cancel();
        Content = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    }

    internal static string ReadInvitationImage(string path) => MigaIncomingData.ValidateQr(InvitationQrReader.ReadText(path));

    internal string? Read() => ShowDialog() == true ? payload : null;
}
