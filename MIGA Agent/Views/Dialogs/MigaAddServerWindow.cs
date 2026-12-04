using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class MigaAddServerWindow : Window
{
    private string? payload;

    internal MigaAddServerWindow(Window owner, Func<Window, string?>? pickFile = null)
    {
        Owner = owner;
        Title = "Добавить сервер";
        Width = 535;
        MinWidth = 395;
        SizeToContent = SizeToContent.Height;
        MaxHeight = SystemParameters.WorkArea.Height;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var body = new StackPanel { Margin = new Thickness(18) };
        var actions = new WrapPanel();
        body.Children.Add(actions);
        Button Add(string title, Panel parent)
        {
            var button = new Button { Content = title, Padding = new Thickness(9, 5, 9, 5), Margin = new Thickness(0, 0, 7, 6) };
            parent.Children.Add(button);
            return button;
        }
        var file = Add("Открыть файл", actions);
        var text = Add("Вставить текст", actions);
        var camera = Add("Считать QR-код камерой", actions);
        var paste = new DockPanel { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 6, 0, 6) };
        body.Children.Add(paste);
        var open = Add("Открыть", paste);
        DockPanel.SetDock(open, Dock.Right);
        var input = new TextBox
        {
            AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Height = 100, MaxLength = UserPackageCodec.MaxBytes
        };
        System.Windows.Automation.AutomationProperties.SetName(input, "Данные MIGA");
        paste.Children.Add(input);
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap };
        body.Children.Add(status);
        Add("Отмена", body).IsCancel = true;
        Content = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        void Finish(string value)
        {
            payload = value;
            DialogResult = true;
        }

        file.Click += async (_, _) =>
        {
            string? path = (pickFile ?? PickMigaFile)(this);
            if (path == null) return;
            actions.IsEnabled = paste.IsEnabled = false;
            status.Text = "";
            try
            {
                string value = await ClientFileActivation.ReadSelectedFileAsync(path);
                if (IsVisible) Finish(value);
            }
            catch (Exception error)
            {
                status.Text = error is InvalidDataException ? error.Message : "Не удалось открыть данные MIGA или изображение QR-кода.";
            }
            finally { actions.IsEnabled = paste.IsEnabled = true; }
        };
        text.Click += (_, _) => { paste.Visibility = Visibility.Visible; status.Text = ""; input.Focus(); };
        open.Click += (_, _) =>
        {
            try
            {
                string value = MigaIncomingData.Normalize(input.Text);
                MigaIncomingData.Decode(value);
                Finish(value);
            }
            catch (Exception error) { status.Text = error is InvalidDataException ? error.Message : "Не удалось распознать данные MIGA."; }
        };
        camera.Click += (_, _) =>
        {
            if (new MigaQrScanWindow(this, startCamera: true).Read() is { } data) Finish(data);
        };
        Closed += (_, _) => input.Clear();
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

    internal string? Read() => ShowDialog() == true ? payload : null;
}
