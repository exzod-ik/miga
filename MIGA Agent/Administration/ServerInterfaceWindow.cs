using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class ServerInterfaceWindow : Window
{
    private readonly ComboBox addresses = new() { MaxDropDownHeight = 260 };

    internal ServerInterfaceWindow(IReadOnlyList<ServerIPv4> choices, string sshHost)
    {
        Title = "Установка службы";
        Owner = Application.Current.MainWindow;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        Width = 440;
        SetResourceReference(BackgroundProperty, "SolidBackgroundFillColorBaseBrush");

        addresses.DisplayMemberPath = nameof(ServerIPv4.Label);
        addresses.ItemsSource = choices;
        addresses.IsEditable = choices.Count == 0;
        addresses.SelectedItem = choices.Count == 1 ? choices[0] : choices.FirstOrDefault(item => item.Address == sshHost);
        var content = new StackPanel { Margin = new Thickness(12) };
        content.Children.Add(new Label { Content = "IPv4-адрес службы MIGA", Target = addresses, Padding = new Thickness(0, 0, 0, 5) });
        content.Children.Add(addresses);
        if (choices.Count == 0)
            content.Children.Add(Paragraph("Не удалось получить список адресов. Введите IPv4, назначенный сетевому интерфейсу сервера."));
        content.Children.Add(Paragraph("На этот адрес будут подключаться клиенты. Через него же их IPv4-трафик будет выходить в интернет."));
        content.Children.Add(Paragraph("Для переноса старой конфигурации используйте «Обновить службу»."));

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var accept = new Button { Content = "Установить службу", MinWidth = 75, IsDefault = true, Margin = new Thickness(0, 0, 8, 0) };
        accept.SetResourceReference(BackgroundProperty, "MigaBrandBrush");
        accept.Foreground = System.Windows.Media.Brushes.White;
        accept.IsEnabled = ServerIPv4.IsValid(SelectedAddress);
        addresses.SelectionChanged += (_, _) => accept.IsEnabled = ServerIPv4.IsValid(SelectedAddress);
        addresses.AddHandler(TextBox.TextChangedEvent, new TextChangedEventHandler((_, _) =>
            accept.IsEnabled = ServerIPv4.IsValid(SelectedAddress)));
        accept.Click += (_, _) => DialogResult = true;
        buttons.Children.Add(accept);
        buttons.Children.Add(new Button { Content = "Отмена", MinWidth = 75, IsCancel = true });
        content.Children.Add(buttons);
        Content = content;
        Loaded += (_, _) => addresses.Focus();
    }

    internal string SelectedAddress => (addresses.SelectedItem as ServerIPv4)?.Address ??
        (addresses.IsEditable ? addresses.Text.Trim() : "");

    private static TextBlock Paragraph(string text) =>
        new() { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 8) };
}
