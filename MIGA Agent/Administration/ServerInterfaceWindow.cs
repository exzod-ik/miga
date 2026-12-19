using System.Windows;
using System.Windows.Controls;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class ServerInterfaceWindow : Window
{
    private readonly ComboBox interfaces = new() { MaxDropDownHeight = 260 };

    internal ServerInterfaceWindow(IReadOnlyList<string> names)
    {
        Title = "Установка службы";
        Owner = Application.Current.MainWindow;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        Width = 440;

        interfaces.ItemsSource = new[] { "Автоматически" }.Concat(names).ToArray();
        interfaces.SelectedIndex = 0;
        var content = new StackPanel { Margin = new Thickness(12) };
        content.Children.Add(new Label { Content = "Выходной сетевой интерфейс сервера", Target = interfaces, Padding = new Thickness(0, 0, 0, 5) });
        content.Children.Add(interfaces);
        if (names.Count == 0)
            content.Children.Add(Paragraph("Список интерфейсов недоступен. Можно использовать автоматический выбор."));
        content.Children.Add(Paragraph("Для переноса старой конфигурации используйте «Обновить службу»."));

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var accept = new Button { Content = "Установить службу", MinWidth = 75, IsDefault = true, Margin = new Thickness(0, 0, 8, 0) };
        accept.SetResourceReference(BackgroundProperty, "MigaBrandBrush");
        accept.Foreground = System.Windows.Media.Brushes.White;
        accept.Click += (_, _) => DialogResult = true;
        buttons.Children.Add(accept);
        buttons.Children.Add(new Button { Content = "Отмена", MinWidth = 75, IsCancel = true });
        content.Children.Add(buttons);
        Content = content;
        Loaded += (_, _) => interfaces.Focus();
    }

    internal string SelectedInterface => interfaces.SelectedIndex > 0 && interfaces.SelectedItem is string name ? name : string.Empty;

    private static TextBlock Paragraph(string text) =>
        new() { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 8) };
}
