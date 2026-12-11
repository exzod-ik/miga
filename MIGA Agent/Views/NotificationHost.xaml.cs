using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views;

public partial class NotificationHost : UserControl
{
    internal NotificationCenter Center { get; private set; } = new();

    public NotificationHost()
    {
        InitializeComponent();
        UseCenter(Center);
    }

    internal void UseCenter(NotificationCenter center)
    {
        Center = center;
        NotificationList.ItemsSource = center.Items;
    }

    internal static NotificationCenter Attach(Window window)
    {
        var content = (UIElement)window.Content;
        window.Content = null;
        var host = new NotificationHost();
        window.Content = new Grid { Children = { content, host } };
        return host.Center;
    }

    private void DismissNotification_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: NotificationEntry entry }) Center.Dismiss(entry);
    }
}
