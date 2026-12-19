using System.Windows;
using System.Windows.Controls;

namespace MIGA_Agent.Views;

internal partial class ConnectionChoices : UserControl
{
    internal Button BackButton { get; } = new() { Visibility = Visibility.Collapsed };

    public ConnectionChoices()
    {
        InitializeComponent();
        IsVisibleChanged += (_, _) => { if (!IsVisible) ShowPage(Sources); };
    }

    internal void AttachBackButton(DockPanel header)
    {
        BackButton.SetResourceReference(StyleProperty, "HeaderBackButton");
        BackButton.SetBinding(IsEnabledProperty, new System.Windows.Data.Binding(nameof(IsEnabled)) { Source = this });
        BackButton.Click += (_, _) => ShowPage(Details.Visibility == Visibility.Visible ? Help : Sources);
        header.Children.Insert(0, BackButton);
    }

    private void ShowPage(StackPanel page)
    {
        BackButton.Visibility = GuideHeader.Visibility = page == Sources ? Visibility.Collapsed : Visibility.Visible;
        BackButton.ToolTip = page == Details ? "Где взять сервер?" : "К приглашению";
        GuideTitle.Text = page == Details ? "Свой сервер" : "Где взять сервер?";
        VerticalAlignment = page == Sources ? VerticalAlignment.Center : VerticalAlignment.Top;
        foreach (var panel in new[] { Sources, Help, Details })
            panel.Visibility = panel == page ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Back_Click(object sender, RoutedEventArgs e) => ShowPage(Sources);
    private void Help_Click(object sender, RoutedEventArgs e) => ShowPage(Help);
    private void Details_Click(object sender, RoutedEventArgs e) => ShowPage(Details);
    private void Setup_Click(object sender, RoutedEventArgs e)
    {
        ShowPage(Sources);
        VpsChoice.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
    }
}
