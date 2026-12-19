using System.Windows;
using System.Windows.Input;

namespace MIGA_Agent.Views.Dialogs;

internal partial class MessageDialog : Window
{
    private MessageDialog(Window? owner, string message, string title, bool confirmation, bool defaultYes)
    {
        InitializeComponent();
        Title = title;
        MessageTextBlock.Text = message;
        if (owner is null)
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
        else
            Owner = owner;

        AcceptButton.Content = confirmation ? "Да" : "ОК";
        if (confirmation && title == "Добавить сервер?")
        {
            InvitationTitle.Text = title;
            InvitationTitle.Visibility = Visibility.Visible;
            AcceptButton.SetResourceReference(BackgroundProperty, "MigaBrandBrush");
            AcceptButton.Foreground = System.Windows.Media.Brushes.White;
            AcceptButton.Width = DeclineButton.Width = 165;
        }
        AcceptButton.IsDefault = defaultYes;
        AcceptButton.IsCancel = !confirmation;
        DeclineButton.Visibility = confirmation ? Visibility.Visible : Visibility.Collapsed;
        DeclineButton.IsCancel = confirmation;
        DeclineButton.IsDefault = !defaultYes;
        FocusManager.SetFocusedElement(this, defaultYes ? AcceptButton : DeclineButton);
    }

    internal enum FirstRuleSource { Create, Catalog }

    private FirstRuleSource _source = FirstRuleSource.Create;

    internal static FirstRuleSource? ChooseFirstRule(Window owner)
    {
        var dialog = new MessageDialog(owner, "Для раздельного туннелирования нужно хотя бы одно активное правило.",
            "Раздельное туннелирование", confirmation: true, defaultYes: true) { Width = 474 };
        dialog.AcceptButton.Content = "Создать список";
        dialog.CatalogButton.Visibility = Visibility.Visible;
        dialog.DeclineButton.Content = "Отмена";
        return dialog.ShowDialog() == true ? dialog._source : null;
    }

    private void CatalogButton_Click(object sender, RoutedEventArgs e)
    {
        _source = FirstRuleSource.Catalog;
        DialogResult = true;
    }

    internal static bool Confirm(Window? owner, string message, string title, bool defaultYes = true) =>
        new MessageDialog(owner, message, title, confirmation: true, defaultYes).ShowDialog() == true;

    internal static void ShowMessage(Window? owner, string message, string title) =>
        new MessageDialog(owner, message, title, confirmation: false, defaultYes: true).ShowDialog();

    private void AcceptButton_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
