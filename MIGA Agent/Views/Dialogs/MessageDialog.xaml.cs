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
        AcceptButton.IsDefault = defaultYes;
        AcceptButton.IsCancel = !confirmation;
        DeclineButton.Visibility = confirmation ? Visibility.Visible : Visibility.Collapsed;
        DeclineButton.IsCancel = confirmation;
        DeclineButton.IsDefault = !defaultYes;
        FocusManager.SetFocusedElement(this, defaultYes ? AcceptButton : DeclineButton);
    }

    internal static bool Confirm(Window? owner, string message, string title, bool defaultYes = true) =>
        new MessageDialog(owner, message, title, confirmation: true, defaultYes).ShowDialog() == true;

    internal static void ShowMessage(Window? owner, string message, string title) =>
        new MessageDialog(owner, message, title, confirmation: false, defaultYes: true).ShowDialog();

    private void AcceptButton_Click(object sender, RoutedEventArgs e) => DialogResult = true;
}
