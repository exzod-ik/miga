using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using MIGA_Agent.ViewModels;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class InvitationSourceWindow : Window
{
    private ICommand? _selected;

    internal InvitationSourceWindow(Window owner, ServerTabViewModel server)
    {
        Owner = owner;
        Title = server.InvitationMenuTitle;
        SizeToContent = SizeToContent.WidthAndHeight;
        ResizeMode = ResizeMode.NoResize;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var sources = new StackPanel { Margin = new Thickness(16) };
        foreach (var (label, command) in new (string, ICommand)[]
        {
            ("Открыть файл…", server.ImportInvitationCommand),
            ("Вставить текст…", server.PasteInvitationCommand),
            ("Изображение QR…", server.ImportQrCommand)
        })
        {
            var button = new Button
            {
                Content = label,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Center,
                Padding = new Thickness(16, 5, 16, 5),
                Margin = new Thickness(0, 2, 0, 2),
                IsEnabled = command.CanExecute(null)
            };
            button.Click += (_, _) =>
            {
                _selected = command;
                DialogResult = true;
            };
            sources.Children.Add(button);
        }
        Content = sources;
        PreviewKeyDown += (_, eventArgs) =>
        {
            if (eventArgs.Key != Key.Escape) return;
            eventArgs.Handled = true;
            DialogResult = false;
        };
    }

    internal void Open()
    {
        if (ShowDialog() == true && _selected?.CanExecute(null) == true)
            _selected.Execute(null);
    }
}
