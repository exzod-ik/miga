using System.Windows;
using System.Windows.Controls;

namespace MIGA_Agent;

internal sealed class RemoveMigaWindow : Window
{
    internal RemoveMigaWindow(string sshHost, Services.ServerLifecycle.Result preview)
    {
        Title = "Удалить MIGA с VPS";
        Width = 610;
        Height = 525;
        MinWidth = 430;
        MinHeight = 375;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var pane = new DockPanel { Margin = new Thickness(16), LastChildFill = true };
        Content = pane;
        var header = new TextBlock
        {
            Text = $"SSH: {sshHost} · VPN: {preview.Host}\n" +
                   "Подключения оборвутся. Приглашения, состояние клиентов и ключи сервера будут удалены. " +
                   "Локальная запись Admin, резервные копии, пакеты, текущее значение IP forwarding и посторонние правила останутся. " +
                   "Временные файлы базы и сокет MIGA могут исчезнуть при остановке службы.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 12)
        };
        DockPanel.SetDock(header, Dock.Top);
        pane.Children.Add(header);

        var confirmation = new StackPanel { Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(confirmation, Dock.Bottom);
        pane.Children.Add(confirmation);
        confirmation.Children.Add(new TextBlock
        {
            Text = $"Для подтверждения введите адрес SSH «{sshHost}»",
            TextWrapping = TextWrapping.Wrap
        });
        var entered = new TextBox { Margin = new Thickness(0, 5, 0, 10) };
        confirmation.Children.Add(entered);
        var actions = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };
        confirmation.Children.Add(actions);
        var cancel = new Button { Content = "Отмена", IsCancel = true, Padding = new Thickness(12, 6, 12, 6) };
        var remove = new Button
        {
            Content = "Удалить MIGA с VPS", IsEnabled = false,
            Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0)
        };
        actions.Children.Add(cancel);
        actions.Children.Add(remove);
        entered.TextChanged += (_, _) => remove.IsEnabled = string.Equals(entered.Text, sshHost, StringComparison.Ordinal);
        remove.Click += (_, _) => DialogResult = true;

        var components = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Text = "Остановить службы и отключить автозапуск\n" + Lines(preview.Units) +
                   "\n\nУдалить файлы и состояние\n" + Lines(preview.Files) +
                   "\n\nУдалить цепочки вместе с внутренними правилами MIGA\n" + Lines(preview.Chains) +
                   "\n\nУдалить переходы в эти цепочки\n" + Lines(preview.Hooks)
        };
        pane.Children.Add(new ScrollViewer { Content = components, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
    }

    private static string Lines(string[]? values) => values is { Length: > 0 } ? string.Join("\n", values) : "Нет";
}
