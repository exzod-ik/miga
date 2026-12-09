using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Services;

namespace MIGA_Agent;

internal sealed class RemoveMigaWindow : Window
{
    internal bool FullRemoval { get; private set; }
    internal string? Token { get; private set; }

    internal RemoveMigaWindow(string sshHost, ServerLifecycle.Result preview,
        Func<Task<ServerLifecycle.Result>> loadFullPreview)
    {
        Title = "Удалить службу с сервера";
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
                   "Подключения оборвутся. Приглашения, состояние клиентов и ключи сервера будут удалены.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 12)
        };
        DockPanel.SetDock(header, Dock.Top);
        pane.Children.Add(header);

        var confirmation = new StackPanel { Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(confirmation, Dock.Bottom);
        pane.Children.Add(confirmation);
        var full = new CheckBox { Content = "Полное удаление", Margin = new Thickness(0, 0, 0, 4) };
        confirmation.Children.Add(full);
        var fullInfo = new TextBlock
        {
            Text = "Также удаляются данные и резервные копии MIGA на сервере.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10)
        };
        confirmation.Children.Add(fullInfo);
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
            Content = "Удалить службу с сервера", IsEnabled = false,
            Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0)
        };
        actions.Children.Add(cancel);
        actions.Children.Add(remove);

        var components = new TextBlock { TextWrapping = TextWrapping.Wrap };
        pane.Children.Add(new ScrollViewer { Content = components, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        ServerLifecycle.Result? fullPreview = null;
        bool loading = false;

        void UpdateConfirmation() =>
            remove.IsEnabled = !loading && (full.IsChecked != true || fullPreview?.Token is not null) &&
                string.Equals(entered.Text, sshHost, StringComparison.Ordinal);

        void ShowPreview(ServerLifecycle.Result selected)
        {
            components.Text = "Остановить службы и отключить автозапуск\n" + Lines(selected.Units) +
                "\n\nУдалить файлы и состояние\n" + Lines(selected.Files) +
                (selected.Directories is { Length: > 0 } ? "\n\nУдалить каталоги MIGA и их содержимое\n" + Lines(selected.Directories) : "") +
                "\n\nУдалить цепочки вместе с внутренними правилами MIGA\n" + Lines(selected.Chains) +
                "\n\nУдалить переходы в эти цепочки\n" + Lines(selected.Hooks);
        }

        entered.TextChanged += (_, _) => UpdateConfirmation();
        remove.Click += (_, _) =>
        {
            FullRemoval = full.IsChecked == true;
            Token = FullRemoval ? fullPreview?.Token : preview.Token;
            if (!loading && Token is not null && string.Equals(entered.Text, sshHost, StringComparison.Ordinal))
                DialogResult = true;
        };
        full.Checked += async (_, _) =>
        {
            loading = true;
            full.IsEnabled = false;
            UpdateConfirmation();
            components.Text = "Проверяем состав полного удаления…";
            try
            {
                var result = await loadFullPreview();
                if (ServerLifecycle.CanConfirmRemoval(result))
                {
                    fullPreview = result;
                    ShowPreview(result);
                }
                else components.Text = ServerLifecycle.Failure(result.Reason);
            }
            catch
            {
                components.Text = "Не удалось проверить состав полного удаления.";
            }
            finally
            {
                loading = false;
                full.IsEnabled = true;
                UpdateConfirmation();
            }
        };
        full.Unchecked += (_, _) =>
        {
            fullPreview = null;
            ShowPreview(preview);
            UpdateConfirmation();
        };
        Closing += (_, args) => args.Cancel = loading;
        ShowPreview(preview);
    }

    private static string Lines(string[]? values) => values is { Length: > 0 } ? string.Join("\n", values) : "Нет";
}
