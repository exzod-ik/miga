using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Services;

namespace MIGA_Agent.Views.Dialogs;

internal sealed class ServerRoutingWindow : Window
{
    internal static Task<string> CollectAsync(ISshManager ssh)
    {
        using var stream = typeof(ServerRoutingWindow).Assembly.GetManifestResourceStream("MIGA.Admin.ServerRouting")
            ?? throw new InvalidDataException("Скрипт проверки маршрутизации недоступен.");
        using var reader = new StreamReader(stream);
        return ssh.ExecuteCheckedAsync(reader.ReadToEnd().ReplaceLineEndings("\n"), TimeSpan.FromSeconds(30));
    }

    internal static Button CreateButton(Window owner, Func<Task<string>>? collect)
    {
        var button = new Button
        {
            Content = "Проверить маршрутизацию", Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(0, 0, 6, 4), IsEnabled = collect != null
        };
        if (collect == null)
        {
            button.ToolTip = "Для проверки маршрутизации подключитесь по SSH.";
            ToolTipService.SetShowOnDisabled(button, true);
        }
        else
            button.Click += (_, _) => new ServerRoutingWindow(collect) { Owner = owner }.ShowDialog();
        return button;
    }

    internal ServerRoutingWindow(Func<Task<string>> collect)
    {
        Title = "Маршрутизация на VPS";
        Width = 880;
        Height = 600;
        MinWidth = 420;
        MinHeight = 300;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var content = new Grid();
        Content = content;
        var notifications = NotificationHost.Attach(this);
        content.Children.Add(CreatePanel(collect, notifications, content, this));
    }

    internal static DockPanel CreatePanel(Func<Task<string>>? collect, NotificationCenter notifications,
                                          UIElement container, Window? autoStart = null)
    {
        var report = new TextBox
        {
            IsReadOnly = true, TextWrapping = TextWrapping.NoWrap, Padding = new Thickness(8),
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Auto
        };
        var repeat = new Button { Content = "Проверить маршрутизацию", IsEnabled = collect != null, Padding = new Thickness(12, 5, 12, 5) };
        var copy = new Button { Content = "Скопировать отчёт", Padding = repeat.Padding, Margin = new Thickness(8, 0, 0, 0), IsEnabled = false };
        var actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 12), Children = { repeat, copy } };
        var description = new TextBlock
        {
            Text = collect == null ? "Для проверки маршрутизации подключитесь к серверу по SSH." :
                "Проверка через SSH покажет маршруты IPv4, правила пересылки и NAT, а также доступность Cloudflare с сервера.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12)
        };
        DockPanel.SetDock(description, Dock.Top);
        DockPanel.SetDock(actions, Dock.Top);
        var panel = new DockPanel { Margin = new Thickness(16), Children = { description, actions, report } };
        report.Visibility = Visibility.Hidden;
        if (collect == null) return panel;

        async Task CheckAsync()
        {
            if (!repeat.IsEnabled) return;
            repeat.Content = "Повторить проверку";
            container.IsEnabled = copy.IsEnabled = false;
            report.Clear();
            var progress = notifications.ShowProgress("Проверка маршрутизации");
            try
            {
                var text = await collect();
                if (string.IsNullOrWhiteSpace(text)) throw new ServerAdminAccessException("Сервер вернул пустой отчёт.");
                report.Visibility = Visibility.Visible;
                report.Text = text;
                report.ScrollToHome();
                copy.IsEnabled = true;
            }
            catch (Exception error)
            {
                notifications.Show("Маршрутизация", $"Не удалось собрать отчёт. {SshCommandErrors.UserMessage(error)}", NotificationKind.Error);
            }
            finally
            {
                notifications.Dismiss(progress);
                container.IsEnabled = true;
            }
        }

        if (autoStart != null) autoStart.ContentRendered += async (_, _) => await CheckAsync();
        repeat.Click += async (_, _) => await CheckAsync();
        copy.Click += (_, _) =>
        {
            try
            {
                Clipboard.SetText(report.Text);
                notifications.Show("Маршрутизация", "Отчёт скопирован.", NotificationKind.Success);
            }
            catch (ExternalException)
            {
                notifications.Show("Маршрутизация", "Буфер обмена недоступен.", NotificationKind.Error);
            }
        };
        return panel;
    }
}
