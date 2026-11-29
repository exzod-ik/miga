using System.Windows;
using System.Windows.Controls;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private async Task RunCardActionAsync(string key, string caption, Func<Task> execute)
    {
        try
        {
            if (AcceptedManagement == null)
            {
                if (CanManageInstalled && CheckConnectedIdentity()) await execute();
                return;
            }
            var result = await RunAcceptedManagementAsync(key, () => IsCardCurrent?.Invoke() ?? true,
                () => Task.FromResult(RequestCardPassword(caption)), _ => execute());
            if (result is BoundVpsSsh.Result.Completed or BoundVpsSsh.Result.Cancelled || IsCardCurrent?.Invoke() == false)
                return;
            _dialogService.ShowWarning(result switch
            {
                BoundVpsSsh.Result.BindingChanged => "Не удалось подтвердить прежний SSH-ключ или ключ установки MIGA.",
                BoundVpsSsh.Result.AuthenticationFailed => "Не удалось войти по SSH. Проверьте пароль.",
                BoundVpsSsh.Result.RightsDenied => "Недостаточно прав для управления MIGA на этом VPS.",
                _ => "Не удалось проверить состояние VPS."
            });
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            _dialogService.ShowError(error is InvalidOperationException ? error.Message : "Действие на VPS не подтверждено.");
        }
    }

    public bool CanReinstallFound => IsSshConnected && serverState == ServerState.Recoverable;

    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private async Task ReinstallFound()
    {
        if (!CanReinstallFound || !CheckConnectedIdentity() || installation?.ServerFingerprint is not { } expected) return;
        if (!_dialogService.ShowYesNo(
                $"Переустановить MIGA на VPS «{DisplayName}»? Ключи, VPN-доступы, лимиты и настройки сохранятся. Работающая служба перезапустится, текущие VPN-сеансы будут прерваны.",
                "Переустановить MIGA")) return;
        try
        {
            var state = await ServerLifecycle.ExecuteAsync(_sshManager, "inspect");
            if (!CheckConnectedIdentity() || state.Status != "installed" ||
                !string.Equals(expected, state.ServerFingerprint, StringComparison.OrdinalIgnoreCase))
            {
                _dialogService.ShowWarning("Не удалось подтвердить прежнюю установку и права. Переустановка отменена.");
                return;
            }
            await UpdateServerInternalAsync(adoptAfterUpdate: true);
        }
        catch { _dialogService.ShowError("Не удалось подтвердить состояние VPS. Переустановка отменена."); }
    }

    private VpsPasswordInput? RequestCardPassword(string caption)
    {
        var window = new Window
        {
            Title = "Пароль SSH",
            Owner = Application.Current.MainWindow,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
            Width = 470,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize
        };
        var root = new StackPanel { Margin = new Thickness(18) };
        window.Content = root;
        root.Children.Add(new TextBlock { Text = $"После входа MIGA выполнит «{caption}» на VPS «{DisplayName}».", TextWrapping = TextWrapping.Wrap });
        var password = new PasswordBox { Margin = new Thickness(0, 6, 0, 9) };
        root.Children.Add(new Label { Content = "Пароль SSH", Target = password });
        root.Children.Add(password);
        var save = new CheckBox { Content = "Сохранить пароль SSH на этом устройстве", Margin = new Thickness(0, 0, 0, 12) };
        root.Children.Add(save);
        var buttons = new WrapPanel();
        root.Children.Add(buttons);
        var connect = new Button { Content = "Подключиться", IsDefault = true, IsEnabled = false, Padding = new Thickness(12, 5, 12, 5) };
        var cancel = new Button { Content = "Отмена", IsCancel = true, Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(8, 0, 0, 0) };
        buttons.Children.Add(connect);
        buttons.Children.Add(cancel);
        password.PasswordChanged += (_, _) => connect.IsEnabled = password.SecurePassword.Length > 0;
        connect.Click += (_, _) => window.DialogResult = true;
        window.Loaded += (_, _) => password.Focus();
        try { return window.ShowDialog() == true ? new VpsPasswordInput(password.Password, save.IsChecked == true) : null; }
        finally { password.Clear(); }
    }
}
