using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private async Task RunCardActionAsync(string key, Func<Task> execute)
    {
        if (!ShowVpsActions) return;
        if (!_sshManager.IsConnected)
        {
            DisconnectSsh();
            return;
        }
        try
        {
            if (AcceptedManagement == null)
            {
                if (CanManageInstalled && CheckConnectedIdentity()) await execute();
                return;
            }
            var result = await RunAcceptedManagementAsync(key,
                () => IsSshConnected && _sshManager.IsConnected && IsCardCurrent?.Invoke() != false,
                static () => Task.FromResult<VpsPasswordInput?>(null), _ => execute());
            if (result is BoundVpsSsh.Result.Completed or BoundVpsSsh.Result.Cancelled || IsCardCurrent?.Invoke() == false)
                return;
            _dialogService.ShowWarning(result switch
            {
                BoundVpsSsh.Result.BindingChanged => "Не удалось подтвердить прежний SSH-ключ или ключ установки службы.",
                BoundVpsSsh.Result.AuthenticationFailed => "Не удалось войти по SSH. Проверьте пароль.",
                BoundVpsSsh.Result.RightsDenied => "Недостаточно прав для управления службой на этом сервере.",
                _ => "Не удалось проверить состояние сервера."
            });
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            _dialogService.ShowError(error is InvalidOperationException ? error.Message : "Действие на сервере не подтверждено.");
        }
    }

    public bool CanReinstallFound => IsSshConnected && serverState == ServerState.Recoverable;

    [CommunityToolkit.Mvvm.Input.RelayCommand]
    private async Task ReinstallFound()
    {
        if (!CanReinstallFound || !CheckConnectedIdentity() || installation?.ServerFingerprint is not { } expected) return;
        if (!_dialogService.ShowYesNo(
                $"Переустановить службу на сервере «{DisplayName}»? Ключи, VPN-доступы, лимиты и настройки сохранятся. Работающая служба перезапустится, текущие VPN-сеансы будут прерваны.",
                "Переустановить службу")) return;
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
        catch { _dialogService.ShowError("Не удалось подтвердить состояние сервера. Переустановка отменена."); }
    }
}
