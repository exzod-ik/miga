using System.Text.Json;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    internal Func<string, int, string, bool> VerifyCardPin { get; set; } = SshManager.MatchesPinnedIdentity;

    internal string? CardFingerprint => IsCardBinding(AcceptedManagement ?? VerifiedManagement)
        ? (AcceptedManagement ?? VerifiedManagement)!.VpnFingerprint.ToUpperInvariant()
        : null;

    internal bool HasLiveCardBinding(string fingerprint) =>
        AcceptedManagement is { } binding && IsCardBinding(binding) &&
        string.Equals(binding.VpnFingerprint, fingerprint, StringComparison.OrdinalIgnoreCase) &&
        _sshManager.IsConnected && IsSshConnected && connectedHost == binding.SshHost && connectedUser == binding.SshUser &&
        string.Equals(_sshManager.ConnectedHostFingerprint, binding.SshFingerprint, StringComparison.OrdinalIgnoreCase);

    private bool IsCardBinding(VerifiedVpsManagement? binding) =>
        !ManagementInspectionOnly && binding is not null && binding.SshHost == ServerIp && binding.SshUser == ServerSshUser &&
        binding.SshPort == DefaultSshPort && binding.VpnFingerprint is { Length: 64 } && binding.VpnFingerprint.All(char.IsAsciiHexDigit) &&
        binding.SshFingerprint is { Length: 64 } && binding.SshFingerprint.All(char.IsAsciiHexDigit) &&
        VerifyCardPin(binding.SshHost, binding.SshPort, binding.SshFingerprint);

    internal async Task<ServerAdminChannel?> ReadLiveCardChannelAsync(string fingerprint)
    {
        if (!HasLiveCardBinding(fingerprint)) return null;
        var inspection = await ServerLifecycle.ExecuteAsync(_sshManager, "inspect");
        if (!HasLiveCardBinding(fingerprint) || inspection.Status != "installed" ||
            !string.Equals(inspection.ServerFingerprint, fingerprint, StringComparison.OrdinalIgnoreCase))
            return null;
        var request = ServerAdministration.ViaSsh(_sshManager, () => HasLiveCardBinding(fingerprint));
        JsonElement features;
        try { features = await request(Guid.Empty, "client", "capabilities", null); }
        catch (SshCommandFailure error) when (error.ServerErrorCode is "unknown_scope" or "unknown_operation" ||
            (error.ExitStatus == 1 && error.ServerErrorCode == null))
        {
            features = JsonSerializer.SerializeToElement(new { });
        }
        if (!HasLiveCardBinding(fingerprint) || features.ValueKind != JsonValueKind.Object) return null;
        return new("SSH", "ssh", inspection.Host ?? ConnectedHost(), features, request, this, SshServiceActive: inspection.Active);
    }

    internal ISshManager CardSshManager => _sshManager;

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

    public bool CanReinstallFound => CanManageInstalled && serverState is ServerState.Running or ServerState.Stopped;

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
            await UpdateServerInternalAsync();
        }
        catch { _dialogService.ShowError("Не удалось подтвердить состояние сервера. Переустановка отменена."); }
    }
}
