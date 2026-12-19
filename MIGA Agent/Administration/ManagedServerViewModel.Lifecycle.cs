using System.IO;
using System.Text.Json;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private ServerLifecycle.Result? installation;
    private bool managementRestored;

    [ObservableProperty]
    private bool _managementInspectionOnly = true;

    internal void LoadManagementBinding(ManagedServerEntry entry)
    {
        VerifiedManagement = entry.VerifiedManagement ?? entry.AcceptedManagement;
        AcceptedManagement = entry.ManagementInspectionOnly ? null : entry.AcceptedManagement;
        ManagementInspectionOnly = entry.ManagementInspectionOnly ||
            entry.VerifiedManagement == null && entry.AcceptedManagement == null;
    }

    public bool CanManageInstalled => IsSshConnected && managementRestored && installation?.Status == "installed";
    public bool CanIssueDevice => CanManageInstalled && installation?.PendingPorts == false;
    public string? ServiceAddress => IsSshConnected && installation is { Status: "installed", Host: { Length: > 0 } host }
        ? $"Адрес службы · {host}" : null;

    private void NotifyLifecycle()
    {
        OnPropertyChanged(nameof(ServiceAddress));
        OnPropertyChanged(nameof(CanManageInstalled));
        OnPropertyChanged(nameof(ShowVpsActions));
        OnPropertyChanged(nameof(CanIssueDevice));
        OnPropertyChanged(nameof(ShowConnectThisDevice));
    }

    private void ResetLifecycle()
    {
        installation = null;
        editingDnsBaseline = editingLogBaseline = null;
        managementRestored = false;
        NotifyLifecycle();
    }

    private VerifiedVpsManagement? ObserveManagementIdentity(ServerLifecycle.Result reply) =>
        reply.Host is { Length: > 0 } host &&
        reply.ServerFingerprint is { Length: 64 } vpn && vpn.All(char.IsAsciiHexDigit) &&
        _sshManager.ConnectedHostFingerprint is { Length: 64 } ssh && ssh.All(char.IsAsciiHexDigit) &&
        connectedHost == ServerIp && connectedUser == ServerSshUser && connectedHost != null && connectedUser != null
            ? new(host, vpn, connectedHost, DefaultSshPort, connectedUser, ssh) : null;

    private static bool SameManagementEndpoint(VerifiedVpsManagement expected, VerifiedVpsManagement observed) =>
        expected.SshHost == observed.SshHost && expected.SshPort == observed.SshPort && expected.SshUser == observed.SshUser;

    private static bool SameManagementIdentity(VerifiedVpsManagement? expected, VerifiedVpsManagement? observed) =>
        expected != null && observed != null && SameManagementEndpoint(expected, observed) &&
        string.Equals(expected.SshFingerprint, observed.SshFingerprint, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(expected.VpnFingerprint, observed.VpnFingerprint, StringComparison.OrdinalIgnoreCase);

    private void InvalidateManagementBinding(bool preserveIdentity = false)
    {
        var previous = preserveIdentity ? AcceptedManagement ?? VerifiedManagement : null;
        managementRestored = false;
        editingDnsBaseline = editingLogBaseline = null;
        pendingServerSettings = null;
        ManagementInspectionOnly = true;
        AcceptedManagement = null;
        VerifiedManagement = previous;
    }

    private async Task ConfirmChangedManagementAsync()
    {
        if (VerifiedManagement is not { } previous || installation is not { } current ||
            ObserveManagementIdentity(current) is not { } observed) return;

        string changes = "";
        if (!string.Equals(previous.SshFingerprint, observed.SshFingerprint, StringComparison.OrdinalIgnoreCase))
            changes += $"\n\nSSH\nБыло: {previous.SshFingerprint}\nСтало: {observed.SshFingerprint}";
        if (!string.Equals(previous.VpnFingerprint, observed.VpnFingerprint, StringComparison.OrdinalIgnoreCase))
            changes += $"\n\nСлужба MIGA\nБыло: {previous.VpnFingerprint}\nСтало: {observed.VpnFingerprint}";
        if (changes.Length == 0 || !_dialogService.ShowYesNo(
            $"На сервере «{DisplayName}» изменился ключ. Сверьте отпечатки с данными на VPS.{changes}\n\nПринять изменения и включить управление?",
            "Подтвердить привязку", defaultYes: false)) return;

        await UpdateServerDemoStatusAsync(observed);
        if (!CanManageInstalled) _dialogService.ShowWarning("Не удалось подтвердить ключи. Проверьте состояние сервера.");
    }

    private void AdoptInstallation(ServerLifecycle.Result reply)
    {
        installation = reply;
        var observed = ObserveManagementIdentity(reply) ??
            throw new InvalidDataException("Не удалось подтвердить ключи SSH и службы.");
        ManagementInspectionOnly = false;
        AcceptedManagement = VerifiedManagement = observed;
        managementRestored = true;
        editingDnsBaseline = editingLogBaseline = null;
        ObserveServerSettings(reply.Dns, reply.Log);
        NotifyLifecycle();
    }

    [RelayCommand]
    private Task RemoveFromVps() => RunCardActionAsync("remove", RemoveFromVpsCoreAsync);

    private async Task RemoveFromVpsCoreAsync()
    {
        if (!IsNotBusy || !CanManageInstalled || !CheckConnectedIdentity()) return;
        bool sent = false;
        const string title = "Удаление службы";
        IsBusy = true;
        var notification = _dialogService.ShowPersistent(title);
        try
        {
            string host = ConnectedHost();
            _dialogService.UpdatePersistent(notification, title, "Проверка состава установки…");
            var preview = await ServerLifecycle.ExecuteAsync(_sshManager, "preview");
            if (!ServerLifecycle.CanConfirmRemoval(preview))
            {
                _dialogService.ClosePersistent(notification, title, ServerLifecycle.Failure(preview.Reason), isError: true);
                return;
            }
            var confirmation = new RemoveMigaWindow(host, preview,
                () => ServerLifecycle.ExecuteAsync(_sshManager, "preview-full"))
                { Owner = Application.Current.MainWindow };
            if (confirmation.ShowDialog() != true || !CheckConnectedIdentity())
            {
                _dialogService.ClosePersistent(notification, title, "Удаление отменено.");
                return;
            }
            sent = true;
            _dialogService.UpdatePersistent(notification, title, "Удаление компонентов на VPS…");
            var reply = await ServerLifecycle.ExecuteAsync(_sshManager,
                confirmation.FullRemoval ? "remove-full" : "remove", confirmation.Token);
            if (reply.Status == "removed")
            {
                InvalidateManagementBinding();
                ResetLifecycle();
                await UpdateServerDemoStatusAsync();
                _dialogService.ClosePersistent(notification, title, confirmation.FullRemoval
                    ? "Компоненты и резервные копии MIGA удалены с сервера."
                    : "Служба удалена с сервера. Запись осталась в списке.");
                return;
            }
            if (reply.Status != "partial")
            {
                _dialogService.ClosePersistent(notification, title, ServerLifecycle.Failure(reply.Reason), isError: true);
                return;
            }
            ResetLifecycle();
            SetServerState(ServerState.InstallationCheckFailed);
            ServerDemoStatus = "Удаление не завершено. Этап — " + ServerLifecycle.Partial(reply.Reason) + ".";
            _dialogService.ClosePersistent(notification, title, ServerDemoStatus + " Проверьте состояние сервера через диагностику перед дальнейшими действиями.", isError: true);
        }
        catch
        {
            if (sent)
            {
                ResetLifecycle();
                SetServerState(ServerState.InstallationCheckFailed);
            }
            _dialogService.ClosePersistent(notification, title, sent
                ? "Результат удаления не получен. Проверьте состояние сервера перед повтором."
                : "Не удалось получить состав установки. Проверьте SSH и повторите проверку.", isError: true);
        }
        finally { IsBusy = false; }
    }
}
