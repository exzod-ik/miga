using System.IO;
using System.Text.Json;
using System.Windows;
using CommunityToolkit.Mvvm.Input;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private ServerLifecycle.Result? installation;
    private bool managementRestored;

    public bool CanManageInstalled => IsSshConnected && managementRestored && installation?.Status == "installed";
    public bool CanIssueDevice => CanManageInstalled && installation?.PendingPorts == false;

    private void NotifyLifecycle()
    {
        OnPropertyChanged(nameof(CanManageInstalled));
        OnPropertyChanged(nameof(ShowVpsActions));
        OnPropertyChanged(nameof(CanIssueDevice));
        OnPropertyChanged(nameof(ShowConnectThisDevice));
        OnPropertyChanged(nameof(QuickDeviceActionText));
    }

    private void ResetLifecycle()
    {
        installation = null;
        managementRestored = false;
        NotifyLifecycle();
    }

    private void RememberManagementIdentity(ServerLifecycle.Result reply)
    {
        VerifiedManagement = reply.Host is { Length: > 0 } host && reply.ServerFingerprint is { Length: 64 } vpn &&
            _sshManager.ConnectedHostFingerprint is { Length: 64 } ssh && connectedHost != null && connectedUser != null
            ? new(host, vpn, connectedHost, 22, connectedUser, ssh) : null;
    }

    private void AdoptInstallation(ServerLifecycle.Result reply)
    {
        installation = reply;
        RememberManagementIdentity(reply);
        AcceptedManagement = VerifiedManagement;
        managementRestored = true;
        ServerLogLevel = LogLevels.Contains(reply.Log ?? "") ? reply.Log! : "none";
        DnsServer = reply.Dns ?? "";
        NotifyLifecycle();
    }

    private async Task RestoreManagementAsync()
    {
        IsBusy = true;
        try
        {
            var reply = await ServerLifecycle.ExecuteAsync(_sshManager, "recover");
            if (reply.Status != "installed" || reply.Invitations is null || reply.Ports is not { Length: 2 })
            {
                _dialogService.ShowError(ServerLifecycle.Failure(reply.Reason ?? (reply.Status == "clean" ? "changed" : null)));
                await UpdateServerDemoStatusAsync();
                return;
            }
            AdoptInstallation(reply);
            await UpdateServerDemoStatusAsync();
            if (!CanManageInstalled) return;
            _dialogService.ShowInfo(
                $"Управление VPS восстановлено. UDP {reply.Ports[0]}–{reply.Ports[1]}, действующих приглашений {reply.Invitations}, лимит сессий {reply.MaxSessions}. " +
                "Существующие клиенты сохранены. Локальные правила и секреты клиентов на этом ПК управляются в разделе «Серверы»." +
                (reply.PendingPorts ? "\nЗавершите восстановление портов в настройках." : ""));
        }
        catch
        {
            _dialogService.ShowError("Не удалось прочитать данные установки. Проверьте SSH и повторите восстановление.");
        }
        finally { IsBusy = false; }
    }

    [RelayCommand]
    private Task RemoveFromVps() => RunCardActionAsync("remove", "Удалить MIGA с VPS", RemoveFromVpsCoreAsync);

    private async Task RemoveFromVpsCoreAsync()
    {
        if (!IsNotBusy || !CanManageInstalled || !CheckConnectedIdentity()) return;
        bool sent = false;
        IsBusy = true;
        try
        {
            string host = ConnectedHost();
            var preview = await ServerLifecycle.ExecuteAsync(_sshManager, "preview");
            if (preview.Status != "preview" || preview.Token is null || preview.Files is not { Length: > 0 })
            {
                _dialogService.ShowError(ServerLifecycle.Failure(preview.Reason));
                return;
            }
            var confirmation = new RemoveMigaWindow(host, preview) { Owner = Application.Current.MainWindow };
            if (confirmation.ShowDialog() != true || !CheckConnectedIdentity()) return;
            sent = true;
            var reply = await ServerLifecycle.ExecuteAsync(_sshManager, "remove", preview.Token);
            if (reply.Status == "removed")
            {
                ResetLifecycle();
                await UpdateServerDemoStatusAsync();
                _dialogService.ShowInfo("MIGA удалена с VPS. Запись этого сервера осталась в списке Admin.");
                return;
            }
            if (reply.Status != "partial")
            {
                _dialogService.ShowError(ServerLifecycle.Failure(reply.Reason));
                return;
            }
            ResetLifecycle();
            SetServerState(ServerState.InstallationCheckFailed);
            ServerDemoStatus = "Удаление не завершено. Этап — " + ServerLifecycle.Partial(reply.Reason) + ".";
            _dialogService.ShowError(ServerDemoStatus + " Проверьте состояние VPS через диагностику перед дальнейшими действиями.");
        }
        catch
        {
            if (sent)
            {
                ResetLifecycle();
                SetServerState(ServerState.InstallationCheckFailed);
            }
            _dialogService.ShowError(sent
                ? "Результат удаления не получен. Проверьте состояние VPS перед повтором."
                : "Не удалось получить состав установки. Проверьте SSH и повторите проверку.");
        }
        finally { IsBusy = false; }
    }
}
