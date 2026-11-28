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
    private string? pendingDeviceInvitation;

    public bool CanManageInstalled => IsSshConnected && managementRestored && installation?.Status == "installed";
    public bool CanIssueDevice => CanManageInstalled && installation?.PendingPorts == false;

    private void NotifyLifecycle()
    {
        OnPropertyChanged(nameof(CanManageInstalled));
        OnPropertyChanged(nameof(CanIssueDevice));
    }

    private void ResetLifecycle()
    {
        installation = null;
        managementRestored = false;
        pendingDeviceInvitation = null;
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
    private async Task ConnectThisDevice()
    {
        if (!IsNotBusy || !CanIssueDevice || !CheckConnectedIdentity()) return;
        if (pendingDeviceInvitation is null && !_dialogService.ShowYesNo(
            $"Создать отдельное приглашение на одно подключение для этого устройства на «{DisplayName}» и добавить профиль MIGA?", "Подключить это устройство"))
            return;
        bool creating = pendingDeviceInvitation is null;
        IsBusy = true;
        try
        {
            if (creating)
            {
                string label = "Windows " + Environment.MachineName;
                string escaped = "'" + label.Replace("'", "'\"'\"'") + "'";
                string result = await _sshManager.ExecuteCheckedAsync(
                    "set -eu; exec 9>>/run/miga-update.lock; flock -n 9; " +
                    "test ! -e /etc/miga/.miga-control-ports.journal && test ! -L /etc/miga/.miga-control-ports.journal; " +
                    "/usr/local/miga_server client add --name " + escaped + " --limit 1 --json", TimeSpan.FromSeconds(45));
                if (result.Length > 8192) throw new InvalidDataException();
                using var reply = JsonDocument.Parse(result);
                string value = reply.RootElement.GetProperty("invitation").GetString() ?? "";
                var parsed = ProtocolV2Invitation.Parse(value);
                if (!string.Equals(parsed.Host, installation?.Host, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException();
                pendingDeviceInvitation = value;
            }
            if (!await _importInvitation(pendingDeviceInvitation!))
            {
                _dialogService.ShowInfo("Приглашение готово. Повторно нажмите «Подключить это устройство», чтобы открыть его снова.");
                return;
            }
            pendingDeviceInvitation = null;
            _dialogService.ShowInfo("Импорт подтверждён. Профиль можно открыть в списке VPN.");
        }
        catch
        {
            _dialogService.ShowWarning(pendingDeviceInvitation is not null
                ? "Приглашение создано. Импорт пока не подтверждён. Снова нажмите «Подключить это устройство», чтобы открыть то же приглашение."
                : "Выдача приглашения не подтверждена. Проверьте список приглашений на VPS перед повтором.");
        }
        finally { IsBusy = false; }
    }

    [RelayCommand]
    private async Task RemoveFromVps()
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
