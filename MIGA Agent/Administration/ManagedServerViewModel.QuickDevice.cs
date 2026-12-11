using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CommunityToolkit.Mvvm.Input;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private static readonly HashSet<string> DeviceIssuesInProgress = new(StringComparer.OrdinalIgnoreCase);
    private string? quickDeviceDirectory;
    private Func<string, string, Task<bool>>? importNamedQuickProfile;
    internal Func<string, string, bool, Task<bool>>? SaveHiddenAdminInvitation { get; set; }
    private Func<Task<IReadOnlyList<VpsQuickProfile>?>>? findQuickProfiles;
    private long quickProfileRevision;
    private IReadOnlyList<VpsQuickProfile>? quickProfiles;

    internal IReadOnlyList<VpsQuickProfile> QuickProfiles => quickProfiles ?? [];
    public bool ShowConnectThisDevice => CanIssueDevice &&
        (findQuickProfiles is null || quickProfiles is { Count: 0 });

    internal void ConfigureQuickDevice(string adminConfigPath, Func<Task<IReadOnlyList<VpsQuickProfile>?>>? findProfiles,
        Func<string, string, Task<bool>>? importNamedProfile = null)
    {
        quickDeviceDirectory = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(adminConfigPath))!, "device-issues");
        findQuickProfiles = findProfiles;
        importNamedQuickProfile = importNamedProfile;
    }

    internal async Task RefreshQuickProfilesAsync()
    {
        if (findQuickProfiles is null) return;
        long revision = ++quickProfileRevision;
        var identity = VerifiedManagement?.VpnFingerprint;
        IReadOnlyList<VpsQuickProfile>? profiles = null;
        try { profiles = await findQuickProfiles(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException) { }
        if (revision != quickProfileRevision) return;
        quickProfiles = profiles;
        OnPropertyChanged(nameof(ShowConnectThisDevice));
        if (identity is null || profiles is not { Count: > 0 }) return;
        try
        {
            var path = DeviceIssuePath(identity);
            if (ReadDeviceIssue(path)?.ClientId is { } id &&
                profiles.Any(profile => string.Equals(profile.ClientId, id, StringComparison.OrdinalIgnoreCase)))
                File.Delete(path);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
        }
    }

    [RelayCommand]
    private Task ConnectThisDevice() => IssueDeviceAsync();

    private string? InstallIssuePath()
    {
        if (quickDeviceDirectory == null || !_sshManager.IsConnected || connectedHost == null || connectedUser == null ||
            connectedHost != ServerIp || connectedUser != ServerSshUser ||
            _sshManager.ConnectedHostFingerprint is not { Length: 64 } key || !key.All(char.IsAsciiHexDigit) ||
            !VerifyCardPin(connectedHost, DefaultSshPort, key))
            return null;
        string binding = JsonSerializer.Serialize(new { connectedHost, connectedUser, DefaultSshPort, Key = key.ToUpperInvariant() });
        string id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(binding)));
        return Path.Combine(quickDeviceDirectory, id + ".install.json");
    }

    internal string BeginInstallAdminIssue(string host)
    {
        string path = InstallIssuePath() ?? throw new InvalidOperationException("Не подтверждена привязка SSH.");
        if (ReadDeviceIssue(path) != null)
            throw new InvalidOperationException("Сначала проверьте исход предыдущей установки.");
        string request = Guid.NewGuid().ToString("N");
        WriteDeviceIssue(path, new(request, "admin", ProfileName: DisplayName, VpnHost: host));
        return request;
    }

    internal async Task<bool> ResumeInstallAdminAsync(ServerLifecycle.InstallResult? result = null)
    {
        if (SaveHiddenAdminInvitation == null || quickDeviceDirectory == null) return false;
        string? path = InstallIssuePath();
        if (path == null || !File.Exists(path))
        {
            if (!CanIssueDevice || installation?.ServerFingerprint is not { Length: 64 } prior ||
                !HasLiveCardBinding(prior)) return false;
            var legacyPath = DeviceIssuePath(prior, admin: true);
            return File.Exists(legacyPath) && await IssueDeviceAsync(legacyPath);
        }
        try
        {
            var issue = ReadDeviceIssue(path);
            if (issue == null) return false;
            result ??= await ServerLifecycle.ExecuteInstallAsync(_sshManager, issue.RequestId);
            if (InstallIssuePath() != path) return false;
            if (result.Receipt is "not_started" or "failed")
            {
                File.Delete(path);
                return false;
            }
            if (result is not { Receipt: "succeeded", Identity: { } identity } ||
                identity.Host != issue.VpnHost || identity.Key is not { Length: 64 } key || !key.All(char.IsAsciiHexDigit) ||
                issue.VpnFingerprint is { } priorKey && !string.Equals(priorKey, key, StringComparison.OrdinalIgnoreCase))
                return false;

            var installed = await ServerLifecycle.ExecuteAsync(_sshManager, "recover");
            if (InstallIssuePath() != path || installed.Status != "installed" || installed.Host != identity.Host ||
                !string.Equals(installed.ServerFingerprint, key, StringComparison.OrdinalIgnoreCase)) return false;
            if (issue.VpnFingerprint == null) WriteDeviceIssue(path, issue with { VpnFingerprint = key });
            AdoptInstallation(installed);
            return await IssueDeviceAsync(path);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            JsonException or InvalidOperationException or TimeoutException or Renci.SshNet.Common.SshException)
        {
            _dialogService.ShowWarning("Не удалось подтвердить исход установки и выдачи приглашения администратора.");
            return false;
        }
    }

    private async Task<bool> IssueDeviceAsync(string? adminPath = null)
    {
        bool admin = adminPath != null;
        if (quickDeviceDirectory is null || (!admin && !IsNotBusy) || !CanIssueDevice || !CheckConnectedIdentity() ||
            installation?.ServerFingerprint is not { Length: 64 } identity || !identity.All(char.IsAsciiHexDigit))
            return false;
        if (!admin && SaveHiddenAdminInvitation != null &&
            (File.Exists(InstallIssuePath()) || File.Exists(DeviceIssuePath(identity, admin: true))))
        {
            return await ResumeInstallAdminAsync();
        }
        string path = adminPath ?? DeviceIssuePath(identity);
        lock (DeviceIssuesInProgress)
        {
            if (!DeviceIssuesInProgress.Add(path)) return false;
        }

        bool received = false;
        bool alreadyBusy = IsBusy;
        try
        {
            IsBusy = true;
            await RefreshQuickProfilesAsync();
            if ((!admin && !ShowConnectThisDevice) || !CheckConnectedIdentity()) return false;
            string? host = AcceptedManagement?.VpnHost;
            if (admin && (!HasLiveCardBinding(identity) || string.IsNullOrEmpty(host))) return false;
            var issue = ReadDeviceIssue(path);
            if (admin && (issue?.Name != "admin" || issue.VpnHost != host ||
                issue.VpnFingerprint is { } bound && !string.Equals(bound, identity, StringComparison.OrdinalIgnoreCase))) return false;
            received = issue?.ClientId is not null;
            if (!admin && issue is { ClientId: null } && !_dialogService.ShowYesNo(
                "Исход операции не подтверждён. Запросить результат выдачи по SSH с прежним идентификатором?",
                "Проверить исход")) return false;
            if (!admin && issue is null && !_dialogService.ShowYesNo(
                $"Выдать на «{DisplayName}» отдельное приглашение для этого устройства и добавить сервер на вкладку «Мои серверы»?",
                "Подключить это устройство")) return false;

            string capabilities;
            try
            {
                capabilities = await _sshManager.ExecuteCheckedAsync(
                    "/usr/local/miga_server client capabilities --json", TimeSpan.FromSeconds(15));
            }
            catch
            {
                _dialogService.ShowWarning("Не удалось подтвердить поддержку восстановления выдачи. Проверьте доступность сервера и обновите службу на сервере при необходимости. Перед повтором проверьте список приглашений.");
                return false;
            }
            using (var document = JsonDocument.Parse(capabilities.Length <= 8192 ? capabilities : "{}"))
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object ||
                    !document.RootElement.TryGetProperty("add_request_id", out var supported) || supported.ValueKind != JsonValueKind.True ||
                    admin && (!document.RootElement.TryGetProperty("client_roles", out var roles) || roles.ValueKind != JsonValueKind.True))
                {
                    _dialogService.ShowWarning("Обновите службу на сервере для безопасного подключения этого устройства. Перед повтором проверьте список приглашений.");
                    return false;
                }
            }
            if (!CheckConnectedIdentity() || !CanIssueDevice ||
                !string.Equals(installation?.ServerFingerprint, identity, StringComparison.OrdinalIgnoreCase)) return false;
            if (admin && (!HasLiveCardBinding(identity) || host != AcceptedManagement?.VpnHost)) return false;
            if (issue is null)
            {
                issue = new PendingDeviceIssue(Guid.NewGuid().ToString("N"), "Windows " + Environment.MachineName, ProfileName: DisplayName);
                WriteDeviceIssue(path, issue);
            }
            string escaped = "'" + issue.Name.Replace("'", "'\"'\"'") + "'";
            string result;
            try
            {
                result = admin ? await ServerLifecycle.IssueBoundAdminAsync(_sshManager, host!, identity, issue.RequestId)
                    : await _sshManager.ExecuteCheckedAsync(
                        "set -eu; exec 9>>/run/miga-update.lock; flock -n 9; " +
                        "test ! -e /etc/miga/.miga-control-ports.journal && test ! -L /etc/miga/.miga-control-ports.journal; " +
                        "/usr/local/miga_server client add --name " + escaped + " --limit 1 --request-id " +
                        issue.RequestId + " --json", TimeSpan.FromSeconds(45));
            }
            catch (SshCommandFailure error) when (error.ServerErrorCode == "client_revoked")
            {
                if (admin)
                {
                    _dialogService.ShowWarning("Приглашение администратора отозвано. Сохранить профиль по этому запросу невозможно.");
                    return false;
                }
                try
                {
                    if (ReadDeviceIssue(path)?.RequestId == issue.RequestId) File.Delete(path);
                }
                catch (Exception cleanupError) when (cleanupError is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
                {
                    _dialogService.ShowWarning("Предыдущее приглашение отозвано. Не удалось очистить запись о его выдаче.");
                    return false;
                }
                _dialogService.ShowInfo("Предыдущее приглашение отозвано. Нажмите «Подключить это устройство», чтобы выдать новое.");
                return false;
            }
            if (result.Length > 8192) throw new InvalidDataException();
            using var reply = JsonDocument.Parse(result);
            string value = ProtocolV2Invitation.ReadIssuedInvitation(reply.RootElement);
            string id = ProtocolV2Invitation.ParseClientId(reply.RootElement.GetProperty("id").GetString() ?? "");
            var parsed = ProtocolV2Invitation.Parse(value);
            if (admin && (parsed.Host != host || AcceptedManagement?.VpnHost != host) ||
                !string.Equals(parsed.ServerKeyFingerprint, identity, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(parsed.ClientId, id, StringComparison.OrdinalIgnoreCase) ||
                (issue.ClientId is { } prior && !string.Equals(prior, id, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException();
            if (!received)
            {
                received = true;
                WriteDeviceIssue(path, issue with { ClientId = id });
            }
            if (admin)
            {
                var request = ServerAdministration.ViaSsh(_sshManager, () => HasLiveCardBinding(identity));
                if (!await ServerAdministration.IsAdminClientAsync(request, id) ||
                    !HasLiveCardBinding(identity) || !await SaveHiddenAdminInvitation!(value, issue.ProfileName ?? DisplayName,
                        string.Equals(path, InstallIssuePath(), StringComparison.Ordinal)))
                    throw new InvalidDataException();
                File.Delete(path);
                await RefreshQuickProfilesAsync();
                return true;
            }
            var import = importNamedQuickProfile is { } named
                ? named(value, issue.ProfileName ?? DisplayName)
                : _importInvitation(value);
            if (!await import)
            {
                _dialogService.ShowInfo("Приглашение выдано. Нажмите «Подключить это устройство» снова, чтобы завершить добавление сервера.");
                return false;
            }
            await RefreshQuickProfilesAsync();
            if (findQuickProfiles is null)
                File.Delete(path);
            else if (!QuickProfiles.Any(profile => string.Equals(profile.ClientId, id, StringComparison.OrdinalIgnoreCase)))
            {
                _dialogService.ShowWarning("Приглашение выдано, но добавление сервера пока не подтверждено. Проверьте вкладку «Мои серверы».");
                return false;
            }
            _dialogService.ShowInfo("Сервер добавлен в «Мои серверы». Чтобы сохранить подключение, нажмите «Применить изменения» в главном окне MIGA.");
            return true;
        }
        catch
        {
            _dialogService.ShowWarning(received
                ? "Приглашение выдано, но добавление сервера не подтверждено. Проверьте «Мои серверы» и список приглашений на сервере."
                : "Исход операции не подтверждён. Проверьте список приглашений или запросите исход по SSH повторным нажатием «Подключить это устройство».");
            return false;
        }
        finally
        {
            lock (DeviceIssuesInProgress)
                DeviceIssuesInProgress.Remove(path);
            IsBusy = alreadyBusy;
        }
    }

    private sealed record PendingDeviceIssue(string RequestId, string Name, string? ClientId = null, string? ProfileName = null, string? VpnHost = null, string? VpnFingerprint = null);

    private string DeviceIssuePath(string identity, bool admin = false)
    {
        if (quickDeviceDirectory == null || identity.Length != 64 || !identity.All(char.IsAsciiHexDigit))
            throw new InvalidDataException();
        return Path.Combine(quickDeviceDirectory, identity.ToLowerInvariant() + (admin ? ".admin.json" : ".json"));
    }

    private static PendingDeviceIssue? ReadDeviceIssue(string path)
    {
        string json;
        try { json = File.ReadAllText(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        var issue = JsonSerializer.Deserialize<PendingDeviceIssue>(json);
        if (issue?.RequestId is not { Length: 32 } request || !request.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') ||
            string.IsNullOrWhiteSpace(issue.Name) || issue.Name.Length > 256 || issue.Name.Contains('\0'))
            throw new InvalidDataException();
        return issue;
    }

    private static void WriteDeviceIssue(string path, PendingDeviceIssue issue)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, issue);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }
}
