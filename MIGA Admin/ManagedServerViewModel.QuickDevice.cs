using System.IO;
using System.Text.Json;
using CommunityToolkit.Mvvm.Input;
using MIGA_Agent.Models;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private string? quickDeviceDirectory;
    private Func<string, string, Task<bool>>? importNamedQuickProfile;
    private Func<Task<IReadOnlyList<VpsQuickProfile>?>>? findQuickProfiles;
    private long quickProfileRevision;
    private IReadOnlyList<VpsQuickProfile>? quickProfiles;

    internal IReadOnlyList<VpsQuickProfile> QuickProfiles => quickProfiles ?? [];
    public bool ShowConnectThisDevice => CanIssueDevice &&
        (findQuickProfiles is null || quickProfiles is { Count: 0 });

    public string QuickDeviceActionText =>
        quickDeviceDirectory != null && VerifiedManagement?.VpnFingerprint is { Length: 64 } identity &&
        identity.All(char.IsAsciiHexDigit) && File.Exists(DeviceIssuePath(identity))
            ? "Продолжить добавление"
            : "Подключить это устройство";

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
        OnPropertyChanged(nameof(QuickDeviceActionText));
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
            // Leave the request on disk if it could not be confirmed or cleared.
        }
    }

    [RelayCommand]
    private async Task ConnectThisDevice()
    {
        if (!IsNotBusy || !CanIssueDevice || !CheckConnectedIdentity() ||
            installation?.ServerFingerprint is not { Length: 64 } identity || !identity.All(char.IsAsciiHexDigit))
            return;
        IsBusy = true;
        bool received = false;
        try
        {
            await RefreshQuickProfilesAsync();
            if (!ShowConnectThisDevice || !CheckConnectedIdentity()) return;
            string path = DeviceIssuePath(identity);
            var issue = ReadDeviceIssue(path);
            if (issue is null && !_dialogService.ShowYesNo(
                $"Создать отдельное приглашение для этого устройства на «{DisplayName}» и добавить профиль MIGA?",
                "Подключить это устройство")) return;

            string capabilities;
            try
            {
                capabilities = await _sshManager.ExecuteCheckedAsync(
                    "/usr/local/miga_server client capabilities --json", TimeSpan.FromSeconds(15));
            }
            catch
            {
                _dialogService.ShowWarning("Не удалось подтвердить поддержку восстановления выдачи. Проверьте доступность VPS и обновите MIGA на сервере при необходимости. Перед повтором проверьте список приглашений.");
                return;
            }
            using (var document = JsonDocument.Parse(capabilities.Length <= 8192 ? capabilities : "{}"))
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object ||
                    !document.RootElement.TryGetProperty("add_request_id", out var supported) || supported.ValueKind != JsonValueKind.True)
                {
                    _dialogService.ShowWarning("Обновите MIGA на VPS для безопасного подключения этого устройства. Перед повтором проверьте список приглашений.");
                    return;
                }
            }
            if (!CheckConnectedIdentity() || !CanIssueDevice ||
                !string.Equals(installation?.ServerFingerprint, identity, StringComparison.OrdinalIgnoreCase)) return;
            issue ??= BeginDeviceIssue(path, DisplayName);
            string escaped = "'" + issue.Name.Replace("'", "'\"'\"'") + "'";
            string result = await _sshManager.ExecuteCheckedAsync(
                "set -eu; exec 9>>/run/miga-update.lock; flock -n 9; " +
                "test ! -e /etc/miga/.miga-control-ports.journal && test ! -L /etc/miga/.miga-control-ports.journal; " +
                "/usr/local/miga_server client add --name " + escaped + " --limit 1 --request-id " +
                issue.RequestId + " --json", TimeSpan.FromSeconds(45));
            if (result.Length > 8192) throw new InvalidDataException();
            using var reply = JsonDocument.Parse(result);
            string value = reply.RootElement.GetProperty("invitation").GetString() ?? "";
            string id = ProtocolV2Invitation.ParseClientId(reply.RootElement.GetProperty("id").GetString() ?? "");
            var parsed = ProtocolV2Invitation.Parse(value);
            if (!string.Equals(parsed.ServerKeyFingerprint, identity, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(parsed.ClientId, id, StringComparison.OrdinalIgnoreCase) ||
                (issue.ClientId is { } prior && !string.Equals(prior, id, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException();
            WriteDeviceIssue(path, issue with { ClientId = id }, overwrite: true);
            received = true;
            var import = importNamedQuickProfile is { } named
                ? named(value, issue.ProfileName ?? DisplayName)
                : _importInvitation(value);
            if (!await import)
            {
                _dialogService.ShowInfo("Приглашение готово. Нажмите «Подключить это устройство» снова, чтобы продолжить тот же импорт.");
                return;
            }
            await RefreshQuickProfilesAsync();
            if (findQuickProfiles is null)
                File.Delete(path);
            else if (!QuickProfiles.Any(profile => string.Equals(profile.ClientId, id, StringComparison.OrdinalIgnoreCase)))
            {
                _dialogService.ShowWarning("Приглашение выдано, но сохранение связанного профиля пока не подтверждено. Проверьте список VPN.");
                return;
            }
            _dialogService.ShowInfo("Импорт подтверждён. Профиль можно открыть в списке VPN.");
        }
        catch
        {
            _dialogService.ShowWarning(received
                ? "Приглашение получено, но импорт не подтверждён. Повторите «Подключить это устройство», чтобы продолжить ту же выдачу."
                : "Результат выдачи не подтверждён. Проверьте список приглашений на VPS. При повторе MIGA проверит ту же операцию.");
        }
        finally
        {
            IsBusy = false;
            OnPropertyChanged(nameof(QuickDeviceActionText));
        }
    }

    private sealed record PendingDeviceIssue(string RequestId, string Name, string? ClientId = null, string? ProfileName = null);

    private string DeviceIssuePath(string identity)
    {
        if (quickDeviceDirectory == null || identity.Length != 64 || !identity.All(char.IsAsciiHexDigit))
            throw new InvalidDataException();
        return Path.Combine(quickDeviceDirectory, identity.ToLowerInvariant() + ".json");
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

    private static PendingDeviceIssue BeginDeviceIssue(string path, string profileName)
    {
        var issue = new PendingDeviceIssue(Guid.NewGuid().ToString("N"), "Windows " + Environment.MachineName, ProfileName: profileName);
        try { WriteDeviceIssue(path, issue, overwrite: false); }
        catch (IOException) when (File.Exists(path)) { return ReadDeviceIssue(path) ?? throw new InvalidDataException(); }
        return issue;
    }

    private static void WriteDeviceIssue(string path, PendingDeviceIssue issue, bool overwrite)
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
            File.Move(temporary, path, overwrite);
        }
        finally { File.Delete(temporary); }
    }
}
