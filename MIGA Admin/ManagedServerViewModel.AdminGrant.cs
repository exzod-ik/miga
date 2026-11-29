using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using MIGA_Agent.Services;
using MIGA_Agent.Views.Dialogs;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Windows;

namespace MIGA_Agent.Services
{
    public sealed record AdminGrantAccess(string Host, int Port, string Installation, string Pin, string Actor)
    {
        internal AdminGrantEndpoint Endpoint => new(Host, Port, Installation, Pin);
    }
}

namespace MIGA_Agent.ViewModels
{
    public partial class ManagedServerViewModel
    {
        private static string GrantRoot => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "AdminGrants");

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(ShowVpsActions))]
        private AdminGrantAccess? _adminGrant;

        public bool ShowCardSshButton => IsSshConnected || AcceptedManagement == null;
        public bool ShowVpsActions => CanManageInstalled || AcceptedManagement != null || AdminGrant != null;
        internal Func<bool>? IsCardCurrent { get; set; }
        internal Action? ReturnToVpsList { get; set; }

        [RelayCommand]
        private Task ShareAdminAccess() => OpenGrantWindowAsync(true);

        [RelayCommand]
        private Task ListAdministrators() => OpenGrantWindowAsync(false);

        private async Task OpenGrantWindowAsync(bool issue)
        {
            if (AdminGrant != null)
            {
                RunGrantWindow(issue);
                return;
            }
            await RunCardActionAsync("admin", "Открыть управление администраторами", async () =>
            {
                if (!_dialogService.ShowYesNo("Настроить отдельный HTTPS-доступ для администраторов MIGA на этом VPS?", "Управление MIGA"))
                    return;
                string? input = _dialogService.ShowInputDialog("TCP-порт управления MIGA должен быть доступен со второго устройства.",
                    "Порт администрирования", "42743");
                if (input == null) return;
                if (!int.TryParse(input.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
                    port is < 1024 or > 65535)
                {
                    _dialogService.ShowError("Введите TCP-порт от 1024 до 65535.");
                    return;
                }
                await PrepareAdministratorAsync(port);
                RunGrantWindow(issue);
            });
        }

        private async Task PrepareAdministratorAsync(int port)
        {
            var binding = AcceptedManagement ?? throw new InvalidOperationException("Сначала восстановите управление этим VPS.");
            string package = Path.Combine(AppContext.BaseDirectory, "ServerAdmin");
            var files = new[]
            {
                "ADMIN_GRANT_PROTOCOL.md", "LICENSE.txt", "Noise-C-LICENSE.txt", "OpenSSL-LICENSE.txt", "libsodium-LICENSE.txt",
                "SHA256SUMS", "ServerVersion.inc", "admin_grants.py", "admin_host_ops.py", "admin_https.py", "admin_proof.py",
                "admin_rpc.py", "admin_vpn_ops.py", "control-ports.py", "install-admin.sh", "install-v2.sh", "install.sh",
                "miga_server", "prepare-dependencies.sh", "server-lifecycle.py", "update-v2.py"
            };
            if (files.Any(file => !File.Exists(Path.Combine(package, file))))
                throw new InvalidOperationException("В этой установке нет серверного комплекта администрирования MIGA.");
            // The path and command arguments below are generated locally, not supplied by the VPS.
            string staged = "/usr/local/.miga-admin-" + Guid.NewGuid().ToString("N");
            await _sshManager.ExecuteCheckedAsync($"mkdir -m 700 -- {staged}");
            string reply;
            try
            {
                foreach (string file in files)
                    await _sshManager.UploadFileAsync(Path.Combine(package, file), $"{staged}/{file}");
                reply = await _sshManager.ExecuteCheckedAsync(
                    $"cd {staged} && bash install-admin.sh {port.ToString(CultureInfo.InvariantCulture)}", TimeSpan.FromMinutes(3));
            }
            finally
            {
                try
                {
                    string paths = string.Join(" ", files.Select(file => $"{staged}/{file}"));
                    await _sshManager.ExecuteCheckedAsync($"rm -f -- {paths} && rmdir -- {staged}");
                }
                catch { _dialogService.ShowWarning("Не удалось убрать временные файлы комплекта с VPS."); }
            }
            var endpoint = AdminGrantEndpoint.FromProvisioning(binding, reply);
            var key = AdminDeviceKey.LoadOrCreate(GrantKeyPath(endpoint));
            string grant = await _sshManager.ExecuteCheckedAsync(
                "python3 -B /usr/local/lib/miga-admin/current/admin_https.py --state /var/lib/miga-admin " +
                "--identity-config /etc/miga/config.json initialize-first-device --device " +
                QuoteShell(key.PublicKey) + " --label " + QuoteShell("Мой ПК"));
            if (grant.Length > 2048) throw new InvalidDataException("Неверный ответ регистрации устройства.");
            using var parsed = JsonDocument.Parse(grant);
            string actor = parsed.RootElement.GetProperty("grant").GetString() ?? "";
            if (!AdminGrantWindow.IsId(actor)) throw new InvalidDataException("Неверный идентификатор администратора.");
            AdminGrant = new(endpoint.Host, endpoint.Port, endpoint.Installation, endpoint.Pin, actor);
        }

        private void RunGrantWindow(bool issue)
        {
            if (AdminGrant is not { } grant) return;
            try
            {
                var endpoint = grant.Endpoint;
                var key = AdminDeviceKey.LoadExisting(GrantKeyPath(endpoint));
                using var client = new AdminGrantClient(endpoint.Address, endpoint.Pin, endpoint.Installation, key);
                new AdminGrantWindow(DisplayName, grant, client, GrantJournalPath, issue,
                    () => ReturnToVpsList?.Invoke()) { Owner = Application.Current.MainWindow }.ShowDialog();
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
            {
                _dialogService.ShowError("Не удалось открыть сохранённое управление этим VPS. Проверьте привязку и ключ устройства.");
            }
        }

        internal static string GrantJournalPath => Path.Combine(GrantRoot, "operations");

        internal static string GrantKeyPath(AdminGrantEndpoint endpoint)
        {
            _ = endpoint.Address;
            return Path.Combine(GrantRoot, endpoint.Installation + ".bin");
        }
    }
}
