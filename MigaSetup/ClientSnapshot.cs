using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

internal sealed class ClientSnapshot
{
    private readonly string product;
    private readonly string identity;
    public string GuiPath { get; private set; }

    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    private static extern uint MsiGetProductInfo(string product, string property, StringBuilder data, ref uint length);

    private ClientSnapshot(string product, string identity)
    {
        this.product = product;
        this.identity = identity;
    }

    public static ClientSnapshot Capture(string product, out string problem)
    {
        problem = "Windows не подтвердила версию M.I.G.A. Восстановите установленную версию клиента.";
        try
        {
            uint length = 128;
            var version = new StringBuilder((int)length);
            if (MsiGetProductInfo(product, "VersionString", version, ref length) != 0) return null;
            problem = "Не удалось прочитать состояние MigaClient. Дождитесь запуска или остановки службы и повторите обновление.";
            using (var service = new ServiceController("MigaClient"))
            using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\MigaClient"))
            {
                var state = service.Status;
                if (state != ServiceControllerStatus.Running && state != ServiceControllerStatus.Stopped) return null;
                problem = "Не удалось проверить тип запуска или путь службы MigaClient. Восстановите установленную версию клиента.";
                if (key == null || key.GetValueKind("Start") != RegistryValueKind.DWord ||
                    !(key.GetValue("Start") is int start) || start < 2 || start > 4) return null;
                var command = key.GetValue("ImagePath") as string;
                if (command == null || !command.EndsWith(" --service", StringComparison.OrdinalIgnoreCase)) return null;
                string path = command.Substring(0, command.Length - " --service".Length).Trim('"');
                if (!Path.GetFileName(path).Equals("miga_client.exe", StringComparison.OrdinalIgnoreCase)) return null;
                var gui = Path.Combine(Path.GetDirectoryName(path), "MIGA.exe");
                problem = "Не удалось прочитать miga_client.exe или MIGA.exe. Проверьте наличие файлов и доступ к папке установки.";
                var snapshot = new ClientSnapshot(product, string.Join("|", version, state, start, command, Hash(path), Hash(gui))) { GuiPath = gui };
                problem = null;
                return snapshot;
            }
        }
        catch (Exception) { return null; }
    }

    public bool Matches() => Capture(product, out _)?.identity == identity;

    private static string Hash(string path)
    {
        using (var hash = SHA256.Create())
        using (var stream = File.OpenRead(path))
            return Convert.ToBase64String(hash.ComputeHash(stream));
    }
}
