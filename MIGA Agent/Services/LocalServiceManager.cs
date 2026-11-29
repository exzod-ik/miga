using System;
using System.IO;
using System.ServiceProcess;

namespace MIGA_Agent.Services
{
    public class LocalServiceManager : ILocalServiceManager
    {
        private const string ServiceName = "MigaClient";

        public ServiceControllerStatus? GetStatus()
        {
            try
            {
                using var sc = new ServiceController(ServiceName);
                return sc.Status;
            }
            catch
            {
                return null;
            }
        }

        public void Start()
        {
            using var sc = new ServiceController(ServiceName);
            var status = sc.Status;
            if (status == ServiceControllerStatus.Running) return;
            if (status != ServiceControllerStatus.StartPending) sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
        }

        public void Stop()
        {
            using var sc = new ServiceController(ServiceName);
            var status = sc.Status;
            if (status == ServiceControllerStatus.Stopped) return;
            if (status != ServiceControllerStatus.StopPending) sc.Stop();
            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
        }
        public void ReloadConfig()
        {
            using var sc = new ServiceController(ServiceName);
            if (sc.Status != ServiceControllerStatus.Running)
            {
                throw new InvalidOperationException("Служба MigaClient не запущена.");
            }
            const int reloadCommand = 128;
            sc.ExecuteCommand(reloadCommand);
        }

        private static async Task<string?> ReadReceiptAsync(string configPath, CancellationToken token)
        {
            string receipt = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(configPath))!, "config.applied.sha256");
            try
            {
                using var stream = new FileStream(receipt, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                return await reader.ReadToEndAsync(token).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return null; }
        }

        public async Task<bool> HasAppliedConfigurationAsync(string configPath, string revision)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try
            {
                var value = await ReadReceiptAsync(configPath, timeout.Token).ConfigureAwait(false);
                return value?.StartsWith(revision + "\n", StringComparison.OrdinalIgnoreCase) == true;
            }
            catch (OperationCanceledException) { return false; }
        }

        public async Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            var previous = await ReadReceiptAsync(configPath, token).ConfigureAwait(false);
            await Task.Run(ReloadConfig, token).ConfigureAwait(false);
            while (true)
            {
                token.ThrowIfCancellationRequested();
                var value = await ReadReceiptAsync(configPath, token).ConfigureAwait(false);
                if (value != null && value != previous &&
                    value.StartsWith(revision + "\n", StringComparison.OrdinalIgnoreCase)) return;
                await Task.Delay(150, token).ConfigureAwait(false);
            }
        }
    }
}
