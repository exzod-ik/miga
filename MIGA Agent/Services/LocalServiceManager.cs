using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace MIGA_Agent.Services
{
    public class LocalServiceManager : ILocalServiceManager
    {
        private const string ServiceName = "MigaClient";

        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceStatus
        {
            public uint Type;
            public ServiceControllerStatus State;
            public uint AcceptedControls;
            public uint Win32ExitCode;
            public uint ServiceExitCode;
            public uint Checkpoint;
            public uint WaitHint;
            public uint ProcessId;
            public uint Flags;
        }

        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
        [DllImport("advapi32", SetLastError = true)]
        private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatus status, int size, out int needed);
        [DllImport("advapi32")]
        private static extern bool CloseServiceHandle(IntPtr service);

        private static ServiceStatus? QueryStatus()
        {
            const uint connect = 1, queryStatus = 4;
            const int serviceMissing = 1060;
            var manager = OpenSCManager(null, null, connect);
            if (manager == IntPtr.Zero) throw new Win32Exception();
            try
            {
                var service = OpenService(manager, ServiceName, queryStatus);
                if (service == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == serviceMissing) return null;
                    throw new Win32Exception(error);
                }
                try
                {
                    if (!QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<ServiceStatus>(), out _))
                        throw new Win32Exception();
                    return status;
                }
                finally { CloseServiceHandle(service); }
            }
            finally { CloseServiceHandle(manager); }
        }

        public ServiceControllerStatus? GetStatus() => QueryStatus()?.State;

        private static ServiceStatus RequireStatus() => QueryStatus() ??
            throw new InvalidOperationException("Локальная служба не установлена.");

        private static void WaitForState(ServiceControllerStatus expected)
        {
            var elapsed = Stopwatch.StartNew();
            do
            {
                var status = RequireStatus();
                if (status.State == ServiceControllerStatus.Stopped && status.Win32ExitCode != 0)
                {
                    var failure = new Win32Exception((int)status.Win32ExitCode);
                    throw new InvalidOperationException($"{failure.Message} (код {status.Win32ExitCode}).", failure);
                }
                if (status.State == expected) return;
                if (status.State == ServiceControllerStatus.Stopped)
                    throw new InvalidOperationException("Локальная служба завершилась до запуска сетевой обработки.");
                Thread.Sleep(125);
            } while (elapsed.Elapsed < TimeSpan.FromSeconds(30));
            throw new System.TimeoutException("Локальная служба не подтвердила переход в ожидаемое состояние за 30 секунд.");
        }

        public void Start()
        {
            using var sc = new ServiceController(ServiceName);
            var status = sc.Status;
            if (status == ServiceControllerStatus.Running) return;
            if (status != ServiceControllerStatus.StartPending) sc.Start();
            WaitForState(ServiceControllerStatus.Running);
        }

        public void Stop()
        {
            using var sc = new ServiceController(ServiceName);
            var status = sc.Status;
            if (status == ServiceControllerStatus.Stopped) return;
            if (status != ServiceControllerStatus.StopPending) sc.Stop();
            WaitForState(ServiceControllerStatus.Stopped);
        }
        public void ReloadConfig()
        {
            using var sc = new ServiceController(ServiceName);
            if (sc.Status != ServiceControllerStatus.Running)
            {
                throw new InvalidOperationException("Локальная служба не запущена.");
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
                return QueryStatus() is { State: ServiceControllerStatus.Running } active &&
                    MatchesReceipt(value, revision, active.ProcessId);
            }
            catch (OperationCanceledException) { return false; }
        }

        public async Task<string?> ReadAppliedRoutingModeAsync(string configPath)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try
            {
                var value = await ReadReceiptAsync(configPath, timeout.Token).ConfigureAwait(false);
                var parts = value?.Split('\n');
                if (parts is not { Length: >= 3 } || QueryStatus() is not { State: ServiceControllerStatus.Running } active ||
                    !MatchesReceipt(value, parts[0], active.ProcessId)) return null;
                return parts[2] switch { "routing_mode=full" => "full", "routing_mode=split" => "split", _ => null };
            }
            catch (OperationCanceledException) { return null; }
        }

        public async Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            var previous = await ReadReceiptAsync(configPath, token).ConfigureAwait(false);
            await Task.Run(ReloadConfig, token).ConfigureAwait(false);
            while (true)
            {
                token.ThrowIfCancellationRequested();
                var value = await ReadReceiptAsync(configPath, token).ConfigureAwait(false);
                var active = RequireStatus();
                if (active.State != ServiceControllerStatus.Running)
                    throw new InvalidOperationException("Локальная служба остановилась до подтверждения настроек.");
                if (value != previous && MatchesReceipt(value, revision, active.ProcessId)) return;
                await Task.Delay(150, token).ConfigureAwait(false);
            }
        }

        internal static bool MatchesReceipt(string? value, string revision, uint processId)
        {
            if (processId == 0 || value == null) return false;
            var parts = value.Split('\n');
            if (parts.Length < 2 || (!parts[0].Equals(revision, StringComparison.OrdinalIgnoreCase) &&
                !parts.Skip(2).Contains(revision, StringComparer.OrdinalIgnoreCase))) return false;
            var stamp = parts[1].Split(':');
            return stamp.Length == 2 && uint.TryParse(stamp[0], out var receiptPid) && receiptPid == processId &&
                ulong.TryParse(stamp[1], out var sequence) && sequence != 0;
        }
    }
}
