using System;
using Microsoft.Win32;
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

        [DllImport("advapi32.dll")]
        private static extern int RegNotifyChangeKeyValue(Microsoft.Win32.SafeHandles.SafeRegistryHandle key,
            bool subtree, uint filter, Microsoft.Win32.SafeHandles.SafeWaitHandle signal, bool asynchronous);

        public static async Task WatchTunnelAsync(Func<Task> refresh, CancellationToken cancellation)
        {
            try
            {
                using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var key = machine.OpenSubKey(@"SOFTWARE\MIGA\Tunnel");
                if (key == null) return;
                using var signal = new AutoResetEvent(false);
                while (!cancellation.IsCancellationRequested &&
                    RegNotifyChangeKeyValue(key.Handle, false, 0x10000004, signal.SafeWaitHandle, true) == 0)
                {
                    var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    var wait = ThreadPool.RegisterWaitForSingleObject(signal, (_, _) => changed.TrySetResult(), null, -1, true);
                    try { await changed.Task.WaitAsync(cancellation); }
                    finally { wait.Unregister(null); }
                    if (!cancellation.IsCancellationRequested) await refresh();
                }
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException or System.Security.SecurityException) { }
        }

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

        public CaptureState Capture { get; private set; }

        internal readonly record struct TunnelStatus(ulong Sequence, ServiceControllerStatus State, uint Error, CaptureState Capture = CaptureState.Healthy);

        internal static TunnelStatus ParseTunnelStatus(string? value, uint processId)
        {
            var fields = value?.Split(':');
            var capture = CaptureState.Healthy;
            if (processId == 0 || fields is not { Length: 4 or 5 } ||
                fields.Length == 5 && (!Enum.TryParse(fields[4], out capture) || !Enum.IsDefined(capture)) ||
                !uint.TryParse(fields[0], out var pid) || pid != processId ||
                !ulong.TryParse(fields[1], out var sequence) || sequence == 0 ||
                !int.TryParse(fields[2], out var state) || state is < 1 or > 4 ||
                !uint.TryParse(fields[3], out var error))
                throw new InvalidOperationException("Нет подтверждения состояния туннеля от текущей службы MIGA. Проверьте версию службы.");
            return new(sequence, (ServiceControllerStatus)state, error, capture);
        }

        private static TunnelStatus ReadTunnel(ServiceStatus service)
        {
            if (service.State != ServiceControllerStatus.Running)
                throw new InvalidOperationException("Локальная служба MIGA недоступна. Проверьте её запуск в Windows.");
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = machine.OpenSubKey(@"SOFTWARE\MIGA\Tunnel");
            return ParseTunnelStatus(key?.GetValue("Status") as string, service.ProcessId);
        }

        public ServiceControllerStatus? GetStatus()
        {
            if (QueryStatus() is not { } service) return null;
            if (service.State is ServiceControllerStatus.StartPending or ServiceControllerStatus.StopPending) return service.State;
            var tunnel = ReadTunnel(service);
            Capture = tunnel.Capture;
            return tunnel.State;
        }

        private static ServiceStatus RequireStatus() => QueryStatus() ??
            throw new InvalidOperationException("Локальная служба не установлена.");

        private static void ChangeTunnel(int command, ServiceControllerStatus expected)
        {
            var service = RequireStatus();
            var before = ReadTunnel(service);
            if (before.State == expected) return;
            var pending = expected == ServiceControllerStatus.Running
                ? ServiceControllerStatus.StartPending : ServiceControllerStatus.StopPending;
            if (before.State != pending)
            {
                using var controller = new ServiceController(ServiceName);
                controller.ExecuteCommand(command);
            }

            var elapsed = Stopwatch.StartNew();
            do
            {
                var current = RequireStatus();
                if (service.ProcessId != current.ProcessId)
                    throw new InvalidOperationException("Локальная служба перезапустилась во время переключения туннеля.");
                var tunnel = ReadTunnel(current);
                if (tunnel.Sequence > before.Sequence && tunnel.State != pending)
                {
                    if (tunnel.Error != 0) throw new Win32Exception((int)tunnel.Error);
                    if (tunnel.State == expected) return;
                    throw new InvalidOperationException("Состояние туннеля изменилось во время выполнения команды.");
                }
                Thread.Sleep(125);
            } while (elapsed.Elapsed < TimeSpan.FromSeconds(30));
            throw new System.TimeoutException("Локальная служба не подтвердила переключение туннеля за 30 секунд.");
        }

        public void Start() => ChangeTunnel(129, ServiceControllerStatus.Running);
        public void Stop() => ChangeTunnel(130, ServiceControllerStatus.Stopped);

        public void ReloadConfig()
        {
            if (GetStatus() != ServiceControllerStatus.Running)
                throw new InvalidOperationException("Туннель не запущен.");
            using var controller = new ServiceController(ServiceName);
            controller.ExecuteCommand(128);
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
                    ReadTunnel(active).State == ServiceControllerStatus.Running && MatchesReceipt(value, revision, active.ProcessId);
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
                    ReadTunnel(active).State != ServiceControllerStatus.Running || !MatchesReceipt(value, parts[0], active.ProcessId)) return null;
                return parts[2] switch { "routing_mode=full" => "full", "routing_mode=split" => "split", _ => null };
            }
            catch (OperationCanceledException) { return null; }
        }

        public async Task ReloadAndWaitForAppliedConfigurationAsync(string configPath, string revision, CancellationToken token)
        {
            var service = RequireStatus();
            var before = ReadTunnel(service);
            var previous = await ReadReceiptAsync(configPath, token).ConfigureAwait(false);
            await Task.Run(ReloadConfig, token).ConfigureAwait(false);
            while (true)
            {
                token.ThrowIfCancellationRequested();
                var value = await ReadReceiptAsync(configPath, token).ConfigureAwait(false);
                var active = RequireStatus();
                if (active.ProcessId != service.ProcessId)
                    throw new InvalidOperationException("Служба перезапустилась до подтверждения настроек.");
                CheckReloadStatus(before, ReadTunnel(active));
                if (value != previous && MatchesReceipt(value, revision, active.ProcessId)) return;
                await Task.Delay(150, token).ConfigureAwait(false);
            }
        }

        internal static void CheckReloadStatus(TunnelStatus before, TunnelStatus current)
        {
            if (current.State != ServiceControllerStatus.Running)
                throw new InvalidOperationException("Туннель остановился до подтверждения настроек.");
            if (current.Sequence <= before.Sequence || current.Error == 0) return;
            throw new InvalidOperationException(current.Error switch
            {
                13 => "Служба отклонила конфигурацию.",
                29 => "Служба применила настройки, но не смогла записать подтверждение.",
                _ => $"Ошибка применения настроек службы ({current.Error})."
            });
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
