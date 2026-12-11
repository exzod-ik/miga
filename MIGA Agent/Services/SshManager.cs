using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Renci.SshNet;

namespace MIGA_Agent.Services
{
    internal sealed class SshHostIdentityChangedException : IOException { }

    public class SshManager : ISshManager
    {
        private static readonly TimeSpan ConnectionTimeout = TimeSpan.FromSeconds(15);
        private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(45);
        private static readonly TimeSpan TransferTimeout = TimeSpan.FromMinutes(5);
        private static readonly TimeSpan TransferIdleTimeout = TimeSpan.FromSeconds(30);
        private SshClient? _client;
        private byte[]? _hostKey;

        public bool IsConnected => _client?.IsConnected == true;
        public string? ConnectedHostFingerprint => IsConnected && _hostKey != null ? Fingerprint(_hostKey) : null;

        private static string Fingerprint(byte[] key) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(key));

        private static string PinPath(string host, int port)
        {
            var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MIGA", "SshHosts");
            return Path.Combine(folder, Fingerprint(System.Text.Encoding.UTF8.GetBytes($"{host}:{port}")));
        }

        internal static bool MatchesPinnedIdentity(string host, int port, string expected)
        {
            try { return string.Equals(Fingerprint(File.ReadAllBytes(PinPath(host, port))), expected, StringComparison.OrdinalIgnoreCase); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
        }

        public async Task ConnectAsync(string host, int port, string username, string password, string? expectedHostFingerprint = null)
        {
            await Task.Run(() =>
            {
                _client?.Dispose();
                _client = new SshClient(host, port, username, password);
                _client.ConnectionInfo.Timeout = ConnectionTimeout;
                _client.KeepAliveInterval = TimeSpan.FromSeconds(15);
                _client.HostKeyReceived += (_, e) =>
                {
                    string path = PinPath(host, port);
                    if (expectedHostFingerprint != null &&
                        (!string.Equals(Fingerprint(e.HostKey), expectedHostFingerprint, StringComparison.OrdinalIgnoreCase) ||
                            !MatchesPinnedIdentity(host, port, expectedHostFingerprint)))
                    {
                        e.CanTrust = false;
                        throw new SshHostIdentityChangedException();
                    }
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    if (!File.Exists(path))
                    {
                        var temporary = path + "." + Guid.NewGuid().ToString("N");
                        try
                        {
                            File.WriteAllBytes(temporary, e.HostKey);
                            try { File.Move(temporary, path); }
                            catch (IOException) when (File.Exists(path)) { }
                        }
                        finally { File.Delete(temporary); }
                    }
                    e.CanTrust = File.ReadAllBytes(path).AsSpan().SequenceEqual(e.HostKey);
                    if (!e.CanTrust) throw new SshHostIdentityChangedException();
                    _hostKey = e.HostKey.ToArray();
                };
                _client.Connect();
            });
        }

        public void Disconnect()
        {
            _client?.Disconnect();
            _client?.Dispose();
            _client = null;
            _hostKey = null;
        }

        public async Task<string> ExecuteCommandAsync(string command)
        {
            var connection = _client;
            if (connection?.IsConnected != true)
                throw new InvalidOperationException("SSH not connected");

            return await Task.Run(() =>
            {
                using var cmd = connection.CreateCommand(command);
                cmd.CommandTimeout = CommandTimeout;
                string result = cmd.Execute();
                return result;
            });
        }

        public async Task UploadFileAsync(Stream localStream, string remotePath)
        {
            if (!IsConnected)
                throw new InvalidOperationException("SSH not connected");

            await TransferAsync((sftp, transferred, token) =>
                sftp.UploadFileAsync(localStream, remotePath, new TransferProgress<UploadFileProgressReport>(transferred), token));
        }

        public async Task UploadFileAsync(string localPath, string remotePath)
        {
            using var stream = File.OpenRead(localPath);
            await UploadFileAsync(stream, remotePath);
        }

        public async Task DownloadFileAsync(string remotePath, Stream localStream)
        {
            if (!IsConnected)
                throw new InvalidOperationException("SSH not connected");

            await TransferAsync((sftp, transferred, token) =>
                sftp.DownloadFileAsync(remotePath, localStream, new TransferProgress<DownloadFileProgressReport>(transferred), token));
        }

        public async Task DownloadFileAsync(string remotePath, string localPath)
        {
            using var stream = File.Create(localPath);
            await DownloadFileAsync(remotePath, stream);
        }

        public void Dispose()
        {
            Disconnect();
        }

        private sealed class TransferProgress<T>(Action transferred) : IProgress<T>
        {
            public void Report(T _) => transferred();
        }

        private Task TransferAsync(Func<SftpClient, Action, CancellationToken, Task> transfer)
        {
            var connection = _client ?? throw new InvalidOperationException("SSH отключён.");
            var key = _hostKey ?? throw new InvalidOperationException("Нет ключа SSH-соединения.");
            return Task.Run(async () =>
            {
                using var deadline = new CancellationTokenSource(TransferTimeout);
                using var idle = new CancellationTokenSource(TransferIdleTimeout);
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, idle.Token);
                using var sftp = new SftpClient(connection.ConnectionInfo) { OperationTimeout = TransferIdleTimeout };
                sftp.HostKeyReceived += (_, e) => e.CanTrust = key.AsSpan().SequenceEqual(e.HostKey);
                try
                {
                    await sftp.ConnectAsync(stop.Token);
                    idle.CancelAfter(TransferIdleTimeout);
                    await transfer(sftp, () => idle.CancelAfter(TransferIdleTimeout), stop.Token);
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                    throw new TimeoutException("Истекло время передачи файла по SFTP.");
                }
            });
        }

        public async Task<string> ExecuteCheckedAsync(string command, TimeSpan? timeout = null)
        {
            var connection = _client;
            if (connection?.IsConnected != true) throw new Renci.SshNet.Common.SshConnectionException("SSH отключён.");
            return await Task.Run(async () =>
            {
                using var cmd = connection.CreateCommand(command);
                cmd.CommandTimeout = timeout ?? CommandTimeout;
                await cmd.ExecuteAsync();
                if (cmd.ExitStatus != 0)
                    throw new SshCommandFailure(cmd.Result, cmd.ExitStatus, cmd.Error);
                return cmd.Result;
            });
        }

        public Task<string> ExecuteCheckedAsync(string command, TimeSpan timeout,
            Func<string, CancellationToken, Task> onFirstLine, CancellationToken cancellationToken) => Task.Run(async () =>
        {
            var connection = _client;
            if (connection?.IsConnected != true) throw new Renci.SshNet.Common.SshConnectionException("SSH отключён.");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(timeout);
            using var cmd = connection.CreateCommand(command);
            var execution = cmd.ExecuteAsync(deadline.Token);
            using var reader = new StreamReader(cmd.OutputStream, leaveOpen: true);
            try
            {
                string? firstLine = await reader.ReadLineAsync(deadline.Token);
                if (firstLine != null) await onFirstLine(firstLine, deadline.Token);
                await execution;
                var remaining = await reader.ReadToEndAsync(deadline.Token);
                if (cmd.ExitStatus != 0)
                    throw new SshCommandFailure(firstLine + "\n" + remaining, cmd.ExitStatus, cmd.Error);
                return remaining;
            }
            finally
            {
                if (!execution.IsCompleted) deadline.Cancel();
                try { await execution; }
                catch (Exception) { }
            }
        }, cancellationToken);
    }
}
