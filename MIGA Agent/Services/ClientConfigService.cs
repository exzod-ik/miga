using Microsoft.Win32;
using MIGA_Agent.Models;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Threading;
using System.Text.Json;
using System.Threading.Tasks;

namespace MIGA_Agent.Services
{
    public class ClientConfigService : IClientConfigService
    {
        private static readonly SemaphoreSlim WriteGate = new(1, 1);
        private static readonly JsonSerializerOptions SerializerOptions = new()
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        private string _configFilePath;
        private readonly string? installedPath;

        public string ConfigFilePath
        {
            get => _configFilePath;
            set => _configFilePath = value;
        }

        public ClientConfigService()
        {
            _configFilePath = installedPath = GetConfigFilePath();
        }

        public ClientConfigService(string configFilePath)
        {
            _configFilePath = Path.GetFullPath(configFilePath);
        }

        private string GetConfigFilePath()
        {
            string? servicePath = GetServiceExecutablePath("MigaClient");
            if (string.IsNullOrEmpty(servicePath))
                throw new InvalidOperationException("Локальная служба не установлена. Пожалуйста, переустановите приложение.");

            string? directory = Path.GetDirectoryName(servicePath);
            if (string.IsNullOrEmpty(directory))
                throw new InvalidOperationException("Не удалось определить директорию локальной службы.");

            return Path.Combine(directory, "config.json");
        }

        private string? GetServiceExecutablePath(string serviceName)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}"))
                {
                    if (key?.GetValue("ImagePath") is string imagePath)
                    {
                        imagePath = imagePath.Trim();

                        // 1. Если путь в кавычках
                        if (imagePath.StartsWith("\""))
                        {
                            int endQuote = imagePath.IndexOf('\"', 1);
                            if (endQuote > 0)
                            {
                                string path = imagePath.Substring(1, endQuote - 1);
                                if (File.Exists(path))
                                    return path;
                            }
                        }
                        else
                        {
                            // 2. Без кавычек: пробуем собрать существующий файл, объединяя части
                            var parts = imagePath.Split(' ');
                            for (int i = 1; i <= parts.Length; i++)
                            {
                                string candidate = string.Join(" ", parts.Take(i));
                                if (File.Exists(candidate))
                                    return candidate;
                            }
                            // 3. Запасной вариант: берём до первого пробела
                            int firstSpace = imagePath.IndexOf(' ');
                            if (firstSpace > 0)
                                return imagePath.Substring(0, firstSpace);
                            else
                                return imagePath;
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        public async Task<ClientConfig> LoadAsync() => (await ReadSnapshotAsync()).Config;

        public Task<ClientConfigSnapshot> ReadSnapshotAsync() => ReadSnapshotAsync(Path.GetFullPath(ConfigFilePath));

        private static async Task<ClientConfigSnapshot> ReadSnapshotAsync(string path)
        {
            var data = await ReadConfigBytesAsync(path);
            if (data == null) return new(new ClientConfig(), null, false);

            using var reader = new StreamReader(new MemoryStream(data, writable: false));
            try
            {
                var config = ClientConfigCodec.Decode(reader.ReadToEnd(), out bool migrated);
                migrated |= RulePlan.Migrate(config);
                return new(config, Revision(data), migrated) { OriginalBytes = data };
            }
            catch (JsonException ex)
            {
                throw new InvalidDataException("Файл конфигурации MIGA содержит некорректный JSON.", ex);
            }
        }

        public async Task SaveAsync(ClientConfig config) =>
            await SaveAsync(Path.GetFullPath(ConfigFilePath), config, expected: null);

        public async Task<bool> TrySaveAsync(ClientConfig config, ClientConfigSnapshot expected) =>
            await TrySaveWithRevisionAsync(config, expected) != null;

        public Task<string?> TrySaveWithRevisionAsync(ClientConfig config, ClientConfigSnapshot expected) =>
            SaveAsync(Path.GetFullPath(ConfigFilePath), config, expected);

        public Task<string?> TryRestoreAsync(ClientConfigSnapshot previous, ClientConfigSnapshot expected) =>
            previous.OriginalBytes is { } bytes && Revision(bytes) == previous.Revision
                ? WriteAsync(Path.GetFullPath(ConfigFilePath), bytes, expected)
                : TrySaveWithRevisionAsync(previous.Config, expected);

        private Task<string?> SaveAsync(string path, ClientConfig config, ClientConfigSnapshot? expected)
        {
            ClientConfigCodec.Validate(config);
            return WriteAsync(path, RulePlan.Encode(config, SerializerOptions), expected);
        }

        private async Task<string?> WriteAsync(string path, byte[] data, ClientConfigSnapshot? expected)
        {
            await WriteGate.WaitAsync();
            try
            {
                if (string.Equals(path, installedPath, StringComparison.OrdinalIgnoreCase))
                    return await ProfileService.SaveConfigAsync(data, expected) ? Revision(data) : null;
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    await File.WriteAllBytesAsync(temporary, data);
                    return await CommitTemporaryAsync(temporary, path, expected) ? Revision(data) : null;
                }
                finally
                {
                    if (File.Exists(temporary)) File.Delete(temporary);
                }
            }
            finally { WriteGate.Release(); }
        }

        private static async Task<bool> CommitTemporaryAsync(string temporary, string path, ClientConfigSnapshot? expected)
        {
            const int maxRetries = 5;
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    using var writeLock = new FileStream(path + ".write-lock", FileMode.OpenOrCreate,
                        FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
                    string? revision = expected == null ? null : Revision(await ReadConfigBytesAsync(path));
                    if (expected != null && revision != expected.Revision) return false;
                    bool exists = expected == null ? File.Exists(path) : revision != null;
                    if (exists) File.Replace(temporary, path, destinationBackupFileName: null, ignoreMetadataErrors: false);
                    else File.Move(temporary, path);
                    return true;
                }
                catch (IOException error) when (error.HResult is unchecked((int)0x80070020)
                    or unchecked((int)0x80070021)
                    or unchecked((int)0x80070497))
                {
                    if (attempt == maxRetries)
                        throw new IOException("Не удалось заменить файл конфигурации. Закройте программы, которые используют этот файл, и повторите действие.", error);
                    await Task.Delay(50 * (attempt + 1));
                }
            }
        }

        private static async Task<byte[]?> ReadConfigBytesAsync(string path)
        {
            try
            {
                await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 4096, useAsync: true);
                using var output = new MemoryStream();
                await input.CopyToAsync(output);
                return output.ToArray();
            }
            catch (FileNotFoundException) { return null; }
            catch (DirectoryNotFoundException) { return null; }
        }

        private static string? Revision(byte[]? data) =>
            data == null ? null : Convert.ToHexString(SHA256.HashData(data));

    }
}
