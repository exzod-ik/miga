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

        public string ConfigFilePath
        {
            get => _configFilePath;
            set => _configFilePath = value;
        }

        public ClientConfigService()
        {
            _configFilePath = GetConfigFilePath();
        }

        public ClientConfigService(string configFilePath)
        {
            _configFilePath = Path.GetFullPath(configFilePath);
        }

        private string GetConfigFilePath()
        {
            string? servicePath = GetServiceExecutablePath("MigaClient");
            if (string.IsNullOrEmpty(servicePath))
                throw new InvalidOperationException("Служба MigaClient не установлена. Пожалуйста, переустановите приложение.");

            string? directory = Path.GetDirectoryName(servicePath);
            if (string.IsNullOrEmpty(directory))
                throw new InvalidOperationException("Не удалось определить директорию службы MigaClient.");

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

        public async Task<ClientConfig> LoadAsync()
        {
            var path = Path.GetFullPath(ConfigFilePath);
            var snapshot = await ReadSnapshotAsync(path);
            if (snapshot.Revision == null || snapshot.RequiresMigration)
            {
                if (!await SaveAsync(path, snapshot.Config, expected: snapshot))
                    throw new IOException("Конфигурация изменилась при чтении. Откройте её повторно.");
            }
            return snapshot.Config;
        }

        public Task<ClientConfigSnapshot> ReadSnapshotAsync() => ReadSnapshotAsync(Path.GetFullPath(ConfigFilePath));

        private static async Task<ClientConfigSnapshot> ReadSnapshotAsync(string path)
        {
            var data = await ReadConfigBytesAsync(path);
            if (data == null) return new(new ClientConfig(), null, false);

            using var reader = new StreamReader(new MemoryStream(data, writable: false));
            var config = ClientConfigCodec.Decode(reader.ReadToEnd(), out bool migrated);
            return new(config, Revision(data), migrated);
        }

        public async Task SaveAsync(ClientConfig config) =>
            await SaveAsync(Path.GetFullPath(ConfigFilePath), config, expected: null);

        public Task<bool> TrySaveAsync(ClientConfig config, ClientConfigSnapshot expected) =>
            SaveAsync(Path.GetFullPath(ConfigFilePath), config, expected);

        private static async Task<bool> SaveAsync(string path, ClientConfig config, ClientConfigSnapshot? expected)
        {
            ClientConfigCodec.Validate(config);
            string json = JsonSerializer.Serialize(config, SerializerOptions);

            await WriteGate.WaitAsync();
            try
            {
                if (expected != null && expected.Revision != Revision(await ReadConfigBytesAsync(path)))
                    return false;

                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    await File.WriteAllTextAsync(temporary, json);
                    if (expected != null)
                    {
                        string? current = Revision(await ReadConfigBytesAsync(path));
                        if (current != expected.Revision) return false;
                        if (current != null) File.Replace(temporary, path, null);
                        else File.Move(temporary, path);
                    }
                    else if (File.Exists(path)) File.Replace(temporary, path, null);
                    else File.Move(temporary, path);
                    return true;
                }
                finally
                {
                    if (File.Exists(temporary)) File.Delete(temporary);
                }
            }
            finally { WriteGate.Release(); }
        }

        private static async Task<byte[]?> ReadConfigBytesAsync(string path)
        {
            try { return await File.ReadAllBytesAsync(path); }
            catch (FileNotFoundException) { return null; }
            catch (DirectoryNotFoundException) { return null; }
        }

        private static string? Revision(byte[]? data) =>
            data == null ? null : Convert.ToHexString(SHA256.HashData(data));

    }
}
