using System;
using System.Collections.Generic;
using System.Text;
using MIGA_Agent.Models;
using System.Threading.Tasks;

namespace MIGA_Agent.Services
{
    public sealed record ClientConfigSnapshot(ClientConfig Config, string? Revision, bool RequiresMigration)
    {
        internal byte[]? OriginalBytes { get; init; }
    }

    public interface IClientConfigService
    {
        /// <summary>
        /// Путь к файлу конфигурации
        /// </summary>
        string ConfigFilePath { get; set; }

        /// <summary>
        /// Загрузить конфигурацию из файла
        /// </summary>
        Task<ClientConfig> LoadAsync();

        /// <summary>
        /// Сохранить конфигурацию в файл
        /// </summary>
        Task SaveAsync(ClientConfig config);

        Task<ClientConfigSnapshot> ReadSnapshotAsync();
        Task<bool> TrySaveAsync(ClientConfig config, ClientConfigSnapshot expected);
        Task<string?> TrySaveWithRevisionAsync(ClientConfig config, ClientConfigSnapshot expected);
        Task<string?> TryRestoreAsync(ClientConfigSnapshot previous, ClientConfigSnapshot expected) =>
            TrySaveWithRevisionAsync(previous.Config, expected);
    }
}
