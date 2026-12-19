using System.IO;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal sealed class ConfigurationTransaction(IClientConfigService storage, ClientConfigSnapshot previous)
{
    internal sealed record Result(bool Applied, bool NeedsReload, string? Failure = null);

    internal async Task<Result> CommitAsync(ClientConfig desired, bool changed,
        Func<string, Task<string?>> apply, Func<string, Task<bool>> restore)
    {
        var revision = (changed || previous.Revision == null
            ? await storage.TrySaveWithRevisionAsync(desired, previous) : previous.Revision) ??
            throw new IOException("Конфигурация изменилась во время сохранения. Правки остались в открытом окне.");
        string? failure;
        try { failure = await apply(revision); }
        catch (Exception error) { failure = error.Message; }
        if (failure == null) return new(true, false);
        if (!changed) return new(false, true, failure);

        var written = new ClientConfigSnapshot(desired, revision, false);
        var prior = await storage.TryRestoreAsync(previous, written) ??
            throw new IOException("Конфигурация изменилась во время применения. Восстановление отменено.");
        return new(false, !await restore(prior), failure);
    }
}
