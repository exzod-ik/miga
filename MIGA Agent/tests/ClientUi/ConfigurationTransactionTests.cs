using System.IO;
using MIGA_Agent.Models;
using MIGA_Agent.Services;

internal static class ConfigurationTransactionTests
{
    public static async Task RunAsync(string directory)
    {
        var storage = new ClientConfigService(Path.Combine(directory, "configuration-transaction.json"));
        await storage.SaveAsync(new ClientConfig());
        var original = await storage.ReadSnapshotAsync();
        var desired = new ClientConfig { DnsResolverEnabled = false };
        var transaction = new ConfigurationTransaction(storage, original);
        bool restored = false;
        async Task<bool> Restore(string revision)
        {
            restored = true;
            return revision == original.Revision && revision == (await storage.ReadSnapshotAsync()).Revision;
        }
        var cancelled = await transaction.CommitAsync(desired, true, _ => throw new OperationCanceledException(), Restore);
        if (!restored || cancelled.Applied || cancelled.NeedsReload)
            throw new InvalidOperationException("Cancelled apply did not restore the previous revision");

        restored = false;
        var denied = await transaction.CommitAsync(desired, true, _ => Task.FromResult<string?>("rejected"), _ => Task.FromResult(false));
        if (denied.Applied || !denied.NeedsReload || denied.Failure != "rejected")
            throw new InvalidOperationException("Rollback failure was not reported");

        var applied = await transaction.CommitAsync(desired, true, async revision =>
            (await storage.ReadSnapshotAsync()).Revision == revision ? null : "wrong revision", Restore);
        if (!applied.Applied || restored || applied.NeedsReload)
            throw new InvalidOperationException("Committed configuration was rolled back");

        var current = await storage.ReadSnapshotAsync();
        var next = new ConfigurationTransaction(storage, current);
        try
        {
            await next.CommitAsync(original.Config, true, async _ =>
            {
                await storage.SaveAsync(new ClientConfig { TunnelMaxMss = 1300 });
                return "late rejection";
            }, Restore);
            throw new InvalidOperationException("Concurrent edit should prevent rollback");
        }
        catch (IOException) when (!restored)
        {
            if ((await storage.ReadSnapshotAsync()).Config.TunnelMaxMss != 1300)
                throw new InvalidOperationException("Concurrent edit was lost");
        }
    }
}
