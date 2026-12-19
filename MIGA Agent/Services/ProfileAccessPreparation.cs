using System.ServiceProcess;
using System.Text.Json;
using MIGA_Agent.Models;

namespace MIGA_Agent.Services;

internal sealed record ProfileAccessEdit(string? Invitation, string CredentialId, IReadOnlyList<JsonElement> PortUpdates);

internal sealed class ProfileAccessPreparation(IClientProfileAccess storage, ILocalServiceManager localService)
{
    internal async Task PrepareAsync(ClientConfig desired, ClientConfig previous,
        IReadOnlyDictionary<string, ProfileAccessEdit> edits, IDictionary<string, string> imported)
    {
        if (edits.Count == 0) return;
        var existingIds = previous.Servers.Select(entry => entry.ProfileId).ToHashSet(StringComparer.Ordinal);
        bool stopped = edits.Values.Any(edit => edit.PortUpdates.Count != 0) &&
            await Task.Run(localService.GetStatus) == ServiceControllerStatus.Stopped;
        try
        {
            if (stopped) await Task.Run(localService.Start);
            foreach (var entry in desired.Servers)
            {
                if (entry.ProfileId is not { } id || !edits.TryGetValue(id, out var edit)) continue;
                if (!imported.TryGetValue(id, out var actual))
                {
                    var invitation = edit.Invitation ?? await storage.ExportAccessAsync(edit.CredentialId);
                    actual = await storage.ImportNewAsync(invitation, []);
                    imported.Add(id, actual);
                    foreach (var update in edit.PortUpdates) await storage.UpdateControlPortsAsync(actual, update);
                }
                if (existingIds.Contains(id))
                    entry.CredentialId = actual;
                else
                {
                    UserPackageExchange.RemapProfileId(desired, id, actual);
                    entry.ProfileId = actual;
                }
            }
        }
        finally
        {
            if (stopped) await Task.Run(localService.Stop);
        }
    }
}
