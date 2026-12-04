using System.IO;
using System.Reflection;
using System.Text.Json;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;

internal static class LegacyVpsBindingTests
{
    private const string Host = "migration-vps.example";
    private static readonly string SshPin = new('B', 64);
    private static readonly string OtherSshPin = new('D', 64);
    private static readonly string VpnKey = new('A', 64);
    private static readonly string OtherVpnKey = new('C', 64);
    private static readonly VerifiedVpsManagement OldBinding = new(Host, VpnKey, Host, 22, "root", SshPin);

    internal static async Task RunAsync(string directory)
    {
        var config = new AdminConfigService(Path.Combine(directory, "legacy-binding.json"));
        var secrets = new SshPasswordStore(Path.Combine(directory, "legacy-passwords"), (_, _, _) => true);
        var credential = Guid.NewGuid();
        secrets.Save(credential, new(Host, 22, "root", SshPin, "synthetic"));
        var legacyRecord = new ManagedServerEntry("NewYork", Host, "root", OldBinding, credential);
        await config.SaveAsync([legacyRecord]);
        string json = await File.ReadAllTextAsync(config.FilePath);
        Check(!json.Contains("ManagementInspectionOnly") && !json.Contains("AcceptedManagement"), "legacy fixture has modern provenance fields");

        var first = await OpenAsync((await config.LoadAsync()).Single());
        Check(first.Model.ShowSavedSshPassword && !first.Model.CanManageInstalled &&
            first.Model.DynamicDemoButtonText == "Подтвердить привязку", "legacy row did not allow read-only confirmation");
        await first.Model.RefreshServerDemoStatusCommand.ExecuteAsync(null);
        Check(first.Model.AcceptedManagement == null, "second inspect silently trusted a legacy observation");
        first.Prompt.Accept = false;
        await first.Model.DynamicDemoCommand.ExecuteAsync(null);
        Check(!first.Model.CanManageInstalled && first.Transport.Inspects == 2, "cancelling confirmation contacted the VPS");
        first.Prompt.Accept = true;
        await first.Model.DynamicDemoCommand.ExecuteAsync(null);
        Check(first.Transport.Inspects == 3 && first.Model.CanManageInstalled &&
            first.Model.AcceptedManagement == OldBinding && !first.Model.ManagementInspectionOnly, "confirmation did not persist the matched identities");
        var accepted = Entry(first.Model);
        first.Model.DisconnectSsh();
        var reopened = await ReopenAsync(accepted);
        Check(reopened.Model.CanManageInstalled && reopened.Transport.Inspects == 1 && reopened.Prompt.Confirmations == 0,
            "accepted installation was not recognized automatically after reopening");
        reopened.Transport.VpnFingerprint = OtherVpnKey;
        await reopened.Model.RefreshServerDemoStatusCommand.ExecuteAsync(null);
        CheckUntrusted(reopened.Model, "key change during an existing session");
        var changed = await ReopenAsync(Entry(reopened.Model), vpn: OtherVpnKey);
        CheckUntrusted(changed.Model, "changed MIGA key after reopening");

        var fresh = await OpenAsync(new("NewYork", Host, "root", SshCredentialId: credential));
        CheckUntrusted(fresh.Model, "new or re-added row with the same SSH pin");
        await fresh.Model.RefreshServerDemoStatusCommand.ExecuteAsync(null);
        CheckUntrusted(fresh.Model, "second inspect on a new row");
        var freshAgain = await ReopenAsync(Entry(fresh.Model));
        CheckUntrusted(freshAgain.Model, "fresh observation after reopening");

        var wrongLegacy = await OpenAsync(legacyRecord, vpn: OtherVpnKey);
        CheckUntrusted(wrongLegacy.Model, "legacy row with a different MIGA key");
        var wrongLegacyAgain = await ReopenAsync(Entry(wrongLegacy.Model), vpn: OtherVpnKey);
        CheckUntrusted(wrongLegacyAgain.Model, "mismatched legacy observation after reopening");

        var delayed = await OpenAsync(legacyRecord);
        delayed.Prompt.Accept = true;
        delayed.Transport.VpnFingerprint = OtherVpnKey;
        await delayed.Model.DynamicDemoCommand.ExecuteAsync(null);
        CheckUntrusted(delayed.Model, "key changed between preview and confirmation");

        var wrongSsh = await OpenAsync(legacyRecord, ssh: OtherSshPin);
        Check(!wrongSsh.Model.IsSshConnected && wrongSsh.Model.AcceptedManagement == null &&
            wrongSsh.Model.ManagementInspectionOnly && wrongSsh.Transport.Inspects == 0, "SSH mismatch reached inspect");
        var sshAgain = await ReopenAsync(Entry(wrongSsh.Model) with { SshCredentialId = null }, ssh: OtherSshPin);
        CheckUntrusted(sshAgain.Model, "different SSH pin after reopen");

        var noRights = await OpenAsync(accepted, reason: "root_required");
        Check(!noRights.Model.CanManageInstalled && noRights.Model.AcceptedManagement == null && noRights.Model.ManagementInspectionOnly,
            "confirmed rights denial kept an accepted binding");
        var clean = await OpenAsync(accepted, status: "clean");
        Check(!clean.Model.CanManageInstalled && clean.Model.AcceptedManagement == null &&
            clean.Model.ManagementInspectionOnly, "removed MIGA installation kept its acceptance");
        var reinstalled = await ReopenAsync(Entry(clean.Model));
        CheckUntrusted(reinstalled.Model, "MIGA reinstalled with the same key");
        Console.WriteLine("Legacy VPS binding: old JSON, match and explicit read-only confirmation, automatic reopen, fresh and re-added rows, SSH/MIGA rotation, clean and rights denial passed");

        async Task<(ManagedServerViewModel Model, TestTransport Transport, Decision Prompt)> ReopenAsync(ManagedServerEntry row,
            string? vpn = null, string? ssh = null)
        {
            await config.SaveAsync([row]);
            return await OpenAsync((await config.LoadAsync()).Single(), vpn, ssh);
        }

        async Task<(ManagedServerViewModel Model, TestTransport Transport, Decision Prompt)> OpenAsync(ManagedServerEntry row,
            string? vpn = null, string? ssh = null, string? status = null, string? reason = null)
        {
            var transport = DispatchProxy.Create<ISshManager, TestTransport>();
            var stub = (TestTransport)(object)transport;
            stub.VpnFingerprint = vpn ?? VpnKey;
            stub.SshFingerprint = ssh ?? SshPin;
            stub.Status = status ?? "installed";
            stub.Reason = reason;
            var dialogs = DispatchProxy.Create<IDialogService, Decision>();
            var model = new ManagedServerViewModel(dialogs, transport, _ => Task.FromResult(false))
            {
                ConnectionName = row.Name, ServerIp = row.Host, ServerSshUser = row.User
            };
            model.ConfigureSshPasswords(secrets, row.SshCredentialId);
            if (row.SshCredentialId == null) model.ServerSshPassword = "synthetic";
            model.LoadManagementBinding(row);
            await model.ToggleSshCommand.ExecuteAsync(null);
            return (model, stub, (Decision)(object)dialogs);
        }
    }

    private static ManagedServerEntry Entry(ManagedServerViewModel model) =>
        new(model.ConnectionName, model.ServerIp, model.ServerSshUser, model.VerifiedManagement, model.SshCredentialId,
            model.AcceptedManagement, model.AdminGrant, model.ManagementInspectionOnly);

    private static void CheckUntrusted(ManagedServerViewModel model, string scenario) =>
        Check(!model.CanManageInstalled && model.AcceptedManagement == null && model.ManagementInspectionOnly &&
            model.DynamicDemoButtonText == "Восстановить управление", scenario + " obtained management or legacy confirmation");

    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    public class Decision : DispatchProxy
    {
        public bool Accept { get; set; }
        public int Confirmations { get; private set; }
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (method?.Name != nameof(IDialogService.ShowYesNo)) return null;
            Confirmations++;
            return Accept;
        }
    }

    public class TestTransport : DispatchProxy
    {
        private bool connected;
        public string VpnFingerprint { get; set; } = "";
        public string SshFingerprint { get; set; } = "";
        public string Status { get; set; } = "";
        public string? Reason { get; set; }
        public int Inspects { get; private set; }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            switch (method?.Name)
            {
                case "get_IsConnected": return connected;
                case "get_ConnectedHostFingerprint": return connected ? SshFingerprint : null;
                case nameof(ISshManager.ConnectAsync):
                    if (args is [_, _, _, _, string expected] && expected != SshFingerprint)
                        return Task.FromException(new SshHostIdentityChangedException());
                    connected = true;
                    return Task.CompletedTask;
                case nameof(ISshManager.Disconnect):
                case nameof(ISshManager.Dispose):
                    connected = false;
                    return null;
                case nameof(ISshManager.ExecuteCheckedAsync) when args is [string command, ..] && command.Contains("python3 - inspect"):
                    Inspects++;
                    return Task.FromResult(JsonSerializer.Serialize(new
                    {
                        status = Status, reason = Reason, host = Host, server_fingerprint = VpnFingerprint,
                        version = "1.3.0.1", active = true, ports = new[] { 41000, 41010 }
                    }));
            }
            throw new InvalidOperationException("Migration attempted an unexpected SSH action: " + method?.Name);
        }
    }
}
