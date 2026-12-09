using MIGA_Agent.Services;

namespace MIGA_Agent.ViewModels;

public partial class ManagedServerViewModel
{
    private BoundVpsSsh? boundVpsSsh;
    private Guid? lastSavedByBoundAction;

    internal sealed class VpsPasswordInput(string password, bool save)
    {
        internal string Password { get; } = password;
        internal bool Save { get; } = save;
    }

    internal Task<BoundVpsSsh.Result> RunAcceptedManagementAsync(string action, Func<bool> stillRequested,
        Func<Task<VpsPasswordInput?>> prompt, Func<ServerLifecycle.Result, Task> execute,
        Func<string, int, string, bool>? verifyPin = null)
    {
        if (AcceptedManagement is not { } accepted || accepted.SshHost != ServerIp ||
            accepted.SshUser != ServerSshUser || accepted.SshPort != DefaultSshPort)
            return Task.FromResult(BoundVpsSsh.Result.BindingChanged);

        var runner = boundVpsSsh ??= new BoundVpsSsh(_sshManager, verifyPin ?? SshManager.MatchesPinnedIdentity);
        var credentialId = SshCredentialId;
        bool IsCurrent() => stillRequested() && AcceptedManagement == accepted &&
            ServerIp == accepted.SshHost && ServerSshUser == accepted.SshUser &&
            (SshCredentialId == credentialId || (credentialId is null && SshCredentialId == lastSavedByBoundAction));
        return RunAsync();

        async Task<BoundVpsSsh.Result> RunAsync()
        {
            var inspectedState = ServerState.Unknown;
            var result = await runner.RunAsync(accepted, action, IsCurrent,
                binding => IsSshConnected && connectedHost == binding.SshHost && connectedUser == binding.SshUser,
                binding =>
                {
                    connectedHost = binding.SshHost;
                    connectedUser = binding.SshUser;
                    IsSshConnected = true;
                    SshButtonText = "Отключить SSH";
                    SshRowStatus = "SSH подключён";
                }, CredentialsAsync,
                async inspection =>
                {
                    bool firstCheck = !CanManageInstalled;
                    installation = inspection;
                    managementRestored = true;
                    VerifiedManagement = accepted;
                    if (firstCheck)
                    {
                        ServerLogLevel = LogLevels.Contains(inspection.Log ?? "") ? inspection.Log! : "none";
                        DnsServer = inspection.Dns ?? "";
                    }
                    SetServerState(inspectedState);
                    await execute(inspection);
                },
                async inspection => { inspectedState = await ReadInstalledBuildStateAsync(inspection); });

            if (!_sshManager.IsConnected && IsSshConnected) DisconnectSsh();
            return result;
        }

        async Task<BoundVpsSsh.Credentials?> CredentialsAsync()
        {
            var saved = IsEditingSshPassword ? null : ReadSavedSshPassword();
            if (saved is not null && string.Equals(saved.Fingerprint, accepted.SshFingerprint, StringComparison.OrdinalIgnoreCase))
                return new(saved.Password);
            var entered = await prompt();
            if (entered is null) return null;
            return new(entered.Password, entered.Save
                ? () =>
                {
                    StageAuthenticatedSshPassword(accepted.SshHost, accepted.SshUser, entered.Password);
                    lastSavedByBoundAction = credentialId = SshCredentialId;
                }
                : null);
        }
    }
}
