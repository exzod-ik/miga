using System.IO;
using System.Reflection;
using System.Text.Json;
using MIGA_Agent.Services;
using MIGA_Agent.ViewModels;
using static MIGA_Agent.Services.BoundVpsSsh;

internal static class BoundVpsSshTests
{
    private static readonly VerifiedVpsManagement Binding = new("vpn.test", new string('A', 64),
        "ssh.test", 2222, "owner", new string('B', 64));

    public static async Task RunAsync()
    {
        var ssh = DispatchProxy.Create<ISshManager, FakeSsh>();
        var transport = (FakeSsh)(object)ssh;
        bool pin = true, current = true;
        int prompts = 0, saves = 0, actions = 0;
        VerifiedVpsManagement? connectedTo = null;
        var password = new TaskCompletionSource<Credentials?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var bound = new BoundVpsSsh(ssh, (host, port, fingerprint) =>
            pin && host == Binding.SshHost && port == Binding.SshPort && fingerprint == Binding.SshFingerprint);
        Task<Result> Run(string action) => bound.RunAsync(Binding, action,
            () => current, candidate => connectedTo == candidate, candidate => connectedTo = candidate,
            () => { prompts++; return password.Task; }, _ => { actions++; return Task.CompletedTask; });

        Check(transport.Connections == 0 && transport.Inspections == 0, "opening coordinator made a network request");
        var clients = Run("clients");
        var duplicate = Run("clients");
        var ports = Run("ports");
        Check(ReferenceEquals(clients, duplicate) && prompts == 1 && transport.Connections == 0,
            "concurrent input did not share its password prompt and original action");
        password.SetResult(new Credentials("fixture", () => saves++));
        Check(await clients == Result.Completed && await ports == Result.Completed &&
            transport.Connections == 1 && transport.Inspections == 2 && actions == 2 && saves == 1,
            "the original actions did not execute once each in one authenticated session");

        transport.Inspection = JsonSerializer.Serialize(new { status = "error", reason = "root_required" });
        Check(await Run("clients") == Result.RightsDenied && actions == 2 && !transport.Connected,
            "a fresh rights denial let an operation run");
        transport.Inspection = JsonSerializer.Serialize(new { status = "installed", server_fingerprint = new string('C', 64) });
        Check(await Run("ports") == Result.BindingChanged && actions == 2 && !transport.Connected,
            "a changed installation key let an operation run");

        pin = false;
        int beforePinChange = prompts;
        Check(await Run("status") == Result.BindingChanged && prompts == beforePinChange,
            "an invalidated SSH pin requested credentials");
        pin = true;
        password = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var oldRow = Run("clients");
        current = false;
        password.SetResult(new Credentials("fixture"));
        Check(await oldRow == Result.BindingChanged && transport.Connections == 2 && actions == 2,
            "a row change during the prompt caused an SSH login");
        await CheckSavedCredentialAsync();
        Console.WriteLine("Bound VPS SSH: one login, duplicate coalescing, fresh rights and both fingerprints checked");
    }

    private static async Task CheckSavedCredentialAsync()
    {
        var directory = Directory.CreateTempSubdirectory("miga-bound-ssh-");
        var ssh = DispatchProxy.Create<ISshManager, FakeSsh>();
        var transport = (FakeSsh)(object)ssh;
        transport.ExpectedPort = 22;
        var accepted = Binding with { SshPort = 22 };
        bool VerifyPin(string host, int port, string key) =>
            host == accepted.SshHost && port == accepted.SshPort && key == accepted.SshFingerprint;
        try
        {
            var passwords = new SshPasswordStore(directory.FullName, VerifyPin);
            Guid credential = Guid.NewGuid();
            passwords.Save(credential, new(accepted.SshHost, 22, accepted.SshUser, accepted.SshFingerprint, "fixture"));
            var server = new ManagedServerViewModel(DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>(),
                ssh, _ => Task.FromResult(false))
            {
                ServerIp = accepted.SshHost,
                ServerSshUser = accepted.SshUser,
                AcceptedManagement = accepted
            };
            server.ConfigureSshPasswords(passwords, credential);
            Check(!server.IsSshConnected && transport.Connections == 0, "loading local VPS data contacted the server");
            int commands = 0;
            Task<Result> Execute() => server.RunAcceptedManagementAsync("status", () => true,
                () => throw new InvalidOperationException("saved SSH requested a password"),
                _ => { commands++; return Task.CompletedTask; }, VerifyPin);
            Check(await Execute() == Result.Completed && await Execute() == Result.Completed && server.CanManageInstalled &&
                commands == 2 && transport.Connections == 1 && transport.Inspections == 2,
                "saved credentials did not resume actions in the verified session");
            transport.Inspection = JsonSerializer.Serialize(new { status = "error", reason = "root_required" });
            Check(await Execute() == Result.RightsDenied && commands == 2 && !server.IsSshConnected &&
                server.AcceptedManagement == accepted, "denial did not block the action while preserving the local binding");
        }
        finally { directory.Delete(true); }
    }

    private static void Check(bool passed, string message)
    {
        if (!passed) throw new InvalidOperationException(message);
    }

    public class FakeSsh : DispatchProxy
    {
        public int ExpectedPort { get; set; } = Binding.SshPort;
        public int Connections { get; private set; }
        public int Inspections { get; private set; }
        public bool Connected { get; private set; }
        public string Inspection { get; set; } = JsonSerializer.Serialize(
            new { status = "installed", server_fingerprint = Binding.VpnFingerprint });

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            switch (method?.Name)
            {
                case "get_IsConnected": return Connected;
                case "get_ConnectedHostFingerprint": return Connected ? Binding.SshFingerprint : null;
                case "ConnectAsync":
                    Check((string?)args?[0] == Binding.SshHost && (int?)args?[1] == ExpectedPort &&
                        (string?)args?[2] == Binding.SshUser && (string?)args?[4] == Binding.SshFingerprint,
                        "lazy SSH login did not use the exact endpoint and pinned key");
                    Connections++;
                    Connected = true;
                    return Task.CompletedTask;
                case "Disconnect": Connected = false; return null;
                case "ExecuteCheckedAsync":
                    Check(Connected && ((string?)args?[0])?.Contains("python3 - inspect") == true,
                        "authority was not checked through the existing lifecycle contract");
                    Inspections++;
                    return Task.FromResult(Inspection);
                default: throw new NotSupportedException(method?.Name);
            }
        }
    }
}
