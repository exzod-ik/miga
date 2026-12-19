using System.IO;
using System.Reflection;
using System.Security.Cryptography;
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
        foreach (var (state, expected, caption) in new[]
        {
            (ServerState.NotInstalled, ServiceAction.Install, "Установить службу"),
            (ServerState.KeyChanged, ServiceAction.ConfirmBinding, "Подтвердить привязку"),
            (ServerState.DifferentBuild, ServiceAction.Update, "Обновить службу"),
            (ServerState.Running, ServiceAction.Stop, "Остановить"),
            (ServerState.Stopped, ServiceAction.Start, "Запустить"),
            (ServerState.Disconnected, ServiceAction.None, ""),
            (ServerState.InsufficientRights, ServiceAction.None, ""),
            (ServerState.ServiceCheckFailed, ServiceAction.Retry, "Повторить проверку")
        })
            Check(ServerActions.For(state) == expected && ServerActions.Caption(expected) == caption,
                $"Wrong action for {state}");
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
        await CheckInstalledBuildAsync();
        Console.WriteLine("Bound VPS SSH: one login, duplicate coalescing, fresh rights and both fingerprints checked");
    }

    private static async Task CheckInstalledBuildAsync()
    {
        string binary = Path.Combine(AppContext.BaseDirectory, "miga_server");
        byte[] fixture = [1, 2, 3];
        using (var stream = new FileStream(binary, FileMode.CreateNew))
            stream.Write(fixture);

        try
        {
            var ssh = DispatchProxy.Create<ISshManager, FakeSsh>();
            var transport = (FakeSsh)(object)ssh;
            transport.ExpectedPort = 22;
            var accepted = Binding with { SshPort = 22 };
            var server = new ManagedServerViewModel(DispatchProxy.Create<IDialogService, UnifiedServersTests.TestDialogs>(),
                ssh, _ => Task.FromResult(false))
            {
                ServerIp = accepted.SshHost,
                ServerSshUser = accepted.SshUser,
                AcceptedManagement = accepted
            };
            transport.Inspection = JsonSerializer.Serialize(new
            {
                status = "installed", active = true, version = "1.3.0.1",
                server_fingerprint = accepted.VpnFingerprint
            });
            bool current = true;
            int commands = 0;
            Task<Result> Refresh() => server.RunAcceptedManagementAsync("status", () => current,
                () => Task.FromResult<ManagedServerViewModel.VpsPasswordInput?>(new("fixture", false)),
                _ => { commands++; return Task.CompletedTask; },
                (host, port, key) => host == accepted.SshHost && port == accepted.SshPort && key == accepted.SshFingerprint);
            string Digest(string hex) => hex + "  /usr/local/miga_server\n";
            transport.ReadDigest = () => Task.FromResult(Digest(new string('0', 64)));
            Check(await Refresh() == Result.Completed && !server.ShowSetupAction && server.ShowServerLifecycleAction &&
                server.ServiceActionText == "Обновить службу" &&
                server.AcceptedManagement == accepted && server.VerifiedManagement == accepted &&
                server.CardStatus == "Управление доступно\nВерсия службы 1.3.0.1. В комплекте другая сборка.",
                "a bound running VPS with another build did not offer an update");

            string installedDigest = Digest(Convert.ToHexString(SHA256.HashData(fixture)));
            transport.ReadDigest = () => Task.FromResult(installedDigest);
            Check(await Refresh() == Result.Completed && server.ServiceActionText == "Остановить" &&
                transport.Connections == 1 && server.CardStatus == "Управление доступно\nСлужба 1.3.0.1 работает",
                "after the installed build changed, refresh did not show the running state");

            transport.Inspection = JsonSerializer.Serialize(new
            {
                status = "installed", active = false, version = "1.3.0.1",
                server_fingerprint = accepted.VpnFingerprint
            });
            Check(await Refresh() == Result.Completed && !server.ShowSetupAction && server.ShowServerLifecycleAction &&
                server.ServiceActionText == "Запустить" &&
                server.CardStatus == "Управление доступно\nСлужба 1.3.0.1 остановлена",
                "a stopped service did not show its status");

            transport.ReadDigest = () => Task.FromResult("invalid digest");
            Check(await Refresh() == Result.Completed && server.ShowSetupAction && !server.ShowServerLifecycleAction &&
                server.ServiceActionText == "Повторить проверку" &&
                server.CardStatus == "Управление доступно\nНе удалось проверить сборку",
                "a build verification failure appeared as a confirmed build");

            var reading = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var digest = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            transport.ReadDigest = () => { reading.SetResult(); return digest.Task; };
            var refresh = Refresh();
            await reading.Task.WaitAsync(TimeSpan.FromSeconds(5));
            current = false;
            digest.SetResult(installedDigest);
            Check(await refresh == Result.BindingChanged && commands == 4 && server.AcceptedManagement == accepted &&
                server.ServiceActionText != "Остановить", "an old digest check applied after leaving the VPS");
        }
        finally { File.Delete(binary); }
        Console.WriteLine("Bound VPS build: mismatch, matched build, failed checksum and stale result checked");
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
        public Func<Task<string>>? ReadDigest { get; set; }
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
                    if ((string?)args?[0] == "test -f /usr/local/miga_server && sha256sum -- /usr/local/miga_server")
                    {
                        Check(Connected && Inspections > 0 && ReadDigest is not null,
                            "the installed build was checked before the VPS identity");
                        return ReadDigest!();
                    }
                    Check(Connected && ((string?)args?[0])?.Contains("python3 - inspect") == true,
                        "authority was not checked through the existing lifecycle contract");
                    Inspections++;
                    return Task.FromResult(Inspection);
                default: throw new NotSupportedException(method?.Name);
            }
        }
    }
}
