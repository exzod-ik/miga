using System.IO;
using Renci.SshNet.Common;

namespace MIGA_Agent.Services;

// One coordinator per VPS row. Opening the row never invokes this service.
internal sealed class BoundVpsSsh(ISshManager ssh,
    Func<string, int, string, bool> verifyPin)
{
    internal enum Result
    {
        Completed, Cancelled, BindingChanged, AuthenticationFailed, RightsDenied, CheckFailed
    }

    internal sealed class Credentials(string password, Action? saveAfterAuthentication = null)
    {
        internal string Password { get; } = password;
        internal Action? SaveAfterAuthentication { get; } = saveAfterAuthentication;
    }

    private readonly object sync = new();
    private readonly Dictionary<(VerifiedVpsManagement Binding, string Action), Task<Result>> pending = new();

    private Task<Result>? lastOperation;

    internal Task<Result> RunAsync(VerifiedVpsManagement binding, string action,
        Func<bool> isCurrent, Func<VerifiedVpsManagement, bool> isConnectedTo, Action<VerifiedVpsManagement> recordConnection,
        Func<Task<Credentials?>> requestPassword, Func<ServerLifecycle.Result, Task> execute,
        Func<ServerLifecycle.Result, Task>? prepare = null)
    {
        var key = (binding, action);
        Task<Result>? previous;
        TaskCompletionSource<Result> completion;
        lock (sync)
        {
            if (pending.TryGetValue(key, out var existing)) return existing;
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            pending.Add(key, completion.Task);
            previous = lastOperation;
            lastOperation = completion.Task;
        }
        _ = CompleteAsync();
        return completion.Task;

        async Task CompleteAsync()
        {
            try
            {
                Result result = previous is null ? Result.Completed : await previous;
                if (result == Result.Completed)
                    result = await RunCoreAsync(binding, isCurrent, isConnectedTo, recordConnection, requestPassword, execute, prepare);
                completion.SetResult(result);
            }
            catch (Exception error) { completion.SetException(error); }
            finally
            {
                lock (sync)
                {
                    pending.Remove(key);
                    if (ReferenceEquals(lastOperation, completion.Task)) lastOperation = null;
                }
            }
        }
    }

    private async Task<Result> RunCoreAsync(VerifiedVpsManagement binding, Func<bool> isCurrent,
        Func<VerifiedVpsManagement, bool> isConnectedTo, Action<VerifiedVpsManagement> recordConnection, Func<Task<Credentials?>> requestPassword,
        Func<ServerLifecycle.Result, Task> execute, Func<ServerLifecycle.Result, Task>? prepare)
    {
        bool HasCurrentPin() => isCurrent() && IsFingerprint(binding.SshFingerprint) &&
            IsFingerprint(binding.VpnFingerprint) && verifyPin(binding.SshHost, binding.SshPort, binding.SshFingerprint);
        bool HasLivePin() => ssh.IsConnected && isConnectedTo(binding) && SameFingerprint(ssh.ConnectedHostFingerprint, binding.SshFingerprint);

        if (!HasCurrentPin()) return Result.BindingChanged;
        if (ssh.IsConnected && !HasLivePin())
            return Result.BindingChanged;

        Credentials? credentials = null;
        if (!ssh.IsConnected)
        {
            credentials = await requestPassword();
            if (credentials is null || string.IsNullOrEmpty(credentials.Password)) return Result.Cancelled;
            if (!HasCurrentPin()) return Result.BindingChanged;
            try
            {
                await ssh.ConnectAsync(binding.SshHost, binding.SshPort, binding.SshUser,
                    credentials.Password, binding.SshFingerprint);
            }
            catch (Exception error)
            {
                for (Exception? cause = error; cause is not null; cause = cause.InnerException)
                {
                    if (cause is SshHostIdentityChangedException) return Result.BindingChanged;
                    if (cause is SshAuthenticationException) return Result.AuthenticationFailed;
                }
                return Result.CheckFailed;
            }
            if (!HasCurrentPin()) return Refuse(Result.BindingChanged);
            recordConnection(binding);
            if (!HasCurrentPin() || !HasLivePin()) return Refuse(Result.BindingChanged);
        }

        ServerLifecycle.Result inspection;
        try { inspection = await ServerLifecycle.ExecuteAsync(ssh, "inspect"); }
        catch { return Refuse(Result.CheckFailed); }
        if (!HasCurrentPin() || !HasLivePin()) return Refuse(Result.BindingChanged);
        if (inspection.Reason == "root_required") return Refuse(Result.RightsDenied);
        if (inspection.Status == "clean") return Refuse(Result.BindingChanged);
        if (inspection.Status != "installed") return Refuse(Result.CheckFailed);
        if (!SameFingerprint(inspection.ServerFingerprint, binding.VpnFingerprint)) return Refuse(Result.BindingChanged);

        credentials?.SaveAfterAuthentication?.Invoke();
        if (!HasCurrentPin() || !HasLivePin()) return Refuse(Result.BindingChanged);
        if (prepare is not null)
        {
            await prepare(inspection);
            if (!HasCurrentPin() || !HasLivePin()) return Refuse(Result.BindingChanged);
        }
        await execute(inspection);
        return Result.Completed;
    }

    private Result Refuse(Result result)
    {
        try { ssh.Disconnect(); }
        catch (Exception error) when (error is SshException or IOException or ObjectDisposedException) { }
        return result;
    }

    private static bool SameFingerprint(string? observed, string expected) =>
        IsFingerprint(observed) &&
        string.Equals(observed, expected, StringComparison.OrdinalIgnoreCase);

    private static bool IsFingerprint(string? value) =>
        value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
}
