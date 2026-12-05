using System.IO;
using System.Reflection;
using MIGA_Agent.Services;

internal static class ServerAdminPackageTests
{
    internal static async Task CheckAsync(string package, string uploaded, bool reject)
    {
        var ssh = DispatchProxy.Create<ISshManager, StagingSsh>();
        var staging = (StagingSsh)ssh;
        staging.Uploaded = uploaded;
        string result;
        try
        {
            result = await ServerAdminPackage.PrepareAsync(package, 42000, ssh,
                () => throw new InvalidOperationException("ServerAdmin staging was not cleaned."));
        }
        catch (InvalidDataException) when (reject && staging.Commands == 0)
        {
            Console.WriteLine("Invalid ServerAdmin was rejected before SSH.");
            return;
        }

        if (reject || result != "installer reply" || staging.Commands != 3)
            throw new InvalidOperationException("Unexpected ServerAdmin preparation result.");

        string[] source = Directory.GetFiles(package).Select(Path.GetFileName).OfType<string>().Order().ToArray();
        string[] copied = Directory.GetFiles(uploaded).Select(Path.GetFileName).OfType<string>().Order().ToArray();
        if (!source.SequenceEqual(copied))
            throw new InvalidOperationException("ServerAdmin upload differs from the input package.");
        foreach (string name in source)
        {
            if (!File.ReadAllBytes(Path.Combine(package, name)).AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(uploaded, name))))
                throw new InvalidOperationException($"ServerAdmin upload changed {name}.");
        }
        Console.WriteLine($"ServerAdmin uploaded {copied.Length} files unchanged.");
    }

    public class StagingSsh : DispatchProxy
    {
        internal string Uploaded = "";
        internal int Commands;
        private string? stage;

        protected override object Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod?.Name == nameof(ISshManager.UploadFileAsync) && args is [Stream source, string remote] &&
                stage is not null && remote.StartsWith(stage + "/", StringComparison.Ordinal))
            {
                using var destination = File.Open(Path.Combine(Uploaded, Path.GetFileName(remote)), FileMode.CreateNew);
                source.CopyTo(destination);
                return Task.CompletedTask;
            }

            if (targetMethod?.Name == nameof(ISshManager.ExecuteCheckedAsync) && args is [string command, _])
            {
                Commands++;
                if (Commands == 1 && command.StartsWith("mkdir -m 700 -- /usr/local/.miga-admin-", StringComparison.Ordinal))
                {
                    stage = command["mkdir -m 700 -- ".Length..];
                    Directory.CreateDirectory(Uploaded);
                    return Task.FromResult("");
                }
                if (Commands == 2 && command == $"cd {stage} && bash install-admin.sh 42000")
                    return Task.FromResult("installer reply");
                if (Commands == 3 && command.StartsWith("rm -f -- ", StringComparison.Ordinal) &&
                    command.EndsWith($" && rmdir -- {stage}", StringComparison.Ordinal) &&
                    Directory.GetFiles(Uploaded).All(file => command.Contains($"{stage}/{Path.GetFileName(file)} ", StringComparison.Ordinal)))
                    return Task.FromResult("");
            }
            throw new InvalidOperationException($"Unexpected simulated SSH operation: {targetMethod?.Name}.");
        }
    }
}
