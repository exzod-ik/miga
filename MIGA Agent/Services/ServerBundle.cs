namespace MIGA_Agent.Services;

internal static class ServerBundle
{
    internal static IReadOnlyList<string> InstallFiles { get; } = ["install.sh", "install-v2.sh", "prepare-dependencies.sh"];
    internal static IReadOnlyList<string> UpdateFiles { get; } = [.. InstallFiles, "update-v2.py", "ServerVersion.inc"];

    internal static string Cleanup(string staging, IReadOnlyList<string> files) =>
        $"rm -f {staging}/miga_server {string.Join(" ", files.Select(name => staging + "/" + name))} && rmdir {staging}";
}
