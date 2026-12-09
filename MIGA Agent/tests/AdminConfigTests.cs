using System.Diagnostics;
using MIGA_Agent.Services;

internal static class AdminConfigTests
{
    public static async Task RunAsync()
    {
        var folder = Directory.CreateTempSubdirectory("miga-admin-editor-test-");
        var path = Path.Combine(folder.FullName, "admin-servers.json");
        try
        {
            var first = new AdminConfigService(path);
            using (first.AcquireEditorLock())
            {
                var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
                start.ArgumentList.Add("--admin-editor-lock");
                start.ArgumentList.Add(path);
                using var second = Process.Start(start) ?? throw new Exception("could not start a second editor");
                await second.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                if (second.ExitCode != 32) throw new Exception("another editor opened the same list");
                await first.SaveAsync([new("first", "first.example", "root")]);
            }

            var reopened = new AdminConfigService(path);
            using var editor = reopened.AcquireEditorLock();
            if ((await reopened.LoadAsync()).Single().Name != "first") throw new Exception("first editor lost its changes");
        }
        finally { folder.Delete(true); }
        Console.WriteLine("SSH directory: exclusive editor and explicit save passed");
    }
}
