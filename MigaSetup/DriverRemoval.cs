using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

internal static class DriverRemoval
{
    private const string Product = "{4EC4289E-7F4B-424C-8EA9-B7AC9850FFBE}";

    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    private static extern uint MsiGetProductInfo(string product, string property, StringBuilder data, ref uint length);

    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    private static extern int MsiQueryProductState(string product);

    public static bool Unregistered() => MsiQueryProductState(Product) == -1;

    public static string Identity()
    {
        try
        {
            uint length = 512;
            var path = new StringBuilder((int)length);
            if (MsiGetProductInfo(Product, "LocalPackage", path, ref length) != 0 ||
                !DriverProbe.Matches(DriverCompatibility.Bundled)) return null;
            var cache = new FileInfo(path.ToString());
            if (!cache.Exists) return null;
            return cache.Name + "-" + cache.CreationTimeUtc.Ticks + "-" + cache.LastWriteTimeUtc.Ticks;
        }
        catch (Exception) { return null; }
    }

    public static RemovalRestriction Check(string owner, string bundle)
    {
        try
        {
            if (owner == "external") return RemovalRestriction.External;
            var current = Identity();
            if (current == null || current != owner) return RemovalRestriction.Unknown;
            using (var service = new ServiceController("ndisrd"))
            using (var providers = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes\Installer\Dependencies"))
            {
                if (service.DependentServices.Length != 0) return RemovalRestriction.Shared;
                bool registered = bundle == null;
                foreach (var provider in providers?.GetSubKeyNames() ?? Array.Empty<string>())
                {
                    if (!provider.StartsWith(Product, StringComparison.OrdinalIgnoreCase)) continue;
                    using (var dependents = providers.OpenSubKey(provider + @"\Dependents"))
                    {
                        foreach (var dependent in dependents?.GetSubKeyNames() ?? Array.Empty<string>())
                        {
                            if (!string.Equals(dependent, bundle, StringComparison.OrdinalIgnoreCase))
                                return RemovalRestriction.Shared;
                            registered = true;
                        }
                    }
                }
                if (!registered) return RemovalRestriction.Unknown;
            }
            return DriverCompatibility.RemovalBlock(owner, current, DriverProbe.InUse());
        }
        catch (Exception) { return RemovalRestriction.Unknown; }
    }

    public static bool Administrator()
    {
        using (var user = WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static int Remove(string owner, Stopwatch audit)
    {
        try
        {
            if (!Administrator() || Check(owner, null) != RemovalRestriction.None || audit.Elapsed.TotalMinutes >= 5) return 1602;
            var original = DriverProbe.FileIdentity();
            if (original == null) return 1602;
            using (var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                "/x " + Product + " /qn /norestart") { UseShellExecute = false }))
            {
                process.WaitForExit();
                if (process.ExitCode == 0 && !DriverProbe.Matches(null) && !DriverProbe.RememberRemoval(original))
                    return 1603;
                return process.ExitCode;
            }
        }
        catch (Exception) { return 1603; }
    }
}
