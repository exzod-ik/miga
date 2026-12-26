using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

internal static class DriverProbe
{
    private static readonly string DriverPath = Path.Combine(Environment.SystemDirectory, @"drivers\ndisrd.sys");

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string path, uint access, FileShare share, IntPtr security,
        FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll")]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, ref uint input, uint inputSize,
        out uint output, uint outputSize, out uint returned, IntPtr overlapped);

    public static bool Matches(Version expected)
    {
        try
        {
            using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\ndisrd"))
            {
                if (expected == null) return key == null && !File.Exists(DriverPath);
                if (!string.Equals(key?.GetValue("ImagePath") as string,
                    @"\SystemRoot\system32\drivers\ndisrd.sys", StringComparison.OrdinalIgnoreCase)) return false;
            }
            var file = FileVersionInfo.GetVersionInfo(DriverPath);
            if (file.CompanyName != "NT KERNEL" || file.ProductName != "Windows Packet Filter Kit") return false;
            var binary = new Version(file.FileMajorPart, file.FileMinorPart, file.FileBuildPart, file.FilePrivatePart);
            string hash = null;
            if (binary == DriverCompatibility.Bundled)
            {
                using (var algorithm = SHA256.Create())
                using (var stream = File.OpenRead(DriverPath))
                    hash = BitConverter.ToString(algorithm.ComputeHash(stream)).Replace("-", "");
            }
            using (var handle = CreateFile(@"\\.\NDISRD", 0, FileShare.ReadWrite, IntPtr.Zero, FileMode.Open, 0, IntPtr.Zero))
            {
                uint request = uint.MaxValue;
                const uint getVersion = (0x8300u << 16) | (0x830u << 2);
                return !handle.IsInvalid && DeviceIoControl(handle, getVersion, ref request, 4, out uint api, 4,
                    out uint bytes, IntPtr.Zero) && bytes == 4 && DriverCompatibility.CanReuse(expected, binary, api, hash);
            }
        }
        catch (Exception) { return false; }
    }
}