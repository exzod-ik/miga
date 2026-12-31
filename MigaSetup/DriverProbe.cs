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

    [DllImport("kernel32.dll")]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] input, int inputSize,
        [Out] byte[] output, int outputSize, out int returned, IntPtr overlapped);

    public static bool? InUse()
    {
        using (var handle = CreateFile(@"\\.\NDISRD", 0, FileShare.ReadWrite, IntPtr.Zero, FileMode.Open, 0, IntPtr.Zero))
        {
            const uint ioctl = (0x8300u << 16) | (0x830u << 2);
            var count = new byte[4];
            if (handle.IsInvalid || !DeviceIoControl(handle, ioctl + 16 * 4, null, 0, count, 4,
                out int bytes, IntPtr.Zero) || bytes != 4) return null;
            if (BitConverter.ToUInt32(count, 0) != 0) return true;
            const int maxAdapters = 32;
            const int handles = 4 + maxAdapters * 256;
            var list = new byte[handles + maxAdapters * (8 + 4 + 6 + 2)];
            if (!DeviceIoControl(handle, ioctl + 4, list, list.Length, list, list.Length, out bytes, IntPtr.Zero)
                || bytes != list.Length) return null;
            int adapters = BitConverter.ToInt32(list, 0);
            if (adapters <= 0 || adapters >= maxAdapters) return null;
            var mode = new byte[12];
            for (int i = 0; i < adapters; i++)
            {
                Array.Copy(list, handles + 8 * i, mode, 0, 8);
                if (!DeviceIoControl(handle, ioctl + 13 * 4, mode, mode.Length, mode, mode.Length, out bytes, IntPtr.Zero)
                    || bytes != mode.Length) return null;
                if (BitConverter.ToUInt32(mode, 8) != 0) return true;
            }
            return false;
        }
    }

    private const string ReceiptKey = @"SOFTWARE\MIGA\Installer";
    private const string Receipt = "RemovedWinpkFilter";

    [DllImport("kernel32.dll")]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass, [Out] byte[] info, int length);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string name, [Out] char[] target, int length);

    public static string FileIdentity()
    {
        try
        {
            using (var stream = File.OpenRead(DriverPath))
            using (var algorithm = SHA256.Create())
            {
                var id = new byte[24];
                if (!GetFileInformationByHandleEx(stream.SafeFileHandle, 18, id, id.Length)) return null;
                string hash = BitConverter.ToString(algorithm.ComputeHash(stream)).Replace("-", "");
                return DriverCompatibility.IsBundled(hash) ? Convert.ToBase64String(id) + "-" + hash : null;
            }
        }
        catch (Exception) { return null; }
    }

    private static bool Inactive()
    {
        using (var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\ndisrd"))
            return service == null && DriverRemoval.Unregistered() &&
                QueryDosDevice("NDISRD", new char[512], 512) == 0 && Marshal.GetLastWin32Error() == 2;
    }

    public static bool ConfirmRemoval(string original)
    {
        try
        {
            if (!File.Exists(DriverPath))
            {
                using (var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\ndisrd"))
                    return service == null;
            }
            if (original == null || !Inactive() || original != FileIdentity()) return false;
            using (var key = Registry.LocalMachine.CreateSubKey(ReceiptKey))
                key.SetValue(Receipt, original);
            return true;
        }
        catch (Exception) { return false; }
    }

    private static bool IsRemovedFile(bool consume)
    {
        if (!Inactive()) return false;
        var identity = FileIdentity();
        if (identity == null) return false;
        bool administrator = DriverRemoval.Administrator();
        using (var key = Registry.LocalMachine.OpenSubKey(ReceiptKey, consume && administrator))
        {
            var original = key?.GetValue(Receipt);
            if (original == null) return true;
            if (!administrator || !identity.Equals(original)) return false;
            if (consume) key.DeleteValue(Receipt);
            return true;
        }
    }

    public static bool Matches(Version expected, bool consume = false)
    {
        try
        {
            using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\ndisrd"))
            {
                if (expected == null) return key == null && (!File.Exists(DriverPath) || IsRemovedFile(consume));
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
