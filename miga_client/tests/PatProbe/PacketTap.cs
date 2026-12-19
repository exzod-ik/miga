using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

internal sealed unsafe class PacketTap : IDisposable
{
    private const string Dll = "WinDivert.dll";
    [DllImport(Dll, SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern nint WinDivertOpen(string filter, int layer, short priority, ulong flags);
    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertRecv(nint handle, byte* data, uint capacity, out uint length, byte* address);
    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertSend(nint handle, byte* data, uint length, out uint sent, byte* address);
    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertShutdown(nint handle, int how);
    [DllImport(Dll, SetLastError = true)]
    private static extern bool WinDivertClose(nint handle);
    [DllImport(Dll)]
    private static extern bool WinDivertHelperCalcChecksums(byte* data, uint length, byte* address, ulong flags);
    [DllImport(Dll, CharSet = CharSet.Ansi)]
    private static extern bool WinDivertHelperEvalFilter(string filter, byte* data, uint length, byte* address);

    public static void Load()
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "M.I.G.A", Dll);
        using var file = File.OpenRead(path);
        if (Convert.ToHexString(SHA256.HashData(file)) != "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2")
            throw new InvalidOperationException("Unexpected WinDivert.dll version");
        var lib = NativeLibrary.Load(path, typeof(PacketTap).Assembly, DllImportSearchPath.System32);
        NativeLibrary.SetDllImportResolver(typeof(PacketTap).Assembly, (name, _, _) => name == Dll ? lib : 0);
    }

    private readonly nint handle;
    private readonly Thread worker;
    private readonly Func<Span<byte>, bool>? rewrite;
    private readonly Action<ReadOnlySpan<byte>>? observe;
    private int closed;
    public int Packets, Sent, Resets, SynAck, Fin, Error, Impostors, LastTtl, MaxSize;

    public PacketTap(string filter, short priority, Rewrite? change, Action<ReadOnlySpan<byte>>? observer = null)
        : this(filter, priority, observer, change == null ? null : change.Apply) { }

    public PacketTap(string filter, short priority, Action<ReadOnlySpan<byte>>? observer, Func<Span<byte>, bool>? change)
    {
        rewrite = change;
        if (change != null && observer != null) throw new ArgumentException();
        observe = observer;
        handle = WinDivertOpen(filter, 0, priority, change == null ? 0x15UL : 0x10UL);
        if (handle == -1) throw new Win32Exception(Marshal.GetLastWin32Error());
        worker = new Thread(Loop) { IsBackground = true };
        try { worker.Start(); }
        catch { WinDivertClose(handle); throw; }
    }

    private void Loop()
    {
        var buffer = new byte[65536];
        byte* address = stackalloc byte[80];
        fixed (byte* data = buffer)
        {
            while (WinDivertRecv(handle, data, (uint)buffer.Length, out var length, address))
            {
                Packets++;
                var packet = buffer.AsSpan(0, (int)length);
                observe?.Invoke(packet);
                if (packet.Length < 20 || packet[0] >> 4 != 4) continue;
                if ((address[10] & 8) != 0) Impostors++;
                LastTtl = packet[8];
                MaxSize = Math.Max(MaxSize, packet.Length);
                int offset = (packet[0] & 15) * 4;
                if (packet[9] == 6 && packet.Length >= offset + 20)
                {
                    byte flags = packet[offset + 13];
                    if ((flags & 4) != 0) Resets++;
                    if ((flags & 18) == 18) SynAck++;
                    if ((flags & 1) != 0) Fin++;
                }
                if (rewrite == null) continue;
                if (!rewrite(packet) || !WinDivertHelperCalcChecksums(data, length, address, 0))
                {
                    Error = 13;
                    continue;
                }
                if (!WinDivertSend(handle, data, length, out var sent, address)) Error = Marshal.GetLastWin32Error();
                else if (sent != length) Error = 29;
                else Sent++;
            }
            int status = Marshal.GetLastWin32Error();
            if (status != 232 && status != 995) Error = status;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref closed, 1) != 0) return;
        WinDivertShutdown(handle, 1);
        if (!worker.Join(2500)) throw new TimeoutException("WinDivert drain timeout");
        if (!WinDivertClose(handle)) throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public static void SelfTest()
    {
        byte* addr = stackalloc byte[80];
        foreach (bool tcp in new[] { true, false })
        foreach (bool outbound in new[] { true, false })
        {
            new Span<byte>(addr, 80).Clear();
            addr[10] = outbound ? (byte)2 : (byte)0;
            var logical = IPAddress.Parse("198.19.255.254");
            var real = IPAddress.Parse("203.0.113.5");
            var from = new Rewrite(tcp, outbound, outbound ? logical : real, outbound ? 52701 : 40100, 443,
                outbound ? real : logical, outbound ? 40100 : 52701);
            var to = new Rewrite(tcp, outbound, from.ToIp, from.ToPort, 443, from.Ip, from.Port);
            byte[] bytes = new byte[tcp ? 57 : 45];
            bytes[0] = 0x45;
            bytes[8] = 64;
            bytes[9] = tcp ? (byte)6 : (byte)17;
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(2), (ushort)bytes.Length);
            IPAddress.Parse("192.0.2.5").GetAddressBytes().CopyTo(bytes, outbound ? 12 : 16);
            from.Ip.GetAddressBytes().CopyTo(bytes, outbound ? 16 : 12);
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(outbound ? 22 : 20), 443);
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(outbound ? 20 : 22), (ushort)from.Port);
            if (tcp) { bytes[32] = 0x50; bytes[33] = 0x10; }
            else BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(24), (ushort)(bytes.Length - 20));
            bytes[^1] = 123;
            fixed (byte* data = bytes)
            {
                if (!WinDivertHelperCalcChecksums(data, (uint)bytes.Length, addr, 0)) throw new Exception("checksum");
                var original = bytes.ToArray();
                bool Matches(Rewrite rule, byte* p, byte* a) => WinDivertHelperEvalFilter(rule.Filter, p, (uint)bytes.Length, a);
                if (!Matches(from, data, addr) || Matches(to, data, addr) || !from.Apply(bytes)
                    || !WinDivertHelperCalcChecksums(data, (uint)bytes.Length, addr, 0)
                    || Matches(from, data, addr) || !Matches(to, data, addr) || from.Apply(bytes)
                    || !to.Apply(bytes) || !WinDivertHelperCalcChecksums(data, (uint)bytes.Length, addr, 0)
                    || !bytes.SequenceEqual(original)) throw new Exception("PAT round trip");
            }
        }
        Console.WriteLine("TCP/UDP outbound and inbound filters, tuple rewrite, checksums and reverse translation passed");
    }
}

internal sealed record Rewrite(bool Tcp, bool Outbound, IPAddress Ip, int Port, int RemotePort, IPAddress ToIp, int ToPort)
{
    public string Filter => $"ip and {(Outbound ? "outbound" : "inbound")} and {(Tcp ? "tcp" : "udp")} and " +
        $"localPort == {Port} and remotePort == {RemotePort} and remoteAddr == {Ip}";

    public bool Apply(Span<byte> packet)
    {
        if (packet.Length < 20 || (packet[0] >> 4) != 4 || packet[9] != (Tcp ? 6 : 17)) return false;
        int header = (packet[0] & 15) * 4;
        if (header < 20 || packet.Length < header + (Tcp ? 20 : 8)
            || (BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0x3fff) != 0) return false;
        var address = packet.Slice(Outbound ? 16 : 12, 4);
        var port = packet[(header + (Outbound ? 0 : 2))..];
        if (BinaryPrimitives.ReadUInt16BigEndian(port) != Port ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[(header + (Outbound ? 2 : 0))..]) != RemotePort ||
            !address.SequenceEqual(Ip.GetAddressBytes())) return false;
        ToIp.TryWriteBytes(address, out _);
        BinaryPrimitives.WriteUInt16BigEndian(port, (ushort)ToPort);
        return true;
    }
}
