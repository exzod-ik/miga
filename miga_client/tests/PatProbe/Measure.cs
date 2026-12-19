using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;

internal static partial class Program
{
    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(byte[] table, ref int length, bool sort, int family, int kind, int reserved);
    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedUdpTable(byte[] table, ref int length, bool sort, int family, int kind, int reserved);

    private sealed class Owners
    {
        public readonly HashSet<int> Qbit = [];
        public readonly HashSet<int> Service = [];
        public readonly HashSet<int> Ambiguous = [];

        public Owners(int client, int torrent)
        {
            var other = new HashSet<int>();
            byte[] table = new byte[1 << 20];
            foreach (bool tcp in new[] { true, false })
            {
                int n = table.Length;
                uint error = tcp ? GetExtendedTcpTable(table, ref n, false, 2, 5, 0)
                    : GetExtendedUdpTable(table, ref n, false, 2, 1, 0);
                if (error != 0) throw new System.ComponentModel.Win32Exception((int)error);
                int size = tcp ? 24 : 12;
                for (int i = 0; i < BitConverter.ToInt32(table); ++i)
                {
                    int pos = 4 + i * size;
                    int pid = BitConverter.ToInt32(table, pos + size - 4);
                    int key = (tcp ? 65536 : 0) + BinaryPrimitives.ReadUInt16BigEndian(table.AsSpan(pos + (tcp ? 8 : 4)));
                    if (pid == client) Service.Add(key);
                    else if (pid == torrent && pid > 0) Qbit.Add(key);
                    else if (pid > 0) other.Add(key);
                }
            }
            Ambiguous.UnionWith(other);
            Ambiguous.UnionWith(Service.Intersect(Qbit));
        }
    }

    private sealed class Counts
    {
        public Owners Current;
        private readonly long[,] totals = new long[10, 4];
        public Counts(Owners owners) => Current = owners;

        public void Add(ReadOnlySpan<byte> p)
        {
            if (p.Length < 20) return;
            int bucket = 8;
            bool torrent = false;
            if ((p[0] >> 4) == 4)
            {
                int h = (p[0] & 15) * 4;
                if (p.Length < h + 4) return;
                var owners = Volatile.Read(ref Current);
                bool tcp = p[9] == 6;
                int src = BinaryPrimitives.ReadUInt16BigEndian(p[h..]);
                int dst = BinaryPrimitives.ReadUInt16BigEndian(p[(h + 2)..]);
                int key = dst + (tcp ? 65536 : 0);
                torrent = owners.Qbit.Contains(key) && !owners.Ambiguous.Contains(key);
                bool synthetic = p[12] == 198 && (p[13] == 18 || p[13] == 19);
                bool close = tcp && p.Length >= h + 14 && (p[h + 13] & 5) != 0;
                bucket = src == 53 ? 0 : !tcp && owners.Service.Contains(key) ? 1 :
                    synthetic ? (tcp ? 2 : 3) : close ? 4 : dst is >= 40000 and < 41000 ? 5 : tcp ? 6 : 7;
            }
            else if (p[6] == 17) bucket = 9;
            totals[bucket, 0]++;
            totals[bucket, 1] += p.Length;
            if (torrent) { totals[bucket, 2]++; totals[bucket, 3] += p.Length; }
        }

        public void Print(string label, PacketTap tap)
        {
            string[] names = ["dnsSrc53", "serviceUdpPort", "syntheticTcp", "syntheticUdp",
                "tcpClose", "realPatRange", "realTcp", "realUdp", "ipv6TcpOrExtension", "ipv6Udp"];
            log.WriteLine($"{label} total={tap.Packets} error={tap.Error}");
            for (int i = 0; i < names.Length; ++i)
                log.WriteLine($"{label} {names[i]} pkts={totals[i,0]} bytes={totals[i,1]} qbPkts={totals[i,2]} qbBytes={totals[i,3]}");
        }
    }

    private static int Measure()
    {
        using var report = Report("measure");
        using var miga = Process.GetProcessesByName("miga_client").Single();
        using var torrent = Process.GetProcessesByName("qbittorrent").FirstOrDefault();
        using var self = Process.GetCurrentProcess();
        int qb = torrent?.Id ?? -1;
        log.WriteLine($"qbit={qb > 0} cores={Environment.ProcessorCount}");
        void Sample(string phase, int seconds, Action? update = null)
        {
            var a = miga.TotalProcessorTime;
            var b = self.TotalProcessorTime;
            var watch = Stopwatch.StartNew();
            for (int i = 0; i < seconds; ++i) { Thread.Sleep(1000); update?.Invoke(); }
            double s = watch.Elapsed.TotalSeconds;
            double cpu = (miga.TotalProcessorTime - a).TotalSeconds * 100 / s / Environment.ProcessorCount;
            double tap = (self.TotalProcessorTime - b).TotalSeconds * 100 / s / Environment.ProcessorCount;
            log.WriteLine($"{phase} seconds={s:F3} servicePct={cpu:F3} observerPct={tap:F3}");
        }
        Sample("baseline", 8);
        var owners = new Owners(miga.Id, qb);
        var pre = new Counts(owners);
        var post = new Counts(owners);
        const string filter = "inbound and !loopback and (tcp or udp)";
        using var a = new PacketTap(filter, 20, null, pre.Add);
        using var b = new PacketTap(filter, -20, null, post.Add);
        Sample("observed", 20, () =>
        {
            var next = new Owners(miga.Id, qb);
            Volatile.Write(ref pre.Current, next);
            Volatile.Write(ref post.Current, next);
        });
        b.Dispose();
        a.Dispose();
        pre.Print("before", a);
        post.Print("after", b);
        Sample("baseline2", 8);
        return a.Error == 0 && b.Error == 0 ? 0 : 1;
    }
}
