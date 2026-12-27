using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Threading;
using System.Runtime.InteropServices;
using System.Globalization;
public class MigaMeter
{
    [StructLayout(LayoutKind.Sequential)]
    struct P
    {
        public long idle, kernel, user, dpc, irq;
        public uint count;
    }
    [DllImport("ntdll.dll")]
    static extern int NtQuerySystemInformation(int c, [Out] P[] p, int len, out int n);
    [DllImport("winmm.dll")]
    static extern int timeBeginPeriod(uint v);
    [DllImport("winmm.dll")]
    static extern int timeEndPeriod(uint v);
    static long Now()
    {
        return Stopwatch.GetTimestamp();
    }
    static long F = Stopwatch.Frequency;
    class Snap
    {
        public long t, total, idle, dpc, irq, miga, load, tx, rx, ret, outseg;
        public Snap(NetworkInterface nic, Process client)
        {
            t = Now();
            P[] p = new P[Environment.ProcessorCount];
            int n;
            if (NtQuerySystemInformation(8, p, Marshal.SizeOf(typeof(P)) * p.Length, out n) != 0 ||
                n != p.Length * Marshal.SizeOf(typeof(P)))
                throw new Exception("cpu");
            foreach (P x in p)
            {
                total += x.kernel + x.user;
                idle += x.idle;
                dpc += x.dpc;
                irq += x.irq;
            }
            miga = client.TotalProcessorTime.Ticks;
            load = Process.GetCurrentProcess().TotalProcessorTime.Ticks;
            IPv4InterfaceStatistics net = nic.GetIPv4Statistics();
            tx = net.UnicastPacketsSent;
            rx = net.UnicastPacketsReceived;
            TcpStatistics tcp = IPGlobalProperties.GetIPGlobalProperties().GetTcpIPv4Statistics();
            ret = tcp.SegmentsResent;
            outseg = tcp.SegmentsSent;
        }
    }
    class Channel
    {
        public Socket s;
        public bool tcp;
        public int size, used;
        public byte[] buf = new byte[1200], send = new byte[1200];
        public Channel(bool tunnel, bool stream)
        {
            tcp = stream;
            s = new Socket(AddressFamily.InterNetwork, tcp ? SocketType.Stream : SocketType.Dgram,
                           tcp ? ProtocolType.Tcp : ProtocolType.Udp);
            if (tcp)
                s.NoDelay = true;
            s.SendTimeout = 3000;
            s.ReceiveBufferSize = 262144;
            s.Connect(tunnel ? "192.88.99.9" : "192.88.99.10", 42519);
            new Random(19).NextBytes(send);
        }
    }
    static double quant(double[] data, int n, double q)
    {
        return n == 0 ? 0 : data[(int)Math.Ceiling(q * n) - 1];
    }
    public static string Run(string scenario, int warm, int seconds, int rate, int adapter)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        Process client = Process.GetProcessesByName("miga_client")[0];
        NetworkInterface nic = Array.Find(NetworkInterface.GetAllNetworkInterfaces(),
                                          x => x.GetIPProperties().GetIPv4Properties() != null &&
                                               x.GetIPProperties().GetIPv4Properties().Index == adapter);
        int count = scenario == "idle" ? 0 : scenario == "direct" ? 2 : 32;
        var channels = new List<Channel>();
        var bySocket = new Dictionary<Socket, Channel>();
        var ready = new List<Socket>();
        int cap = (seconds + warm + 3) * rate;
        long[] sent = new long[cap];
        bool[] seen = new bool[cap];
        double[] rtt = new double[cap];
        int[] lengths = new int[cap];
        int[] owner = new int[cap];
        bool stop = false;
        Exception problem = null;
        Thread reader = null;
        int first = warm * rate, last = (warm + seconds) * rate;
        int rec = 0, udp = 0, ur = 0, dupes = 0, lag = 0;
        long payload = 0, received = 0;
        try
        {
            timeBeginPeriod(1);
            for (int i = 0; i < count; i++)
            {
                bool tunnel = scenario == "split" || scenario == "full" || (scenario == "mixed" && i % 4 < 2);
                var ch = new Channel(tunnel, i % 2 == 0);
                channels.Add(ch);
                bySocket[ch.s] = ch;
            }
            if (count > 0)
            {
                reader = new Thread(delegate() {
                    try
                    {
                        while (!Volatile.Read(ref stop))
                        {
                            ready.Clear();
                            foreach (var ch in channels)
                                ready.Add(ch.s);
                            Socket.Select(ready, null, null, 50000);
                            foreach (Socket socket in ready)
                            {
                                Channel c = bySocket[socket];
                                int wanted = c.tcp ? (c.used < 4 ? 4 - c.used : c.size - c.used) : 1200;
                                int n = socket.Receive(c.buf, c.used, wanted, SocketFlags.None);
                                if (n == 0)
                                    throw new Exception("early close");
                                c.used += n;
                                if (c.used < 4)
                                {
                                    if (!c.tcp)
                                        throw new Exception("short datagram");
                                    continue;
                                }
                                int seq = BitConverter.ToInt32(c.buf, 0);
                                if (seq < 0 || seq >= cap || Volatile.Read(ref sent[seq]) == 0 ||
                                    channels[owner[seq]] != c)
                                    throw new Exception("bad echo");
                                c.size = lengths[seq];
                                if (c.used < c.size && c.tcp)
                                    continue;
                                if (c.used != c.size)
                                    throw new Exception("bad length");
                                long end = Now();
                                for (int k = 4; k < c.size; k++)
                                    if (c.buf[k] != c.send[k])
                                        throw new Exception("echo payload mismatch");
                                c.used = 0;
                                if (seq < first || seq >= last)
                                    continue;
                                if (seen[seq])
                                {
                                    dupes++;
                                    continue;
                                }
                                seen[seq] = true;
                                rtt[rec++] = (end - sent[seq]) * 1000.0 / F;
                                received += c.size;
                                if (!c.tcp)
                                    ur++;
                            }
                        }
                    }
                    catch (Exception e)
                    {
                        problem = e;
                    }
                });
                reader.IsBackground = true;
                reader.Start();
            }
            long start = Now();
            Snap a = null, b = null;
            const int hz = 250;
            for (int tick = 0; tick <= (warm + seconds) * hz; tick++)
            {
                long target = start + tick * F / hz;
                int ms;
                while ((ms = (int)((target - Now()) * 1000 / F)) > 0)
                    Thread.Sleep(ms);
                if (tick == warm * hz)
                    a = new Snap(nic, client);
                if (tick == (warm + seconds) * hz)
                {
                    b = new Snap(nic, client);
                    break;
                }
                if (count == 0)
                {
                    tick += hz - 1;
                    continue;
                }
                if (problem != null)
                    throw problem;
                if (tick >= warm * hz && Now() - target > F / 100)
                    lag++;
                for (int seq = tick * rate / hz; seq < (tick + 1) * rate / hz; seq++)
                {
                    Channel c = channels[seq % count];
                    int len = ((seq / count) % 2 == 0) ? 128 : 1200;
                    Buffer.BlockCopy(BitConverter.GetBytes(seq), 0, c.send, 0, 4);
                    lengths[seq] = len;
                    owner[seq] = seq % count;
                    Volatile.Write(ref sent[seq], Now());
                    int n = c.s.Send(c.send, 0, len, SocketFlags.None);
                    if (n != len)
                        throw new Exception("short send");
                    if (seq >= first)
                    {
                        payload += len;
                        if (!c.tcp)
                            udp++;
                    }
                }
            }
            if (count > 0)
            {
                Thread.Sleep(1000);
                Volatile.Write(ref stop, true);
                reader.Join(2000);
                if (problem != null)
                    throw problem;
                if (reader.IsAlive)
                    throw new Exception("reader still active");
                if (rec - ur != seconds * rate - udp || dupes != 0)
                    throw new Exception("TCP delivery or duplicate " + rec + " " + ur + " " + dupes);
            }
            Array.Sort(rtt, 0, rec);
            if (b.total <= a.total || client.HasExited)
                throw new Exception("invalid CPU or stopped service");
            double dur = (b.t - a.t) / (double)F, unit = 100.0 / (b.total - a.total);
            return String.Join(
                ",",
                Array.ConvertAll(new double[] { dur, 100 - (b.idle - a.idle) * unit, (b.miga - a.miga) * unit,
                                                (b.dpc - a.dpc) * unit, (b.irq - a.irq) * unit,
                                                (b.load - a.load) * unit, payload * 8.0 / dur / 1e6,
                                                received * 8.0 / dur / 1e6, (b.tx - a.tx) / dur, (b.rx - a.rx) / dur,
                                                udp, udp - ur, b.outseg - a.outseg, b.ret - a.ret, quant(rtt, rec, .5),
                                                quant(rtt, rec, .95), quant(rtt, rec, .99), lag, client.Id },
                                 x => x.ToString("0.00000", CultureInfo.InvariantCulture)));
        }
        finally
        {
            Volatile.Write(ref stop, true);
            foreach (Channel c in channels)
                c.s.Close();
            timeEndPeriod(1);
        }
    }
}
