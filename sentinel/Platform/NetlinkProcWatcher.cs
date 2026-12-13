using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Sentinel.Core;

namespace Sentinel.Platform;

/// <summary>
/// Real-time process events from the Linux kernel's process connector (netlink, CN_PROC).
/// Every fork/exec/exit is delivered, so even processes living for microseconds are recorded.
/// Needs root (CAP_NET_ADMIN) on most kernels; the kernel's acknowledgement tells us if it refused.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed class NetlinkProcWatcher : IProcessWatcher
{
    [DllImport("libc", SetLastError = true)] static extern int socket(int domain, int type, int protocol);
    [DllImport("libc", SetLastError = true)] static extern int bind(int fd, ref SockAddrNl addr, int len);
    [DllImport("libc", SetLastError = true)] static extern nint send(int fd, byte[] buf, nint len, int flags);
    [DllImport("libc", SetLastError = true)] static extern nint recv(int fd, byte[] buf, nint len, int flags);
    [DllImport("libc", SetLastError = true)] static extern int setsockopt(int fd, int level, int opt, ref Timeval val, int len);
    [DllImport("libc", SetLastError = true)] static extern int setsockopt(int fd, int level, int opt, ref int val, int len);
    [DllImport("libc")] static extern int close(int fd);

    [StructLayout(LayoutKind.Sequential)]
    struct SockAddrNl { public ushort Family; public ushort Pad; public uint Pid; public uint Groups; }

    [StructLayout(LayoutKind.Sequential)]
    struct Timeval { public long Sec; public long Usec; }

    const int AF_NETLINK = 16, SOCK_DGRAM = 2, NETLINK_CONNECTOR = 11;
    const int SOL_SOCKET = 1, SO_RCVBUF = 8, SO_RCVTIMEO = 20, SO_RCVBUFFORCE = 33;
    const uint CN_IDX_PROC = 1, CN_VAL_PROC = 1, PROC_CN_MCAST_LISTEN = 1, PROC_CN_MCAST_IGNORE = 2;
    const uint PROC_EVENT_NONE = 0, PROC_EVENT_FORK = 1, PROC_EVENT_EXEC = 2, PROC_EVENT_EXIT = 0x80000000;
    const int EAGAIN = 11, EINTR = 4, ENOBUFS = 105;
    const int NlHdr = 16, CnHdr = 20;

    readonly IPlatform _platform;
    int _fd = -1;
    Thread? _thread;
    volatile bool _stop;
    uint? _ackError;
    public long LostEvents { get; private set; }

    public NetlinkProcWatcher(IPlatform platform) => _platform = platform;

    public string Mode => "netlink";
    public event Action<ProcEvent>? EventOccurred;

    public void Start()
    {
        _fd = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_CONNECTOR);
        if (_fd < 0) throw new Win32Exception(Marshal.GetLastPInvokeError(), "netlink socket");
        var addr = new SockAddrNl { Family = AF_NETLINK, Pid = 0, Groups = CN_IDX_PROC };
        if (bind(_fd, ref addr, Marshal.SizeOf<SockAddrNl>()) < 0)
            Fail("netlink bind");

        int bufSize = 8 * 1024 * 1024;
        if (setsockopt(_fd, SOL_SOCKET, SO_RCVBUFFORCE, ref bufSize, 4) < 0)
            setsockopt(_fd, SOL_SOCKET, SO_RCVBUF, ref bufSize, 4);
        var tv = new Timeval { Sec = 0, Usec = 250_000 };
        setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, ref tv, Marshal.SizeOf<Timeval>());

        if (send(_fd, BuildControl(PROC_CN_MCAST_LISTEN), 40, 0) < 0)
            Fail("netlink subscribe");

        // The kernel answers the subscription with a PROC_EVENT_NONE carrying an error code.
        _ackError = null;
        var buf = new byte[64 * 1024];
        var deadline = DateTime.UtcNow.AddSeconds(1);
        while (_ackError == null && DateTime.UtcNow < deadline)
        {
            nint n = recv(_fd, buf, buf.Length, 0);
            if (n > 0) Dispatch(buf, n);
        }
        if (_ackError is { } err && err != 0)
        {
            close(_fd);
            _fd = -1;
            throw new Win32Exception((int)err, "process connector refused the subscription");
        }

        _thread = new Thread(Run) { IsBackground = true, Name = "sentinel-netlink" };
        _thread.Start();
    }

    void Fail(string what)
    {
        int err = Marshal.GetLastPInvokeError();
        close(_fd);
        _fd = -1;
        throw new Win32Exception(err, what);
    }

    static byte[] BuildControl(uint op)
    {
        var b = new byte[NlHdr + CnHdr + 4];
        var s = b.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(s[0..], (uint)b.Length); // nlmsg_len
        BinaryPrimitives.WriteUInt16LittleEndian(s[4..], 3);              // NLMSG_DONE
        BinaryPrimitives.WriteUInt32LittleEndian(s[16..], CN_IDX_PROC);   // cn_msg.id.idx
        BinaryPrimitives.WriteUInt32LittleEndian(s[20..], CN_VAL_PROC);   // cn_msg.id.val
        BinaryPrimitives.WriteUInt16LittleEndian(s[32..], 4);             // cn_msg.len
        BinaryPrimitives.WriteUInt32LittleEndian(s[36..], op);
        return b;
    }

    void Run()
    {
        var buf = new byte[256 * 1024];
        while (!_stop)
        {
            nint n = recv(_fd, buf, buf.Length, 0);
            if (n < 0)
            {
                int err = Marshal.GetLastPInvokeError();
                if (err == EAGAIN || err == EINTR) continue;
                if (err == ENOBUFS) { LostEvents++; continue; }
                break;
            }
            Dispatch(buf, n);
        }
    }

    void Dispatch(byte[] buf, nint n)
    {
        int off = 0;
        while (off + NlHdr <= n)
        {
            int len = (int)BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(off));
            if (len < NlHdr || off + len > n) break;
            if (len >= NlHdr + CnHdr + 16) Handle(buf.AsSpan(off + NlHdr + CnHdr, len - NlHdr - CnHdr));
            off += (len + 3) & ~3;
        }
    }

    void Handle(ReadOnlySpan<byte> ev)
    {
        uint what = BinaryPrimitives.ReadUInt32LittleEndian(ev);
        var data = ev[16..]; // skip what, cpu, timestamp_ns
        var now = DateTime.Now;
        switch (what)
        {
            case PROC_EVENT_FORK:
            {
                int parentTgid = BinaryPrimitives.ReadInt32LittleEndian(data[4..]);
                int childPid = BinaryPrimitives.ReadInt32LittleEndian(data[8..]);
                int childTgid = BinaryPrimitives.ReadInt32LittleEndian(data[12..]);
                if (childPid != childTgid) return; // new thread, not a new process
                var info = _platform.Query(childTgid) ?? new ProcInfo { Pid = childTgid };
                info.ParentPid = parentTgid;
                Raise(ProcEvent.FromInfo(ProcEventKind.Start, info, Mode, now));
                break;
            }
            case PROC_EVENT_EXEC:
            {
                int pid = BinaryPrimitives.ReadInt32LittleEndian(data);
                int tgid = BinaryPrimitives.ReadInt32LittleEndian(data[4..]);
                // Name stays empty when the process is already gone so the recorder keeps the name seen at fork.
                var info = _platform.Query(tgid) ?? new ProcInfo { Pid = tgid, CommandLine = "(exited before its command line could be read)" };
                _ = pid;
                Raise(ProcEvent.FromInfo(ProcEventKind.Exec, info, Mode, now));
                break;
            }
            case PROC_EVENT_EXIT:
            {
                int pid = BinaryPrimitives.ReadInt32LittleEndian(data);
                int tgid = BinaryPrimitives.ReadInt32LittleEndian(data[4..]);
                if (pid != tgid) return; // a thread ended
                uint status = BinaryPrimitives.ReadUInt32LittleEndian(data[8..]);
                int sig = (int)(status & 0x7f);
                int code = sig == 0 ? (int)((status >> 8) & 0xff) : 128 + sig;
                Raise(new ProcEvent { Time = now, Kind = ProcEventKind.Exit, Pid = tgid, ExitCode = code, Source = Mode });
                break;
            }
            case PROC_EVENT_NONE:
            {
                _ackError = BinaryPrimitives.ReadUInt32LittleEndian(data);
                break;
            }
        }
    }

    void Raise(ProcEvent e)
    {
        try { EventOccurred?.Invoke(e); } catch { }
    }

    public void Dispose()
    {
        _stop = true;
        _thread?.Join(1000);
        if (_fd >= 0)
        {
            try { send(_fd, BuildControl(PROC_CN_MCAST_IGNORE), 40, 0); } catch { }
            close(_fd);
            _fd = -1;
        }
    }
}
