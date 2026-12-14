using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Sentinel.Core;

namespace Sentinel.Platform;

/// <summary>Linux data collection straight from procfs.</summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxPlatform : IPlatform
{
    [DllImport("libc")] static extern uint geteuid();
    [DllImport("libc")] static extern long sysconf(int name);
    [DllImport("libc")] static extern IntPtr getpwuid(uint uid);

    const int _SC_CLK_TCK = 2;

    readonly long _clkTck;
    readonly DateTime _bootTime;
    readonly Dictionary<uint, string> _users = new();
    readonly object _userLock = new();

    public LinuxPlatform()
    {
        long t = 0;
        try { t = sysconf(_SC_CLK_TCK); } catch { }
        _clkTck = t > 0 ? t : 100;
        _bootTime = ReadBootTime();
        LoadPasswd();
    }

    public string Name => "linux";
    public bool IsElevated
    {
        get { try { return geteuid() == 0; } catch { return Environment.UserName == "root"; } }
    }

    // ---------------------------------------------------------------- processes

    public static IEnumerable<int> EnumeratePids()
    {
        foreach (var dir in Directory.EnumerateDirectories("/proc"))
        {
            var name = Path.GetFileName(dir.AsSpan());
            if (name.Length > 0 && char.IsAsciiDigit(name[0]) && int.TryParse(name, out int pid))
                yield return pid;
        }
    }

    public Dictionary<int, ProcInfo?> QuickList()
    {
        var d = new Dictionary<int, ProcInfo?>();
        foreach (var pid in EnumeratePids()) d[pid] = null;
        return d;
    }

    public ProcInfo? Query(int pid)
    {
        string stat;
        try { stat = File.ReadAllText($"/proc/{pid}/stat"); }
        catch { return null; }

        var p = new ProcInfo { Pid = pid };
        if (!ParseStat(stat, p, _clkTck, _bootTime)) return null;

        try
        {
            foreach (var line in File.ReadLines($"/proc/{pid}/status"))
            {
                if (!line.StartsWith("Uid:", StringComparison.Ordinal)) continue;
                var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                // Uid: real effective saved fs -> show the effective user, like ps -o euser.
                if (parts.Length >= 3 && uint.TryParse(parts[2], out uint euid)) p.User = UserName(euid);
                break;
            }
        }
        catch { }

        try
        {
            var raw = File.ReadAllBytes($"/proc/{pid}/cmdline");
            p.CommandLine = CleanCmdline(raw);
        }
        catch { }

        p.ExePath = ReadLink($"/proc/{pid}/exe");
        p.CurrentDirectory = ReadLink($"/proc/{pid}/cwd");
        p.LogonId = ReadAuditId($"/proc/{pid}/loginuid") is { } login ? login.ToString(CultureInfo.InvariantCulture) : null;
        p.SessionId = ReadAuditId($"/proc/{pid}/sessionid") is { } sid ? (int)sid : null;
        if (p.ExePath != null)
        {
            var file = Path.GetFileName(p.ExePath.EndsWith(" (deleted)", StringComparison.Ordinal) ? p.ExePath[..^10] : p.ExePath);
            // comm is truncated to 15 chars; use the full executable name when it is obviously the same program.
            if (p.Name.Length >= 15 && file.StartsWith(p.Name, StringComparison.Ordinal)) p.Name = file;
        }
        if (string.IsNullOrEmpty(p.CommandLine)) p.CommandLine = $"[{p.Name}]"; // kernel thread
        return p;
    }

    /// <summary>Audit login uid / session id; 4294967295 means "not set".</summary>
    static uint? ReadAuditId(string path)
    {
        try
        {
            return uint.TryParse(File.ReadAllText(path).Trim(), out uint v) && v != uint.MaxValue ? v : null;
        }
        catch { return null; }
    }

    internal static string CleanCmdline(byte[] raw)
    {
        int len = raw.Length;
        while (len > 0 && raw[len - 1] == 0) len--;
        var s = Encoding.UTF8.GetString(raw, 0, len);
        return s.Replace('\0', ' ');
    }

    /// <summary>Parse /proc/[pid]/stat. The comm field may contain spaces and parentheses.</summary>
    internal static bool ParseStat(string stat, ProcInfo p, long clkTck, DateTime bootTime)
    {
        int lp = stat.IndexOf('(');
        int rp = stat.LastIndexOf(')');
        if (lp < 0 || rp < lp || rp + 2 > stat.Length) return false;
        p.Name = stat[(lp + 1)..rp];
        var f = stat[(rp + 2)..].Split(' ');
        // f[0] = field 3 (state), so field N is f[N-3].
        if (f.Length < 22) return false;
        p.ParentPid = int.Parse(f[1], CultureInfo.InvariantCulture);
        p.Threads = int.TryParse(f[17], out int th) ? th : 0;
        if (ulong.TryParse(f[19], out ulong startTicks) && bootTime != default)
            p.StartTime = bootTime.AddSeconds(startTicks / (double)clkTck);
        if (long.TryParse(f[21], out long rssPages)) p.MemoryBytes = rssPages * Environment.SystemPageSize;
        return true;
    }

    public SystemSnapshot Snapshot()
    {
        var procs = new List<ProcInfo>();
        var inodeOwner = new Dictionary<long, int>();
        foreach (var pid in EnumeratePids())
        {
            var p = Query(pid);
            if (p == null) continue;
            try
            {
                int count = 0;
                foreach (var fd in Directory.EnumerateFileSystemEntries($"/proc/{pid}/fd"))
                {
                    count++;
                    var target = ReadLink(fd);
                    if (target != null && TryParseSocketInode(target, out long inode))
                        inodeOwner.TryAdd(inode, pid);
                }
                p.OpenFileCount = count;
            }
            catch { p.OpenFileCount = -1; }
            procs.Add(p);
        }

        var sockets = ReadSockets();
        for (int i = 0; i < sockets.Count; i++)
            if (inodeOwner.TryGetValue(sockets[i].Inode, out int owner))
                sockets[i] = sockets[i] with { Pid = owner };
        return SystemSnapshot.Create(procs, sockets);
    }

    // ---------------------------------------------------------------- files and modules

    public OpenFilesResult GetOpenFiles(int pid)
    {
        var list = new List<OpenFileEntry>();
        Dictionary<long, SocketEntry>? sockByInode = null;
        Dictionary<long, string>? unixByInode = null;
        try
        {
            var entries = Directory.GetFileSystemEntries($"/proc/{pid}/fd");
            Array.Sort(entries, (a, b) =>
                (int.TryParse(Path.GetFileName(a), out int x) ? x : 0).CompareTo(int.TryParse(Path.GetFileName(b), out int y) ? y : 0));
            foreach (var fd in entries)
            {
                var target = ReadLink(fd) ?? "?";
                string kind;
                if (TryParseSocketInode(target, out long inode))
                {
                    kind = "socket";
                    sockByInode ??= ReadSockets().GroupBy(s => s.Inode).ToDictionary(g => g.Key, g => g.First());
                    if (sockByInode.TryGetValue(inode, out var s)) target = $"{s.Proto} {s.Local} -> {s.Remote} {s.State}";
                    else
                    {
                        unixByInode ??= ReadUnixSockets();
                        target = unixByInode.TryGetValue(inode, out var path) ? $"unix {path}" : target + " (netlink/other)";
                    }
                }
                else if (target.StartsWith("pipe:", StringComparison.Ordinal)) kind = "pipe";
                else if (target.StartsWith("anon_inode:", StringComparison.Ordinal)) kind = "anon";
                else if (target.StartsWith("/dev/", StringComparison.Ordinal)) kind = "device";
                else if (target.StartsWith('/')) kind = "file";
                else kind = "other";
                list.Add(new OpenFileEntry(Path.GetFileName(fd), kind, target));
            }
            return new OpenFilesResult(list, null);
        }
        catch (UnauthorizedAccessException)
        {
            return new OpenFilesResult(list, "permission denied - run as root to see other users' descriptors");
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or IOException)
        {
            return new OpenFilesResult(list, "process is gone");
        }
    }

    public List<SocketEntry> GetSocketsWithOwners()
    {
        var sockets = ReadSockets();
        var owner = new Dictionary<long, int>();
        foreach (var pid in EnumeratePids())
        {
            try
            {
                foreach (var fd in Directory.EnumerateFileSystemEntries($"/proc/{pid}/fd"))
                    if (ReadLink(fd) is { } t && TryParseSocketInode(t, out long inode)) owner.TryAdd(inode, pid);
            }
            catch { }
        }
        for (int i = 0; i < sockets.Count; i++)
            if (owner.TryGetValue(sockets[i].Inode, out int pid)) sockets[i] = sockets[i] with { Pid = pid };
        return sockets;
    }

    public List<ModuleInfo> GetModuleDetails(int pid)
    {
        // Lowest start and highest end address of each mapped file.
        var ranges = new Dictionary<string, (ulong Lo, ulong Hi)>(StringComparer.Ordinal);
        var order = new List<string>();
        try
        {
            foreach (var line in File.ReadLines($"/proc/{pid}/maps"))
            {
                int slash = line.IndexOf('/');
                int dash = line.IndexOf('-');
                int space = line.IndexOf(' ');
                if (slash < 0 || dash < 0 || space < dash) continue;
                var path = line[slash..].Trim();
                if (path.EndsWith(" (deleted)", StringComparison.Ordinal)) path = path[..^10];
                if (path.StartsWith("/dev/", StringComparison.Ordinal) || path.StartsWith("/memfd:", StringComparison.Ordinal)) continue;
                ulong lo = Convert.ToUInt64(line[..dash], 16), hi = Convert.ToUInt64(line[(dash + 1)..space], 16);
                if (ranges.TryGetValue(path, out var r)) ranges[path] = (Math.Min(r.Lo, lo), Math.Max(r.Hi, hi));
                else { ranges[path] = (lo, hi); order.Add(path); }
            }
        }
        catch { }
        return order.Select(p => new ModuleInfo(p, ranges[p].Lo, ranges[p].Hi - ranges[p].Lo)).ToList();
    }

    public List<string> GetModules(int pid)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string? exe = ReadLink($"/proc/{pid}/exe");
        try
        {
            foreach (var line in File.ReadLines($"/proc/{pid}/maps"))
            {
                // address perms offset dev inode pathname
                int idx = line.IndexOf('/');
                if (idx < 0) continue;
                var path = line[idx..].Trim();
                if (path.EndsWith(" (deleted)", StringComparison.Ordinal)) path = path[..^10];
                if (path == exe || path.StartsWith("/dev/", StringComparison.Ordinal) || path.StartsWith("/memfd:", StringComparison.Ordinal)) continue;
                if (seen.Add(path)) result.Add(path);
            }
        }
        catch { }
        return result;
    }

    public string? GetExecutableReadPath(ProcInfo p)
    {
        // /proc/<pid>/exe opens the very binary the process runs, even if it was deleted or lives in a container.
        var procExe = $"/proc/{p.Pid}/exe";
        try { using var _ = File.OpenRead(procExe); return procExe; } catch { }
        return p.ExePath != null && File.Exists(p.ExePath) ? p.ExePath : null;
    }

    // ---------------------------------------------------------------- sockets

    static readonly string[] TcpStates =
    {
        "?", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT",
        "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NEW_SYN_RECV",
    };

    public static List<SocketEntry> ReadSockets()
    {
        var list = new List<SocketEntry>();
        foreach (var (proto, path) in new[] { ("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"), ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6") })
        {
            string[] lines;
            try { lines = File.ReadAllLines(path); } catch { continue; }
            for (int i = 1; i < lines.Length; i++)
            {
                var e = ParseProcNetLine(proto, lines[i]);
                if (e != null) list.Add(e);
            }
        }
        return list;
    }

    internal static SocketEntry? ParseProcNetLine(string proto, string line)
    {
        var f = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (f.Length < 10) return null;
        try
        {
            var (la, lport) = ParseProcNetAddress(f[1]);
            var (ra, rport) = ParseProcNetAddress(f[2]);
            int st = Convert.ToInt32(f[3], 16);
            string state = proto.StartsWith("tcp", StringComparison.Ordinal)
                ? (st < TcpStates.Length ? TcpStates[st] : st.ToString())
                : st == 7 ? "UNCONN" : st == 1 ? "ESTABLISHED" : st.ToString();
            long inode = long.Parse(f[9], CultureInfo.InvariantCulture);
            return new SocketEntry(proto, la, lport, ra, rport, state, 0, inode);
        }
        catch { return null; }
    }

    /// <summary>Decode "0100007F:0035" (IPv4) or a 32-hex-digit IPv6 address with port.</summary>
    internal static (string addr, int port) ParseProcNetAddress(string s)
    {
        int colon = s.IndexOf(':');
        var hex = s[..colon];
        int port = Convert.ToInt32(s[(colon + 1)..], 16);
        var bytes = new byte[hex.Length / 2];
        // The kernel prints each 32-bit word in host byte order.
        for (int w = 0; w < hex.Length / 8; w++)
        {
            uint v = Convert.ToUInt32(hex.Substring(w * 8, 8), 16);
            var wb = BitConverter.GetBytes(v);
            Array.Copy(wb, 0, bytes, w * 4, 4);
        }
        return (new IPAddress(bytes).ToString(), port);
    }

    /// <summary>inode -> path (or "(unnamed)") from /proc/net/unix.</summary>
    static Dictionary<long, string> ReadUnixSockets()
    {
        var d = new Dictionary<long, string>();
        try
        {
            foreach (var line in File.ReadLines("/proc/net/unix").Skip(1))
            {
                var f = line.Split(' ', 8, StringSplitOptions.RemoveEmptyEntries);
                if (f.Length >= 7 && long.TryParse(f[6], out long inode))
                    d[inode] = f.Length >= 8 ? f[7] : "(unnamed)";
            }
        }
        catch { }
        return d;
    }

    internal static bool TryParseSocketInode(string target, out long inode)
    {
        inode = 0;
        return target.StartsWith("socket:[", StringComparison.Ordinal) && target.EndsWith(']')
            && long.TryParse(target.AsSpan(8, target.Length - 9), out inode);
    }

    // ---------------------------------------------------------------- watcher

    /// <summary>
    /// Netlink first: root always gets it, and some kernels also allow unprivileged listeners.
    /// If the kernel refuses, Start() throws and the recorder falls back to polling.
    /// </summary>
    public IProcessWatcher CreateWatcher(bool forcePolling) =>
        forcePolling ? new PollingWatcher(this) : new NetlinkProcWatcher(this);

    // ---------------------------------------------------------------- helpers

    internal static string? ReadLink(string path)
    {
        try { return new FileInfo(path).LinkTarget; }
        catch { return null; }
    }

    static DateTime ReadBootTime()
    {
        try
        {
            foreach (var line in File.ReadLines("/proc/stat"))
                if (line.StartsWith("btime ", StringComparison.Ordinal))
                    return DateTimeOffset.FromUnixTimeSeconds(long.Parse(line[6..].Trim(), CultureInfo.InvariantCulture)).LocalDateTime;
        }
        catch { }
        return default;
    }

    void LoadPasswd()
    {
        try
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                var f = line.Split(':');
                if (f.Length > 2 && uint.TryParse(f[2], out uint uid)) _users.TryAdd(uid, f[0]);
            }
        }
        catch { }
    }

    string UserName(uint uid)
    {
        lock (_userLock)
        {
            if (_users.TryGetValue(uid, out var n)) return n;
            // Not in /etc/passwd (LDAP, sssd ...): ask libc, which goes through NSS.
            string name = uid.ToString(CultureInfo.InvariantCulture);
            try
            {
                var pw = getpwuid(uid);
                if (pw != IntPtr.Zero)
                {
                    var namePtr = Marshal.ReadIntPtr(pw); // struct passwd { char *pw_name; ... }
                    name = Marshal.PtrToStringUTF8(namePtr) ?? name;
                }
            }
            catch { }
            _users[uid] = name;
            return name;
        }
    }
}
