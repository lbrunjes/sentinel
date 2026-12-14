using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Sentinel.Core;
using Sentinel.Platform.Windows;
using static Sentinel.Platform.Windows.Native;

namespace Sentinel.Platform;

/// <summary>Windows data collection via Toolhelp, NT queries, the IP helper API and the handle table.</summary>
[SupportedOSPlatform("windows")]
public sealed unsafe class WindowsPlatform : IPlatform
{
    readonly Dictionary<string, string> _accountCache = new();
    readonly object _lock = new();
    readonly Lazy<Dictionary<string, string>> _devices = new(BuildDeviceMap);
    int _fileTypeIndex = -1;

    public WindowsPlatform()
    {
        TryEnableDebugPrivilege();
    }

    public string Name => "windows";

    public bool IsElevated
    {
        get
        {
            try
            {
                using var id = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
    }

    // ---------------------------------------------------------------- processes

    record struct ToolhelpEntry(int Pid, int ParentPid, string Name, int Threads);

    static List<ToolhelpEntry> ToolhelpProcesses()
    {
        var list = new List<ToolhelpEntry>();
        var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return list;
        try
        {
            var e = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            for (bool ok = Process32FirstW(snap, ref e); ok; ok = Process32NextW(snap, ref e))
                list.Add(new ToolhelpEntry((int)e.th32ProcessID, (int)e.th32ParentProcessID, e.szExeFile, (int)e.cntThreads));
        }
        finally { CloseHandle(snap); }
        return list;
    }

    public Dictionary<int, ProcInfo?> QuickList()
    {
        // Toolhelp gives name and parent even for a process that exits a moment later.
        var d = new Dictionary<int, ProcInfo?>();
        foreach (var e in ToolhelpProcesses())
            d[e.Pid] = new ProcInfo { Pid = e.Pid, ParentPid = e.ParentPid, Name = e.Name, Threads = e.Threads };
        return d;
    }

    public SystemSnapshot Snapshot()
    {
        Dictionary<int, int>? fileCounts = null;
        try { fileCounts = CountFileHandles(); } catch { }

        var procs = new List<ProcInfo>();
        foreach (var e in ToolhelpProcesses())
        {
            var p = new ProcInfo { Pid = e.Pid, ParentPid = e.ParentPid, Name = e.Name, Threads = e.Threads };
            Fill(p);
            if (fileCounts != null) p.OpenFileCount = fileCounts.TryGetValue(p.Pid, out int c) ? c : 0;
            procs.Add(p);
        }
        return SystemSnapshot.Create(procs, GetSockets());
    }

    public ProcInfo? Query(int pid)
    {
        var p = new ProcInfo { Pid = pid };
        if (!Fill(p)) return null;
        if (string.IsNullOrEmpty(p.Name) && p.ExePath != null) p.Name = Path.GetFileName(p.ExePath);
        return p;
    }

    /// <summary>Fill exe path, command line, owner, start time and memory. Returns false if the process cannot be opened.</summary>
    bool Fill(ProcInfo p)
    {
        if (p.Pid == 0) { p.Name = "System Idle Process"; p.User = @"NT AUTHORITY\SYSTEM"; return true; }
        if (p.Pid == 4) { p.Name = "System"; p.User = @"NT AUTHORITY\SYSTEM"; }

        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)p.Pid);
        if (h == IntPtr.Zero) return p.Pid == 4;
        try
        {
            char* buf = stackalloc char[1024];
            uint size = 1024;
            if (QueryFullProcessImageNameW(h, 0, buf, ref size)) p.ExePath = new string(buf, 0, (int)size);

            if (p.ParentPid == 0) p.ParentPid = ReadParentPid(h);
            var (pebCmd, cwd) = ReadPebStrings(p.Pid);
            p.CommandLine = ReadCommandLine(h) ?? pebCmd ?? p.CommandLine;
            p.CurrentDirectory = cwd;
            if (ProcessIdToSessionId((uint)p.Pid, out uint session)) p.SessionId = (int)session;
            if (GetProcessTimes(h, out long created, out _, out _, out _) && created > 0)
                p.StartTime = DateTime.FromFileTime(created);
            if (K32GetProcessMemoryInfo(h, out var pmc, (uint)sizeof(PROCESS_MEMORY_COUNTERS)))
                p.MemoryBytes = (long)pmc.WorkingSetSize;
            ReadToken(h, p);
        }
        finally { CloseHandle(h); }
        return true;
    }

    static int ReadParentPid(IntPtr h)
    {
        int size = IntPtr.Size * 6; // PROCESS_BASIC_INFORMATION
        var buf = stackalloc byte[size];
        if (NtQueryInformationProcess(h, ProcessBasicInformation, (IntPtr)buf, size, out _) != 0) return 0;
        return (int)Marshal.ReadIntPtr((IntPtr)buf, IntPtr.Size * 5); // InheritedFromUniqueProcessId
    }

    static string? ReadCommandLine(IntPtr h)
    {
        // ProcessCommandLineInformation (Windows 8.1+) works with PROCESS_QUERY_LIMITED_INFORMATION.
        NtQueryInformationProcess(h, ProcessCommandLineInformation, IntPtr.Zero, 0, out int needed);
        if (needed <= 0 || needed > 1 << 20) return null;
        var buf = Marshal.AllocHGlobal(needed);
        try
        {
            if (NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, needed, out _) != 0) return null;
            int len = Marshal.ReadInt16(buf) & 0xffff;             // UNICODE_STRING.Length (bytes)
            var str = Marshal.ReadIntPtr(buf, IntPtr.Size);        // UNICODE_STRING.Buffer
            return str == IntPtr.Zero ? null : Marshal.PtrToStringUni(str, len / 2);
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    /// <summary>
    /// Read the command line and current directory out of the target's PEB (RTL_USER_PROCESS_PARAMETERS).
    /// The command line is also the fallback for Windows before 8.1 and for Wine.
    /// </summary>
    static (string? Cmd, string? Cwd) ReadPebStrings(int pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, (uint)pid);
        if (h == IntPtr.Zero) return (null, null);
        try
        {
            int ptr = IntPtr.Size;
            var pbi = stackalloc byte[ptr * 6];
            if (NtQueryInformationProcess(h, ProcessBasicInformation, (IntPtr)pbi, ptr * 6, out _) != 0) return (null, null);
            var peb = *(IntPtr*)(pbi + ptr);                       // PebBaseAddress
            if (peb == IntPtr.Zero) return (null, null);
            IntPtr parameters;
            if (!ReadProcessMemory(h, peb + (ptr == 8 ? 0x20 : 0x10), &parameters, ptr, out _)) return (null, null);
            var cwd = ReadRemoteUnicodeString(h, parameters + (ptr == 8 ? 0x38 : 0x24));   // CurrentDirectory.DosPath
            var cmd = ReadRemoteUnicodeString(h, parameters + (ptr == 8 ? 0x70 : 0x40));   // CommandLine
            return (cmd, cwd);
        }
        finally { CloseHandle(h); }
    }

    static string? ReadRemoteUnicodeString(IntPtr h, IntPtr address)
    {
        int ptr = IntPtr.Size;
        var us = stackalloc byte[ptr * 2];
        if (!ReadProcessMemory(h, address, us, ptr * 2, out _)) return null;
        int len = *(ushort*)us;
        var buffer = *(IntPtr*)(us + ptr);
        if (len == 0 || buffer == IntPtr.Zero || len > 65534) return null;
        var chars = new char[len / 2];
        fixed (char* c = chars)
            if (!ReadProcessMemory(h, buffer, c, len, out _)) return null;
        return new string(chars);
    }

    /// <summary>Owner, integrity level and logon session from the process token.</summary>
    void ReadToken(IntPtr h, ProcInfo p)
    {
        if (!OpenProcessToken(h, TOKEN_QUERY, out var token)) return;
        try
        {
            var user = WithTokenData(token, TokenUser, b => AccountName(new SecurityIdentifier(Marshal.ReadIntPtr(b)))); // TOKEN_USER.User.Sid
            if (user != null) p.User = user;
            p.IntegrityLevel = WithTokenData(token, TokenIntegrityLevel, b =>
            {
                var sid = new SecurityIdentifier(Marshal.ReadIntPtr(b)).Value;   // TOKEN_MANDATORY_LABEL.Label.Sid = S-1-16-<rid>
                return int.TryParse(sid[(sid.LastIndexOf('-') + 1)..], out int rid) ? IntegrityName(rid) : null;
            });
            p.LogonId = WithTokenData(token, TokenStatistics, b =>
            {
                ulong luid = (uint)Marshal.ReadInt32(b, 8) | ((ulong)(uint)Marshal.ReadInt32(b, 12) << 32); // AuthenticationId
                return "0x" + luid.ToString("x");
            });
        }
        catch { }
        finally { CloseHandle(token); }
    }

    /// <summary>Query token information into unmanaged memory (it contains pointers into itself) and read it.</summary>
    static string? WithTokenData(IntPtr token, int cls, Func<IntPtr, string?> read)
    {
        GetTokenInformation(token, cls, IntPtr.Zero, 0, out int needed);
        if (needed <= 0 || needed > 1 << 16) return null;
        var buf = Marshal.AllocHGlobal(needed);
        try { return GetTokenInformation(token, cls, buf, needed, out _) ? read(buf) : null; }
        catch { return null; }
        finally { Marshal.FreeHGlobal(buf); }
    }

    internal static string IntegrityName(int rid) => rid switch
    {
        < 0x1000 => "Untrusted",
        < 0x2000 => "Low",
        < 0x2100 => "Medium",
        < 0x3000 => "MediumPlus",
        < 0x4000 => "High",
        < 0x5000 => "System",
        _ => "Protected",
    };

    string AccountName(SecurityIdentifier sid)
    {
        var key = sid.Value;
        lock (_lock)
        {
            if (_accountCache.TryGetValue(key, out var n)) return n;
            try { n = ((NTAccount)sid.Translate(typeof(NTAccount))).Value; }
            catch { n = key; }
            _accountCache[key] = n;
            return n;
        }
    }

    // ---------------------------------------------------------------- modules / exe

    public List<SocketEntry> GetSocketsWithOwners() => GetSockets();

    public List<string> GetModules(int pid) =>
        GetModuleDetails(pid).Skip(1).Select(m => m.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>All modules including the executable (first), with base address and size.</summary>
    public List<ModuleInfo> GetModuleDetails(int pid)
    {
        var list = new List<ModuleInfo>();
        IntPtr snap = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt < 5 && snap == INVALID_HANDLE_VALUE; attempt++)
        {
            snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (uint)pid);
            if (snap == INVALID_HANDLE_VALUE && Marshal.GetLastPInvokeError() != 24 /* ERROR_BAD_LENGTH */) break;
        }
        if (snap == INVALID_HANDLE_VALUE) return list;
        try
        {
            var e = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
            for (bool ok = Module32FirstW(snap, ref e); ok; ok = Module32NextW(snap, ref e))
                list.Add(new ModuleInfo(e.szExePath, (ulong)(long)e.modBaseAddr, e.modBaseSize));
        }
        finally { CloseHandle(snap); }
        return list;
    }

    public string? GetExecutableReadPath(ProcInfo p) => p.ExePath != null && File.Exists(p.ExePath) ? p.ExePath : null;

    // ---------------------------------------------------------------- sockets

    static readonly string[] TcpStates =
    {
        "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1",
        "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB",
    };

    static int Port(uint dw) => (int)(((dw & 0xff) << 8) | ((dw >> 8) & 0xff));

    public static List<SocketEntry> GetSockets()
    {
        var list = new List<SocketEntry>();
        ReadTable(list, true, AF_INET);
        ReadTable(list, true, AF_INET6);
        ReadTable(list, false, AF_INET);
        ReadTable(list, false, AF_INET6);
        return list;
    }

    static void ReadTable(List<SocketEntry> list, bool tcp, int af)
    {
        int size = 0;
        IntPtr buf = IntPtr.Zero;
        try
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                uint rc = tcp
                    ? GetExtendedTcpTable(buf, ref size, true, af, TCP_TABLE_OWNER_PID_ALL, 0)
                    : GetExtendedUdpTable(buf, ref size, true, af, UDP_TABLE_OWNER_PID, 0);
                if (rc == 0 && buf != IntPtr.Zero) break;
                if (rc != 122 /* ERROR_INSUFFICIENT_BUFFER */ && !(rc == 0 && buf == IntPtr.Zero)) return;
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                size += 4096;
                buf = Marshal.AllocHGlobal(size);
            }
            if (buf == IntPtr.Zero) return;

            byte* b = (byte*)buf;
            uint n = *(uint*)b;
            byte* row = b + 4;
            string proto = (tcp ? "tcp" : "udp") + (af == AF_INET6 ? "6" : "");
            for (uint i = 0; i < n; i++)
            {
                if (tcp && af == AF_INET)
                {
                    uint* r = (uint*)row; // state, localAddr, localPort, remoteAddr, remotePort, pid
                    list.Add(new SocketEntry(proto, new IPAddress(r[1]).ToString(), Port(r[2]), new IPAddress(r[3]).ToString(),
                        Port(r[4]), r[0] < TcpStates.Length ? TcpStates[r[0]] : r[0].ToString(), (int)r[5]));
                    row += 24;
                }
                else if (tcp)
                {
                    // ucLocalAddr[16], scope, port, ucRemoteAddr[16], scope, port, state, pid
                    var la = new IPAddress(new ReadOnlySpan<byte>(row, 16));
                    int lp = Port(*(uint*)(row + 20));
                    var ra = new IPAddress(new ReadOnlySpan<byte>(row + 24, 16));
                    int rp = Port(*(uint*)(row + 44));
                    uint st = *(uint*)(row + 48);
                    int pid = *(int*)(row + 52);
                    list.Add(new SocketEntry(proto, la.ToString(), lp, ra.ToString(), rp, st < TcpStates.Length ? TcpStates[st] : st.ToString(), pid));
                    row += 56;
                }
                else if (af == AF_INET)
                {
                    uint* r = (uint*)row; // localAddr, localPort, pid
                    list.Add(new SocketEntry(proto, new IPAddress(r[0]).ToString(), Port(r[1]), "0.0.0.0", 0, "", (int)r[2]));
                    row += 12;
                }
                else
                {
                    var la = new IPAddress(new ReadOnlySpan<byte>(row, 16)); // addr[16], scope, port, pid
                    list.Add(new SocketEntry(proto, la.ToString(), Port(*(uint*)(row + 20)), "::", 0, "", *(int*)(row + 24)));
                    row += 28;
                }
            }
        }
        finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); }
    }

    // ---------------------------------------------------------------- handle table / open files

    readonly record struct HandleEntry(int Pid, IntPtr Handle, uint Access, ushort TypeIndex);

    static List<HandleEntry> QueryHandles()
    {
        int size = 4 << 20;
        while (true)
        {
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                int st = NtQuerySystemInformation(SystemExtendedHandleInformation, buf, size, out int needed);
                if (st == STATUS_INFO_LENGTH_MISMATCH)
                {
                    size = Math.Max(size * 2, needed + (1 << 20));
                    if (size > 1 << 30) throw new OutOfMemoryException("handle table too large");
                    continue;
                }
                if (st != 0) throw new InvalidOperationException($"NtQuerySystemInformation failed 0x{st:X8}");

                int p = IntPtr.Size;
                long count = (long)Marshal.ReadIntPtr(buf);
                int entrySize = p * 3 + 16;
                var list = new List<HandleEntry>((int)Math.Min(count, 4_000_000));
                byte* e = (byte*)buf + p * 2;
                for (long i = 0; i < count; i++, e += entrySize)
                {
                    int pid = (int)Marshal.ReadIntPtr((IntPtr)(e + p));
                    var handle = Marshal.ReadIntPtr((IntPtr)(e + p * 2));
                    uint access = *(uint*)(e + p * 3);
                    ushort type = *(ushort*)(e + p * 3 + 6);
                    list.Add(new HandleEntry(pid, handle, access, type));
                }
                return list;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    /// <summary>Learn which object-type index means "File" on this OS build by finding a handle we opened ourselves.</summary>
    int FileTypeIndex(List<HandleEntry> handles)
    {
        if (_fileTypeIndex >= 0) return _fileTypeIndex;
        var self = Environment.ProcessPath ?? Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        using var fh = File.OpenHandle(self, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var value = fh.DangerousGetHandle();
        int me = Environment.ProcessId;
        foreach (var h in handles)
            if (h.Pid == me && h.Handle == value) return _fileTypeIndex = h.TypeIndex;
        // The handle was opened after the table was captured: query again.
        foreach (var h in QueryHandles())
            if (h.Pid == me && h.Handle == value) return _fileTypeIndex = h.TypeIndex;
        return -1;
    }

    Dictionary<int, int> CountFileHandles()
    {
        var handles = QueryHandles();
        int type = FileTypeIndex(handles);
        var d = new Dictionary<int, int>();
        foreach (var h in handles)
            if (h.TypeIndex == type) d[h.Pid] = d.GetValueOrDefault(h.Pid) + 1;
        return d;
    }

    // Access masks typical of synchronous named pipes (but also of ordinary read/write files).
    // Such handles are examined last so that, should one block, everything else is already listed.
    static readonly HashSet<uint> HangProneAccess = new() { 0x0012019f, 0x001a019f, 0x00120189, 0x00100000, 0x0016019f };

    public OpenFilesResult GetOpenFiles(int pid)
    {
        var files = new List<OpenFileEntry>();
        List<HandleEntry> handles;
        int type;
        try { handles = QueryHandles(); type = FileTypeIndex(handles); }
        catch (Exception ex) { return new OpenFilesResult(files, ex.Message); }

        IntPtr proc = pid == Environment.ProcessId ? GetCurrentProcess() : OpenProcess(PROCESS_DUP_HANDLE, false, (uint)pid);
        if (proc == IntPtr.Zero)
            return new OpenFilesResult(files, "access denied - run as Administrator to see this process's handles");

        var mine = handles.Where(h => h.Pid == pid && h.TypeIndex == type)
                          .OrderBy(h => HangProneAccess.Contains(h.Access)).ToList();
        int done = 0;
        var gate = new object();
        // Do the per-handle queries on a separate thread: a pathological handle can still block,
        // and we must never freeze the UI because of it.
        var worker = new Thread(() =>
        {
            foreach (var h in mine)
            {
                OpenFileEntry? entry = null;
                // GetFileType does not take the file-object lock, so it is safe on a blocked pipe;
                // only disk files are then asked for their path.
                if (DuplicateHandle(proc, h.Handle, GetCurrentProcess(), out var dup, 0, false, DUPLICATE_SAME_ACCESS))
                {
                    try { entry = Describe(h, dup); }
                    finally { CloseHandle(dup); }
                }
                lock (gate)
                {
                    if (entry != null) files.Add(entry);
                    done++;
                }
            }
        }) { IsBackground = true, Name = "sentinel-handles" };
        worker.Start();

        int lastDone = -1;
        var lastProgress = DateTime.UtcNow;
        while (!worker.Join(100))
        {
            int d; lock (gate) d = done;
            if (d != lastDone) { lastDone = d; lastProgress = DateTime.UtcNow; }
            else if (DateTime.UtcNow - lastProgress > TimeSpan.FromSeconds(2)) break;
        }
        bool stalled = worker.IsAlive;
        if (proc != GetCurrentProcess() && !stalled) CloseHandle(proc);

        List<OpenFileEntry> result;
        lock (gate) result = files.ToList();
        string? note = stalled ? $"enumeration stalled on a blocking handle - {mine.Count - result.Count} handle(s) not shown" : null;
        return new OpenFilesResult(result, note);
    }

    OpenFileEntry? Describe(HandleEntry h, IntPtr dup)
    {
        string handle = $"0x{(long)h.Handle:X}";
        uint ft = GetFileType(dup);
        switch (ft)
        {
            case FILE_TYPE_DISK:
            {
                char* buf = stackalloc char[1024];
                uint n = GetFinalPathNameByHandleW(dup, buf, 1024, 0);
                if (n == 0 || n >= 1024) return new OpenFileEntry(handle, "file", "(unnamed)");
                var path = new string(buf, 0, (int)n);
                if (path.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) path = @"\\" + path[8..];
                else if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) path = path[4..];
                return new OpenFileEntry(handle, Directory.Exists(path) ? "dir" : "file", path);
            }
            case FILE_TYPE_PIPE: return new OpenFileEntry(handle, "pipe", "(pipe)");
            case FILE_TYPE_CHAR: return new OpenFileEntry(handle, "device", "(character device)");
            default: return null;
        }
    }

    // ---------------------------------------------------------------- watcher

    public IProcessWatcher CreateWatcher(bool forcePolling) =>
        forcePolling ? new PollingWatcher(this, TimeSpan.FromMilliseconds(25)) : new EtwProcessWatcher(this);

    // ---------------------------------------------------------------- NT path conversion

    static Dictionary<string, string> BuildDeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        char* buf = stackalloc char[1024];
        for (char c = 'A'; c <= 'Z'; c++)
        {
            var drive = c + ":";
            uint n = QueryDosDeviceW(drive, buf, 1024);
            if (n > 0) map[new string(buf)] = drive; // first string of the multi-sz
        }
        return map;
    }

    /// <summary>\Device\HarddiskVolume3\Windows\x.exe -> C:\Windows\x.exe</summary>
    public string NtPathToDos(string path)
    {
        if (!path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return path;
        foreach (var (device, drive) in _devices.Value)
            if (path.StartsWith(device + @"\", StringComparison.OrdinalIgnoreCase))
                return drive + path[device.Length..];
        return path;
    }
}
