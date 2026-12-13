using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Sentinel.Core;
using static Sentinel.Platform.Windows.Native;

namespace Sentinel.Platform.Windows;

/// <summary>
/// Real-time process start/stop events from the Microsoft-Windows-Kernel-Process ETW provider.
/// Catches processes regardless of how short they live. Requires Administrator; 64-bit only.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class EtwProcessWatcher : IProcessWatcher
{
    const string SessionName = "Sentinel-ProcessTrace";
    static readonly Guid KernelProcessProvider = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    const ulong KeywordProcess = 0x10;
    const uint EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1, EVENT_TRACE_CONTROL_STOP = 1;
    const uint ERROR_ALREADY_EXISTS = 183;

    // x64 layout constants (sizeof(EVENT_TRACE_PROPERTIES) = 120, sizeof(EVENT_TRACE_LOGFILEW) = 448).
    const int PropsSize = 120, PropsNameBytes = 1024, LogFileSize = 448;

    static EtwProcessWatcher? s_current;
    static readonly IntPtr NameProcessId = Marshal.StringToHGlobalUni("ProcessID");
    static readonly IntPtr NameParentId = Marshal.StringToHGlobalUni("ParentProcessID");
    static readonly IntPtr NameImage = Marshal.StringToHGlobalUni("ImageName");
    static readonly IntPtr NameExitCode = Marshal.StringToHGlobalUni("ExitCode");

    readonly WindowsPlatform _platform;
    IntPtr _props, _logfile, _loggerName;
    ulong _session, _trace = ulong.MaxValue;
    Thread? _thread;
    bool _disposed;

    public EtwProcessWatcher(WindowsPlatform platform) => _platform = platform;

    public string Mode => "etw";
    public event Action<ProcEvent>? EventOccurred;

    public void Start()
    {
        if (IntPtr.Size != 8) throw new PlatformNotSupportedException("ETW recorder needs a 64-bit process");
        if (s_current != null) throw new InvalidOperationException("an ETW recorder is already running");

        _props = AllocProps();
        uint rc = StartTraceW(out _session, SessionName, _props);
        if (rc == ERROR_ALREADY_EXISTS)
        {
            // A previous sentinel was killed without stopping its session.
            ControlTraceW(0, SessionName, _props, EVENT_TRACE_CONTROL_STOP);
            Marshal.FreeHGlobal(_props);
            _props = AllocProps();
            rc = StartTraceW(out _session, SessionName, _props);
        }
        if (rc != 0) { Cleanup(); throw new Win32Exception((int)rc, "StartTrace (Administrator required)"); }

        var provider = KernelProcessProvider;
        rc = EnableTraceEx2(_session, ref provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, KeywordProcess, 0, 0, IntPtr.Zero);
        if (rc != 0) { Cleanup(); throw new Win32Exception((int)rc, "EnableTraceEx2"); }

        _loggerName = Marshal.StringToHGlobalUni(SessionName);
        _logfile = Marshal.AllocHGlobal(LogFileSize);
        new Span<byte>((void*)_logfile, LogFileSize).Clear();
        Marshal.WriteIntPtr(_logfile, 8, _loggerName);                     // LoggerName
        Marshal.WriteInt32(_logfile, 28, 0x00000100 | 0x10000000);         // PROCESS_TRACE_MODE_REAL_TIME | EVENT_RECORD
        delegate* unmanaged<IntPtr, void> cb = &OnEventRecord;
        Marshal.WriteIntPtr(_logfile, 424, (IntPtr)cb);                    // EventRecordCallback

        s_current = this;
        _trace = OpenTraceW(_logfile);
        if (_trace == ulong.MaxValue)
        {
            int err = Marshal.GetLastPInvokeError();
            s_current = null;
            Cleanup();
            throw new Win32Exception(err, "OpenTrace");
        }

        ulong handle = _trace;
        _thread = new Thread(() =>
        {
            ulong h = handle;
            ProcessTrace(&h, 1, IntPtr.Zero, IntPtr.Zero); // blocks until the session is stopped
        }) { IsBackground = true, Name = "sentinel-etw" };
        _thread.Start();
        AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
    }

    static IntPtr AllocProps()
    {
        int total = PropsSize + PropsNameBytes;
        var p = Marshal.AllocHGlobal(total);
        new Span<byte>((void*)p, total).Clear();
        Marshal.WriteInt32(p, 0, total);            // Wnode.BufferSize
        Marshal.WriteInt32(p, 40, 1);               // Wnode.ClientContext = QPC clock
        Marshal.WriteInt32(p, 44, 0x00020000);      // Wnode.Flags = WNODE_FLAG_TRACED_GUID
        Marshal.WriteInt32(p, 48, 64);              // BufferSize (KB)
        Marshal.WriteInt32(p, 64, 0x00000100);      // LogFileMode = EVENT_TRACE_REAL_TIME_MODE
        Marshal.WriteInt32(p, 68, 1);               // FlushTimer = 1s
        Marshal.WriteInt32(p, 116, PropsSize);      // LoggerNameOffset
        return p;
    }

    [UnmanagedCallersOnly]
    static void OnEventRecord(IntPtr record)
    {
        try { s_current?.Handle(record); }
        catch { /* never let an exception cross into native code */ }
    }

    void Handle(IntPtr rec)
    {
        byte* r = (byte*)rec;
        var provider = *(Guid*)(r + 24);
        if (provider != KernelProcessProvider) return;
        ushort id = *(ushort*)(r + 40);
        long ts = *(long*)(r + 16);
        var time = ts > 0 ? DateTime.FromFileTime(ts) : DateTime.Now;

        int pid = (int)(GetUInt32(rec, NameProcessId) ?? FirstUserDword(r));
        if (id == 1) // ProcessStart
        {
            var info = _platform.Query(pid) ?? new ProcInfo { Pid = pid };
            uint? ppid = GetUInt32(rec, NameParentId);
            if (ppid.HasValue) info.ParentPid = (int)ppid.Value;
            var image = GetString(rec, NameImage);
            if (image != null)
            {
                var dos = _platform.NtPathToDos(image);
                info.ExePath ??= dos;
                if (string.IsNullOrEmpty(info.Name)) info.Name = Path.GetFileName(dos);
            }
            Raise(ProcEvent.FromInfo(ProcEventKind.Start, info, Mode, time));
        }
        else if (id == 2) // ProcessStop
        {
            uint? code = GetUInt32(rec, NameExitCode);
            Raise(new ProcEvent { Time = time, Kind = ProcEventKind.Exit, Pid = pid, ExitCode = code.HasValue ? (int)code.Value : null, Source = Mode });
        }
    }

    static uint FirstUserDword(byte* r)
    {
        ushort len = *(ushort*)(r + 86);
        byte* data = *(byte**)(r + 96);
        return len >= 4 && data != null ? *(uint*)data : 0;
    }

    static byte[]? GetProperty(IntPtr rec, IntPtr name)
    {
        var d = new PROPERTY_DATA_DESCRIPTOR { PropertyName = (ulong)name, ArrayIndex = uint.MaxValue };
        if (TdhGetPropertySize(rec, 0, IntPtr.Zero, 1, ref d, out uint size) != 0 || size == 0 || size > 65536) return null;
        var buf = new byte[size];
        fixed (byte* p = buf)
            if (TdhGetProperty(rec, 0, IntPtr.Zero, 1, ref d, size, p) != 0) return null;
        return buf;
    }

    static uint? GetUInt32(IntPtr rec, IntPtr name)
    {
        var b = GetProperty(rec, name);
        return b is { Length: >= 4 } ? BitConverter.ToUInt32(b) : null;
    }

    static string? GetString(IntPtr rec, IntPtr name)
    {
        var b = GetProperty(rec, name);
        if (b == null) return null;
        var s = System.Text.Encoding.Unicode.GetString(b);
        int z = s.IndexOf('\0');
        return z >= 0 ? s[..z] : s;
    }

    void Raise(ProcEvent e)
    {
        try { EventOccurred?.Invoke(e); } catch { }
    }

    void OnProcessExit(object? sender, EventArgs e) => Dispose();

    void Cleanup()
    {
        if (_props != IntPtr.Zero)
        {
            ControlTraceW(_session, null, _props, EVENT_TRACE_CONTROL_STOP);
            Marshal.FreeHGlobal(_props);
            _props = IntPtr.Zero;
        }
        if (_logfile != IntPtr.Zero) { Marshal.FreeHGlobal(_logfile); _logfile = IntPtr.Zero; }
        if (_loggerName != IntPtr.Zero) { Marshal.FreeHGlobal(_loggerName); _loggerName = IntPtr.Zero; }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
        if (_props != IntPtr.Zero) ControlTraceW(_session, null, _props, EVENT_TRACE_CONTROL_STOP);
        if (_trace != ulong.MaxValue) CloseTrace(_trace);
        _thread?.Join(2000);
        s_current = null;
        Cleanup();
    }
}
