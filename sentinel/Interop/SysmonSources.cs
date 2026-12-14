using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Sentinel.Core;
using Sentinel.Platform;

namespace Sentinel.Interop;

/// <summary>Uses an installed Sysmon as the recording source (Windows event log, or Sysmon for Linux's syslog).</summary>
public static class SysmonSource
{
    public static IProcessWatcher Create(string? logPath)
    {
        if (OperatingSystem.IsWindows()) return new SysmonEventLogWatcher();
        if (OperatingSystem.IsLinux()) return new SysmonSyslogWatcher(logPath);
        throw new PlatformNotSupportedException("Sysmon source needs Windows or Linux");
    }

    internal const string Query = "*[System[(EventID=1 or EventID=3 or EventID=5)]]";
}

/// <summary>
/// Follows Sysmon for Linux's output in a syslog file. Sysmon writes each event as one line of
/// event XML; lines from other programs are ignored.
/// </summary>
public sealed class SysmonSyslogWatcher : IProcessWatcher
{
    readonly string _path;
    Thread? _thread;
    volatile bool _stop;

    public SysmonSyslogWatcher(string? path)
    {
        _path = path ?? new[] { "/var/log/syslog", "/var/log/messages" }.FirstOrDefault(File.Exists)
            ?? throw new FileNotFoundException("no syslog file found; pass --sysmon-log PATH (journald-only systems: forward sysmon to a file)");
    }

    public string Mode => $"sysmon ({_path})";
    public event Action<ProcEvent>? EventOccurred;

    public void Start()
    {
        using (File.Open(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { } // fail now if unreadable
        _thread = new Thread(Follow) { IsBackground = true, Name = "sentinel-sysmon-syslog" };
        _thread.Start();
    }

    void Follow()
    {
        FileStream? fs = null;
        StreamReader? reader = null;
        try
        {
            fs = Open(seekEnd: true);
            reader = new StreamReader(fs, Encoding.UTF8);
            var partial = new StringBuilder();
            while (!_stop)
            {
                var line = reader.ReadLine();
                if (line == null)
                {
                    Thread.Sleep(200);
                    // Log rotation: the file was replaced or truncated.
                    try
                    {
                        var info = new FileInfo(_path);
                        if (info.Length < fs.Position)
                        {
                            reader.Dispose();
                            fs = Open(seekEnd: false);
                            reader = new StreamReader(fs, Encoding.UTF8);
                        }
                    }
                    catch { }
                    continue;
                }
                if (!line.Contains("<Event", StringComparison.Ordinal)) continue;
                if (SysmonEvents.ExtractXml(line) is { } xml && SysmonEvents.ParseXml(xml) is { } e)
                {
                    try { EventOccurred?.Invoke(e); } catch { }
                }
            }
        }
        catch { /* file disappeared */ }
        finally { reader?.Dispose(); }
    }

    FileStream Open(bool seekEnd)
    {
        var fs = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (seekEnd) fs.Seek(0, SeekOrigin.End);
        return fs;
    }

    public void Dispose()
    {
        _stop = true;
        _thread?.Join(1000);
    }
}

/// <summary>Subscribes to Microsoft-Windows-Sysmon/Operational (needs Administrator) and reads .evtx exports.</summary>
[SupportedOSPlatform("windows")]
public sealed unsafe class SysmonEventLogWatcher : IProcessWatcher
{
    const string Channel = "Microsoft-Windows-Sysmon/Operational";

    [DllImport("wevtapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr EvtSubscribe(IntPtr session, IntPtr signal, string channel, string query, IntPtr bookmark, IntPtr context, IntPtr callback, uint flags);
    [DllImport("wevtapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr EvtQuery(IntPtr session, string path, string query, uint flags);
    [DllImport("wevtapi.dll", SetLastError = true)]
    static extern bool EvtNext(IntPtr resultSet, int count, IntPtr* events, int timeout, uint flags, out int returned);
    [DllImport("wevtapi.dll", SetLastError = true)]
    static extern bool EvtRender(IntPtr context, IntPtr fragment, uint flags, int bufferSize, IntPtr buffer, out int used, out int props);
    [DllImport("wevtapi.dll")] static extern bool EvtClose(IntPtr handle);

    const uint EvtSubscribeToFutureEvents = 1, EvtRenderEventXml = 1;
    const uint EvtQueryFilePath = 0x2, EvtQueryForwardDirection = 0x100;

    static SysmonEventLogWatcher? s_current;
    IntPtr _subscription;

    public string Mode => "sysmon (event log)";
    public event Action<ProcEvent>? EventOccurred;

    public void Start()
    {
        if (s_current != null) throw new InvalidOperationException("a Sysmon subscription is already active");
        s_current = this;
        delegate* unmanaged<int, IntPtr, IntPtr, uint> cb = &Callback;
        _subscription = EvtSubscribe(IntPtr.Zero, IntPtr.Zero, Channel, SysmonSource.Query, IntPtr.Zero, IntPtr.Zero, (IntPtr)cb, EvtSubscribeToFutureEvents);
        if (_subscription == IntPtr.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            s_current = null;
            throw new Win32Exception(err, err == 15007 ? "Sysmon is not installed (channel not found)" : "cannot subscribe to the Sysmon log (Administrator required)");
        }
    }

    [UnmanagedCallersOnly]
    static uint Callback(int action, IntPtr context, IntPtr evt)
    {
        try
        {
            if (action == 1 && s_current is { } w && Render(evt) is { } xml && SysmonEvents.ParseXml(xml) is { } e)
                w.EventOccurred?.Invoke(e);
        }
        catch { }
        return 0;
    }

    static string? Render(IntPtr evt)
    {
        EvtRender(IntPtr.Zero, evt, EvtRenderEventXml, 0, IntPtr.Zero, out int used, out _);
        if (used <= 0) return null;
        var buf = Marshal.AllocHGlobal(used);
        try { return EvtRender(IntPtr.Zero, evt, EvtRenderEventXml, used, buf, out used, out _) ? Marshal.PtrToStringUni(buf) : null; }
        finally { Marshal.FreeHGlobal(buf); }
    }

    /// <summary>Read Sysmon process/network events from an exported .evtx file.</summary>
    public static List<ProcEvent> ReadEvtx(string path)
    {
        var list = new List<ProcEvent>();
        var rs = EvtQuery(IntPtr.Zero, Path.GetFullPath(path), SysmonSource.Query, EvtQueryFilePath | EvtQueryForwardDirection);
        if (rs == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastPInvokeError(), "EvtQuery " + path);
        try
        {
            var handles = stackalloc IntPtr[64];
            while (EvtNext(rs, 64, handles, -1, 0, out int n) && n > 0)
                for (int i = 0; i < n; i++)
                {
                    if (Render(handles[i]) is { } xml && SysmonEvents.ParseXml(xml) is { } e) list.Add(e);
                    EvtClose(handles[i]);
                }
        }
        finally { EvtClose(rs); }
        return list;
    }

    public void Dispose()
    {
        if (_subscription != IntPtr.Zero) { EvtClose(_subscription); _subscription = IntPtr.Zero; }
        if (s_current == this) s_current = null;
    }
}
