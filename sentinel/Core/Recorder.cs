using System.Text;
using System.Text.Json;
using Sentinel.Platform;

namespace Sentinel.Core;

/// <summary>
/// Records process start/exec/exit events so that short-lived processes are captured, remembers
/// exited processes (for chains and details), and optionally streams events to a JSON-lines file.
/// </summary>
public sealed class Recorder : IDisposable
{
    readonly IPlatform _platform;
    readonly object _lock = new();
    readonly List<ProcEvent> _events = new();
    readonly Dictionary<int, ProcInfo> _history = new();      // pid -> last known info (live or exited)
    readonly Dictionary<int, DateTime> _firstSeen = new();
    IProcessWatcher? _watcher;
    Stream? _file;
    Utf8JsonWriter? _json;
    int _version;

    public const int MaxEvents = 200_000;

    public Recorder(IPlatform platform) => _platform = platform;

    public bool Active => _watcher != null;
    public string Mode { get; private set; } = "";
    public string? Note { get; private set; }
    public string? OutputPath { get; private set; }
    public DateTime Started { get; private set; }
    public int Version => Volatile.Read(ref _version);
    public int Count { get { lock (_lock) return _events.Count; } }

    /// <summary>Raised on the watcher thread after an event has been recorded.</summary>
    public event Action<ProcEvent>? Recorded;

    public void Start(string? outputPath, bool forcePolling)
    {
        if (Active) return;
        Note = null;
        if (outputPath != null)
        {
            _file = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.Read);
            _json = new Utf8JsonWriter(_file);
            OutputPath = Path.GetFullPath(outputPath);
        }

        var w = _platform.CreateWatcher(forcePolling);
        w.EventOccurred += OnEvent;
        try { w.Start(); }
        catch (Exception ex)
        {
            w.Dispose();
            Note = $"{w.Mode} unavailable ({ex.Message}); falling back to polling - very short-lived processes may be missed";
            w = new PollingWatcher(_platform);
            w.EventOccurred += OnEvent;
            w.Start();
        }
        if (w is PollingWatcher && Note == null && !forcePolling)
            Note = "not elevated: using polling - very short-lived processes may be missed (run as root/Administrator for kernel events)";
        _watcher = w;
        Mode = w.Mode;
        Started = DateTime.Now;
    }

    public void Stop()
    {
        var w = _watcher;
        _watcher = null;
        w?.Dispose();
        lock (_lock)
        {
            _json?.Flush();
            _json?.Dispose();
            _file?.Dispose();
            _json = null;
            _file = null;
        }
    }

    /// <summary>Seed the history with a snapshot so exits of already-running processes have names.</summary>
    public void Remember(IEnumerable<ProcInfo> procs)
    {
        lock (_lock)
            foreach (var p in procs)
                if (!_history.TryGetValue(p.Pid, out var old) || !old.Exited || old.StartTime == p.StartTime)
                    _history[p.Pid] = p;
    }

    void OnEvent(ProcEvent e)
    {
        lock (_lock)
        {
            _history.TryGetValue(e.Pid, out var known);
            switch (e.Kind)
            {
                case ProcEventKind.Start:
                    // A process that vanished before it could be read: at fork time it is an exact copy of
                    // its parent, so the parent's identity is the correct description of this event.
                    if (string.IsNullOrEmpty(e.Name) && _history.TryGetValue(e.ParentPid, out var parent))
                    {
                        e.Name = parent.Name;
                        e.User = parent.User;
                        e.ExePath = parent.ExePath;
                        e.CommandLine = parent.CommandLine;
                    }
                    _firstSeen[e.Pid] = e.Time;
                    _history[e.Pid] = ToInfo(e, null);
                    break;
                case ProcEventKind.Exec:
                    _firstSeen.TryAdd(e.Pid, e.Time);
                    if (e.ParentPid == 0 && known != null) e.ParentPid = known.ParentPid;
                    _history[e.Pid] = ToInfo(e, known);
                    break;
                case ProcEventKind.Exit:
                    if (known != null)
                    {
                        if (string.IsNullOrEmpty(e.Name)) e.Name = known.Name;
                        if (string.IsNullOrEmpty(e.CommandLine)) e.CommandLine = known.CommandLine;
                        if (e.User == "?") e.User = known.User;
                        e.ExePath ??= known.ExePath;
                        if (e.ParentPid == 0) e.ParentPid = known.ParentPid;
                        known.Exited = true;
                    }
                    var start = _firstSeen.TryGetValue(e.Pid, out var fs) ? fs : known?.StartTime;
                    if (start.HasValue && e.Time >= start.Value) e.Lifetime = e.Time - start.Value;
                    _firstSeen.Remove(e.Pid);
                    break;
            }

            if (_events.Count >= MaxEvents) _events.RemoveRange(0, MaxEvents / 10);
            _events.Add(e);
            Write(e);
            _version++;
        }
        Recorded?.Invoke(e);
    }

    static ProcInfo ToInfo(ProcEvent e, ProcInfo? known) => new()
    {
        Pid = e.Pid,
        ParentPid = e.ParentPid != 0 ? e.ParentPid : known?.ParentPid ?? 0,
        Name = string.IsNullOrEmpty(e.Name) ? known?.Name ?? "" : e.Name,
        User = e.User != "?" ? e.User : known?.User ?? "?",
        ExePath = e.ExePath ?? known?.ExePath,
        CommandLine = string.IsNullOrEmpty(e.CommandLine) ? known?.CommandLine ?? "" : e.CommandLine,
        StartTime = known?.StartTime ?? e.Time,
    };

    void Write(ProcEvent e)
    {
        if (_json == null || _file == null) return;
        WriteJson(_json, e);
        _json.Flush();
        _json.Reset();
        _file.WriteByte((byte)'\n');
        _file.Flush();
    }

    public static void WriteJson(Utf8JsonWriter w, ProcEvent e)
    {
        w.WriteStartObject();
        w.WriteString("time", e.Time.ToString("o"));
        w.WriteString("event", e.Kind.ToString().ToLowerInvariant());
        w.WriteNumber("pid", e.Pid);
        w.WriteNumber("ppid", e.ParentPid);
        w.WriteString("name", e.Name);
        w.WriteString("user", e.User);
        if (e.ExePath != null) w.WriteString("exe", e.ExePath);
        w.WriteString("cmdline", e.CommandLine);
        if (e.ExitCode.HasValue) w.WriteNumber("exit_code", e.ExitCode.Value);
        if (e.Lifetime.HasValue) w.WriteNumber("lifetime_ms", Math.Round(e.Lifetime.Value.TotalMilliseconds, 3));
        w.WriteString("source", e.Source);
        w.WriteEndObject();
    }

    public List<ProcEvent> GetEvents()
    {
        lock (_lock) return _events.ToList();
    }

    public ProcInfo? Lookup(int pid)
    {
        lock (_lock) return _history.TryGetValue(pid, out var p) ? p : null;
    }

    public void Clear()
    {
        lock (_lock) { _events.Clear(); _version++; }
    }

    public void Dispose() => Stop();
}
