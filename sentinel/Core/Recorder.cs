using System.Collections.Concurrent;
using Sentinel.Interop;
using Sentinel.Platform;

namespace Sentinel.Core;

public sealed class RecorderOptions
{
    public string? OutputPath { get; init; }
    /// <summary>jsonl, sysmon-xml, sysmon-json or procmon-csv.</summary>
    public string Format { get; init; } = EventFormats.Jsonl;
    /// <summary>auto (kernel events, else polling), poll, or sysmon (read an installed Sysmon).</summary>
    public string Source { get; init; } = "auto";
    /// <summary>Also record new TCP connections (Sysmon event 3).</summary>
    public bool Network { get; init; }
    public string? SysmonLogPath { get; init; }
    public SysmonOptions Sysmon { get; init; } = new();

    public static string ValidateSource(string s) =>
        s is "auto" or "poll" or "sysmon" ? s : throw new ArgumentException($"unknown source '{s}' (use auto, poll or sysmon)");
}

/// <summary>
/// Records process start/exec/exit (and optionally network) events so that short-lived processes
/// are captured, remembers exited processes (for chains and details), and streams events to a file
/// in sentinel, Sysmon or Process Monitor format.
/// </summary>
public sealed class Recorder : IDisposable
{
    readonly IPlatform _platform;
    readonly object _lock = new();
    readonly List<ProcEvent> _events = new();
    readonly Dictionary<int, ProcInfo> _history = new();      // pid -> last known info (live or exited)
    readonly Dictionary<int, DateTime> _firstSeen = new();
    readonly List<IProcessWatcher> _watchers = new();
    BlockingCollection<ProcEvent>? _queue;
    Thread? _writer;
    IEventSink? _sink;
    int _version;

    public const int MaxEvents = 200_000;

    public Recorder(IPlatform platform) => _platform = platform;

    public bool Active => _watchers.Count > 0;
    public string Mode { get; private set; } = "";
    public string? Note { get; private set; }
    public string? OutputPath { get; private set; }
    public string Format { get; private set; } = EventFormats.Jsonl;
    public DateTime Started { get; private set; }
    public int Version => Volatile.Read(ref _version);
    public int Count { get { lock (_lock) return _events.Count; } }

    /// <summary>Raised on the watcher thread after an event has been recorded.</summary>
    public event Action<ProcEvent>? Recorded;

    public void Start(string? outputPath, bool forcePolling) =>
        Start(new RecorderOptions { OutputPath = outputPath, Source = forcePolling ? "poll" : "auto" });

    public void Start(RecorderOptions opt)
    {
        if (Active) return;
        Note = null;
        Format = EventFormats.Validate(opt.Format);
        if (opt.OutputPath != null)
        {
            var stream = new FileStream(opt.OutputPath, FileMode.Create, FileAccess.Write, FileShare.Read);
            _sink = EventFormats.Create(Format, stream, Lookup, opt.Sysmon);
            OutputPath = Path.GetFullPath(opt.OutputPath);
            // Writing (including hashing executables for Sysmon output) happens off the event thread,
            // so a slow disk or a large binary never delays the kernel event stream.
            _queue = new BlockingCollection<ProcEvent>(100_000);
            _writer = new Thread(WriteLoop) { IsBackground = true, Name = "sentinel-writer" };
            _writer.Start();
        }

        try
        {
            _watchers.Add(StartProcessWatcher(opt));
            if (opt.Network)
            {
                var net = new NetworkWatcher(_platform, Lookup);
                net.EventOccurred += OnEvent;
                net.Start();
                _watchers.Add(net);
            }
        }
        catch
        {
            Stop();
            throw;
        }
        Mode = string.Join(" + ", _watchers.Select(w => w.Mode));
        Started = DateTime.Now;
    }

    IProcessWatcher StartProcessWatcher(RecorderOptions opt)
    {
        if (opt.Source == "sysmon")
        {
            var s = SysmonSource.Create(opt.SysmonLogPath);
            s.EventOccurred += OnEvent;
            s.Start(); // let errors surface: the user asked for Sysmon explicitly
            return s;
        }

        bool forcePolling = opt.Source == "poll";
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
        return w;
    }

    public void Stop()
    {
        foreach (var w in _watchers) w.Dispose();
        _watchers.Clear();
        _queue?.CompleteAdding();
        _writer?.Join(30_000);
        _sink?.Dispose();
        _sink = null;
        _queue = null;
        _writer = null;
    }

    void WriteLoop()
    {
        foreach (var e in _queue!.GetConsumingEnumerable())
        {
            try { _sink?.Write(e); } catch { /* a failed write must not stop recording */ }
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

    /// <summary>Add events read from a file (Procmon CSV, Sysmon log, sentinel JSONL) as if they had been recorded.</summary>
    public void Load(IEnumerable<ProcEvent> events)
    {
        foreach (var e in events.OrderBy(e => e.Time)) OnEvent(e);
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
                    if (string.IsNullOrEmpty(e.Name) && e.ExePath == null && _history.TryGetValue(e.ParentPid, out var parent))
                    {
                        e.Name = parent.Name;
                        e.User = parent.User;
                        e.ExePath = parent.ExePath;
                        e.CommandLine = parent.CommandLine;
                    }
                    e.ProcessStart ??= e.Time;
                    _firstSeen[e.Pid] = e.Time;
                    _history[e.Pid] = ToInfo(e, null);
                    break;
                case ProcEventKind.Exec:
                    _firstSeen.TryAdd(e.Pid, e.Time);
                    if (e.ParentPid == 0 && known != null) e.ParentPid = known.ParentPid;
                    e.ProcessStart ??= known?.StartTime;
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
                        e.ProcessStart ??= known.StartTime;
                        known.Exited = true;
                    }
                    var start = _firstSeen.TryGetValue(e.Pid, out var fs) ? fs : known?.StartTime;
                    if (start.HasValue && e.Time >= start.Value) e.Lifetime = e.Time - start.Value;
                    _firstSeen.Remove(e.Pid);
                    break;
                case ProcEventKind.Network:
                    if (known != null)
                    {
                        if (string.IsNullOrEmpty(e.Name)) e.Name = known.Name;
                        e.ExePath ??= known.ExePath;
                        if (e.User == "?") e.User = known.User;
                        e.ProcessStart ??= known.StartTime;
                    }
                    break;
            }

            if (_events.Count >= MaxEvents) _events.RemoveRange(0, MaxEvents / 10);
            _events.Add(e);
            _version++;
        }
        _queue?.TryAdd(e);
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
        StartTime = e.ProcessStart ?? known?.StartTime ?? e.Time,
        CurrentDirectory = e.CurrentDirectory ?? known?.CurrentDirectory,
        IntegrityLevel = e.IntegrityLevel ?? known?.IntegrityLevel,
        LogonId = e.LogonId ?? known?.LogonId,
        SessionId = e.SessionId ?? known?.SessionId,
    };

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
