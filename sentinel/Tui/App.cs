using System.Globalization;
using Sentinel.Core;
using Sentinel.Interop;
using Sentinel.Platform;
using Sentinel.Signing;

namespace Sentinel.Tui;

/// <summary>The interactive full-screen interface.</summary>
public sealed class App
{
    enum View { Processes, Tree, Ports, Events }

    sealed class ListState { public int Index; public int Top; public object? Key; public bool Follow = true; }

    /// <summary>What a list view shows: items plus how to key and render them.</summary>
    sealed class ListModel
    {
        public required string Header;
        public required List<object> Items;
        public required Func<object, object> KeyOf;
        public required Func<object, (string Text, string Style)> Render;
        /// <summary>Optional per-cell styling; when set it is used instead of Render for drawing.</summary>
        public Func<object, (string Text, string Style)[]>? Cells;
    }

    /// <summary>The detail screen for one process; open files and signature load in the background.</summary>
    sealed class Detail
    {
        public required ProcInfo Proc;
        public bool Live;
        public int Scroll;
        public volatile OpenFilesResult? Files;
        public volatile List<string>? Modules;
        public volatile FileSignature? Signature;
        public volatile FileMeta? Meta;
        public volatile bool Loading = true;
        public bool IsHelp;
    }

    readonly IPlatform _platform;
    readonly Recorder _rec;
    readonly SignatureStatusCache _sigs = new();
    readonly Dictionary<(int, DateTime?), (TrustResult Result, int Version)> _sigByProc = new();
    int _lastSigVersion;
    readonly TimeSpan _interval;
    readonly RecorderOptions _recOpt;
    readonly string? _recordPath;
    readonly List<ProcEvent>? _loaded;
    readonly string? _loadedFrom;
    Screen _s = null!;

    SystemSnapshot _snap = new();
    Task<SystemSnapshot>? _refresh;
    DateTime _nextRefresh = DateTime.MinValue;
    bool _paused;

    View _view = View.Processes;
    readonly Dictionary<View, ListState> _state = Enum.GetValues<View>().ToDictionary(v => v, _ => new ListState());
    ListModel? _model;
    (View, SystemSnapshot?, int, string, int) _modelKey;

    string _filter = "";
    bool _editingFilter;
    string _filterEdit = "";
    int _sort;
    static readonly string[] SortNames = { "pid", "name", "user", "memory", "files", "ports", "signature" };

    readonly Stack<Detail> _details = new();
    string _status = "";
    string _statusStyle = "";
    DateTime _statusUntil;
    Task? _export;
    volatile string _exportProgress = "";
    int _asyncDirty;
    bool _quit;
    int _lastRecVersion;
    DateTime _lastRecDraw;

    public App(IPlatform platform, TimeSpan interval, bool forcePolling, string? recordPath)
        : this(platform, interval, new RecorderOptions { Source = forcePolling ? "poll" : "auto" }, recordPath) { }

    /// <param name="recordOptions">How recordings are made (format, source, network); OutputPath is ignored.</param>
    /// <param name="loaded">Events read from a file (Procmon CSV, Sysmon log, JSONL) to show in the Events view.</param>
    public App(IPlatform platform, TimeSpan interval, RecorderOptions recordOptions, string? recordPath,
        List<ProcEvent>? loaded = null, string? loadedFrom = null)
    {
        _platform = platform;
        _rec = new Recorder(platform);
        _interval = interval;
        _recOpt = recordOptions;
        _recordPath = recordPath;
        _loaded = loaded;
        _loadedFrom = loadedFrom;
    }

    public int Run()
    {
        if (Console.IsOutputRedirected || Console.IsInputRedirected)
        {
            Console.Error.WriteLine("sentinel: the interactive interface needs a terminal (try 'sentinel list').");
            return 2;
        }

        using var screen = new Screen();
        _s = screen;
        try
        {
            if (_loaded != null)
            {
                _rec.Load(_loaded);
                _view = View.Events;
                SetStatus($"loaded {_loaded.Count} events from {_loadedFrom}", Screen.Green, 10);
            }
            if (_recordPath != null) ToggleRecording(_recordPath);
            bool dirty = true;
            while (!_quit)
            {
                var now = DateTime.Now;
                if (_refresh is { IsCompleted: true })
                {
                    try
                    {
                        _snap = _refresh.Result;
                        _rec.Remember(_snap.Processes);
                        foreach (var p in _snap.Processes) SigOf(p); // queue new executables for evaluation
                    }
                    catch (Exception ex) { SetStatus("refresh failed: " + (ex.InnerException ?? ex).Message, Screen.Red); }
                    _refresh = null;
                    _nextRefresh = now + _interval;
                    dirty = true;
                }
                if (_refresh == null && !_paused && now >= _nextRefresh) StartRefresh();

                while (Console.KeyAvailable)
                {
                    HandleKey(Console.ReadKey(true));
                    dirty = true;
                    if (_quit) break;
                }
                if (_s.UpdateSize()) dirty = true;
                if (Interlocked.Exchange(ref _asyncDirty, 0) != 0) dirty = true;
                if (_rec.Version != _lastRecVersion && now - _lastRecDraw > TimeSpan.FromMilliseconds(150))
                {
                    _lastRecVersion = _rec.Version;
                    _lastRecDraw = now;
                    dirty = true;
                }
                if (_sigs.Version != _lastSigVersion && now - _lastRecDraw > TimeSpan.FromMilliseconds(150))
                {
                    _lastSigVersion = _sigs.Version;
                    _lastRecDraw = now;
                    dirty = true;
                }
                if (_status.Length > 0 && now > _statusUntil) { _status = ""; dirty = true; }
                if (_export != null && _exportProgress.Length > 0) dirty = true;

                if (dirty && !_quit)
                {
                    Draw();
                    dirty = false;
                }
                Thread.Sleep(30);
            }
        }
        finally
        {
            _rec.Stop();
            _sigs.Dispose();
        }
        if (_rec.OutputPath != null) Console.WriteLine($"recording saved to {_rec.OutputPath}");
        return 0;
    }

    void StartRefresh() => _refresh = Task.Run(_platform.Snapshot);

    void SetStatus(string msg, string style = "", int seconds = 6)
    {
        _status = msg;
        _statusStyle = style;
        _statusUntil = DateTime.Now.AddSeconds(seconds);
    }

    // ================================================================== input

    void HandleKey(ConsoleKeyInfo k)
    {
        if (k.Key == ConsoleKey.C && k.Modifiers.HasFlag(ConsoleModifiers.Control)) { _quit = true; return; }

        if (_editingFilter) { HandleFilterKey(k); return; }
        if (_details.Count > 0) { HandleDetailKey(k); return; }

        var st = _state[_view];
        int page = Math.Max(1, ListHeight() - 1);
        switch (k.Key)
        {
            case ConsoleKey.UpArrow: Move(-1); return;
            case ConsoleKey.DownArrow: Move(1); return;
            case ConsoleKey.PageUp: Move(-page); return;
            case ConsoleKey.PageDown: Move(page); return;
            case ConsoleKey.Home: Move(int.MinValue / 2); return;
            case ConsoleKey.End: Move(int.MaxValue / 2); return;
            case ConsoleKey.Enter: OpenSelected(); return;
            case ConsoleKey.Tab: SwitchView((View)(((int)_view + (k.Modifiers.HasFlag(ConsoleModifiers.Shift) ? 3 : 1)) % 4)); return;
            case ConsoleKey.Escape:
                if (_filter.Length > 0) { _filter = ""; SetStatus("filter cleared"); }
                return;
            case ConsoleKey.F5: StartRefreshNow(); return;
        }

        switch (k.KeyChar)
        {
            case 'q': case 'Q': _quit = true; break;
            case '1': SwitchView(View.Processes); break;
            case '2': SwitchView(View.Tree); break;
            case '3': SwitchView(View.Ports); break;
            case '4': SwitchView(View.Events); break;
            case 't': SwitchView(_view == View.Tree ? View.Processes : View.Tree); break;
            case 'p': SwitchView(View.Ports); break;
            case 'e': SwitchView(View.Events); break;
            case 'k': Move(-1); break;
            case 'j': Move(1); break;
            case '/': _editingFilter = true; _filterEdit = _filter; break;
            case 's':
                _sort = (_sort + 1) % SortNames.Length;
                SetStatus($"sorted by {SortNames[_sort]}");
                break;
            case 'r': ToggleRecording(null); break;
            case 'c':
                _rec.Clear();
                SetStatus("event list cleared");
                break;
            case ' ': _paused = !_paused; SetStatus(_paused ? "updates paused (space to resume)" : "updates resumed"); break;
            case 'x':
            {
                var p = SelectedProcess();
                if (p == null) SetStatus("select a process first", Screen.Yellow);
                else StartExport(new[] { p }, $"pid {p.Pid}");
                break;
            }
            case 'X': StartExport(_snap.Processes, "all processes"); break;
            case '?': case 'h': ShowHelp(); break;
        }
        _ = st;
    }

    void HandleFilterKey(ConsoleKeyInfo k)
    {
        switch (k.Key)
        {
            case ConsoleKey.Enter: _filter = _filterEdit.Trim(); _editingFilter = false; return;
            case ConsoleKey.Escape: _editingFilter = false; return;
            case ConsoleKey.Backspace:
                if (_filterEdit.Length > 0) _filterEdit = _filterEdit[..^1];
                break;
            default:
                if (!char.IsControl(k.KeyChar)) _filterEdit += k.KeyChar;
                break;
        }
        _filter = _filterEdit.Trim(); // live filtering while typing
    }

    void HandleDetailKey(ConsoleKeyInfo k)
    {
        var d = _details.Peek();
        int page = Math.Max(1, _s.Height - 4);
        switch (k.Key)
        {
            case ConsoleKey.Escape: case ConsoleKey.Backspace: case ConsoleKey.LeftArrow: _details.Pop(); return;
            case ConsoleKey.UpArrow: d.Scroll = Math.Max(0, d.Scroll - 1); return;
            case ConsoleKey.DownArrow: d.Scroll++; return;
            case ConsoleKey.PageUp: d.Scroll = Math.Max(0, d.Scroll - page); return;
            case ConsoleKey.PageDown: d.Scroll += page; return;
            case ConsoleKey.Home: d.Scroll = 0; return;
            case ConsoleKey.End: d.Scroll = int.MaxValue / 2; return;
        }
        switch (k.KeyChar)
        {
            case 'q': case 'Q': _quit = true; break;
            case 'k': d.Scroll = Math.Max(0, d.Scroll - 1); break;
            case 'j': d.Scroll++; break;
            case 'u':
                if (d.IsHelp) break;
                var parent = Lookup(d.Proc.ParentPid);
                if (parent != null && d.Proc.ParentPid != d.Proc.Pid) OpenDetail(parent);
                else SetStatus("parent process is unknown", Screen.Yellow);
                break;
            case 'x':
                if (!d.IsHelp) StartExport(new[] { d.Proc }, $"pid {d.Proc.Pid}");
                break;
            case 'r': ToggleRecording(null); break;
        }
    }

    void StartRefreshNow()
    {
        if (_refresh == null) StartRefresh();
        SetStatus("refreshing…");
    }

    void SwitchView(View v)
    {
        _view = v;
        _model = null;
    }

    void Move(int delta)
    {
        var st = _state[_view];
        var count = _model?.Items.Count ?? 0;
        if (count == 0) return;
        st.Index = Math.Clamp((long)st.Index + delta, 0, count - 1) is var n ? (int)n : 0;
        st.Key = _model!.KeyOf(_model.Items[st.Index]);
        st.Follow = st.Index == count - 1;
    }

    // ================================================================== actions

    void ToggleRecording(string? path)
    {
        if (_rec.Active)
        {
            _rec.Stop();
            SetStatus($"recording stopped ({_rec.Count} events)" + (_rec.OutputPath != null ? $", saved to {_rec.OutputPath}" : ""), Screen.Green, 10);
            return;
        }
        path ??= Path.Combine(Environment.CurrentDirectory, $"sentinel-{DateTime.Now:yyyyMMdd-HHmmss}{EventFormats.Extension(_recOpt.Format)}");
        try
        {
            _rec.Remember(_snap.Processes);
            _rec.Start(new RecorderOptions
            {
                OutputPath = path, Format = _recOpt.Format, Source = _recOpt.Source, Network = _recOpt.Network,
                SysmonLogPath = _recOpt.SysmonLogPath, Sysmon = _recOpt.Sysmon,
            });
            SetStatus(_rec.Note ?? $"recording with {_rec.Mode} -> {_rec.OutputPath}", _rec.Note != null ? Screen.Yellow : Screen.Green, 10);
        }
        catch (Exception ex) { SetStatus("cannot record: " + ex.Message, Screen.Red, 10); }
    }

    void StartExport(IEnumerable<ProcInfo> procs, string label)
    {
        if (_export is { IsCompleted: false }) { SetStatus("a certificate export is already running", Screen.Yellow); return; }
        var list = procs.ToList();
        var dir = Path.Combine(Environment.CurrentDirectory, $"sentinel-certs-{DateTime.Now:yyyyMMdd-HHmmss}");
        _exportProgress = "collecting files…";
        _export = Task.Run(() =>
        {
            try
            {
                var targets = Targets.ForProcesses(_platform, list, includeModules: true);
                var result = CertExporter.Export(targets, new CertExportOptions { OutputDirectory = dir, CompleteChain = true },
                    (i, f) => _exportProgress = $"{i}/{targets.Count} {Path.GetFileName(f)}");
                SetStatus($"certificates ({label}): {result}", Screen.Green, 20);
            }
            catch (Exception ex) { SetStatus("certificate export failed: " + ex.Message, Screen.Red, 15); }
            finally
            {
                _exportProgress = "";
                Interlocked.Exchange(ref _asyncDirty, 1);
            }
        });
    }

    ProcInfo? SelectedProcess()
    {
        var item = SelectedItem();
        return item switch
        {
            ProcInfo p => p,
            ProcessTree.Row r => r.Proc,
            SocketEntry s => _snap.ByPid.GetValueOrDefault(s.Pid),
            ProcEvent e => EventProcess(e),
            _ => null,
        };
    }

    object? SelectedItem()
    {
        if (_model == null || _model.Items.Count == 0) return null;
        var st = _state[_view];
        return st.Index < _model.Items.Count ? _model.Items[st.Index] : null;
    }

    void OpenSelected()
    {
        var p = SelectedProcess();
        if (p == null) { SetStatus("no process for this row", Screen.Yellow); return; }
        OpenDetail(p);
    }

    ProcInfo? EventProcess(ProcEvent e)
    {
        if (_snap.ByPid.TryGetValue(e.Pid, out var live) && e.Kind != ProcEventKind.Exit) return live;
        var hist = _rec.Lookup(e.Pid);
        if (hist != null) return hist;
        return new ProcInfo
        {
            Pid = e.Pid, ParentPid = e.ParentPid, Name = e.Name, User = e.User, ExePath = e.ExePath,
            CommandLine = e.CommandLine, StartTime = e.ProcessStart ?? e.Time, Exited = e.Kind == ProcEventKind.Exit,
            CurrentDirectory = e.CurrentDirectory, IntegrityLevel = e.IntegrityLevel, LogonId = e.LogonId, SessionId = e.SessionId,
        };
    }

    /// <summary>Live snapshot first, then the recorder's memory of exited processes.</summary>
    ProcInfo? Lookup(int pid)
    {
        if (_snap.ByPid.TryGetValue(pid, out var p)) return p;
        var h = _rec.Lookup(pid);
        if (h == null) return null;
        var c = h.Clone();
        c.Exited = true;
        return c;
    }

    void OpenDetail(ProcInfo p)
    {
        bool live = _snap.ByPid.TryGetValue(p.Pid, out var cur) && !p.Exited && (cur.StartTime == p.StartTime || p.StartTime == null);
        var d = new Detail { Proc = live ? cur! : p, Live = live };
        _details.Push(d);
        Task.Run(() =>
        {
            try
            {
                if (d.Live)
                {
                    d.Files = _platform.GetOpenFiles(d.Proc.Pid);
                    d.Modules = _platform.GetModules(d.Proc.Pid);
                }
                var exe = d.Live ? _platform.GetExecutableReadPath(d.Proc) : d.Proc.ExePath is { } e && File.Exists(e) ? e : null;
                if (exe != null)
                {
                    d.Signature = SignatureReader.Read(exe, d.Proc.ExePath ?? exe);
                    d.Meta = FileMetadata.Get(exe);
                }
            }
            catch { }
            finally
            {
                d.Loading = false;
                Interlocked.Exchange(ref _asyncDirty, 1);
            }
        });
    }

    void ShowHelp()
    {
        _details.Push(new Detail { Proc = new ProcInfo(), IsHelp = true, Loading = false });
    }

    // ================================================================== list models

    int ListHeight() => Math.Max(1, _s.Height - 5);

    bool Matches(ProcInfo p)
    {
        if (_filter.Length == 0) return true;
        return p.Pid.ToString(CultureInfo.InvariantCulture) == _filter
            || p.Name.Contains(_filter, StringComparison.OrdinalIgnoreCase)
            || p.User.Contains(_filter, StringComparison.OrdinalIgnoreCase)
            || p.CommandLine.Contains(_filter, StringComparison.OrdinalIgnoreCase)
            || (p.ExePath?.Contains(_filter, StringComparison.OrdinalIgnoreCase) ?? false)
            || p.Sockets.Any(s => s.LocalPort.ToString(CultureInfo.InvariantCulture) == _filter);
    }

    ListModel BuildModel()
    {
        var key = (_view, _snap, _view == View.Events ? _rec.Version : _view == View.Processes && _sort == 6 ? _sigs.Version : 0, _filter, _sort);
        if (_model != null && key == _modelKey) return _model;
        _modelKey = key;
        _model = _view switch
        {
            View.Processes => ProcessModel(),
            View.Tree => TreeModel(),
            View.Ports => PortsModel(),
            _ => EventsModel(),
        };

        // Keep the selection on the same item across refreshes.
        var st = _state[_view];
        int count = _model.Items.Count;
        if (_view == View.Events && st.Follow) st.Index = count - 1;
        else if (st.Key != null)
        {
            int idx = -1;
            for (int i = 0; i < count; i++)
                if (Equals(_model.KeyOf(_model.Items[i]), st.Key)) { idx = i; break; }
            if (idx >= 0) st.Index = idx;
        }
        st.Index = Math.Clamp(st.Index, 0, Math.Max(0, count - 1));
        if (count > 0) st.Key = _model.KeyOf(_model.Items[st.Index]);
        return _model;
    }

    static string Mem(long b) => b <= 0 ? "" : b < 1 << 20 ? $"{b >> 10}K" : b < 1L << 30 ? $"{b / 1048576.0:0.0}M" : $"{b / 1073741824.0:0.00}G";

    static string C(string s, int w) => Screen.Fit(s, w) + " ";
    static string R(string s, int w) => (s.Length > w ? s[..w] : s.PadLeft(w)) + " ";

    ListModel ProcessModel()
    {
        IEnumerable<ProcInfo> q = _snap.Processes.Where(Matches);
        q = _sort switch
        {
            1 => q.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid),
            2 => q.OrderBy(p => p.User, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid),
            3 => q.OrderByDescending(p => p.MemoryBytes),
            4 => q.OrderByDescending(p => p.OpenFileCount),
            5 => q.OrderByDescending(p => p.Sockets.Count).ThenBy(p => p.Pid),
            6 => q.OrderBy(p => SigOf(p).Rank).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
            _ => q.OrderBy(p => p.Pid),
        };
        return new ListModel
        {
            Header = R("PID", 7) + R("PPID", 7) + C("USER", 18) + R("MEM", 8) + R("FILES", 5) + R("PORTS", 5) + C("SIGNATURE", 9) + C("NAME", 20) + "COMMAND",
            Cells = o =>
            {
                var p = (ProcInfo)o;
                var sig = SigOf(p);
                string rowStyle = p.Sockets.Any(s => s.State == "LISTEN") ? Screen.Cyan : "";
                return new[]
                {
                    (" " + R(p.Pid.ToString(), 7) + R(p.ParentPid.ToString(), 7) + C(p.User, 18) + R(Mem(p.MemoryBytes), 8)
                        + R(p.OpenFileCount < 0 ? "-" : p.OpenFileCount.ToString(), 5) + R(p.Sockets.Count == 0 ? "" : p.Sockets.Count.ToString(), 5), rowStyle),
                    (C(IsKernelThread(p) ? "" : sig.Label, 9), SigStyle(sig.State)),
                    (C(p.Name, 20) + p.CommandLine, rowStyle),
                };
            },
            Items = q.Cast<object>().ToList(),
            KeyOf = o => ((ProcInfo)o).Pid,
            Render = o =>
            {
                var p = (ProcInfo)o;
                var text = R(p.Pid.ToString(), 7) + R(p.ParentPid.ToString(), 7) + C(p.User, 18) + R(Mem(p.MemoryBytes), 8)
                    + R(p.OpenFileCount < 0 ? "-" : p.OpenFileCount.ToString(), 5) + R(p.Sockets.Count == 0 ? "" : p.Sockets.Count.ToString(), 5)
                    + C(p.Name, 20) + p.CommandLine;
                return (text, p.Sockets.Any(s => s.State == "LISTEN") ? Screen.Cyan : "");
            },
        };
    }

    ListModel TreeModel()
    {
        var rows = ProcessTree.Build(_snap.Processes, _filter.Length == 0 ? null : Matches);
        return new ListModel
        {
            Header = R("PID", 7) + C("USER", 18) + R("PORTS", 5) + "PROCESS TREE",
            Items = rows.Cast<object>().ToList(),
            KeyOf = o => ((ProcessTree.Row)o).Proc.Pid,
            Render = o =>
            {
                var r = (ProcessTree.Row)o;
                var p = r.Proc;
                var cmd = p.CommandLine.Length > 0 && p.CommandLine != $"[{p.Name}]" ? "  " + p.CommandLine : "";
                var text = R(p.Pid.ToString(), 7) + C(p.User, 18) + R(p.Sockets.Count == 0 ? "" : p.Sockets.Count.ToString(), 5) + r.Prefix + p.Name + cmd;
                bool match = _filter.Length > 0 && Matches(p);
                return (text, match ? Screen.Yellow : p.Sockets.Any(s => s.State == "LISTEN") ? Screen.Cyan : "");
            },
        };
    }

    ListModel PortsModel()
    {
        var items = _snap.Sockets.Where(s =>
        {
            if (_filter.Length == 0) return true;
            var owner = _snap.ByPid.GetValueOrDefault(s.Pid);
            return s.ToString().Contains(_filter, StringComparison.OrdinalIgnoreCase)
                || s.Pid.ToString(CultureInfo.InvariantCulture) == _filter
                || (owner != null && Matches(owner));
        })
        .OrderBy(s => s.State == "LISTEN" || s.State == "UNCONN" || s.State == "" ? 0 : 1)
        .ThenBy(s => s.LocalPort).ThenBy(s => s.Proto).ThenBy(s => s.RemoteAddress)
        .Cast<object>().ToList();

        return new ListModel
        {
            Header = C("PROTO", 5) + C("LOCAL", 30) + C("REMOTE", 30) + C("STATE", 12) + R("PID", 7) + C("USER", 16) + "PROCESS",
            Items = items,
            KeyOf = o => o.ToString()!,
            Render = o =>
            {
                var s = (SocketEntry)o;
                var owner = _snap.ByPid.GetValueOrDefault(s.Pid);
                var text = C(s.Proto, 5) + C(s.Local, 30) + C(s.Remote, 30) + C(s.State, 12) + R(s.Pid > 0 ? s.Pid.ToString() : "?", 7)
                    + C(owner?.User ?? "", 16) + (owner?.Display ?? (s.Pid > 0 ? "" : "(owner not visible - needs root/Administrator)"));
                return (text, s.State is "LISTEN" ? Screen.Cyan : s.State is "ESTABLISHED" ? "" : Screen.Dim);
            },
        };
    }

    ListModel EventsModel()
    {
        var events = _rec.GetEvents();
        List<object> items;
        if (_filter.Length == 0) items = events.Cast<object>().ToList();
        else
            items = events.Where(e => e.Pid.ToString(CultureInfo.InvariantCulture) == _filter || e.ParentPid.ToString(CultureInfo.InvariantCulture) == _filter
                    || e.Name.Contains(_filter, StringComparison.OrdinalIgnoreCase) || e.CommandLine.Contains(_filter, StringComparison.OrdinalIgnoreCase)
                    || e.User.Contains(_filter, StringComparison.OrdinalIgnoreCase)
                    || (e.Network is { } n && (n.DestinationIp.Contains(_filter) || n.SourceIp.Contains(_filter)
                        || n.DestinationPort.ToString(CultureInfo.InvariantCulture) == _filter || n.SourcePort.ToString(CultureInfo.InvariantCulture) == _filter)))
                .Cast<object>().ToList();
        return new ListModel
        {
            Header = C("TIME", 12) + C("EVENT", 5) + R("PID", 7) + R("PPID", 7) + C("USER", 16) + R("LIFETIME", 9) + R("EXIT", 4) + "COMMAND",
            Items = items,
            KeyOf = o => o,
            Render = o =>
            {
                var e = (ProcEvent)o;
                var cmd = e.Network is { } n
                    ? (n.Initiated ? $"{n.Protocol} {n.SourceIp}:{n.SourcePort} -> {n.DestinationIp}:{n.DestinationPort}  {e.Name}"
                : $"{n.Protocol} {n.DestinationIp}:{n.DestinationPort} <- {n.SourceIp}:{n.SourcePort}  {e.Name}")
                    : string.IsNullOrEmpty(e.CommandLine) ? e.Name : e.CommandLine;
                var text = C(e.Time.ToString("HH:mm:ss.fff"), 12) + C(e.Kind == ProcEventKind.Network ? "net" : e.Kind.ToString().ToLowerInvariant(), 5) + R(e.Pid.ToString(), 7)
                    + R(e.ParentPid == 0 ? "" : e.ParentPid.ToString(), 7) + C(e.User, 16) + R(FormatSpan(e.Lifetime), 9)
                    + R(e.ExitCode?.ToString() ?? "", 4) + cmd;
                string style = e.Kind switch
                {
                    ProcEventKind.Start => Screen.Green,
                    ProcEventKind.Exec => Screen.Cyan,
                    ProcEventKind.Network => Screen.Yellow,
                    _ => e.Lifetime is { TotalSeconds: < 1 } ? Screen.Magenta : Screen.Dim,
                };
                return (text, style);
            },
        };
    }

    /// <summary>Signature/trust state of a process's executable; evaluated in the background and cached.</summary>
    TrustResult SigOf(ProcInfo p)
    {
        var key = (p.Pid, p.StartTime);
        int v = _sigs.Version;
        if (_sigByProc.TryGetValue(key, out var e) && (e.Result.State != SigState.Pending || e.Version == v))
            return e.Result;
        if (IsKernelThread(p)) return Remember(new TrustResult(SigState.NotAccessible, "", "kernel thread"));
        // Opening /proc/PID/exe or the image path is the slow part; do it once per process.
        var r = _sigs.Get(_platform.GetExecutableReadPath(p), p.ExePath);
        return Remember(r);

        TrustResult Remember(TrustResult r)
        {
            if (_sigByProc.Count > 20000) _sigByProc.Clear();
            _sigByProc[key] = (r, v);
            return r;
        }
    }

    internal static bool IsKernelThread(ProcInfo p) =>
        OperatingSystem.IsLinux() ? p.ExePath == null && p.CommandLine == $"[{p.Name}]" : p.Pid is 0 or 4;

    static string SigStyle(SigState s) => s switch
    {
        SigState.Trusted => Screen.Green,
        SigState.Untrusted => Screen.Red + Screen.Bold,
        SigState.HashMismatch => "\x1b[1;37;41m",
        SigState.Expired => Screen.Yellow,
        SigState.SignedNoCertificate => Screen.Cyan,
        _ => Screen.Dim,
    };

    static string FormatSpan(TimeSpan? t)
    {
        if (t is not { } v) return "";
        if (v.TotalMilliseconds < 1000) return $"{v.TotalMilliseconds:0.#}ms";
        if (v.TotalSeconds < 120) return $"{v.TotalSeconds:0.0}s";
        if (v.TotalMinutes < 120) return $"{v.TotalMinutes:0}m";
        return $"{v.TotalHours:0.0}h";
    }

    // ================================================================== drawing

    void Draw()
    {
        _s.Begin();
        DrawTitle();
        if (_details.Count > 0) DrawDetail(_details.Peek());
        else DrawList();
        _s.End();
    }

    void DrawTitle()
    {
        var elevated = _platform.IsElevated ? (OperatingSystem.IsWindows() ? "admin" : "root") : "unprivileged";
        var left = $" sentinel │ {Environment.MachineName} │ {_platform.Name} {elevated} │ {_snap.Processes.Count} processes │ {_snap.Sockets.Count} sockets │ {(_refresh != null ? "refreshing" : _snap.Time.ToString("HH:mm:ss"))}{(_paused ? " (paused)" : "")} ";
        var rec = _rec.Active ? $" ● REC {_rec.Mode} {_rec.Count} events " : "";
        int pad = Math.Max(0, _s.Width - 1 - left.Length - rec.Length);
        _s.Segments((left + new string(' ', pad), Screen.Title), (rec, "\x1b[1;37;41m"));
    }

    void DrawList()
    {
        var model = BuildModel();
        var tabs = new List<(string, string)>();
        string[] names = { "1 Processes", "2 Tree", "3 Ports", $"4 Events ({_rec.Count})" };
        for (int i = 0; i < names.Length; i++)
            tabs.Add(($" {names[i]} ", (int)_view == i ? Screen.Reverse + Screen.Bold : ""));
        var info = $"  {model.Items.Count} rows";
        if (_view == View.Processes) info += $"  sort: {SortNames[_sort]}";
        if (_filter.Length > 0) info += $"  filter: \"{_filter}\"";
        tabs.Add((info, Screen.Dim));
        _s.Segments(tabs.ToArray());

        _s.Line(" " + model.Header, Screen.Header);

        var st = _state[_view];
        int h = ListHeight();
        int count = model.Items.Count;
        if (st.Index < st.Top) st.Top = st.Index;
        if (st.Index >= st.Top + h) st.Top = st.Index - h + 1;
        st.Top = Math.Clamp(st.Top, 0, Math.Max(0, count - h));
        for (int i = st.Top; i < Math.Min(count, st.Top + h); i++)
        {
            if (model.Cells != null)
            {
                var cells = model.Cells(model.Items[i]);
                if (i == st.Index) cells = cells.Select(c => (c.Text, Screen.Selected)).ToArray();
                _s.Segments(cells);
                continue;
            }
            var (text, style) = model.Render(model.Items[i]);
            _s.Line(" " + text, i == st.Index ? Screen.Selected : style);
        }
        if (count == 0)
            _s.Line(_view == View.Events
                ? (_rec.Active ? "  waiting for process activity…" : "  not recording - press r to record process starts and exits (catches short-lived processes)")
                : _refresh != null ? "  collecting…" : "  nothing to show", Screen.Dim);
        _s.FillTo(_s.Height - 2);
        DrawStatus();
        var keys = _view switch
        {
            View.Events => " ↑↓ move  Enter details  / filter  c clear  r record  x certs  1-4 views  ? help  q quit",
            _ => " ↑↓ move  Enter details  / filter  s sort  t tree  r record  x/X certs (proc/all)  space pause  ? help  q quit",
        };
        _s.Line(keys, Screen.Reverse);
    }

    void DrawStatus()
    {
        if (_editingFilter) { _s.Line($" filter: {_filterEdit}▏  (Enter to keep, Esc to stop editing)", Screen.Yellow); return; }
        if (_export != null && _exportProgress.Length > 0) { _s.Line($" exporting certificates: {_exportProgress}", Screen.Yellow); return; }
        if (_status.Length > 0) { _s.Line(" " + _status, _statusStyle); return; }
        if (_rec.Active && _rec.Note != null) { _s.Line(" " + _rec.Note, Screen.Yellow); return; }
        _s.Line("");
    }

    void DrawDetail(Detail d)
    {
        var lines = d.IsHelp ? HelpLines() : DetailLines(d);
        int h = _s.Height - 3;
        d.Scroll = Math.Clamp(d.Scroll, 0, Math.Max(0, lines.Count - h));
        foreach (var (text, style) in lines.Skip(d.Scroll).Take(h))
            _s.Line(text, style);
        _s.FillTo(_s.Height - 2);
        DrawStatus();
        _s.Line(d.IsHelp ? " Esc back  ↑↓ scroll  q quit"
            : $" Esc back  ↑↓/PgUp/PgDn scroll  u parent  x export certificates  r record  q quit   [{d.Scroll + 1}-{Math.Min(lines.Count, d.Scroll + h)}/{lines.Count}]", Screen.Reverse);
    }

    List<(string, string)> DetailLines(Detail d)
    {
        var p = d.Proc;
        var L = new List<(string, string)>();
        int w = _s.Width - 4;
        void Add(string s, string style = "") => L.Add((s, style));
        void Section(string s) { Add(""); Add(" " + s, Screen.Bold + Screen.Cyan); }
        void Wrapped(string label, string? value)
        {
            value ??= "";
            var pre = $"   {label,-10} ";
            int room = Math.Max(10, w - pre.Length);
            if (value.Length == 0) { Add(pre); return; }
            for (int i = 0; i < value.Length; i += room)
                Add((i == 0 ? pre : new string(' ', pre.Length)) + value.Substring(i, Math.Min(room, value.Length - i)));
        }

        var state = d.Live ? "running" : p.Exited ? "exited (from recording)" : "not running";
        Add($" Process {p.Pid}  {p.Name}   [{state}]", Screen.Bold);
        Wrapped("User", p.User);
        var parent = Lookup(p.ParentPid);
        Wrapped("Parent", p.ParentPid == 0 ? "-" : $"{p.ParentPid} {parent?.Name ?? "(unknown)"}");
        Wrapped("Started", p.StartTime?.ToString("yyyy-MM-dd HH:mm:ss.fff") ?? "?");
        Wrapped("Executable", p.ExePath ?? "(not accessible)");
        Wrapped("Command", p.CommandLine);
        if (p.CurrentDirectory != null) Wrapped("Directory", p.CurrentDirectory);
        var ident = new List<string>();
        if (p.IntegrityLevel != null) ident.Add($"integrity {p.IntegrityLevel}");
        if (p.SessionId != null) ident.Add($"session {p.SessionId}");
        if (p.LogonId != null) ident.Add($"logon {p.LogonId}");
        if (ident.Count > 0) Wrapped("Identity", string.Join(", ", ident));
        Wrapped("Guid", p.ProcessGuid);
        if (d.Live) Wrapped("Resources", $"{p.Threads} threads, {Mem(p.MemoryBytes)} resident, {(p.OpenFileCount < 0 ? "?" : p.OpenFileCount.ToString())} open files/handles");

        Section("Calling chain (oldest ancestor → this process)");
        var chain = ProcessTree.Chain(p.Pid, pid => pid == p.Pid ? p : Lookup(pid));
        for (int i = 0; i < chain.Count; i++)
        {
            var c = chain[i];
            var indent = new string(' ', 3 + i * 2) + (i == 0 ? "" : "└─ ");
            var tag = c.Exited ? " (exited)" : "";
            Add($"{indent}{c.Pid} {c.Name} [{c.User}]{tag}  {Trim(c.CommandLine, 80)}", i == chain.Count - 1 ? Screen.Yellow : "");
        }
        if (chain.Count > 0 && chain[0].ParentPid != 0 && chain[0].ParentPid != chain[0].Pid)
            L.Insert(L.Count - chain.Count, ($"   (parent {chain[0].ParentPid} is no longer running)", Screen.Dim));

        var kids = ProcessTree.Children(p.Pid, _snap.Processes, d.Live ? p : null);
        Section($"Children ({kids.Count})");
        foreach (var k in kids.Take(50)) Add($"   {k.Pid,7} {k.Name}  {Trim(k.CommandLine, 100)}");
        if (kids.Count > 50) Add($"   … {kids.Count - 50} more", Screen.Dim);

        var socks = d.Live ? _snap.ByPid.GetValueOrDefault(p.Pid)?.Sockets ?? p.Sockets : p.Sockets;
        Section($"Network ports ({socks.Count})");
        foreach (var s in socks.OrderBy(s => s.State != "LISTEN").ThenBy(s => s.LocalPort))
            Add($"   {s.Proto,-5} {s.Local,-30} {s.Remote,-30} {s.State}", s.State == "LISTEN" ? Screen.Cyan : "");
        if (socks.Count == 0) Add("   none", Screen.Dim);

        if (d.Meta is { Error: null } meta)
        {
            Section("Executable file");
            if (meta.IsPe)
            {
                Wrapped("Company", meta.Company ?? "n/a");
                Wrapped("Descr.", meta.Description ?? "n/a");
                Wrapped("Product", $"{meta.Product ?? "n/a"} {meta.ProductVersion}".TrimEnd());
                Wrapped("Version", meta.FileVersion ?? "n/a");
                if (meta.OriginalFileName != null) Wrapped("Original", meta.OriginalFileName);
                Wrapped("Machine", meta.MachineType + (meta.LinkTime is { } lt ? $", linked {lt:yyyy-MM-dd HH:mm}" : ""));
            }
            Wrapped("SHA256", meta.Sha256);
            Wrapped("SHA1", meta.Sha1);
            Wrapped("MD5", meta.Md5);
            if (meta.PeSha256 != null) Wrapped("PESHA256", meta.PeSha256);
            if (meta.ImpHash != null) Wrapped("IMPHASH", meta.ImpHash);
        }

        Section("Executable signature");
        if (d.Signature is { } sig)
        {
            var trust = TrustEvaluator.Evaluate(sig);
            Add($"   status: {trust.Label}{(trust.Signer.Length > 0 ? " - " + trust.Signer : "")}", Screen.Bold + SigStyle(trust.State));
            if (trust.Detail.Length > 0 && sig.IsSigned) Add($"   chain:  {trust.Detail}", SigStyle(trust.State));
            SignatureLines(sig, Add);
        }
        else Add(d.Loading ? "   reading…" : "   executable not accessible", Screen.Dim);

        var files = d.Files;
        Section($"Open files{(files != null ? $" ({files.Files.Count})" : "")}");
        if (!d.Live) Add("   not available for a process that is not running", Screen.Dim);
        else if (files == null) Add("   loading…", Screen.Dim);
        else
        {
            if (files.Note != null) Add("   " + files.Note, Screen.Yellow);
            foreach (var f in files.Files) Add($"   {f.Handle,8} {f.Kind,-7} {f.Path}", f.Kind == "socket" ? Screen.Cyan : f.Kind is "pipe" or "anon" ? Screen.Dim : "");
        }

        var mods = d.Modules;
        if (mods != null)
        {
            Section($"Loaded modules / mapped images ({mods.Count})");
            foreach (var m in mods) Add("   " + m);
        }
        return L;
    }

    public static void SignatureLines(FileSignature sig, Action<string, string> add)
    {
        add($"   format: {sig.Format}", "");
        if (!sig.IsSigned) { add($"   not signed: {sig.Note}", Screen.Yellow); return; }
        foreach (var b in sig.Blocks)
        {
            add($"   {b.Source} signature ({b.Info.ContentDescription}){(b.CatalogPath != null ? " via " + b.CatalogPath : "")}", Screen.Green);
            foreach (var s in b.Info.AllSigners())
            {
                if (s.Certificate is { } c)
                {
                    add($"     signer:  {c.Subject}", Screen.Bold);
                    add($"     issuer:  {c.Issuer}", "");
                    add($"     valid:   {c.NotBefore:yyyy-MM-dd} → {c.NotAfter:yyyy-MM-dd}   digest {s.DigestAlgorithm}   sha1 {c.Thumbprint}", "");
                }
                else add($"     signer (certificate not embedded): {s.Describe()}  digest {s.DigestAlgorithm}", "");
            }
            foreach (var (cert, role) in b.Info.AllCertificates().Where(x => x.Role != "signer"))
                add($"     {role,-22} {cert.Subject}", Screen.Dim);
        }
        add("   (certificates extracted, not verified - press x to export them)", Screen.Dim);
    }

    static string Trim(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    List<(string, string)> HelpLines()
    {
        var recMode = _platform.IsElevated
            ? (OperatingSystem.IsWindows() ? "ETW kernel-process events" : "kernel netlink process connector")
            : "fast polling (run elevated for kernel events)";
        return new List<(string, string)>
        {
            (" sentinel - process, port, file and signature monitor", Screen.Bold),
            ("", ""),
            (" Views", Screen.Bold + Screen.Cyan),
            ("   1  Processes   flat list: PID, parent, owner, memory, open files, ports, command", ""),
            ("   2  Tree        parent/child tree (t toggles between list and tree)", ""),
            ("   3  Ports       every TCP/UDP socket and the process that owns it", ""),
            ("   4  Events      recorded process starts/execs/exits, including short-lived processes;", ""),
            ("                  'net' rows are TCP connections (start with --network); --load FILE shows", ""),
            ("                  a saved recording, Sysmon log or Procmon CSV export", ""),
            ("", ""),
            (" Keys", Screen.Bold + Screen.Cyan),
            ("   ↑ ↓ PgUp PgDn Home End (or j/k)   move", ""),
            ("   Enter        details: owner, calling chain, children, ports, open files, modules, signature", ""),
            ("   u            (in details) go to the parent process", ""),
            ("   /            filter (name, user, command, PID or port); Esc clears", ""),
            ("   s            change sort order (processes view; 'signature' puts problems first)", ""),
            ("   r            start/stop recording; events go to sentinel-<time>.jsonl (or --format's type)", ""),
            ("   c            clear the recorded event list", ""),
            ("   x            export signing certificates of the selected process (exe + loaded modules)", ""),
            ("   X            export signing certificates of every running process", ""),
            ("   space        pause/resume automatic refresh;  F5 refresh now", ""),
            ("   q / Ctrl+C   quit", ""),
            ("", ""),
            (" SIGNATURE column (the process's executable)", Screen.Bold + Screen.Cyan),
            ("   trusted     signed; the signer chains to a root in the local trust store (code-signing usage)", Screen.Green),
            ("   untrusted   signed, but the chain does not reach a trusted root (or is not valid for code signing)", Screen.Red),
            ("   TAMPERED    the file changed after it was signed (its hash no longer matches the signature)", "\x1b[1;37;41m"),
            ("   expired     signer certificate expired and the signature has no timestamp", Screen.Yellow),
            ("   signed*     signed, but the signer certificate is not in the file (e.g. kernel modules)", Screen.Cyan),
            ("   unsigned    no signature found;  n/a  executable not readable;  …  being checked", ""),
            ("   Windows: WinVerifyTrust (hash, chain, timestamp; offline). Elsewhere: Authenticode hash + chain.", Screen.Dim),
            ("   Linux ELF binaries carry no embedded signatures, so they show as unsigned.", Screen.Dim),
            ("", ""),
            (" Recording", Screen.Bold + Screen.Cyan),
            ($"   This session records with: {recMode}.", ""),
            ("   Kernel events capture every process however briefly it lives; polling can miss", ""),
            ("   processes that exit within ~20 ms.", ""),
            ("", ""),
            (" Certificates", Screen.Bold + Screen.Cyan),
            ("   Export writes certs/*.pem, all-certificates.pem, certificates.csv and files.csv to", ""),
            ("   ./sentinel-certs-<time>/. Sources: embedded Authenticode (PE files on any OS), Windows", ""),
            ("   catalog signatures, and Linux kernel-module signatures.", ""),
        };
    }
}
