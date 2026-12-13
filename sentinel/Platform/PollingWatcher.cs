using Sentinel.Core;

namespace Sentinel.Platform;

/// <summary>
/// Portable fallback recorder: diffs the PID list at a high rate. Works without privileges but can
/// miss processes that live for less than the polling interval.
/// </summary>
public sealed class PollingWatcher : IProcessWatcher
{
    readonly IPlatform _platform;
    readonly TimeSpan _interval;
    Thread? _thread;
    volatile bool _stop;

    public PollingWatcher(IPlatform platform, TimeSpan? interval = null)
    {
        _platform = platform;
        _interval = interval ?? TimeSpan.FromMilliseconds(20);
    }

    public string Mode => $"poll {_interval.TotalMilliseconds:0}ms";
    public event Action<ProcEvent>? EventOccurred;

    public void Start()
    {
        var initial = _platform.QuickList();
        _thread = new Thread(() => Run(initial.Keys.ToHashSet())) { IsBackground = true, Name = "sentinel-poll" };
        _thread.Start();
    }

    void Run(HashSet<int> known)
    {
        // Newly seen processes are re-read for a short while: a fork is often caught before its
        // exec, and the exec'd command line is the interesting one.
        var young = new Dictionary<int, (DateTime Seen, string Cmd)>();
        var youngWindow = TimeSpan.FromMilliseconds(750);
        while (!_stop)
        {
            Dictionary<int, ProcInfo?> now;
            try { now = _platform.QuickList(); }
            catch { Thread.Sleep(_interval); continue; }
            var t = DateTime.Now;

            foreach (var (pid, (seen, cmd)) in young.ToList())
            {
                if (!now.ContainsKey(pid) || t - seen > youngWindow) { young.Remove(pid); continue; }
                var again = _platform.Query(pid);
                if (again == null || again.CommandLine == cmd) continue;
                young[pid] = (seen, again.CommandLine);
                Raise(ProcEvent.FromInfo(ProcEventKind.Exec, again, "poll"));
            }

            foreach (var (pid, quick) in now)
            {
                if (known.Contains(pid)) continue;
                var info = _platform.Query(pid) ?? quick ?? new ProcInfo { Pid = pid, Name = "(exited before inspection)" };
                if (quick != null)
                {
                    if (string.IsNullOrEmpty(info.Name)) info.Name = quick.Name;
                    if (info.ParentPid == 0) info.ParentPid = quick.ParentPid;
                }
                young[pid] = (t, info.CommandLine);
                Raise(ProcEvent.FromInfo(ProcEventKind.Start, info, "poll"));
            }
            foreach (var pid in known)
                if (!now.ContainsKey(pid))
                    Raise(new ProcEvent { Time = t, Kind = ProcEventKind.Exit, Pid = pid, Source = "poll" });

            known = now.Keys.ToHashSet();
            Thread.Sleep(_interval);
        }
    }

    void Raise(ProcEvent e)
    {
        try { EventOccurred?.Invoke(e); } catch { /* a faulty subscriber must not kill the watcher */ }
    }

    public void Dispose()
    {
        _stop = true;
        _thread?.Join(500);
    }
}
