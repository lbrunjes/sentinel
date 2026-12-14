using Sentinel.Core;
using Sentinel.Platform;

namespace Sentinel.Interop;

/// <summary>
/// Emits a network-connection event (Sysmon event 3) for each new TCP connection, found by
/// comparing socket tables once per interval. Connections that open and close between two
/// samples are missed; UDP is not reported because it has no connection to observe.
/// </summary>
public sealed class NetworkWatcher : IProcessWatcher
{
    readonly IPlatform _platform;
    readonly Func<int, ProcInfo?> _lookup;
    readonly TimeSpan _interval;
    Thread? _thread;
    volatile bool _stop;

    public NetworkWatcher(IPlatform platform, Func<int, ProcInfo?> lookup, TimeSpan? interval = null)
    {
        _platform = platform;
        _lookup = lookup;
        _interval = interval ?? TimeSpan.FromSeconds(1);
    }

    public string Mode => $"net-poll {_interval.TotalMilliseconds:0}ms";
    public event Action<ProcEvent>? EventOccurred;

    static string Key(SocketEntry s) => $"{s.Proto}|{s.LocalAddress}|{s.LocalPort}|{s.RemoteAddress}|{s.RemotePort}";

    public void Start()
    {
        var baseline = _platform.GetSocketsWithOwners().Select(Key).ToHashSet();
        _thread = new Thread(() => Run(baseline)) { IsBackground = true, Name = "sentinel-net" };
        _thread.Start();
    }

    void Run(HashSet<string> known)
    {
        while (!_stop)
        {
            Thread.Sleep(_interval);
            List<SocketEntry> now;
            try { now = _platform.GetSocketsWithOwners(); }
            catch { continue; }
            var listening = now.Where(s => s.State == "LISTEN").Select(s => (s.Proto, s.LocalPort)).ToHashSet();
            var current = new HashSet<string>();
            foreach (var s in now)
            {
                var key = Key(s);
                current.Add(key);
                if (known.Contains(key) || !s.Proto.StartsWith("tcp", StringComparison.Ordinal)) continue;
                if (s.State is not ("ESTABLISHED" or "SYN_SENT" or "SYN_RECV" or "SYN_RCVD")) continue;
                bool inbound = listening.Contains((s.Proto, s.LocalPort)) || s.State is "SYN_RECV" or "SYN_RCVD";
                var net = inbound
                    ? new NetworkInfo("tcp", false, s.RemoteAddress, s.RemotePort, s.LocalAddress, s.LocalPort)
                    : new NetworkInfo("tcp", true, s.LocalAddress, s.LocalPort, s.RemoteAddress, s.RemotePort);
                var p = s.Pid > 0 ? _lookup(s.Pid) ?? _platform.Query(s.Pid) : null;
                Raise(new ProcEvent
                {
                    Time = DateTime.Now, Kind = ProcEventKind.Network, Pid = s.Pid, ParentPid = p?.ParentPid ?? 0,
                    Name = p?.Name ?? "", User = p?.User ?? "?", ExePath = p?.ExePath, CommandLine = p?.CommandLine ?? "",
                    ProcessStart = p?.StartTime, Network = net, Source = "net-poll",
                });
            }
            known = current;
        }
    }

    void Raise(ProcEvent e)
    {
        try { EventOccurred?.Invoke(e); } catch { }
    }

    public void Dispose()
    {
        _stop = true;
        _thread?.Join(2000);
    }
}
