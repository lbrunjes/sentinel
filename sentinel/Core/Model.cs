namespace Sentinel.Core;

/// <summary>One process as seen at snapshot time (or remembered after it exited).</summary>
public sealed class ProcInfo
{
    public int Pid { get; init; }
    public int ParentPid { get; set; }
    public string Name { get; set; } = "";
    public string User { get; set; } = "?";
    public string? ExePath { get; set; }
    public string CommandLine { get; set; } = "";
    public DateTime? StartTime { get; set; }
    public int Threads { get; set; }
    public long MemoryBytes { get; set; }
    /// <summary>Number of open file handles/descriptors, -1 when unknown (access denied).</summary>
    public int OpenFileCount { get; set; } = -1;
    public List<SocketEntry> Sockets { get; } = new();
    /// <summary>True for entries that come from the recorder's history rather than the live system.</summary>
    public bool Exited { get; set; }
    public string? CurrentDirectory { get; set; }
    /// <summary>Windows mandatory integrity level (Low, Medium, High, System); null elsewhere.</summary>
    public string? IntegrityLevel { get; set; }
    /// <summary>Windows logon session LUID ("0x3e7"); Linux audit login uid.</summary>
    public string? LogonId { get; set; }
    /// <summary>Windows terminal-services session; Linux audit session id.</summary>
    public int? SessionId { get; set; }

    /// <summary>Stable per-process id that survives PID reuse (same idea as Sysmon's ProcessGuid).</summary>
    public string ProcessGuid => ProcessGuids.For(Pid, StartTime);

    public string Display => string.IsNullOrWhiteSpace(CommandLine) ? Name : CommandLine;

    public ProcInfo Clone()
    {
        var c = new ProcInfo
        {
            Pid = Pid, ParentPid = ParentPid, Name = Name, User = User, ExePath = ExePath,
            CommandLine = CommandLine, StartTime = StartTime, Threads = Threads,
            MemoryBytes = MemoryBytes, OpenFileCount = OpenFileCount, Exited = Exited,
            CurrentDirectory = CurrentDirectory, IntegrityLevel = IntegrityLevel, LogonId = LogonId, SessionId = SessionId,
        };
        c.Sockets.AddRange(Sockets);
        return c;
    }
}

public sealed record SocketEntry(
    string Proto, string LocalAddress, int LocalPort,
    string RemoteAddress, int RemotePort, string State, int Pid, long Inode = 0)
{
    public string Local => Format(LocalAddress, LocalPort);

    public string Remote =>
        RemotePort == 0 && (RemoteAddress is "0.0.0.0" or "::") ? "*" : Format(RemoteAddress, RemotePort);

    public override string ToString() =>
        $"{Proto,-5} {Local,-28} {Remote,-28} {State}";

    static string Format(string addr, int port) => addr.Contains(':') ? $"[{addr}]:{port}" : $"{addr}:{port}";
}

public sealed record OpenFileEntry(string Handle, string Kind, string Path);

public sealed record OpenFilesResult(List<OpenFileEntry> Files, string? Note);

/// <summary>Everything collected in one refresh.</summary>
public sealed class SystemSnapshot
{
    public DateTime Time { get; init; } = DateTime.Now;
    public List<ProcInfo> Processes { get; init; } = new();
    public List<SocketEntry> Sockets { get; init; } = new();
    public Dictionary<int, ProcInfo> ByPid { get; init; } = new();

    public static SystemSnapshot Create(List<ProcInfo> procs, List<SocketEntry> sockets)
    {
        var byPid = new Dictionary<int, ProcInfo>(procs.Count);
        foreach (var p in procs) byPid[p.Pid] = p;
        foreach (var s in sockets)
            if (s.Pid > 0 && byPid.TryGetValue(s.Pid, out var owner))
                owner.Sockets.Add(s);
        return new SystemSnapshot { Processes = procs, Sockets = sockets, ByPid = byPid };
    }
}

public enum ProcEventKind { Start, Exec, Exit, Network }

/// <summary>A new network connection (Sysmon event 3). Source is the side that initiated it.</summary>
public sealed record NetworkInfo(string Protocol, bool Initiated, string SourceIp, int SourcePort, string DestinationIp, int DestinationPort);

/// <summary>A process lifecycle event captured by the recorder.</summary>
public sealed class ProcEvent
{
    public DateTime Time { get; init; }
    public ProcEventKind Kind { get; init; }
    public int Pid { get; init; }
    public int ParentPid { get; set; }
    public string Name { get; set; } = "";
    public string User { get; set; } = "?";
    public string? ExePath { get; set; }
    public string CommandLine { get; set; } = "";
    public int? ExitCode { get; set; }
    public TimeSpan? Lifetime { get; set; }
    /// <summary>Which mechanism observed it: netlink, etw, poll, sysmon or an import format.</summary>
    public string Source { get; init; } = "";
    public DateTime? ProcessStart { get; set; }
    public string? CurrentDirectory { get; set; }
    public string? IntegrityLevel { get; set; }
    public string? LogonId { get; set; }
    public int? SessionId { get; set; }
    public NetworkInfo? Network { get; set; }
    /// <summary>Process GUID supplied by the source (Sysmon); otherwise derived from PID and start time.</summary>
    public string? SourceProcessGuid { get; set; }
    public string? SourceParentProcessGuid { get; set; }
    /// <summary>Original fields when the event came from Sysmon or an imported log.</summary>
    public Dictionary<string, string>? Raw { get; set; }

    public string ProcessGuid => SourceProcessGuid ?? ProcessGuids.For(Pid, ProcessStart ?? (Kind is ProcEventKind.Start or ProcEventKind.Exec ? Time : null));

    public static ProcEvent FromInfo(ProcEventKind kind, ProcInfo p, string source, DateTime? time = null) => new()
    {
        Time = time ?? DateTime.Now, Kind = kind, Pid = p.Pid, ParentPid = p.ParentPid, Name = p.Name,
        User = p.User, ExePath = p.ExePath, CommandLine = p.CommandLine, Source = source,
        ProcessStart = p.StartTime, CurrentDirectory = p.CurrentDirectory, IntegrityLevel = p.IntegrityLevel,
        LogonId = p.LogonId, SessionId = p.SessionId,
    };
}
