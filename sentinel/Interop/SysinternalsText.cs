using System.Globalization;
using System.Net;
using Sentinel.Core;
using Sentinel.Platform;

namespace Sentinel.Interop;

/// <summary>
/// Text layouts that follow Sysinternals handle.exe, listdlls.exe and tcpvcon.exe (-c), so scripts
/// written against those tools can parse sentinel's output. Approximations: handle.exe's access flags
/// are not collected and are printed as (---); tcpvcon state names are mapped to the Windows spelling.
/// </summary>
public static class SysinternalsText
{
    public const string Rule = "------------------------------------------------------------------------------";

    /// <summary>handle.exe -p PID layout.</summary>
    public static void WriteHandles(TextWriter w, ProcInfo? p, int pid, OpenFilesResult r)
    {
        w.WriteLine(Rule);
        w.WriteLine($"{ImageName(p, pid)} pid: {pid} {p?.User ?? ""}".TrimEnd());
        foreach (var f in r.Files)
        {
            var handle = f.Handle.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? f.Handle[2..]
                : long.TryParse(f.Handle, out var n) ? n.ToString("X") : f.Handle;
            var type = f.Kind switch
            {
                "file" or "dir" or "pipe" or "device" => "File",
                "socket" => "Socket",
                _ => char.ToUpperInvariant(f.Kind[0]) + f.Kind[1..],
            };
            w.WriteLine($"{handle,6}: {type,-13} (---)   {f.Path}");
        }
    }

    /// <summary>listdlls.exe PID layout.</summary>
    public static void WriteModules(TextWriter w, ProcInfo? p, int pid, List<ModuleInfo> modules)
    {
        w.WriteLine(Rule);
        w.WriteLine($"{ImageName(p, pid)} pid: {pid}");
        if (p != null && p.CommandLine.Length > 0) w.WriteLine($"Command line: {p.CommandLine}");
        w.WriteLine();
        bool wide = modules.Any(m => m.Base > uint.MaxValue);
        int width = wide ? 18 : 10;
        w.WriteLine($"{"Base".PadRight(width)}  {"Size",-9} Path");
        foreach (var m in modules)
            w.WriteLine($"{("0x" + m.Base.ToString(wide ? "x16" : "x8")).PadRight(width)}  {"0x" + m.Size.ToString("x"),-9} {m.Path}");
    }

    /// <summary>tcpvcon -a -c line: PROTO,process,pid,STATE,local,remote.</summary>
    public static string TcpvconLine(SocketEntry s, ProcInfo? owner)
    {
        var proto = s.Proto.StartsWith("udp", StringComparison.OrdinalIgnoreCase) ? "UDP" : "TCP";
        var v6 = s.Proto.EndsWith('6');
        var name = owner == null ? (s.Pid == 0 && OperatingSystem.IsWindows() ? "[System Process]" : "<unknown>") : ImageName(owner, s.Pid);
        var state = proto == "UDP" ? "*" : WindowsState(s.State);
        var remote = proto == "UDP" ? "*:*" : Endpoint(s.RemoteAddress, s.RemotePort, v6);
        return string.Join(",", proto + (v6 ? "V6" : ""), name, s.Pid.ToString(CultureInfo.InvariantCulture), state,
            Endpoint(s.LocalAddress, s.LocalPort, v6), remote);
    }

    public static string WindowsState(string state) => state switch
    {
        "LISTEN" => "LISTENING",
        "SYN_RECV" or "NEW_SYN_RECV" => "SYN_RCVD",
        "FIN_WAIT1" => "FIN_WAIT_1",
        "FIN_WAIT2" => "FIN_WAIT_2",
        "CLOSE" => "CLOSED",
        "DELETE_TCB" => "DELETE_TCB",
        _ => state,
    };

    static string Endpoint(string addr, int port, bool v6) =>
        v6 || (IPAddress.TryParse(addr, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            ? $"[{addr}]:{port}" : $"{addr}:{port}";

    static string ImageName(ProcInfo? p, int pid)
    {
        if (p == null) return pid == 0 ? "System Idle Process" : "<unknown>";
        var exe = p.ExePath != null ? Path.GetFileName(p.ExePath) : "";
        return exe.Length > 0 ? exe : p.Name;
    }
}
