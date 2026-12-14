using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Sentinel.Core;

namespace Sentinel.Interop;

/// <summary>
/// Process Monitor's CSV export layout (its default columns: Time of Day, Process Name, PID,
/// Operation, Path, Result, Detail), with the Process Create / Process Start / Process Exit and
/// TCP operations Procmon uses for these activities.
/// </summary>
public sealed class ProcmonCsvSink : IEventSink
{
    public static readonly string[] Columns = { "Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail" };
    readonly StreamWriter _w;
    readonly Func<int, ProcInfo?> _lookup;

    public ProcmonCsvSink(Stream s, Func<int, ProcInfo?> lookup)
    {
        _lookup = lookup;
        _w = new StreamWriter(s, new UTF8Encoding(true)) { NewLine = "\r\n" };   // Procmon writes UTF-8 with BOM, CRLF
        _w.WriteLine(string.Join(",", Columns.Select(Q)));
    }

    public static string TimeOfDay(DateTime t) => t.ToString("h:mm:ss.fffffff tt", CultureInfo.InvariantCulture);
    static string Q(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";

    void Row(DateTime t, string process, int pid, string op, string path, string detail) =>
        _w.WriteLine(string.Join(",", new[] { TimeOfDay(t), process, pid.ToString(CultureInfo.InvariantCulture), op, path, "SUCCESS", detail }.Select(Q)));

    public void Write(ProcEvent e)
    {
        switch (e.Kind)
        {
            case ProcEventKind.Start when e.Source == "netlink":
                return; // a fork without a new image; the exec that follows is the "process start"
            case ProcEventKind.Start:
            case ProcEventKind.Exec:
            {
                var parent = e.ParentPid > 0 ? _lookup(e.ParentPid) : null;
                if (parent != null)
                    Row(e.Time, parent.Name, parent.Pid, "Process Create", e.ExePath ?? e.Name, $"PID: {e.Pid}, Command line: {e.CommandLine}");
                Row(e.Time, e.Name, e.Pid, "Process Start", "",
                    $"Parent PID: {e.ParentPid}, Command line: {e.CommandLine}, Current directory: {e.CurrentDirectory ?? ""}");
                break;
            }
            case ProcEventKind.Exit:
                Row(e.Time, e.Name, e.Pid, "Process Exit", "", $"Exit Status: {e.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? ""}");
                break;
            case ProcEventKind.Network when e.Network is { } n:
            {
                var (local, remote) = n.Initiated
                    ? ($"{n.SourceIp}:{n.SourcePort}", $"{n.DestinationIp}:{n.DestinationPort}")
                    : ($"{n.DestinationIp}:{n.DestinationPort}", $"{n.SourceIp}:{n.SourcePort}");
                Row(e.Time, e.Name, e.Pid, $"{n.Protocol.ToUpperInvariant()} {(n.Initiated ? "Connect" : "Accept")}", $"{local} -> {remote}", "");
                break;
            }
            default: return;
        }
        _w.Flush();
    }

    public void Dispose() => _w.Dispose();
}

public static class ProcmonCsvReader
{
    static readonly Regex ParentPid = new(@"Parent PID: (\d+)", RegexOptions.Compiled);
    static readonly Regex ChildPid = new(@"^PID: (\d+)", RegexOptions.Compiled);
    static readonly Regex CommandLine = new(@"Command line: (.*?)(?:, Current directory: (.*?))?(?:, Environment:.*)?$", RegexOptions.Compiled | RegexOptions.Singleline);
    static readonly Regex ExitStatus = new(@"Exit Status: (-?\d+)", RegexOptions.Compiled);

    /// <summary>
    /// Read process activity (Process Create/Start/Exit) from a Procmon CSV export. Procmon's
    /// "Time of Day" has no date, so <paramref name="date"/> (default: the file's date) supplies it.
    /// </summary>
    public static List<ProcEvent> Read(string path, DateTime? date = null)
    {
        var day = (date ?? File.GetLastWriteTime(path)).Date;
        using var reader = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        var rows = Csv.Parse(reader).ToList();
        if (rows.Count == 0) return new();
        var header = rows[0].Select(h => h.Trim()).ToList();
        int Col(string name) => header.FindIndex(h => string.Equals(h, name, StringComparison.OrdinalIgnoreCase));
        int cTime = Col("Time of Day"), cName = Col("Process Name"), cPid = Col("PID"), cOp = Col("Operation"),
            cPath = Col("Path"), cDetail = Col("Detail"), cImage = Col("Image Path"), cUser = Col("User"), cParent = Col("Parent PID"),
            cCmd = Col("Command Line");
        if (cOp < 0 || cPid < 0) throw new FormatException("not a Process Monitor CSV export (no Operation/PID columns)");

        string F(List<string> r, int c) => c >= 0 && c < r.Count ? r[c] : "";
        // Process Create rows (logged in the parent) carry the child's image path.
        var created = new Dictionary<int, (string Image, int Parent, string Cmd)>();
        foreach (var r in rows.Skip(1))
            if (F(r, cOp) == "Process Create" && ChildPid.Match(F(r, cDetail)) is { Success: true } m)
                created[int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)] =
                    (F(r, cPath), int.TryParse(F(r, cPid), out int pp) ? pp : 0, CommandLine.Match(F(r, cDetail)).Groups[1].Value);

        var events = new List<ProcEvent>();
        var started = new HashSet<int>();
        foreach (var r in rows.Skip(1))
        {
            var op = F(r, cOp);
            if (!int.TryParse(F(r, cPid), out int pid)) continue;
            if (op is "TCP Connect" or "TCP Accept" or "UDP Send" && NetworkEvent(r, op, pid) is { } ne) { events.Add(ne); continue; }
            if (op is not ("Process Start" or "Process Exit")) continue;
            var time = ParseTime(F(r, cTime), day);
            var detail = F(r, cDetail);
            created.TryGetValue(pid, out var c);
            var image = F(r, cImage) is { Length: > 0 } img ? img : c.Image is { Length: > 0 } ci ? ci : null;
            var e = new ProcEvent
            {
                Time = time, Pid = pid, Name = F(r, cName), User = F(r, cUser) is { Length: > 0 } u ? u : "?",
                ExePath = image, Source = "procmon",
                Kind = op == "Process Start" ? ProcEventKind.Start : ProcEventKind.Exit,
            };
            if (op == "Process Start")
            {
                started.Add(pid);
                e.ParentPid = ParentPid.Match(detail) is { Success: true } p ? int.Parse(p.Groups[1].Value, CultureInfo.InvariantCulture)
                    : int.TryParse(F(r, cParent), out int pc) ? pc : c.Parent;
                var cm = CommandLine.Match(detail);
                e.CommandLine = F(r, cCmd) is { Length: > 0 } cmdCol ? cmdCol : cm.Success ? cm.Groups[1].Value : c.Cmd ?? "";
                e.CurrentDirectory = cm.Success && cm.Groups[2].Success && cm.Groups[2].Value.Length > 0 ? cm.Groups[2].Value : null;
                e.ProcessStart = time;
            }
            else if (ExitStatus.Match(detail) is { Success: true } x)
            {
                e.ExitCode = int.Parse(x.Groups[1].Value, CultureInfo.InvariantCulture);
            }
            events.Add(e);
        }
        // Children whose Process Start row was filtered out of the export: use the Process Create row.
        foreach (var r in rows.Skip(1))
        {
            if (F(r, cOp) != "Process Create" || ChildPid.Match(F(r, cDetail)) is not { Success: true } m) continue;
            int child = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
            if (started.Contains(child)) continue;
            var c = created[child];
            var t = ParseTime(F(r, cTime), day);
            events.Add(new ProcEvent
            {
                Time = t, Kind = ProcEventKind.Start, Pid = child, ParentPid = c.Parent, ExePath = c.Image,
                Name = Path.GetFileName(c.Image.Replace('\\', '/')), CommandLine = c.Cmd, ProcessStart = t, Source = "procmon",
            });
        }
        return events.OrderBy(e => e.Time).ToList();


        // Procmon network rows: Path is "local -> remote"; hosts and ports may be names ("host:https").
        ProcEvent? NetworkEvent(List<string> r, string op, int pid)
        {
            var ends = F(r, cPath).Split(" -> ");
            if (ends.Length != 2) return null;
            var (lip, lport) = Endpoint(ends[0]);
            var (rip, rport) = Endpoint(ends[1]);
            bool outbound = op != "TCP Accept";
            return new ProcEvent
            {
                Time = ParseTime(F(r, cTime), day), Kind = ProcEventKind.Network, Pid = pid, Name = F(r, cName),
                User = F(r, cUser) is { Length: > 0 } u ? u : "?", ExePath = F(r, cImage) is { Length: > 0 } img ? img : null, Source = "procmon",
                Network = outbound
                    ? new NetworkInfo(op.StartsWith("UDP") ? "udp" : "tcp", true, lip, lport, rip, rport)
                    : new NetworkInfo("tcp", false, rip, rport, lip, lport),
            };
        }
    }

    static readonly Dictionary<string, int> ServicePorts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["http"] = 80, ["https"] = 443, ["domain"] = 53, ["ssh"] = 22, ["ftp"] = 21, ["smtp"] = 25, ["ldap"] = 389,
        ["ldaps"] = 636, ["microsoft-ds"] = 445, ["netbios-ssn"] = 139, ["ms-wbt-server"] = 3389, ["kerberos"] = 88, ["epmap"] = 135,
    };

    static (string, int) Endpoint(string s)
    {
        s = s.Trim();
        int i = s.LastIndexOf(':');
        if (i < 0) return (s, 0);
        var port = s[(i + 1)..];
        return (s[..i].Trim('[', ']'), int.TryParse(port, out int p) ? p : ServicePorts.GetValueOrDefault(port));
    }

    static DateTime ParseTime(string s, DateTime day)
    {
        string[] formats = { "h:mm:ss.fffffff tt", "hh:mm:ss.fffffff tt", "H:mm:ss.fffffff", "HH:mm:ss.fffffff", "h:mm:ss tt", "H:mm:ss" };
        return DateTime.TryParseExact(s.Trim(), formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)
            ? day + t.TimeOfDay
            : DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out t) ? day + t.TimeOfDay : day;
    }
}

/// <summary>RFC 4180 CSV reader (quoted fields may contain commas, quotes and newlines).</summary>
public static class Csv
{
    public static IEnumerable<List<string>> Parse(TextReader r)
    {
        var row = new List<string>();
        var field = new StringBuilder();
        bool quoted = false, any = false;
        int ch;
        while ((ch = r.Read()) != -1)
        {
            char c = (char)ch;
            any = true;
            if (quoted)
            {
                if (c == '"')
                {
                    if (r.Peek() == '"') { field.Append('"'); r.Read(); }
                    else quoted = false;
                }
                else field.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { row.Add(field.ToString()); field.Clear(); }
            else if (c == '\r') { }
            else if (c == '\n')
            {
                row.Add(field.ToString()); field.Clear();
                yield return row;
                row = new List<string>();
                any = false;
            }
            else field.Append(c);
        }
        if (any || field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); yield return row; }
    }
}
