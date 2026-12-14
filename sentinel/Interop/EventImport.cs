using System.Globalization;
using System.Text;
using System.Text.Json;
using Sentinel.Core;

namespace Sentinel.Interop;

/// <summary>
/// Loads recorded process events from any format sentinel understands: its own JSONL, Sysmon event
/// XML (one event per line, including Sysmon for Linux syslog lines), Sysmon JSON, Procmon CSV exports,
/// and (on Windows) .evtx files such as an exported Microsoft-Windows-Sysmon/Operational log.
/// </summary>
public static class EventImport
{
    public const string Evtx = "evtx";

    public static string Detect(string path)
    {
        if (path.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase)) return Evtx;
        using var r = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        for (int i = 0; i < 200 && r.ReadLine() is { } line; i++)
        {
            var t = line.TrimStart();
            if (t.Length == 0) continue;
            if (t.StartsWith("\"Time of Day\"", StringComparison.OrdinalIgnoreCase) || t.StartsWith("Time of Day,", StringComparison.OrdinalIgnoreCase)
                || (t.StartsWith('"') && t.Contains("\"Operation\"", StringComparison.OrdinalIgnoreCase)))
                return EventFormats.ProcmonCsv;
            if (t.Contains("<Event", StringComparison.Ordinal)) return EventFormats.SysmonXml;
            if (t.StartsWith('{'))
                return t.Contains("\"EventID\"", StringComparison.Ordinal) ? EventFormats.SysmonJson : EventFormats.Jsonl;
        }
        throw new FormatException($"{path}: unrecognised event file (expected sentinel JSONL, Sysmon XML/JSON, Procmon CSV or .evtx)");
    }

    public static List<ProcEvent> Read(string path, DateTime? date = null) => Read(path, Detect(path), date);

    public static List<ProcEvent> Read(string path, string format, DateTime? date = null)
    {
        switch (format)
        {
            case Evtx:
                if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException(".evtx files can only be read on Windows; export them as XML (wevtutil qe /lf FILE /f:xml) first");
                return SysmonEventLogWatcher.ReadEvtx(path);
            case EventFormats.ProcmonCsv:
                return ProcmonCsvReader.Read(path, date);
        }

        var list = new List<ProcEvent>();
        using var r = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        if (format == EventFormats.SysmonXml)
        {
            // Event XML is normally one event per line; tolerate pretty-printed exports by accumulating.
            var pending = new StringBuilder();
            while (r.ReadLine() is { } line)
            {
                if (pending.Length == 0 && SysmonEvents.ExtractXml(line) is { } one)
                {
                    if (SysmonEvents.ParseXml(one) is { } e) list.Add(e);
                    continue;
                }
                int start = line.IndexOf("<Event", StringComparison.Ordinal);
                if (pending.Length == 0 && start < 0) continue;
                pending.Append(pending.Length == 0 ? line[start..] : line).Append('\n');
                if (line.Contains("</Event>", StringComparison.Ordinal))
                {
                    if (SysmonEvents.ExtractXml(pending.ToString().Replace("\n", "")) is { } xml && SysmonEvents.ParseXml(xml) is { } e) list.Add(e);
                    pending.Clear();
                }
            }
            return list;
        }

        while (r.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            JsonDocument doc;
            try { doc = JsonDocument.Parse(line); }
            catch (JsonException) { continue; }
            using (doc)
            {
                var e = format == EventFormats.SysmonJson ? SysmonEvents.ParseJson(doc.RootElement) : ParseJsonl(doc.RootElement);
                if (e != null) list.Add(e);
            }
        }
        return list;
    }

    /// <summary>Parse one line written by <see cref="JsonlSink"/>.</summary>
    public static ProcEvent? ParseJsonl(JsonElement o)
    {
        string? S(string k) => o.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        int I(string k) => o.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;
        DateTime? T(string k) => DateTime.TryParse(S(k), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var t) ? t.ToLocalTime() : null;

        var kind = S("event") switch
        {
            "start" => ProcEventKind.Start, "exec" => ProcEventKind.Exec, "exit" => ProcEventKind.Exit, "network" => ProcEventKind.Network,
            _ => (ProcEventKind?)null,
        };
        if (kind == null || T("time") is not { } time) return null;
        var e = new ProcEvent
        {
            Time = time, Kind = kind.Value, Pid = I("pid"), ParentPid = I("ppid"),
            Name = S("name") ?? "", User = S("user") ?? "?", ExePath = S("exe"), CommandLine = S("cmdline") ?? "",
            CurrentDirectory = S("cwd"), ProcessStart = T("process_start"), SourceProcessGuid = S("guid"),
            Source = S("source") ?? "import",
        };
        if (o.TryGetProperty("exit_code", out var ec) && ec.ValueKind == JsonValueKind.Number) e.ExitCode = ec.GetInt32();
        if (o.TryGetProperty("lifetime_ms", out var lt) && lt.ValueKind == JsonValueKind.Number) e.Lifetime = TimeSpan.FromMilliseconds(lt.GetDouble());
        if (kind == ProcEventKind.Network && SplitEndpoint(S("src")) is var (sip, sport) && SplitEndpoint(S("dst")) is var (dip, dport))
            e.Network = new NetworkInfo(S("protocol") ?? "tcp",
                o.TryGetProperty("initiated", out var ini) && ini.ValueKind == JsonValueKind.True, sip, sport, dip, dport);
        return e;
    }

    static (string, int)? SplitEndpoint(string? s)
    {
        if (s == null) return null;
        int i = s.LastIndexOf(':');
        if (i < 0) return (s, 0);
        return (s[..i].Trim('[', ']'), int.TryParse(s[(i + 1)..], out int p) ? p : 0);
    }

    /// <summary>Write events to a file in any recording format.</summary>
    public static int Convert(IEnumerable<ProcEvent> events, string outputPath, string format, SysmonOptions sysmon)
    {
        format = EventFormats.Validate(format);
        // Rebuild process identity as we go so exits and network events in the output carry names.
        var known = new Dictionary<int, ProcInfo>();
        ProcInfo? Lookup(int pid) => known.GetValueOrDefault(pid);
        using var sink = EventFormats.Create(format, new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.Read), Lookup, sysmon);
        int n = 0;
        foreach (var e in events.OrderBy(e => e.Time))
        {
            if (e.Kind is ProcEventKind.Start or ProcEventKind.Exec)
                known[e.Pid] = new ProcInfo
                {
                    Pid = e.Pid, ParentPid = e.ParentPid, Name = e.Name, User = e.User, ExePath = e.ExePath,
                    CommandLine = e.CommandLine, StartTime = e.ProcessStart ?? e.Time, CurrentDirectory = e.CurrentDirectory,
                };
            else if (known.TryGetValue(e.Pid, out var k))
                e.ProcessStart ??= k.StartTime; // so exits and connections get the same ProcessGuid as the start
            if (e.Kind is ProcEventKind.Start or ProcEventKind.Exec) e.ProcessStart ??= e.Time;
            sink.Write(e);
            n++;
        }
        return n;
    }
}
