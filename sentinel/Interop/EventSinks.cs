using System.Text;
using System.Text.Json;
using Sentinel.Core;

namespace Sentinel.Interop;

/// <summary>Destination for recorded events (a file in one of the supported formats).</summary>
public interface IEventSink : IDisposable
{
    void Write(ProcEvent e);
}

public static class EventFormats
{
    public const string Jsonl = "jsonl", SysmonXml = "sysmon-xml", SysmonJson = "sysmon-json", ProcmonCsv = "procmon-csv";
    public static readonly string[] All = { Jsonl, SysmonXml, SysmonJson, ProcmonCsv };

    public static string Validate(string format) =>
        All.Contains(format) ? format : throw new ArgumentException($"unknown format '{format}' (use {string.Join(", ", All)})");

    public static string Extension(string format) => format switch
    {
        SysmonXml => ".xml", SysmonJson => ".json", ProcmonCsv => ".csv", _ => ".jsonl",
    };

    public static IEventSink Create(string format, Stream stream, Func<int, ProcInfo?> lookup, SysmonOptions sysmon) => format switch
    {
        SysmonXml => new SysmonSink(stream, lookup, sysmon, xml: true),
        SysmonJson => new SysmonSink(stream, lookup, sysmon, xml: false),
        ProcmonCsv => new ProcmonCsvSink(stream, lookup),
        _ => new JsonlSink(stream),
    };
}

/// <summary>sentinel's own JSON-lines format.</summary>
public sealed class JsonlSink : IEventSink
{
    readonly Stream _s;
    readonly Utf8JsonWriter _w;
    public JsonlSink(Stream s) { _s = s; _w = new Utf8JsonWriter(s); }

    public void Write(ProcEvent e)
    {
        WriteJson(_w, e);
        _w.Flush();
        _w.Reset();
        _s.WriteByte((byte)'\n');
        _s.Flush();
    }

    public static void WriteJson(Utf8JsonWriter w, ProcEvent e)
    {
        w.WriteStartObject();
        w.WriteString("time", e.Time.ToString("o"));
        w.WriteString("event", e.Kind.ToString().ToLowerInvariant());
        w.WriteNumber("pid", e.Pid);
        w.WriteNumber("ppid", e.ParentPid);
        w.WriteString("guid", e.ProcessGuid);
        w.WriteString("name", e.Name);
        w.WriteString("user", e.User);
        if (e.ExePath != null) w.WriteString("exe", e.ExePath);
        w.WriteString("cmdline", e.CommandLine);
        if (e.CurrentDirectory != null) w.WriteString("cwd", e.CurrentDirectory);
        if (e.ProcessStart.HasValue) w.WriteString("process_start", e.ProcessStart.Value.ToString("o"));
        if (e.ExitCode.HasValue) w.WriteNumber("exit_code", e.ExitCode.Value);
        if (e.Lifetime.HasValue) w.WriteNumber("lifetime_ms", Math.Round(e.Lifetime.Value.TotalMilliseconds, 3));
        if (e.Network is { } n)
        {
            w.WriteString("protocol", n.Protocol);
            w.WriteBoolean("initiated", n.Initiated);
            w.WriteString("src", $"{n.SourceIp}:{n.SourcePort}");
            w.WriteString("dst", $"{n.DestinationIp}:{n.DestinationPort}");
        }
        w.WriteString("source", e.Source);
        w.WriteEndObject();
    }

    public void Dispose() { _w.Dispose(); _s.Dispose(); }
}

/// <summary>Sysmon schema: one XML event per line (like Sysmon for Linux's syslog output) or JSON lines.</summary>
public sealed class SysmonSink : IEventSink
{
    readonly Stream _s;
    readonly StreamWriter? _text;
    readonly Utf8JsonWriter? _json;
    readonly Func<int, ProcInfo?> _lookup;
    readonly SysmonOptions _opt;
    long _record;

    public SysmonSink(Stream s, Func<int, ProcInfo?> lookup, SysmonOptions opt, bool xml)
    {
        _s = s; _lookup = lookup; _opt = opt;
        if (xml) _text = new StreamWriter(s, new UTF8Encoding(false)) { NewLine = "\n" };
        else _json = new Utf8JsonWriter(s);
    }

    public void Write(ProcEvent e)
    {
        if (SysmonEvents.EventId(e) is not { } id) return;
        _record++;
        if (_text != null)
        {
            _text.WriteLine(SysmonEvents.ToXml(e, id, _record, _lookup, _opt));
            _text.Flush();
        }
        else
        {
            SysmonEvents.WriteJson(_json!, e, id, _record, _lookup, _opt);
            _json!.Flush();
            _json.Reset();
            _s.WriteByte((byte)'\n');
            _s.Flush();
        }
    }

    public void Dispose()
    {
        _text?.Dispose();
        _json?.Dispose();
        _s.Dispose();
    }
}
