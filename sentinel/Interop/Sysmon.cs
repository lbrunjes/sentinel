using System.Globalization;
using System.Net;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Sentinel.Core;
using Sentinel.Signing;

namespace Sentinel.Interop;

/// <summary>Settings for Sysmon-schema output.</summary>
public sealed class SysmonOptions
{
    /// <summary>
    /// Provider name written into each event. Defaults to "Sentinel"; set it to
    /// "Microsoft-Windows-Sysmon" only for pipelines that filter on that exact provider.
    /// </summary>
    public string Provider { get; init; } = "Sentinel";
    public string[] Hashes { get; init; } = { "SHA256", "IMPHASH" };
    public bool IsSysmonProvider => Provider == SysmonEvents.SysmonProviderName;
}

/// <summary>
/// Conversion between sentinel events and the Sysmon event schema: event 1 (process create),
/// 3 (network connect) and 5 (process terminate), with the same field names and order.
/// </summary>
public static class SysmonEvents
{
    public const string SysmonProviderName = "Microsoft-Windows-Sysmon";
    const string SysmonProviderGuid = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}";
    const string SentinelProviderGuid = "{7B3E2C1A-5D4F-4E8B-9A6C-0D1E2F3A4B5C}";

    public static int? EventId(ProcEvent e) => e.Kind switch
    {
        // Netlink reports fork and exec separately; Sysmon's "process create" is the exec (a new image).
        ProcEventKind.Start when e.Source == "netlink" => null,
        ProcEventKind.Start or ProcEventKind.Exec => 1,
        ProcEventKind.Network => 3,
        ProcEventKind.Exit => 5,
        _ => null,
    };

    static string Utc(DateTime t) => t.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture);
    static string D(string? s) => string.IsNullOrEmpty(s) ? "-" : s;

    /// <summary>EventData fields, in Sysmon's order. <paramref name="lookup"/> resolves the parent process.</summary>
    public static List<(string Name, string Value)> Fields(ProcEvent e, int eventId, Func<int, ProcInfo?> lookup, SysmonOptions opt)
    {
        // An event that came from Sysmon keeps its original data.
        if (e.Raw != null && e.Raw.TryGetValue("__EventID", out var rawId) && rawId == eventId.ToString(CultureInfo.InvariantCulture))
            return e.Raw.Where(kv => !kv.Key.StartsWith("__", StringComparison.Ordinal)).Select(kv => (kv.Key, kv.Value)).ToList();

        var f = new List<(string, string)>
        {
            ("RuleName", "-"),
            ("UtcTime", Utc(e.Time)),
            ("ProcessGuid", e.ProcessGuid),
            ("ProcessId", e.Pid.ToString(CultureInfo.InvariantCulture)),
            ("Image", D(e.ExePath ?? e.Name)),
        };
        switch (eventId)
        {
            case 1:
            {
                var meta = e.ExePath != null && File.Exists(e.ExePath) ? FileMetadata.Get(e.ExePath) : null;
                var parent = e.ParentPid > 0 ? lookup(e.ParentPid) : null;
                f.AddRange(new (string, string)[]
                {
                    ("FileVersion", D(meta?.FileVersion)),
                    ("Description", D(meta?.Description)),
                    ("Product", D(meta?.Product)),
                    ("Company", D(meta?.Company)),
                    ("OriginalFileName", D(meta?.OriginalFileName)),
                    ("CommandLine", D(e.CommandLine)),
                    ("CurrentDirectory", D(e.CurrentDirectory)),
                    ("User", D(e.User == "?" ? null : e.User)),
                    ("LogonGuid", "-"),
                    ("LogonId", D(e.LogonId)),
                    ("TerminalSessionId", e.SessionId?.ToString(CultureInfo.InvariantCulture) ?? "-"),
                    ("IntegrityLevel", D(e.IntegrityLevel)),
                    ("Hashes", meta?.Error == null && meta != null ? meta.SysmonHashes(opt.Hashes) : "-"),
                    ("ParentProcessGuid", e.SourceParentProcessGuid ?? (parent != null ? parent.ProcessGuid : "-")),
                    ("ParentProcessId", e.ParentPid > 0 ? e.ParentPid.ToString(CultureInfo.InvariantCulture) : "-"),
                    ("ParentImage", D(parent?.ExePath ?? parent?.Name)),
                    ("ParentCommandLine", D(parent?.CommandLine)),
                    ("ParentUser", D(parent?.User is "?" ? null : parent?.User)),
                });
                break;
            }
            case 3:
            {
                var n = e.Network!;
                bool v6s = n.SourceIp.Contains(':'), v6d = n.DestinationIp.Contains(':');
                f.AddRange(new (string, string)[]
                {
                    ("User", D(e.User == "?" ? null : e.User)),
                    ("Protocol", n.Protocol),
                    ("Initiated", n.Initiated ? "true" : "false"),
                    ("SourceIsIpv6", v6s ? "true" : "false"),
                    ("SourceIp", n.SourceIp),
                    ("SourceHostname", "-"),
                    ("SourcePort", n.SourcePort.ToString(CultureInfo.InvariantCulture)),
                    ("SourcePortName", "-"),
                    ("DestinationIsIpv6", v6d ? "true" : "false"),
                    ("DestinationIp", n.DestinationIp),
                    ("DestinationHostname", "-"),
                    ("DestinationPort", n.DestinationPort.ToString(CultureInfo.InvariantCulture)),
                    ("DestinationPortName", "-"),
                });
                break;
            }
            case 5:
                f.Add(("User", D(e.User == "?" ? null : e.User)));
                break;
        }
        return f;
    }

    static int VersionOf(int id) => id switch { 1 => 5, 3 => 5, 5 => 3, _ => 0 };

    /// <summary>One event as Windows event XML on a single line (the form Sysmon for Linux writes to syslog).</summary>
    public static string ToXml(ProcEvent e, int eventId, long recordId, Func<int, ProcInfo?> lookup, SysmonOptions opt)
    {
        var sb = new StringBuilder(1024);
        sb.Append("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>");
        sb.Append("<Provider Name='").Append(X(opt.Provider)).Append("' Guid='").Append(opt.IsSysmonProvider ? SysmonProviderGuid : SentinelProviderGuid).Append("'/>");
        sb.Append("<EventID>").Append(eventId).Append("</EventID><Version>").Append(VersionOf(eventId)).Append("</Version>");
        sb.Append("<Level>4</Level><Task>").Append(eventId).Append("</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>");
        sb.Append("<TimeCreated SystemTime='").Append(e.Time.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture)).Append("'/>");
        sb.Append("<EventRecordID>").Append(recordId).Append("</EventRecordID><Correlation/>");
        sb.Append("<Execution ProcessID='").Append(Environment.ProcessId).Append("' ThreadID='0'/>");
        sb.Append("<Channel>").Append(opt.IsSysmonProvider ? "Microsoft-Windows-Sysmon/Operational" : "Sentinel/Operational").Append("</Channel>");
        sb.Append("<Computer>").Append(X(Environment.MachineName)).Append("</Computer><Security UserID='S-1-5-18'/></System><EventData>");
        foreach (var (name, value) in Fields(e, eventId, lookup, opt))
            sb.Append("<Data Name='").Append(name).Append("'>").Append(X(value)).Append("</Data>");
        sb.Append("</EventData></Event>");
        return sb.ToString();
    }

    public static void WriteJson(Utf8JsonWriter w, ProcEvent e, int eventId, long recordId, Func<int, ProcInfo?> lookup, SysmonOptions opt)
    {
        w.WriteStartObject();
        w.WriteString("Provider", opt.Provider);
        w.WriteNumber("EventID", eventId);
        w.WriteNumber("EventRecordID", recordId);
        w.WriteString("TimeCreated", e.Time.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture));
        w.WriteString("Computer", Environment.MachineName);
        w.WriteStartObject("EventData");
        foreach (var (name, value) in Fields(e, eventId, lookup, opt)) w.WriteString(name, value);
        w.WriteEndObject();
        w.WriteEndObject();
    }

    // Newlines are written as character references so every event stays on one line (as Sysmon for Linux does).
    static string X(string s) => (SecurityElement.Escape(s) ?? "").Replace("\r", "&#xD;").Replace("\n", "&#xA;");

    // ------------------------------------------------------------ reading Sysmon events

    /// <summary>Parse one Sysmon event (Windows event XML). Returns null for event types sentinel does not use.</summary>
    public static ProcEvent? ParseXml(string xml)
    {
        XElement root;
        try { root = XElement.Parse(xml); }
        catch { return null; }
        XNamespace ns = root.Name.Namespace;
        var system = root.Element(ns + "System");
        if (!int.TryParse(system?.Element(ns + "EventID")?.Value, out int id)) return null;
        var data = new Dictionary<string, string>(StringComparer.Ordinal) { ["__EventID"] = id.ToString(CultureInfo.InvariantCulture) };
        foreach (var d in root.Element(ns + "EventData")?.Elements(ns + "Data") ?? Enumerable.Empty<XElement>())
            if (d.Attribute("Name")?.Value is { } name) data[name] = d.Value;
        return FromFields(id, data, "sysmon");
    }

    /// <summary>Parse a JSON event as written by <see cref="WriteJson"/> (EventID + EventData).</summary>
    public static ProcEvent? ParseJson(JsonElement root)
    {
        if (!root.TryGetProperty("EventID", out var idEl) || !root.TryGetProperty("EventData", out var ed)) return null;
        int id = idEl.ValueKind == JsonValueKind.Number ? idEl.GetInt32() : int.Parse(idEl.GetString() ?? "0", CultureInfo.InvariantCulture);
        var data = new Dictionary<string, string>(StringComparer.Ordinal) { ["__EventID"] = id.ToString(CultureInfo.InvariantCulture) };
        foreach (var p in ed.EnumerateObject()) data[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() ?? "" : p.Value.ToString();
        return FromFields(id, data, "sysmon");
    }

    static ProcEvent? FromFields(int id, Dictionary<string, string> f, string source)
    {
        string? Get(string k) => f.TryGetValue(k, out var v) && v != "-" && v.Length > 0 ? v : null;
        int Int(string k) => int.TryParse(Get(k), NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : 0;
        var time = DateTime.TryParse(Get("UtcTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t)
            ? t.ToLocalTime() : DateTime.Now;
        var kind = id switch { 1 => ProcEventKind.Start, 3 => ProcEventKind.Network, 5 => ProcEventKind.Exit, _ => (ProcEventKind?)null };
        if (kind == null) return null;
        var image = Get("Image");
        var e = new ProcEvent
        {
            Time = time, Kind = kind.Value, Pid = Int("ProcessId"), ParentPid = Int("ParentProcessId"),
            ExePath = image, Name = image == null ? "" : Path.GetFileName(image.Replace('\\', '/')),
            User = Get("User") ?? "?", CommandLine = Get("CommandLine") ?? "", CurrentDirectory = Get("CurrentDirectory"),
            IntegrityLevel = Get("IntegrityLevel"), LogonId = Get("LogonId"),
            SessionId = int.TryParse(Get("TerminalSessionId"), out int s) ? s : null,
            SourceProcessGuid = Get("ProcessGuid"), SourceParentProcessGuid = Get("ParentProcessGuid"),
            Source = source, Raw = f,
        };
        if (id == 1) e.ProcessStart = time;
        if (id == 3)
            e.Network = new NetworkInfo(Get("Protocol") ?? "tcp", Get("Initiated") == "true",
                Get("SourceIp") ?? "", Int("SourcePort"), Get("DestinationIp") ?? "", Int("DestinationPort"));
        return e;
    }

    /// <summary>Extract a complete &lt;Event&gt;...&lt;/Event&gt; element from a log line (syslog prefixes it).</summary>
    public static string? ExtractXml(string line)
    {
        int a = line.IndexOf("<Event", StringComparison.Ordinal);
        int b = line.LastIndexOf("</Event>", StringComparison.Ordinal);
        return a >= 0 && b > a ? line.Substring(a, b - a + 8) : null;
    }

    internal static bool IsIp(string s) => IPAddress.TryParse(s, out _);
}
