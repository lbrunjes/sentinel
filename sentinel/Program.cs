using System.Globalization;
using System.Text.Json;
using Sentinel.Core;
using Sentinel.Platform;
using Sentinel.Signing;
using Sentinel.Tui;

namespace Sentinel;

public static class Program
{
    const string Usage = """
        sentinel - process, port, open-file and code-signing monitor for Windows and Linux

        usage:
          sentinel [tui] [--interval SECONDS] [--poll] [--record FILE]
                                       interactive terminal UI (default)
          sentinel list [--tree] [--json] [--sig] [--filter TEXT]
                                       print processes with owner and port count
                                       (--sig adds signature / chain-trust status)
          sentinel ports               print every socket and its owning process
          sentinel files PID           print the files/handles a process has open
          sentinel chain PID           print the calling-process chain of PID
          sentinel record [-o FILE] [-d SECONDS] [--poll]
                                       record process start/exit events (Ctrl+C to stop)
          sentinel sig FILE...         show the signature/certificates of files
          sentinel certs [-o DIR] [--processes] [--modules] [--chain] [--no-catalog] [PATH...]
                                       extract signing certificates of files/directories,
                                       or of all running processes' executables (default)

        Run as root / Administrator to see every process's files and sockets and to record
        with kernel events (netlink on Linux, ETW on Windows) instead of polling.
        """;

    public static int Main(string[] args)
    {
        try
        {
            var cmd = args.Length > 0 && !args[0].StartsWith('-') ? args[0] : "tui";
            var rest = args.Length > 0 && !args[0].StartsWith('-') ? args[1..] : args;
            var o = new Options(rest);
            return cmd switch
            {
                "tui" => Tui(o),
                "list" or "ps" => List(o),
                "ports" => Ports(o),
                "files" => Files(o),
                "chain" => Chain(o),
                "record" => Record(o),
                "sig" => Sig(o),
                "certs" => Certs(o),
                "help" or "--help" or "-h" => Help(),
                _ => Help(1),
            };
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"sentinel: {ex.Message}");
            return 2;
        }
        catch (PlatformNotSupportedException ex)
        {
            Console.Error.WriteLine($"sentinel: {ex.Message}");
            return 3;
        }
    }

    static int Help(int code = 0)
    {
        (code == 0 ? Console.Out : Console.Error).WriteLine(Usage);
        return code;
    }

    static int Tui(Options o)
    {
        if (o.Has("-h", "--help")) return Help();
        var platform = PlatformFactory.Create();
        var interval = TimeSpan.FromSeconds(double.Parse(o.Value("--interval", "-i") ?? "2", CultureInfo.InvariantCulture));
        return new App(platform, interval, o.Has("--poll"), o.Value("--record")).Run();
    }

    static int List(Options o)
    {
        var platform = PlatformFactory.Create();
        var snap = platform.Snapshot();
        var filter = o.Value("--filter", "-f");
        bool withSig = o.Has("--sig");
        var sigCache = new Dictionary<string, TrustResult>();
        TrustResult SigOf(ProcInfo p)
        {
            var read = platform.GetExecutableReadPath(p);
            var key = p.ExePath ?? read ?? "";
            if (key.Length == 0) return new TrustResult(SigState.NotAccessible, "", "");
            if (!sigCache.TryGetValue(key, out var r)) sigCache[key] = r = SignatureStatusCache.EvaluateNow(read, p.ExePath);
            return r;
        }
        bool Match(ProcInfo p) => filter == null || p.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)
            || p.CommandLine.Contains(filter, StringComparison.OrdinalIgnoreCase) || p.User.Contains(filter, StringComparison.OrdinalIgnoreCase);

        if (o.Has("--json"))
        {
            using var w = new Utf8JsonWriter(Console.OpenStandardOutput(), new JsonWriterOptions { Indented = true });
            w.WriteStartArray();
            foreach (var p in snap.Processes.Where(Match).OrderBy(p => p.Pid))
            {
                w.WriteStartObject();
                w.WriteNumber("pid", p.Pid);
                w.WriteNumber("ppid", p.ParentPid);
                w.WriteString("name", p.Name);
                w.WriteString("user", p.User);
                w.WriteString("exe", p.ExePath);
                w.WriteString("cmdline", p.CommandLine);
                if (p.StartTime.HasValue) w.WriteString("started", p.StartTime.Value.ToString("o"));
                w.WriteNumber("memory_bytes", p.MemoryBytes);
                w.WriteNumber("open_files", p.OpenFileCount);
                if (withSig)
                {
                    var sig = SigOf(p);
                    w.WriteString("signature", sig.State.ToString().ToLowerInvariant());
                    w.WriteString("signer", sig.Signer);
                    w.WriteString("signature_detail", sig.Detail);
                }
                w.WriteStartArray("sockets");
                foreach (var s in p.Sockets)
                {
                    w.WriteStartObject();
                    w.WriteString("proto", s.Proto);
                    w.WriteString("local", s.Local);
                    w.WriteString("remote", s.Remote);
                    w.WriteString("state", s.State);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.Flush();
            Console.WriteLine();
            return 0;
        }

        if (o.Has("--tree", "-t"))
        {
            Console.WriteLine($"{"PID",7} {"USER",-16} {"PORTS",5}  TREE");
            foreach (var r in ProcessTree.Build(snap.Processes, filter == null ? null : Match))
                Console.WriteLine($"{r.Proc.Pid,7} {Cut(r.Proc.User, 16),-16} {(r.Proc.Sockets.Count == 0 ? "" : r.Proc.Sockets.Count),5}  {r.Prefix}{r.Proc.Name}  {Cut(r.Proc.CommandLine, 100)}");
            return 0;
        }

        Console.WriteLine($"{"PID",7} {"PPID",7} {"USER",-16} {"FILES",5} {"PORTS",5}  {(withSig ? $"{"SIGNATURE",-10}" : "")}{"NAME",-20} COMMAND");
        foreach (var p in snap.Processes.Where(Match).OrderBy(p => p.Pid))
            Console.WriteLine($"{p.Pid,7} {p.ParentPid,7} {Cut(p.User, 16),-16} {(p.OpenFileCount < 0 ? "-" : p.OpenFileCount.ToString()),5} {(p.Sockets.Count == 0 ? "" : p.Sockets.Count),5}  {(withSig ? $"{(App.IsKernelThread(p) ? "" : SigOf(p).Label),-10}" : "")}{Cut(p.Name, 20),-20} {Cut(p.CommandLine, 120)}");
        return 0;
    }

    static int Ports(Options o)
    {
        var snap = PlatformFactory.Create().Snapshot();
        Console.WriteLine($"{"PROTO",-5} {"LOCAL",-30} {"REMOTE",-30} {"STATE",-12} {"PID",7}  PROCESS");
        foreach (var s in snap.Sockets.OrderBy(s => s.State is "LISTEN" or "UNCONN" or "" ? 0 : 1).ThenBy(s => s.LocalPort))
        {
            var owner = snap.ByPid.GetValueOrDefault(s.Pid);
            Console.WriteLine($"{s.Proto,-5} {s.Local,-30} {s.Remote,-30} {s.State,-12} {(s.Pid > 0 ? s.Pid.ToString() : "?"),7}  {(owner == null ? "" : $"{owner.Name} [{owner.User}]")}");
        }
        return 0;
    }

    static int Files(Options o)
    {
        int pid = o.Pid();
        var r = PlatformFactory.Create().GetOpenFiles(pid);
        if (r.Note != null) Console.Error.WriteLine($"note: {r.Note}");
        foreach (var f in r.Files) Console.WriteLine($"{f.Handle,8} {f.Kind,-7} {f.Path}");
        return 0;
    }

    static int Chain(Options o)
    {
        int pid = o.Pid();
        var snap = PlatformFactory.Create().Snapshot();
        var chain = ProcessTree.Chain(pid, p => snap.ByPid.GetValueOrDefault(p));
        if (chain.Count == 0) { Console.Error.WriteLine($"process {pid} not found"); return 1; }
        for (int i = 0; i < chain.Count; i++)
        {
            var c = chain[i];
            Console.WriteLine($"{new string(' ', i * 2)}{(i == 0 ? "" : "└─ ")}{c.Pid} {c.Name} [{c.User}]  {Cut(c.CommandLine, 120)}");
        }
        return 0;
    }

    static int Record(Options o)
    {
        var platform = PlatformFactory.Create();
        var output = o.Value("-o", "--output");
        var seconds = o.Value("-d", "--duration");
        using var rec = new Recorder(platform);
        rec.Remember(platform.Snapshot().Processes);
        rec.Recorded += e =>
        {
            var line = $"{e.Time:HH:mm:ss.fff} {e.Kind.ToString().ToLowerInvariant(),-5} {e.Pid,7} {(e.ParentPid == 0 ? "" : e.ParentPid.ToString()),7} {Cut(e.User, 14),-14} "
                + $"{(e.Lifetime.HasValue ? $"{e.Lifetime.Value.TotalMilliseconds:0.#}ms" : ""),10} {(e.ExitCode?.ToString() ?? ""),4} {(string.IsNullOrEmpty(e.CommandLine) ? e.Name : e.CommandLine)}";
            lock (Console.Out) Console.WriteLine(line);
        };
        rec.Start(output, o.Has("--poll"));
        Console.Error.WriteLine($"recording with {rec.Mode}{(output != null ? $" -> {rec.OutputPath}" : "")}; Ctrl+C to stop");
        if (rec.Note != null) Console.Error.WriteLine($"note: {rec.Note}");
        Console.WriteLine($"{"TIME",-12} {"EVENT",-5} {"PID",7} {"PPID",7} {"USER",-14} {"LIFETIME",10} {"EXIT",4} COMMAND");

        using var done = new ManualResetEventSlim();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; done.Set(); };
        if (seconds != null) done.Wait(TimeSpan.FromSeconds(double.Parse(seconds, CultureInfo.InvariantCulture)));
        else done.Wait();
        rec.Stop();
        Console.Error.WriteLine($"{rec.Count} events recorded{(rec.OutputPath != null ? $", saved to {rec.OutputPath}" : "")}");
        return 0;
    }

    static int Sig(Options o)
    {
        if (o.Positional.Count == 0) throw new ArgumentException("sig needs at least one file");
        foreach (var path in o.Positional)
        {
            Console.WriteLine(path);
            var sig = SignatureReader.Read(path, useCatalog: !o.Has("--no-catalog"));
            var trust = TrustEvaluator.Evaluate(sig);
            Console.WriteLine($"   status: {trust.Label}{(trust.Signer.Length > 0 ? " - " + trust.Signer : "")}");
            if (sig.IsSigned && trust.Detail.Length > 0) Console.WriteLine($"   chain:  {trust.Detail}");
            App.SignatureLines(sig, (text, _) => Console.WriteLine(text));
            Console.WriteLine();
        }
        return 0;
    }

    static int Certs(Options o)
    {
        var dir = o.Value("-o", "--output") ?? $"sentinel-certs-{DateTime.Now:yyyyMMdd-HHmmss}";
        var targets = new List<FileTarget>();
        bool processes = o.Has("--processes") || o.Positional.Count == 0;
        if (processes)
        {
            var platform = PlatformFactory.Create();
            targets.AddRange(Targets.ForProcesses(platform, platform.Snapshot().Processes, o.Has("--modules")));
        }
        targets.AddRange(Targets.ForPaths(o.Positional));

        var opt = new CertExportOptions { OutputDirectory = dir, CompleteChain = o.Has("--chain"), UseCatalog = !o.Has("--no-catalog") };
        bool tty = !Console.IsErrorRedirected;
        var result = CertExporter.Export(targets, opt, (i, f) =>
        {
            if (tty && i % 25 == 0) Console.Error.Write($"\r  {i} files…");
        });
        if (tty) Console.Error.Write("\r                \r");
        Console.WriteLine(result);
        return 0;
    }

    static string Cut(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    /// <summary>Very small argument parser: flags, "--name value" options and positionals.</summary>
    sealed class Options
    {
        static readonly HashSet<string> WithValue = new() { "--interval", "-i", "--record", "--filter", "-f", "-o", "--output", "-d", "--duration" };
        readonly Dictionary<string, string?> _named = new();
        public List<string> Positional { get; } = new();

        public Options(string[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                var a = args[i];
                if (a.StartsWith('-') && a.Length > 1)
                {
                    if (WithValue.Contains(a))
                    {
                        if (i + 1 >= args.Length) throw new ArgumentException($"{a} needs a value");
                        _named[a] = args[++i];
                    }
                    else _named[a] = null;
                }
                else Positional.Add(a);
            }
        }

        public bool Has(params string[] names) => names.Any(_named.ContainsKey);
        public string? Value(params string[] names) => names.Select(n => _named.GetValueOrDefault(n)).FirstOrDefault(v => v != null);

        public int Pid() =>
            Positional.Count > 0 && int.TryParse(Positional[0], out int pid) ? pid : throw new ArgumentException("a numeric PID is required");
    }
}
