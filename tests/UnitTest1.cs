using Sentinel.Core;
using Sentinel.Platform;
using Sentinel.Signing;

namespace tests;

public class ProcessTreeTests
{
    static ProcInfo P(int pid, int ppid, int startOffsetSec = 0) =>
        new() { Pid = pid, ParentPid = ppid, Name = $"p{pid}", StartTime = new DateTime(2026, 1, 1).AddSeconds(startOffsetSec) };

    [Test]
    public void BuildsNestedTreeWithConnectors()
    {
        var procs = new List<ProcInfo> { P(1, 0), P(10, 1, 1), P(11, 1, 2), P(20, 10, 3) };
        var rows = ProcessTree.Build(procs);

        Assert.That(rows.Select(r => r.Proc.Pid), Is.EqualTo(new[] { 1, 10, 20, 11 }));
        Assert.That(rows.Select(r => r.Prefix), Is.EqualTo(new[] { "", "├─ ", "│  └─ ", "└─ " }));
        Assert.That(rows.Select(r => r.Depth), Is.EqualTo(new[] { 0, 1, 2, 1 }));
    }

    [Test]
    public void ReusedParentPidIsNotTreatedAsParent()
    {
        // Process 5 claims parent 7, but 7 started after it: the PID was reused (Windows).
        var procs = new List<ProcInfo> { P(5, 7, 10), P(7, 0, 50) };
        var rows = ProcessTree.Build(procs);
        Assert.That(rows.All(r => r.Depth == 0), Is.True);
    }

    [Test]
    public void CyclesDoNotHang()
    {
        var procs = new List<ProcInfo> { P(2, 3), P(3, 2) };
        Assert.That(ProcessTree.Build(procs).Count, Is.LessThanOrEqualTo(2));
        Assert.That(ProcessTree.Chain(2, pid => procs.FirstOrDefault(p => p.Pid == pid)).Count, Is.EqualTo(2));
    }

    [Test]
    public void FilterKeepsAncestorsOfMatches()
    {
        var procs = new List<ProcInfo> { P(1, 0), P(10, 1, 1), P(11, 1, 2), P(20, 10, 3) };
        var rows = ProcessTree.Build(procs, p => p.Pid == 20);
        Assert.That(rows.Select(r => r.Proc.Pid), Is.EqualTo(new[] { 1, 10, 20 }));
    }

    [Test]
    public void ChainRunsFromRootToProcessAndUsesHistory()
    {
        var live = new Dictionary<int, ProcInfo> { [1] = P(1, 0), [30] = P(30, 25, 5) };
        var history = new Dictionary<int, ProcInfo> { [25] = P(25, 1, 2) }; // exited parent known from recording
        var chain = ProcessTree.Chain(30, pid => live.GetValueOrDefault(pid) ?? history.GetValueOrDefault(pid));
        Assert.That(chain.Select(c => c.Pid), Is.EqualTo(new[] { 1, 25, 30 }));
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("linux")] // pure parsers; runnable anywhere
public class LinuxParsingTests
{
    [Test]
    public void ParsesIpv4ProcNetAddress()
    {
        var (addr, port) = LinuxPlatform.ParseProcNetAddress("0100007F:0035");
        Assert.That(addr, Is.EqualTo("127.0.0.1"));
        Assert.That(port, Is.EqualTo(53));
    }

    [Test]
    public void ParsesIpv6ProcNetAddress()
    {
        var (addr, port) = LinuxPlatform.ParseProcNetAddress("00000000000000000000000001000000:0277");
        Assert.That(addr, Is.EqualTo("::1"));
        Assert.That(port, Is.EqualTo(631));
    }

    [Test]
    public void ParsesTcpLine()
    {
        const string line = "   0: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   991        0 12345 1 0000000000000000 100 0 0 10 0";
        var s = LinuxPlatform.ParseProcNetLine("tcp", line)!;
        Assert.That(s.Local, Is.EqualTo("127.0.0.53:53"));
        Assert.That(s.Remote, Is.EqualTo("*"));
        Assert.That(s.State, Is.EqualTo("LISTEN"));
        Assert.That(s.Inode, Is.EqualTo(12345));
    }

    [Test]
    public void ParsesStatWithSpacesAndParensInComm()
    {
        var stat = "1234 (my (odd) prog) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 7 0 500 1000000 250 18446744073709551615";
        var p = new ProcInfo { Pid = 1234 };
        Assert.That(LinuxPlatform.ParseStat(stat, p, 100, new DateTime(2026, 1, 1)), Is.True);
        Assert.That(p.Name, Is.EqualTo("my (odd) prog"));
        Assert.That(p.ParentPid, Is.EqualTo(1));
        Assert.That(p.Threads, Is.EqualTo(7));
        Assert.That(p.StartTime, Is.EqualTo(new DateTime(2026, 1, 1).AddSeconds(5)));
        Assert.That(p.MemoryBytes, Is.EqualTo(250L * Environment.SystemPageSize));
    }

    [Test]
    public void SocketInodeFromFdLink()
    {
        Assert.That(LinuxPlatform.TryParseSocketInode("socket:[98765]", out long inode), Is.True);
        Assert.That(inode, Is.EqualTo(98765));
        Assert.That(LinuxPlatform.TryParseSocketInode("pipe:[1]", out _), Is.False);
    }

    [Test]
    public void CmdlineNulsBecomeSpaces()
    {
        var raw = "ls\0-la\0/tmp\0"u8.ToArray();
        Assert.That(LinuxPlatform.CleanCmdline(raw), Is.EqualTo("ls -la /tmp"));
    }
}

public class SignatureTests
{
    [Test]
    public void NonPeFileIsUnsigned()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "hello");
            var sig = SignatureReader.Read(path, useCatalog: false);
            Assert.That(sig.IsSigned, Is.False);
        }
        finally { File.Delete(path); }
    }

    [Test]
    public void PeWithoutCertificateTableIsUnsigned()
    {
        // The test assembly itself is an unsigned PE file.
        var sig = SignatureReader.Read(typeof(SignatureTests).Assembly.Location, useCatalog: false);
        Assert.That(sig.Format, Is.EqualTo("PE"));
        Assert.That(sig.IsSigned, Is.False);
    }

    [Test]
    public void TruncatedPeDoesNotThrow()
    {
        var path = Path.GetTempFileName();
        try
        {
            var bytes = new byte[0x80];
            bytes[0] = (byte)'M'; bytes[1] = (byte)'Z';
            BitConverter.GetBytes(0x7FFFFFF0).CopyTo(bytes, 0x3C);
            File.WriteAllBytes(path, bytes);
            var sig = SignatureReader.Read(path, useCatalog: false);
            Assert.That(sig.IsSigned, Is.False);
            Assert.That(sig.Note, Is.Not.Null);
        }
        finally { File.Delete(path); }
    }

    /// <summary>Uses a Microsoft-signed runtime assembly when one is available on the machine.</summary>
    [Test]
    public void ExtractsAuthenticodeSignerAndTimestamp()
    {
        var candidate = FindSignedPe();
        if (candidate == null) Assert.Ignore("no Authenticode-signed PE file found on this machine");

        var sig = SignatureReader.Read(candidate!, useCatalog: false);
        Assert.That(sig.IsSigned, Is.True, sig.Note);
        var info = sig.Blocks[0].Info;
        Assert.That(info.ContentType, Is.EqualTo(Pkcs7.OidSpcIndirectData));
        Assert.That(info.Signers, Is.Not.Empty);
        Assert.That(info.Signers[0].Certificate, Is.Not.Null, "signer certificate should be matched by issuer+serial");
        var roles = info.AllCertificates().Select(c => c.Role).ToList();
        Assert.That(roles, Does.Contain("signer"));
    }

    [Test]
    public void ExporterWritesPemAndIndexes()
    {
        var candidate = FindSignedPe();
        if (candidate == null) Assert.Ignore("no Authenticode-signed PE file found on this machine");

        var dir = Path.Combine(Path.GetTempPath(), "sentinel-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var r = CertExporter.Export(new[] { FileTarget.Of(candidate!) }, new CertExportOptions { OutputDirectory = dir, UseCatalog = false });
            Assert.That(r.FilesSigned, Is.EqualTo(1));
            Assert.That(r.UniqueCertificates, Is.GreaterThan(0));
            Assert.That(Directory.GetFiles(Path.Combine(dir, "certs"), "*.pem").Length, Is.EqualTo(r.UniqueCertificates));
            Assert.That(File.ReadAllText(Path.Combine(dir, "all-certificates.pem")), Does.Contain("BEGIN CERTIFICATE"));
            Assert.That(File.ReadAllLines(Path.Combine(dir, "files.csv")).Length, Is.GreaterThan(1));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    static string? FindSignedPe()
    {
        var roots = new List<string>();
        var nuget = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
        if (Directory.Exists(nuget)) roots.Add(nuget);
        if (OperatingSystem.IsWindows()) roots.Add(Environment.SystemDirectory);
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 6 };
        foreach (var root in roots)
            foreach (var f in Directory.EnumerateFiles(root, "*.dll", opts).Take(400))
            {
                try { if (SignatureReader.Read(f, useCatalog: false).IsSigned) return f; } catch { }
            }
        return null;
    }

    [Test]
    public void TrustEvaluatorClassifiesSignedAndUnsigned()
    {
        var unsigned = SignatureReader.Read(typeof(SignatureTests).Assembly.Location, useCatalog: false);
        Assert.That(TrustEvaluator.Evaluate(unsigned).State, Is.EqualTo(SigState.Unsigned));

        var candidate = FindSignedPe();
        if (candidate == null) Assert.Ignore("no Authenticode-signed PE file found on this machine");
        var r = TrustEvaluator.Evaluate(SignatureReader.Read(candidate!, useCatalog: false));
        // Microsoft code-signing roots are in the Windows store but not in typical Linux (Mozilla) stores.
        Assert.That(r.State, Is.AnyOf(SigState.Trusted, SigState.Untrusted, SigState.Expired));
        Assert.That(r.Signer, Is.Not.Empty);
        Assert.That(r.Detail, Is.Not.Empty);
        if (OperatingSystem.IsWindows()) Assert.That(r.State, Is.Not.EqualTo(SigState.Untrusted), r.Detail);
    }

    [Test]
    public void CsvEscapesSpecialCharacters()
    {
        Assert.That(CertExporter.Csv("a", "b,c", "d\"e"), Is.EqualTo("a,\"b,c\",\"d\"\"e\""));
    }
}

public class LivePlatformTests
{
    [Test]
    public void SnapshotContainsCurrentProcessWithOwner()
    {
        var platform = PlatformFactory.Create();
        var snap = platform.Snapshot();
        Assert.That(snap.ByPid.TryGetValue(Environment.ProcessId, out var me), Is.True);
        Assert.That(me!.User, Is.Not.EqualTo("?"));
        Assert.That(me.ParentPid, Is.GreaterThan(0));
        Assert.That(ProcessTree.Chain(me.Pid, snap.ByPid.GetValueOrDefault).Last().Pid, Is.EqualTo(me.Pid));
    }

    [Test]
    public void OpenFilesIncludesAFileWeHoldOpen()
    {
        var path = Path.GetTempFileName();
        try
        {
            using var fs = File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            var files = PlatformFactory.Create().GetOpenFiles(Environment.ProcessId);
            var full = Path.GetFullPath(path);
            Assert.That(files.Files.Any(f => string.Equals(f.Path, full, StringComparison.OrdinalIgnoreCase)), Is.True,
                string.Join("\n", files.Files.Select(f => f.Path)));
        }
        finally { File.Delete(path); }
    }

    [Test]
    public void PollingRecorderSeesShortChildProcess()
    {
        var platform = PlatformFactory.Create();
        using var rec = new Recorder(platform);
        rec.Start(null, forcePolling: true);
        Thread.Sleep(100);
        var psi = OperatingSystem.IsWindows()
            ? new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c ping -n 2 127.0.0.1 >nul")
            : new System.Diagnostics.ProcessStartInfo("/bin/sh", "-c \"sleep 0.3\"");
        using (var child = System.Diagnostics.Process.Start(psi)!)
        {
            child.WaitForExit();
            Thread.Sleep(200);
            rec.Stop();
            var events = rec.GetEvents().Where(e => e.Pid == child.Id).ToList();
            Assert.That(events.Any(e => e.Kind == ProcEventKind.Start), Is.True);
            Assert.That(events.Any(e => e.Kind == ProcEventKind.Exit && e.Lifetime.HasValue), Is.True);
        }
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("linux")]
public class NetlinkTests
{
    /// <summary>
    /// The kernel either refuses the subscription with an explicit error (older kernels, unprivileged)
    /// or delivers fork/exec/exit events, including for a process that lives only milliseconds.
    /// </summary>
    [Test]
    public void ConnectorDeliversEventsOrRefusesCleanly()
    {
        if (!OperatingSystem.IsLinux()) Assert.Ignore("Linux only");
        var platform = new LinuxPlatform();
        using var w = new NetlinkProcWatcher(platform);
        var events = new System.Collections.Concurrent.ConcurrentBag<ProcEvent>();
        w.EventOccurred += events.Add;
        try { w.Start(); }
        catch (System.ComponentModel.Win32Exception ex) { Assert.Ignore("connector refused: " + ex.Message); }

        using var child = System.Diagnostics.Process.Start("/bin/true")!;
        int pid = child.Id;
        child.WaitForExit();
        Thread.Sleep(300);
        var mine = events.Where(e => e.Pid == pid).ToList();
        TestContext.Out.WriteLine(string.Join("\n", mine.Select(e => $"{e.Kind} {e.Name} {e.CommandLine} exit={e.ExitCode}")));
        Assert.That(mine.Any(e => e.Kind == ProcEventKind.Exit && e.ExitCode == 0), Is.True, "exit event for /bin/true");
    }
}
