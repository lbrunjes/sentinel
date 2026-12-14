using System.Security.Cryptography;
using System.Text;
using Sentinel.Core;
using Sentinel.Interop;
using Sentinel.Platform;
using Sentinel.Signing;

namespace tests;

public class PeImageTests
{
    static string Self => typeof(PeImageTests).Assembly.Location;

    [Test]
    public void ReadsVersionInfoFromManagedAssembly()
    {
        var meta = FileMetadata.Get(Self);
        Assert.That(meta.IsPe, Is.True);
        Assert.That(meta.Error, Is.Null);
        Assert.That(meta.Product, Is.EqualTo("tests"));
        Assert.That(meta.FileVersion, Is.EqualTo("1.0.0.0"));
        Assert.That(meta.OriginalFileName, Is.EqualTo("tests.dll"));
    }

    [Test]
    public void ImpHashOfManagedAssemblyIsMscoreeEntryPoint()
    {
        // IL-only images import only mscoree.dll!_CorExeMain (or _CorDllMain); pefile's imphash lowercases and
        // drops the extension, giving the well-known .NET imphash f34d5f2d4577ed6d9ceec516c1f5a744.
        string Md5(string s) => Convert.ToHexString(MD5.HashData(Encoding.ASCII.GetBytes(s))).ToLowerInvariant();
        Assert.That(FileMetadata.Get(Self).ImpHash, Is.AnyOf(Md5("mscoree._corexemain"), Md5("mscoree._cordllmain")));
        Assert.That(Md5("mscoree._corexemain"), Is.EqualTo("f34d5f2d4577ed6d9ceec516c1f5a744"));
    }

    [Test]
    public void HashesMatchIndependentComputation()
    {
        var bytes = File.ReadAllBytes(Self);
        var meta = FileMetadata.Get(Self);
        Assert.That(meta.Sha256, Is.EqualTo(Convert.ToHexString(SHA256.HashData(bytes))).IgnoreCase);
        Assert.That(meta.Md5, Is.EqualTo(Convert.ToHexString(MD5.HashData(bytes))).IgnoreCase);
        // The Authenticode hash skips the checksum and certificate-table entry, so it differs from the file hash.
        Assert.That(meta.PeSha256, Is.Not.Null.And.Not.EqualTo(meta.Sha256));
        Assert.That(meta.SysmonHashes(new[] { "SHA1", "IMPHASH" }), Does.StartWith("SHA1=").And.Contain(",IMPHASH="));
    }

    [Test]
    public void AuthenticodeHashIgnoresChecksumField()
    {
        var bytes = File.ReadAllBytes(Self);
        var pe = PeImage.TryParse(bytes)!;
        var before = pe.AuthenticodeHash(HashAlgorithmName.SHA256);
        bytes[pe.ChecksumOffset] ^= 0xFF;
        var after = PeImage.TryParse(bytes)!.AuthenticodeHash(HashAlgorithmName.SHA256);
        Assert.That(after, Is.EqualTo(before));
        bytes[pe.SizeOfHeaders + 10] ^= 0xFF; // first section content does count
        Assert.That(PeImage.TryParse(bytes)!.AuthenticodeHash(HashAlgorithmName.SHA256), Is.Not.EqualTo(before));
    }
}

public class EventFormatTests
{
    static readonly DateTime T0 = new(2026, 3, 4, 10, 20, 30, 123, DateTimeKind.Local);

    static List<ProcEvent> Sample() => new()
    {
        new ProcEvent
        {
            Time = T0, Kind = ProcEventKind.Exec, Pid = 4242, ParentPid = 1, Name = "tool", User = "alice",
            ExePath = "/usr/bin/tool", CommandLine = "tool --flag \"quoted, with comma\"\nsecond line", CurrentDirectory = "/home/alice",
            Source = "test",
        },
        new ProcEvent
        {
            Time = T0.AddMilliseconds(5), Kind = ProcEventKind.Network, Pid = 4242, Name = "tool", User = "alice", ExePath = "/usr/bin/tool",
            Network = new NetworkInfo("tcp", true, "10.0.0.2", 50000, "93.184.216.34", 443), Source = "test",
        },
        new ProcEvent
        {
            Time = T0.AddMilliseconds(20), Kind = ProcEventKind.Exit, Pid = 4242, ParentPid = 1, Name = "tool", User = "alice",
            ExePath = "/usr/bin/tool", ExitCode = 3, Source = "test",
        },
    };

    static string Temp(string ext) => Path.Combine(Path.GetTempPath(), $"sentinel-test-{Guid.NewGuid():N}{ext}");

    static List<ProcEvent> RoundTrip(string format, string ext, SysmonOptions? opt = null)
    {
        var path = Temp(ext);
        try
        {
            int n = EventImport.Convert(Sample(), path, format, opt ?? new SysmonOptions { Hashes = Array.Empty<string>() });
            Assert.That(n, Is.EqualTo(3));
            Assert.That(EventImport.Detect(path), Is.EqualTo(format));
            return EventImport.Read(path, T0.Date);
        }
        finally { File.Delete(path); }
    }

    [Test]
    public void JsonlRoundTrip()
    {
        var back = RoundTrip(EventFormats.Jsonl, ".jsonl");
        Assert.That(back.Select(e => e.Kind), Is.EqualTo(new[] { ProcEventKind.Exec, ProcEventKind.Network, ProcEventKind.Exit }));
        Assert.That(back[0].CommandLine, Is.EqualTo(Sample()[0].CommandLine));
        Assert.That(back[0].CurrentDirectory, Is.EqualTo("/home/alice"));
        Assert.That(back[1].Network, Is.EqualTo(Sample()[1].Network));
        Assert.That(back[2].ExitCode, Is.EqualTo(3));
        Assert.That(back[0].ProcessGuid, Is.EqualTo(back[2].ProcessGuid), "exec and exit of one process share a GUID");
    }

    [Test]
    public void SysmonXmlRoundTripKeepsOneEventPerLine()
    {
        var path = Temp(".xml");
        try
        {
            EventImport.Convert(Sample(), path, EventFormats.SysmonXml, new SysmonOptions { Hashes = Array.Empty<string>() });
            var lines = File.ReadAllLines(path);
            Assert.That(lines, Has.Length.EqualTo(3));
            Assert.That(lines[0], Does.Contain("<EventID>1</EventID>").And.Contain("<Provider Name='Sentinel'"));
            Assert.That(lines[1], Does.Contain("<EventID>3</EventID>").And.Contain("<Data Name='DestinationPort'>443</Data>"));
            Assert.That(lines[2], Does.Contain("<EventID>5</EventID>"));

            var back = EventImport.Read(path);
            Assert.That(back[0].CommandLine, Is.EqualTo(Sample()[0].CommandLine));
            Assert.That(back[0].ExePath, Is.EqualTo("/usr/bin/tool"));
            Assert.That(back[0].ParentPid, Is.EqualTo(1));
            Assert.That(back[1].Network, Is.EqualTo(Sample()[1].Network));
            Assert.That(back[0].ProcessGuid, Is.EqualTo(back[2].ProcessGuid));
            Assert.That((back[0].Time - T0).Duration(), Is.LessThan(TimeSpan.FromMilliseconds(1)));
        }
        finally { File.Delete(path); }
    }

    [Test]
    public void SysmonJsonRoundTripWithSysmonProvider()
    {
        var back = RoundTrip(EventFormats.SysmonJson, ".json", new SysmonOptions { Provider = SysmonEvents.SysmonProviderName, Hashes = Array.Empty<string>() });
        Assert.That(back.Select(e => e.Kind), Is.EqualTo(new[] { ProcEventKind.Start, ProcEventKind.Network, ProcEventKind.Exit }));
        Assert.That(back[1].Network!.DestinationIp, Is.EqualTo("93.184.216.34"));
        Assert.That(back[2].User, Is.EqualTo("alice"));
    }

    [Test]
    public void ProcmonCsvRoundTrip()
    {
        var back = RoundTrip(EventFormats.ProcmonCsv, ".csv");
        Assert.That(back.Select(e => e.Kind), Is.EqualTo(new[] { ProcEventKind.Start, ProcEventKind.Network, ProcEventKind.Exit }));
        Assert.That(back[0].Pid, Is.EqualTo(4242));
        Assert.That(back[0].ParentPid, Is.EqualTo(1));
        Assert.That(back[0].CommandLine, Is.EqualTo(Sample()[0].CommandLine));
        Assert.That(back[0].CurrentDirectory, Is.EqualTo("/home/alice"));
        Assert.That(back[1].Network, Is.EqualTo(Sample()[1].Network));
        Assert.That(back[2].ExitCode, Is.EqualTo(3));
        Assert.That((back[2].Time - Sample()[2].Time).Duration(), Is.LessThan(TimeSpan.FromMilliseconds(1)));
    }

    [Test]
    public void ProcmonCsvParsesServiceNamePorts()
    {
        var path = Temp(".csv");
        try
        {
            File.WriteAllText(path, "\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\"\r\n"
                + "\"9:15:01.1234567 AM\",\"chrome.exe\",\"880\",\"TCP Connect\",\"desk:51000 -> example.com:https\",\"SUCCESS\",\"Length: 0\"\r\n");
            var e = EventImport.Read(path, new DateTime(2026, 1, 2)).Single();
            Assert.That(e.Network, Is.EqualTo(new NetworkInfo("tcp", true, "desk", 51000, "example.com", 443)));
            Assert.That(e.Time, Is.EqualTo(new DateTime(2026, 1, 2, 9, 15, 1).AddTicks(1234567)));
        }
        finally { File.Delete(path); }
    }

    [Test]
    public void RecorderLoadFillsExitDetailsAndLifetime()
    {
        using var rec = new Recorder(PlatformFactory.Create());
        var events = Sample();
        events[2].Name = "";
        events[2].ExePath = null;
        rec.Load(events);
        var exit = rec.GetEvents().Last();
        Assert.That(exit.Name, Is.EqualTo("tool"));
        Assert.That(exit.ExePath, Is.EqualTo("/usr/bin/tool"));
        Assert.That(exit.Lifetime, Is.EqualTo(TimeSpan.FromMilliseconds(20)));
    }
}

public class SysinternalsFormatTests
{
    [Test]
    public void SigcheckCsvQuotesEveryCellAndFillsNa()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "not a binary");
            var sig = SignatureReader.Read(path, useCatalog: false);
            var trust = TrustEvaluator.Evaluate(sig);
            var line = Sigcheck.Line("C:\\a \"b\".exe", sig, trust, FileMetadata.Get(path), hashes: true);
            var cells = Csv.Parse(new StringReader(line)).Single();
            Assert.That(cells, Has.Count.EqualTo(Sigcheck.Columns.Length + Sigcheck.HashColumns.Length));
            Assert.That(cells[0], Is.EqualTo("C:\\a \"b\".exe"));
            Assert.That(cells[1], Is.EqualTo("Unsigned"));
            Assert.That(cells[3], Is.EqualTo("n/a"));
            Assert.That(cells[10], Has.Length.EqualTo(32)); // MD5
            Assert.That(Sigcheck.Header(false), Does.StartWith("\"Path\",\"Verified\",\"Date\",\"Publisher\""));
            Assert.That(Sigcheck.FormatDate(new DateTime(2023, 6, 12, 23, 8, 0)), Is.EqualTo("11:08 PM 6/12/2023"));
        }
        finally { File.Delete(path); }
    }

    [Test]
    public void TcpvconLineUsesWindowsStateNames()
    {
        var owner = new ProcInfo { Pid = 77, Name = "sshd", ExePath = "/usr/sbin/sshd" };
        Assert.That(SysinternalsText.TcpvconLine(new SocketEntry("tcp", "0.0.0.0", 22, "0.0.0.0", 0, "LISTEN", 77), owner),
            Is.EqualTo("TCP,sshd,77,LISTENING,0.0.0.0:22,0.0.0.0:0"));
        Assert.That(SysinternalsText.TcpvconLine(new SocketEntry("udp6", "::", 53, "::", 0, "UNCONN", 77), owner),
            Is.EqualTo("UDPV6,sshd,77,*,[::]:53,*:*"));
    }

    [Test]
    public void HandleFormatHasHeaderAndHexHandles()
    {
        var sw = new StringWriter();
        var p = new ProcInfo { Pid = 10, Name = "x", User = "bob" };
        SysinternalsText.WriteHandles(sw, p, 10, new OpenFilesResult(new() { new OpenFileEntry("26", "file", "/tmp/a") }, null));
        var lines = sw.ToString().Split(Environment.NewLine);
        Assert.That(lines[0], Is.EqualTo(SysinternalsText.Rule));
        Assert.That(lines[1], Is.EqualTo("x pid: 10 bob"));
        Assert.That(lines[2].Trim(), Does.StartWith("1A: File").And.EndWith("/tmp/a"));
    }
}
