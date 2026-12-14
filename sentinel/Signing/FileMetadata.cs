using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Sentinel.Signing;

/// <summary>Hashes and PE version information for one file (what Sigcheck and Sysmon report).</summary>
public sealed class FileMeta
{
    public string Path { get; init; } = "";
    public long Size { get; init; }
    public string? Md5 { get; init; }
    public string? Sha1 { get; init; }
    public string? Sha256 { get; init; }
    public string? ImpHash { get; init; }
    /// <summary>Authenticode image hashes (Sigcheck's PESHA1 / PESHA256).</summary>
    public string? PeSha1 { get; init; }
    public string? PeSha256 { get; init; }
    public bool IsPe { get; init; }
    public string MachineType { get; init; } = "n/a";
    public DateTime? LinkTime { get; init; }
    public Dictionary<string, string> Version { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public string? Error { get; init; }

    public string? Company => V("CompanyName");
    public string? Description => V("FileDescription");
    public string? Product => V("ProductName");
    public string? ProductVersion => V("ProductVersion") ?? V("FixedProductVersion");
    public string? FileVersion => V("FileVersion") ?? V("FixedFileVersion");
    public string? OriginalFileName => V("OriginalFilename");
    string? V(string key) => Version.TryGetValue(key, out var v) && v.Length > 0 ? v : null;

    /// <summary>Sysmon's Hashes field, e.g. "SHA1=...,MD5=...,SHA256=...,IMPHASH=...".</summary>
    public string SysmonHashes(IEnumerable<string> algorithms)
    {
        var parts = new List<string>();
        foreach (var a in algorithms)
        {
            var v = a.ToUpperInvariant() switch
            {
                "MD5" => Md5, "SHA1" => Sha1, "SHA256" => Sha256, "IMPHASH" => ImpHash, _ => null,
            };
            if (v != null) parts.Add($"{a.ToUpperInvariant()}={v.ToUpperInvariant()}");
        }
        return parts.Count == 0 ? "-" : string.Join(",", parts);
    }
}

/// <summary>Computes <see cref="FileMeta"/> once per (path, size, modification time).</summary>
public static class FileMetadata
{
    const long MaxPeParse = 512L << 20;
    static readonly ConcurrentDictionary<string, FileMeta> Cache = new();

    public static FileMeta Get(string path)
    {
        string key;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) return new FileMeta { Path = path, Error = "file not found" };
            key = $"{path}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}";
        }
        catch (Exception ex) { return new FileMeta { Path = path, Error = ex.Message }; }
        if (Cache.TryGetValue(key, out var m)) return m;
        m = Compute(path);
        if (m.Error == null)
        {
            if (Cache.Count > 20000) Cache.Clear();
            Cache[key] = m;
        }
        return m;
    }

    static FileMeta Compute(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            long len = fs.Length;
            if (len > MaxPeParse)
            {
                // Too big to parse in memory: hashes only (streamed).
                using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
                using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
                using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buf = new byte[1 << 20];
                int n;
                while ((n = fs.Read(buf)) > 0) { md5.AppendData(buf, 0, n); sha1.AppendData(buf, 0, n); sha256.AppendData(buf, 0, n); }
                return new FileMeta
                {
                    Path = path, Size = len, Md5 = Hex(md5.GetHashAndReset()), Sha1 = Hex(sha1.GetHashAndReset()), Sha256 = Hex(sha256.GetHashAndReset()),
                };
            }

            var data = new byte[len];
            fs.ReadExactly(data);
            var pe = PeImage.TryParse(data);
            return new FileMeta
            {
                Path = path, Size = len,
                Md5 = Hex(MD5.HashData(data)), Sha1 = Hex(SHA1.HashData(data)), Sha256 = Hex(SHA256.HashData(data)),
                IsPe = pe != null,
                ImpHash = Safe(() => pe?.ImpHash()),
                PeSha1 = pe == null ? null : Safe(() => Hex(pe.AuthenticodeHash(HashAlgorithmName.SHA1))),
                PeSha256 = pe == null ? null : Safe(() => Hex(pe.AuthenticodeHash(HashAlgorithmName.SHA256))),
                MachineType = pe?.MachineType ?? "n/a",
                LinkTime = pe?.LinkTime,
                Version = pe == null ? new(StringComparer.OrdinalIgnoreCase) : pe.VersionInfo(),
            };
        }
        catch (Exception ex) { return new FileMeta { Path = path, Error = ex.Message }; }
    }

    static string? Safe(Func<string?> f) { try { return f(); } catch { return null; } }
    static string Hex(byte[] b) => Convert.ToHexStringLower(b);
}
