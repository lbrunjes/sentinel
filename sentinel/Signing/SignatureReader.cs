using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace Sentinel.Signing;

/// <summary>One signature found for a file and where it came from.</summary>
public sealed class SignatureBlock
{
    /// <summary>authenticode, catalog, kernel-module or pkcs7-file.</summary>
    public string Source { get; init; } = "";
    /// <summary>For catalog signatures, the .cat file that vouches for this file.</summary>
    public string? CatalogPath { get; init; }
    public Pkcs7Info Info { get; init; } = new();
}

public sealed class FileSignature
{
    public string Path { get; init; } = "";
    /// <summary>The path actually opened (differs from Path for /proc/PID/exe).</summary>
    public string? ReadPath { get; init; }
    public string Format { get; set; } = "unknown";
    public List<SignatureBlock> Blocks { get; } = new();
    public string? Note { get; set; }
    public bool IsSigned => Blocks.Count > 0;
}

/// <summary>
/// Finds signatures for a file:
///  - PE images (exe/dll/sys/efi, .NET assemblies) on any OS: embedded Authenticode (WIN_CERTIFICATE table)
///  - Linux kernel modules: appended PKCS#7 ("~Module signature appended~")
///  - Raw PKCS#7 files (.cat, .p7b, .p7s)
///  - On Windows, files without an embedded signature are looked up in the system catalog database.
/// The signatures are extracted, not cryptographically verified.
/// </summary>
public static class SignatureReader
{
    const string ModuleMagic = "~Module signature appended~\n";
    const int MaxCertTable = 64 << 20;

    public static FileSignature Read(string path, string? displayPath = null, bool useCatalog = true)
    {
        var result = new FileSignature { Path = displayPath ?? path, ReadPath = path };
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
            ReadFrom(fs, path, result);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            result.Note = ex.Message;
            return result;
        }
        catch (Exception ex)
        {
            result.Note = "malformed signature: " + ex.Message;
        }

        if (!result.IsSigned && useCatalog && OperatingSystem.IsWindows())
        {
            try
            {
                var block = WindowsCatalog.Lookup(path);
                if (block != null) { result.Blocks.Add(block); result.Note = null; }
            }
            catch (Exception ex) { result.Note ??= "catalog lookup failed: " + ex.Message; }
        }
        return result;
    }

    static void ReadFrom(Stream fs, string path, FileSignature result)
    {
        Span<byte> head = stackalloc byte[4];
        int n = fs.ReadAtLeast(head, 4, throwOnEndOfStream: false);
        if (n < 2) { result.Format = "empty"; result.Note = "file too small"; return; }

        if (head[0] == 'M' && head[1] == 'Z')
        {
            result.Format = "PE";
            foreach (var blob in ReadAuthenticode(fs, result))
                result.Blocks.Add(new SignatureBlock { Source = "authenticode", Info = Pkcs7.Parse(blob) });
            if (!result.IsSigned) result.Note ??= "no embedded Authenticode signature";
            return;
        }

        if (n == 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F')
        {
            result.Format = "ELF";
            var sig = ReadModuleSignature(fs, result);
            if (sig != null) result.Blocks.Add(new SignatureBlock { Source = "kernel-module", Info = Pkcs7.Parse(sig) });
            else result.Note ??= "ELF files carry no embedded signature (trust comes from the package manager)";
            return;
        }

        if (head[0] == 0x1f && head[1] == 0x8b && path.EndsWith(".ko.gz", StringComparison.OrdinalIgnoreCase))
        {
            result.Format = "kernel module (gzip)";
            fs.Position = 0;
            using var ms = new MemoryStream();
            using (var gz = new GZipStream(fs, CompressionMode.Decompress, leaveOpen: true)) gz.CopyTo(ms);
            ms.Position = 0;
            var sig = ReadModuleSignature(ms, result);
            if (sig != null) result.Blocks.Add(new SignatureBlock { Source = "kernel-module", Info = Pkcs7.Parse(sig) });
            else result.Note ??= "module is not signed";
            return;
        }

        if (path.EndsWith(".ko.zst", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".ko.xz", StringComparison.OrdinalIgnoreCase))
        {
            result.Format = "kernel module (compressed)";
            result.Note = "zstd/xz-compressed module: decompress it first (e.g. zstd -d), then run sig on the .ko";
            return;
        }

        if (head[0] == 0x30) // DER SEQUENCE: maybe a bare PKCS#7 (.cat / .p7b / .p7s)
        {
            fs.Position = 0;
            if (fs.Length <= MaxCertTable)
            {
                var all = new byte[fs.Length];
                fs.ReadExactly(all);
                try
                {
                    var info = Pkcs7.Parse(all);
                    result.Format = "PKCS#7";
                    result.Blocks.Add(new SignatureBlock { Source = "pkcs7-file", Info = info });
                    return;
                }
                catch { /* not PKCS#7 after all */ }
            }
        }

        result.Note ??= "file format carries no embedded signature";
    }

    /// <summary>Extract every PKCS#7 blob from the PE certificate table (data directory 4).</summary>
    internal static List<byte[]> ReadAuthenticode(Stream fs, FileSignature result)
    {
        var blobs = new List<byte[]>();
        long len = fs.Length;
        if (len < 0x40) { result.Note = "truncated DOS header"; return blobs; }

        var br = new BinaryReader(fs, Encoding.ASCII, leaveOpen: true);
        fs.Position = 0x3C;
        int lfanew = br.ReadInt32();
        if (lfanew <= 0 || lfanew > len - 24) { result.Format = "MZ (DOS)"; result.Note = "not a PE image"; return blobs; }
        fs.Position = lfanew;
        if (br.ReadUInt32() != 0x00004550) { result.Format = "MZ (DOS/NE/LE)"; result.Note = "not a PE image"; return blobs; }

        fs.Position = lfanew + 4 + 16;
        ushort optSize = br.ReadUInt16();
        long opt = lfanew + 24;
        if (opt + 2 > len) { result.Note = "truncated PE header"; return blobs; }
        fs.Position = opt;
        ushort magic = br.ReadUInt16();
        int dirOffset = magic switch { 0x10b => 96, 0x20b => 112, _ => -1 };
        if (dirOffset < 0) { result.Note = $"unknown optional header magic 0x{magic:X}"; return blobs; }
        if (optSize < dirOffset + 5 * 8) { result.Note = "no security data directory"; return blobs; }

        fs.Position = opt + dirOffset - 4;
        uint dirCount = br.ReadUInt32();
        if (dirCount < 5) { result.Note = "no security data directory"; return blobs; }

        fs.Position = opt + dirOffset + 4 * 8; // IMAGE_DIRECTORY_ENTRY_SECURITY
        uint certOffset = br.ReadUInt32();     // a file offset, not an RVA
        uint certSize = br.ReadUInt32();
        if (certOffset == 0 || certSize == 0) return blobs;
        if (certSize > MaxCertTable || (long)certOffset + certSize > len) { result.Note = "certificate table points outside the file"; return blobs; }

        var table = new byte[certSize];
        fs.Position = certOffset;
        fs.ReadExactly(table);

        int pos = 0;
        while (pos + 8 <= table.Length)
        {
            int entryLen = (int)BinaryPrimitives.ReadUInt32LittleEndian(table.AsSpan(pos));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(table.AsSpan(pos + 6));
            if (entryLen < 8 || pos + entryLen > table.Length) break;
            if (type == 2) // WIN_CERT_TYPE_PKCS_SIGNED_DATA
                blobs.Add(table.AsSpan(pos + 8, entryLen - 8).ToArray());
            pos += (entryLen + 7) & ~7;
        }
        return blobs;
    }

    /// <summary>Linux kernel module: [module][PKCS#7][struct module_signature (12 bytes)][magic].</summary>
    internal static byte[]? ReadModuleSignature(Stream s, FileSignature result)
    {
        int magicLen = ModuleMagic.Length;
        long len = s.Length;
        if (len < magicLen + 12) return null;
        var tail = new byte[magicLen + 12];
        s.Position = len - tail.Length;
        s.ReadExactly(tail);
        if (Encoding.ASCII.GetString(tail, 12, magicLen) != ModuleMagic) return null;

        result.Format = "kernel module";
        byte idType = tail[2];
        uint sigLen = BinaryPrimitives.ReadUInt32BigEndian(tail.AsSpan(8));
        if (idType != 2) { result.Note = $"module signature id type {idType} is not PKCS#7"; return null; }
        if (sigLen == 0 || sigLen > len - tail.Length) { result.Note = "corrupt module signature length"; return null; }
        var sig = new byte[sigLen];
        s.Position = len - tail.Length - sigLen;
        s.ReadExactly(sig);
        return sig;
    }
}
