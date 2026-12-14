using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Sentinel.Signing;

/// <summary>
/// Minimal PE/COFF reader: headers, sections and data directories, plus the parts sentinel needs
/// (imports for the import hash, the version resource, and the Authenticode image hash).
/// Works on any OS; every offset is bounds-checked because the input is untrusted.
/// </summary>
public sealed class PeImage
{
    public readonly record struct Section(string Name, uint VirtualAddress, uint VirtualSize, uint RawPointer, uint RawSize);
    public readonly record struct DataDirectory(uint Rva, uint Size);

    readonly byte[] _data;   // headers + sections are read lazily from this whole-file buffer
    public bool Is64 { get; private init; }
    public ushort Machine { get; private init; }
    public uint TimeDateStamp { get; private init; }
    public long ChecksumOffset { get; private init; }
    public long CertDirectoryEntryOffset { get; private init; }
    public uint SizeOfHeaders { get; private init; }
    public DataDirectory[] Directories { get; private init; } = Array.Empty<DataDirectory>();
    public List<Section> Sections { get; } = new();

    PeImage(byte[] data) => _data = data;

    public string MachineType => Machine switch
    {
        0x8664 or 0xAA64 or 0x0200 => "64-bit",
        0x014c or 0x01c4 or 0x01c0 => "32-bit",
        _ => "n/a",
    };

    public string Architecture => Machine switch
    {
        0x014c => "x86", 0x8664 => "x64", 0xAA64 => "arm64", 0x01c4 => "arm", 0x01c0 => "arm", 0x0200 => "ia64",
        _ => $"0x{Machine:X4}",
    };

    public DateTime? LinkTime => TimeDateStamp is 0 or 0xFFFFFFFF ? null : DateTimeOffset.FromUnixTimeSeconds(TimeDateStamp).LocalDateTime;

    /// <summary>Parse a PE image from the whole file content; null if it is not a PE file.</summary>
    public static PeImage? TryParse(byte[] d)
    {
        if (d.Length < 0x40 || d[0] != 'M' || d[1] != 'Z') return null;
        int lfanew = BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(0x3C));
        if (lfanew <= 0 || lfanew > d.Length - 24 || BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(lfanew)) != 0x00004550) return null;

        int coff = lfanew + 4;
        ushort machine = U16(d, coff);
        ushort nSections = U16(d, coff + 2);
        uint stamp = U32(d, coff + 4);
        ushort optSize = U16(d, coff + 16);
        int opt = coff + 20;
        if (opt + optSize > d.Length || optSize < 2) return null;
        ushort magic = U16(d, opt);
        bool is64 = magic == 0x20b;
        if (magic != 0x10b && !is64) return null;
        int dirStart = is64 ? 112 : 96;
        if (optSize < dirStart) return null;
        uint dirCount = Math.Min(U32(d, opt + dirStart - 4), 16u);
        var dirs = new DataDirectory[16];
        for (int i = 0; i < dirCount && dirStart + i * 8 + 8 <= optSize; i++)
            dirs[i] = new DataDirectory(U32(d, opt + dirStart + i * 8), U32(d, opt + dirStart + i * 8 + 4));

        var pe = new PeImage(d)
        {
            Is64 = is64, Machine = machine, TimeDateStamp = stamp,
            ChecksumOffset = opt + 64,
            CertDirectoryEntryOffset = opt + dirStart + 4 * 8,
            SizeOfHeaders = U32(d, opt + 60),
            Directories = dirs,
        };
        int sec = opt + optSize;
        for (int i = 0; i < nSections && sec + 40 <= d.Length; i++, sec += 40)
        {
            var name = Encoding.ASCII.GetString(d, sec, 8).TrimEnd('\0');
            pe.Sections.Add(new Section(name, U32(d, sec + 12), U32(d, sec + 8), U32(d, sec + 20), U32(d, sec + 16)));
        }
        return pe;
    }

    public long RvaToOffset(uint rva)
    {
        foreach (var s in Sections)
        {
            uint size = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
            {
                long off = (long)rva - s.VirtualAddress + s.RawPointer;
                return off < _data.Length ? off : -1;
            }
        }
        return rva < SizeOfHeaders && rva < _data.Length ? rva : -1;
    }

    // ------------------------------------------------------------ imports / imphash

    /// <summary>(dll, function-or-ordinal) pairs from the import directory.</summary>
    public List<(string Dll, string? Function, int Ordinal)> Imports()
    {
        var list = new List<(string, string?, int)>();
        var dir = Directories.Length > 1 ? Directories[1] : default;
        if (dir.Rva == 0) return list;
        long desc = RvaToOffset(dir.Rva);
        for (int n = 0; desc >= 0 && desc + 20 <= _data.Length && n < 4096; n++, desc += 20)
        {
            uint oft = U32(_data, (int)desc), nameRva = U32(_data, (int)desc + 12), ft = U32(_data, (int)desc + 16);
            if (oft == 0 && nameRva == 0 && ft == 0) break;
            var dll = AsciiAt(RvaToOffset(nameRva));
            if (dll == null) continue;
            long thunk = RvaToOffset(oft != 0 ? oft : ft);
            int step = Is64 ? 8 : 4;
            for (int k = 0; thunk >= 0 && thunk + step <= _data.Length && k < 65536; k++, thunk += step)
            {
                ulong v = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(_data.AsSpan((int)thunk)) : U32(_data, (int)thunk);
                if (v == 0) break;
                bool byOrdinal = Is64 ? (v & 0x8000000000000000UL) != 0 : (v & 0x80000000UL) != 0;
                if (byOrdinal) list.Add((dll, null, (int)(v & 0xFFFF)));
                else list.Add((dll, AsciiAt(RvaToOffset((uint)(v & 0x7FFFFFFF)) is var o && o >= 0 ? o + 2 : -1), 0));
            }
        }
        return list;
    }

    /// <summary>
    /// Import hash as computed by pefile / Sysmon (MD5 of "dll.function" pairs, lower case, dll
    /// extension dropped). Ordinal imports are written "ord&lt;n&gt;"; pefile additionally maps a few
    /// well-known ws2_32/wsock32/oleaut32 ordinals to names, which this implementation does not.
    /// </summary>
    public string? ImpHash()
    {
        var imports = Imports();
        if (imports.Count == 0) return null;
        var parts = imports.Select(i =>
        {
            var lib = i.Dll.ToLowerInvariant();
            foreach (var ext in new[] { ".dll", ".ocx", ".sys" })
                if (lib.EndsWith(ext, StringComparison.Ordinal)) { lib = lib[..^ext.Length]; break; }
            var fn = i.Function != null ? i.Function.ToLowerInvariant() : $"ord{i.Ordinal}";
            return $"{lib}.{fn}";
        });
        return Convert.ToHexStringLower(MD5.HashData(Encoding.ASCII.GetBytes(string.Join(",", parts))));
    }

    // ------------------------------------------------------------ version resource

    /// <summary>StringFileInfo values (CompanyName, FileDescription, ...) plus "FixedFileVersion"/"FixedProductVersion".</summary>
    public Dictionary<string, string> VersionInfo()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var dir = Directories.Length > 2 ? Directories[2] : default;
            if (dir.Rva == 0) return result;
            long root = RvaToOffset(dir.Rva);
            if (root < 0) return result;
            // type RT_VERSION (16) -> first name -> first language -> data entry
            long typeDir = FindEntry(root, root, 16);
            if (typeDir < 0) return result;
            long nameDir = FirstEntry(root, typeDir);
            if (nameDir < 0) return result;
            // Prefer US English, then language-neutral, then whatever comes first (as Explorer and Sigcheck show).
            long dataEntry = FindLeaf(root, nameDir, 0x409) ?? FindLeaf(root, nameDir, 0) ?? FirstEntry(root, nameDir, wantLeaf: true);
            if (dataEntry < 0 || dataEntry + 8 > _data.Length) return result;
            long data = RvaToOffset(U32(_data, (int)dataEntry));
            uint size = U32(_data, (int)dataEntry + 4);
            if (data < 0 || data + size > _data.Length) return result;
            ParseVersionBlock(_data.AsSpan((int)data, (int)size), result, 0);
        }
        catch { /* malformed resource */ }
        return result;
    }

    long FindEntry(long root, long dir, uint id)
    {
        if (dir + 16 > _data.Length) return -1;
        int named = U16(_data, (int)dir + 12), ids = U16(_data, (int)dir + 14);
        for (int i = 0; i < named + ids && i < 4096; i++)
        {
            long e = dir + 16 + i * 8;
            if (e + 8 > _data.Length) return -1;
            uint name = U32(_data, (int)e), off = U32(_data, (int)e + 4);
            if ((name & 0x80000000) == 0 && name == id && (off & 0x80000000) != 0)
                return root + (off & 0x7FFFFFFF);
        }
        return -1;
    }

    long? FindLeaf(long root, long dir, uint id)
    {
        if (dir + 16 > _data.Length) return null;
        int named = U16(_data, (int)dir + 12), ids = U16(_data, (int)dir + 14);
        for (int i = 0; i < named + ids && i < 4096; i++)
        {
            long e = dir + 16 + i * 8;
            if (e + 8 > _data.Length) return null;
            uint name = U32(_data, (int)e), off = U32(_data, (int)e + 4);
            if ((name & 0x80000000) == 0 && name == id && (off & 0x80000000) == 0) return root + off;
        }
        return null;
    }

    long FirstEntry(long root, long dir, bool wantLeaf = false)
    {
        if (dir + 24 > _data.Length) return -1;
        int count = U16(_data, (int)dir + 12) + U16(_data, (int)dir + 14);
        if (count == 0) return -1;
        uint off = U32(_data, (int)dir + 16 + 4);
        bool isDir = (off & 0x80000000) != 0;
        if (wantLeaf && isDir) return FirstEntry(root, root + (off & 0x7FFFFFFF), true);
        if (!wantLeaf && !isDir) return -1;
        return root + (off & 0x7FFFFFFF);
    }

    /// <summary>Walks VS_VERSIONINFO / StringFileInfo / StringTable / String blocks.</summary>
    static void ParseVersionBlock(ReadOnlySpan<byte> b, Dictionary<string, string> result, int depth)
    {
        if (b.Length < 6 || depth > 4) return;
        int length = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(b), b.Length);
        int valueLength = BinaryPrimitives.ReadUInt16LittleEndian(b[2..]);
        int type = BinaryPrimitives.ReadUInt16LittleEndian(b[4..]);
        int p = 6;
        var key = new StringBuilder();
        while (p + 1 < length) { char c = (char)BinaryPrimitives.ReadUInt16LittleEndian(b[p..]); p += 2; if (c == 0) break; key.Append(c); }
        p = (p + 3) & ~3;
        string k = key.ToString();

        if (k == "VS_VERSION_INFO")
        {
            if (valueLength >= 52 && p + 52 <= length && BinaryPrimitives.ReadUInt32LittleEndian(b[p..]) == 0xFEEF04BD)
            {
                result["FixedFileVersion"] = Ver(BinaryPrimitives.ReadUInt32LittleEndian(b[(p + 8)..]), BinaryPrimitives.ReadUInt32LittleEndian(b[(p + 12)..]));
                result["FixedProductVersion"] = Ver(BinaryPrimitives.ReadUInt32LittleEndian(b[(p + 16)..]), BinaryPrimitives.ReadUInt32LittleEndian(b[(p + 20)..]));
            }
            p = (p + valueLength + 3) & ~3;
            Children(b[..length], p, result, depth);
        }
        else if (depth == 1 && k == "StringFileInfo")
        {
            Children(b[..length], p, result, depth);          // -> StringTable blocks
        }
        else if (depth == 2)
        {
            Children(b[..length], p, result, depth);          // StringTable "040904b0" -> String blocks
        }
        else if (depth == 3 && type == 1)
        {
            // String: value is valueLength UTF-16 characters (including the terminator).
            int chars = Math.Min(valueLength, (length - p) / 2);
            if (chars > 0)
            {
                var v = Encoding.Unicode.GetString(b.Slice(p, chars * 2)).TrimEnd('\0').Trim();
                if (v.Length > 0) result.TryAdd(k, v);
            }
        }
    }

    static void Children(ReadOnlySpan<byte> b, int p, Dictionary<string, string> result, int depth)
    {
        while (p + 6 <= b.Length)
        {
            int len = BinaryPrimitives.ReadUInt16LittleEndian(b[p..]);
            if (len < 6 || p + len > b.Length) break;
            ParseVersionBlock(b.Slice(p, len), result, depth + 1);
            p = (p + len + 3) & ~3;
        }
    }

    static string Ver(uint ms, uint ls) => $"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}";

    // ------------------------------------------------------------ Authenticode image hash

    /// <summary>
    /// The Authenticode digest of the image: the whole file except the checksum field, the
    /// certificate-table directory entry and the certificate table itself. This is what an
    /// Authenticode signature signs, so comparing it detects modified files.
    /// </summary>
    public byte[] AuthenticodeHash(HashAlgorithmName alg)
    {
        using var h = IncrementalHash.CreateHash(alg);
        var cert = Directories.Length > 4 ? Directories[4] : default;
        long end = _data.Length;
        long certStart = cert.Rva != 0 && cert.Rva < end ? cert.Rva : end;   // the security directory holds a file offset
        long certEnd = Math.Min(end, certStart + cert.Size);
        void Add(long from, long to) { if (to > from) h.AppendData(_data, (int)from, (int)(to - from)); }
        Add(0, ChecksumOffset);
        Add(ChecksumOffset + 4, CertDirectoryEntryOffset);
        Add(CertDirectoryEntryOffset + 8, certStart);
        Add(certEnd, end);
        return h.GetHashAndReset();
    }

    // ------------------------------------------------------------ helpers

    string? AsciiAt(long off)
    {
        if (off < 0 || off >= _data.Length) return null;
        int end = Array.IndexOf(_data, (byte)0, (int)off, (int)Math.Min(512, _data.Length - off));
        if (end < 0) return null;
        return Encoding.ASCII.GetString(_data, (int)off, end - (int)off);
    }

    static ushort U16(byte[] d, int o) => o + 2 <= d.Length ? BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(o)) : (ushort)0;
    static uint U32(byte[] d, int o) => o + 4 <= d.Length ? BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(o)) : 0;
}
