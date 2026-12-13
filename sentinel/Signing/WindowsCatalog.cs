using System.Collections.Concurrent;
using System.Runtime.Versioning;
using Sentinel.Platform.Windows;
using static Sentinel.Platform.Windows.Native;

namespace Sentinel.Signing;

/// <summary>
/// Most Windows system binaries carry no embedded signature: their hash is listed in a signed
/// catalog (.cat) under System32\CatRoot. This asks the OS which catalog covers a file and then
/// extracts the certificates from that catalog.
/// </summary>
[SupportedOSPlatform("windows")]
internal static unsafe class WindowsCatalog
{
    static readonly ConcurrentDictionary<string, Pkcs7Info?> CatalogCache = new(StringComparer.OrdinalIgnoreCase);

    public static SignatureBlock? Lookup(string path)
    {
        var catalog = FindCatalog(path, "SHA256") ?? FindCatalog(path, null);
        if (catalog == null) return null;
        var info = CatalogCache.GetOrAdd(catalog, static c =>
        {
            try { return Pkcs7.Parse(File.ReadAllBytes(c)); } catch { return null; }
        });
        return info == null ? null : new SignatureBlock { Source = "catalog", CatalogPath = catalog, Info = info };
    }

    static string? FindCatalog(string path, string? hashAlgorithm)
    {
        IntPtr admin;
        bool ok = hashAlgorithm != null
            ? SafeAcquire2(out admin, hashAlgorithm)
            : CryptCATAdminAcquireContext(out admin, IntPtr.Zero, 0);
        if (!ok) return null;
        try
        {
            using var fh = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte* hash = stackalloc byte[128];
            uint cb = 128;
            var raw = fh.DangerousGetHandle();
            bool hashed = hashAlgorithm != null
                ? CryptCATAdminCalcHashFromFileHandle2(admin, raw, ref cb, hash, 0)
                : CryptCATAdminCalcHashFromFileHandle(raw, ref cb, hash, 0);
            if (!hashed) return null;

            IntPtr prev = IntPtr.Zero;
            var ctx = CryptCATAdminEnumCatalogFromHash(admin, hash, cb, 0, ref prev);
            if (ctx == IntPtr.Zero) return null;
            try
            {
                var info = new CATALOG_INFO { cbStruct = (uint)System.Runtime.InteropServices.Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = "" };
                return CryptCATCatalogInfoFromContext(ctx, ref info, 0) ? info.wszCatalogFile : null;
            }
            finally { CryptCATAdminReleaseCatalogContext(admin, ctx, 0); }
        }
        finally { CryptCATAdminReleaseContext(admin, 0); }
    }

    static bool SafeAcquire2(out IntPtr admin, string alg)
    {
        // CryptCATAdminAcquireContext2 exists on Windows 8 and later.
        try { return CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, alg, IntPtr.Zero, 0); }
        catch (EntryPointNotFoundException) { admin = IntPtr.Zero; return false; }
    }
}
