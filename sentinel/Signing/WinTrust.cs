using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using static Sentinel.Platform.Windows.Native;

namespace Sentinel.Signing;

/// <summary>
/// Full Windows signature verification with WinVerifyTrust, the same check Process Explorer's
/// "Verify Signatures" and Sigcheck use: file hash, certificate chain, usage and timestamps.
/// Runs offline (no revocation checks, cached URL retrieval only) so it never touches the network.
/// </summary>
[SupportedOSPlatform("windows")]
internal static unsafe class WinTrust
{
    static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_FILE_INFO { public uint cbStruct; public IntPtr pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct; public uint dwCatalogVersion; public IntPtr pcwszCatalogFilePath; public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath; public IntPtr hMemberFile; public IntPtr pbCalculatedFileHash; public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext; public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice;
        public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pInfo; public uint dwStateAction;
        public IntPtr hWVTStateData; public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll")] static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0, WTD_CHOICE_FILE = 1, WTD_CHOICE_CATALOG = 2;
    const uint WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2;
    const uint WTD_REVOCATION_CHECK_NONE = 0x10, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

    const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100), TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003),
        TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001), TRUST_E_BAD_DIGEST = unchecked((int)0x80096010),
        CERT_E_EXPIRED = unchecked((int)0x800B0101);

    /// <summary>Null when WinVerifyTrust is unavailable (the caller then falls back to the chain-only check).</summary>
    public static TrustResult? Evaluate(FileSignature sig)
    {
        if (sig.ReadPath == null) return null;
        string signer = sig.Blocks.SelectMany(b => b.Info.AllSigners()).Select(s => s.Certificate)
            .FirstOrDefault(c => c != null)?.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false) ?? "";
        try
        {
            int hr;
            string how;
            if (sig.Blocks.Any(b => b.Source == "authenticode"))
            {
                hr = VerifyFile(sig.ReadPath);
                how = "embedded signature";
            }
            else if (sig.Blocks.FirstOrDefault(b => b.Source == "catalog") is { } cat)
            {
                hr = VerifyCatalog(sig.ReadPath, out var catalog);
                how = $"catalog {Path.GetFileName(catalog ?? cat.CatalogPath ?? "")}";
            }
            else return null; // not a PE signature WinVerifyTrust understands (kernel module, bare PKCS#7)

            string message = hr == 0 ? "" : new Win32Exception(hr).Message;
            return hr switch
            {
                0 => new TrustResult(SigState.Trusted, signer, $"verified by WinVerifyTrust ({how})"),
                TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN
                    => new TrustResult(SigState.Unsigned, "", message),
                TRUST_E_BAD_DIGEST => new TrustResult(SigState.HashMismatch, signer, "file was modified after signing: " + message),
                CERT_E_EXPIRED => new TrustResult(SigState.Expired, signer, message),
                _ => new TrustResult(SigState.Untrusted, signer, $"0x{hr:X8}: {message}"),
            };
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
    }

    static WINTRUST_DATA NewData(uint choice, IntPtr info) => new()
    {
        cbStruct = (uint)sizeof(WINTRUST_DATA),
        dwUIChoice = WTD_UI_NONE,
        fdwRevocationChecks = WTD_REVOKE_NONE,
        dwUnionChoice = choice,
        pInfo = info,
        dwStateAction = WTD_STATEACTION_VERIFY,
        dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
    };

    static int Run(ref WINTRUST_DATA data)
    {
        var action = GenericVerifyV2;
        int hr = WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref data);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref data);
        return hr;
    }

    static int VerifyFile(string path)
    {
        var name = Marshal.StringToHGlobalUni(path);
        try
        {
            var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)sizeof(WINTRUST_FILE_INFO), pcwszFilePath = name };
            var data = NewData(WTD_CHOICE_FILE, (IntPtr)(&fi));
            return Run(ref data);
        }
        finally { Marshal.FreeHGlobal(name); }
    }

    /// <summary>Find the catalog for the file (SHA-256 then SHA-1 member hash) and verify the file against it.</summary>
    static int VerifyCatalog(string path, out string? catalogPath)
    {
        catalogPath = null;
        int last = TRUST_E_NOSIGNATURE;
        byte* hash = stackalloc byte[128];
        foreach (var alg in new[] { "SHA256", null })
        {
            IntPtr admin;
            bool ok;
            try { ok = alg != null ? CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, alg, IntPtr.Zero, 0) : CryptCATAdminAcquireContext(out admin, IntPtr.Zero, 0); }
            catch (EntryPointNotFoundException) { continue; }
            if (!ok) continue;
            try
            {
                using var fh = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                uint cb = 128;
                bool hashed = alg != null
                    ? CryptCATAdminCalcHashFromFileHandle2(admin, fh.DangerousGetHandle(), ref cb, hash, 0)
                    : CryptCATAdminCalcHashFromFileHandle(fh.DangerousGetHandle(), ref cb, hash, 0);
                if (!hashed) continue;
                IntPtr prev = IntPtr.Zero;
                var ctx = CryptCATAdminEnumCatalogFromHash(admin, hash, cb, 0, ref prev);
                if (ctx == IntPtr.Zero) continue;
                try
                {
                    var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = "" };
                    if (!CryptCATCatalogInfoFromContext(ctx, ref ci, 0)) continue;
                    catalogPath = ci.wszCatalogFile;

                    var tag = Convert.ToHexString(new ReadOnlySpan<byte>(hash, (int)cb));
                    var pCat = Marshal.StringToHGlobalUni(catalogPath);
                    var pTag = Marshal.StringToHGlobalUni(tag);
                    var pMember = Marshal.StringToHGlobalUni(path);
                    try
                    {
                        var info = new WINTRUST_CATALOG_INFO
                        {
                            cbStruct = (uint)sizeof(WINTRUST_CATALOG_INFO),
                            pcwszCatalogFilePath = pCat, pcwszMemberTag = pTag, pcwszMemberFilePath = pMember,
                            hMemberFile = fh.DangerousGetHandle(), pbCalculatedFileHash = (IntPtr)hash, cbCalculatedFileHash = cb,
                            hCatAdmin = admin,
                        };
                        var data = NewData(WTD_CHOICE_CATALOG, (IntPtr)(&info));
                        last = Run(ref data);
                        if (last == 0) return 0;
                    }
                    finally { Marshal.FreeHGlobal(pCat); Marshal.FreeHGlobal(pTag); Marshal.FreeHGlobal(pMember); }
                }
                finally { CryptCATAdminReleaseCatalogContext(admin, ctx, 0); }
            }
            finally { CryptCATAdminReleaseContext(admin, 0); }
        }
        return last;
    }
}
