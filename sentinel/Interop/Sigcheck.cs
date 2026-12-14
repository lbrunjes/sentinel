using System.Globalization;
using System.Text;
using Sentinel.Signing;

namespace Sentinel.Interop;

/// <summary>
/// Output in the shape of Sysinternals Sigcheck's CSV mode (<c>sigcheck -c</c>, with <c>-h</c> for hashes),
/// so existing spreadsheets and scripts that consume Sigcheck output can consume sentinel's.
/// </summary>
public static class Sigcheck
{
    public static readonly string[] Columns =
        { "Path", "Verified", "Date", "Publisher", "Company", "Description", "Product", "Product Version", "File Version", "Machine Type" };
    public static readonly string[] HashColumns = { "MD5", "SHA1", "PESHA1", "PESHA256", "SHA256", "IMP" };

    public static string Header(bool hashes) => Row(hashes ? Columns.Concat(HashColumns) : Columns);

    public static string Line(string display, FileSignature sig, TrustResult trust, FileMeta meta, bool hashes)
    {
        var date = sig.Blocks.Select(b => b.Info.SigningTime).FirstOrDefault(t => t != null) ?? meta.LinkTime;
        var cells = new List<string?>
        {
            display,
            // A readable file in a format that cannot carry a signature is simply unsigned to Sigcheck.
            trust.State == SigState.NotAccessible && sig.Format == "unknown" && meta.Error == null ? "Unsigned" : Verified(trust),
            date == null ? null : FormatDate(date.Value.ToLocalTime()),
            trust.Signer.Length > 0 ? trust.Signer : null,
            meta.Company, meta.Description, meta.Product, meta.ProductVersion, meta.FileVersion,
            meta.IsPe ? meta.MachineType : null,
        };
        if (hashes)
            cells.AddRange(new[] { meta.Md5, meta.Sha1, meta.PeSha1, meta.PeSha256, meta.Sha256, meta.ImpHash }
                .Select(h => h?.ToUpperInvariant()));
        return Row(cells.Select(c => string.IsNullOrEmpty(c) ? "n/a" : c));
    }

    /// <summary>Sigcheck prints "Signed", "Unsigned", or the reason verification failed.</summary>
    public static string Verified(TrustResult t) => t.State switch
    {
        SigState.Trusted => "Signed",
        SigState.Unsigned => "Unsigned",
        SigState.NotAccessible => t.Detail.Length > 0 ? t.Detail : "Unable to read file",
        SigState.HashMismatch => "The digital signature of the object did not verify.",
        SigState.Expired => t.Detail.Length > 0 ? t.Detail : "A required certificate is not within its validity period.",
        _ => t.Detail.Length > 0 ? t.Detail : t.Label,
    };

    /// <summary>Sigcheck's date format, e.g. "11:08 PM 6/12/2023".</summary>
    public static string FormatDate(DateTime t) => t.ToString("h:mm tt M/d/yyyy", CultureInfo.InvariantCulture);

    static string Row(IEnumerable<string> cells)
    {
        var sb = new StringBuilder();
        foreach (var c in cells)
        {
            if (sb.Length > 0) sb.Append(',');
            sb.Append('"').Append(c.Replace("\"", "\"\"")).Append('"');
        }
        return sb.ToString();
    }
}
