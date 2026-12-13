using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sentinel.Signing;

/// <summary>A file to examine: the path shown in reports and the path actually opened (they differ for /proc/PID/exe).</summary>
public sealed record FileTarget(string Display, string ReadPath)
{
    public static FileTarget Of(string path) => new(path, path);
}

public sealed class CertExportOptions
{
    public string OutputDirectory { get; init; } = ".";
    /// <summary>Also add issuers/roots found in the local trust store (X509Chain, offline).</summary>
    public bool CompleteChain { get; init; }
    public bool UseCatalog { get; init; } = true;
}

public sealed class CertExportResult
{
    public string OutputDirectory { get; init; } = "";
    public int FilesScanned { get; set; }
    public int FilesSigned { get; set; }
    public int UniqueCertificates { get; set; }
    public override string ToString() =>
        $"{FilesScanned} files scanned, {FilesSigned} signed, {UniqueCertificates} unique certificates -> {OutputDirectory}";
}

/// <summary>
/// Writes every certificate involved in signing a set of files:
///   certs/&lt;sha1&gt;_&lt;name&gt;.pem   one PEM per unique certificate
///   all-certificates.pem       bundle of all of them
///   certificates.csv           one row per certificate (subject, issuer, validity, roles, number of files)
///   files.csv                  one row per (file, certificate, role), plus a row for each unsigned file
/// </summary>
public static class CertExporter
{
    sealed class CertRecord
    {
        public required X509Certificate2 Cert;
        public readonly HashSet<string> Roles = new();
        public readonly HashSet<string> Files = new(StringComparer.Ordinal);
        public string FileName = "";
    }

    public static CertExportResult Export(IEnumerable<FileTarget> targets, CertExportOptions opt,
        Action<int, string>? progress = null, CancellationToken ct = default)
    {
        var outDir = Path.GetFullPath(opt.OutputDirectory);
        var certDir = Path.Combine(outDir, "certs");
        Directory.CreateDirectory(certDir);

        var result = new CertExportResult { OutputDirectory = outDir };
        var certs = new Dictionary<string, CertRecord>(StringComparer.OrdinalIgnoreCase);
        var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

        using var files = new StreamWriter(Path.Combine(outDir, "files.csv"), false, new UTF8Encoding(false));
        files.WriteLine("file,status,format,source,catalog,role,digest,sha1_thumbprint,subject,issuer,serial,not_before,not_after,note");

        foreach (var target in targets)
        {
            ct.ThrowIfCancellationRequested();
            if (!seen.Add(target.Display)) continue;
            result.FilesScanned++;
            progress?.Invoke(result.FilesScanned, target.Display);

            var sig = SignatureReader.Read(target.ReadPath, target.Display, opt.UseCatalog);
            if (!sig.IsSigned)
            {
                files.WriteLine(Csv(target.Display, "unsigned", sig.Format, "", "", "", "", "", "", "", "", "", "", sig.Note ?? ""));
                continue;
            }
            result.FilesSigned++;

            foreach (var block in sig.Blocks)
            {
                var embedded = block.Info.AllCertificates().ToList();
                var digests = string.Join("+", block.Info.AllSigners().Select(s => s.DigestAlgorithm).Distinct());
                foreach (var (cert, role) in embedded)
                    Add(cert, role, block, digests);

                // Signers whose certificate is not embedded (typical for kernel modules).
                foreach (var s in block.Info.AllSigners().Where(s => s.Certificate == null))
                    files.WriteLine(Csv(target.Display, "signed", sig.Format, block.Source, block.CatalogPath ?? "", "signer (certificate not embedded)",
                        s.DigestAlgorithm, "", "", s.Issuer, s.Serial, "", "", "signing key must be found elsewhere (e.g. the kernel keyring)"));

                if (opt.CompleteChain)
                {
                    var pool = embedded.Select(e => e.Cert).ToList();
                    foreach (var s in block.Info.AllSigners().Where(s => s.Certificate != null))
                        foreach (var extra in ChainFromStore(s.Certificate!, pool))
                            Add(extra.Cert, extra.Role, block, digests);
                }
            }

            void Add(X509Certificate2 cert, string role, SignatureBlock block, string digests)
            {
                var thumb = cert.Thumbprint;
                if (!certs.TryGetValue(thumb, out var rec)) certs[thumb] = rec = new CertRecord { Cert = cert };
                rec.Roles.Add(role);
                rec.Files.Add(target.Display);
                files.WriteLine(Csv(target.Display, "signed", sig.Format, block.Source, block.CatalogPath ?? "", role, digests,
                    thumb, cert.Subject, cert.Issuer, cert.SerialNumber, Date(cert.NotBefore), Date(cert.NotAfter), ""));
            }
        }

        // One PEM per certificate plus a bundle and an index.
        using var bundle = new StreamWriter(Path.Combine(outDir, "all-certificates.pem"), false, new UTF8Encoding(false));
        using var index = new StreamWriter(Path.Combine(outDir, "certificates.csv"), false, new UTF8Encoding(false));
        index.WriteLine("sha1_thumbprint,sha256,subject,issuer,serial,not_before,not_after,self_signed,roles,file_count,pem");
        foreach (var rec in certs.Values.OrderBy(r => r.Cert.Subject, StringComparer.Ordinal))
        {
            var c = rec.Cert;
            rec.FileName = $"{c.Thumbprint}_{SafeName(c.GetNameInfo(X509NameType.SimpleName, false))}.pem";
            var pem = c.ExportCertificatePem();
            File.WriteAllText(Path.Combine(certDir, rec.FileName), pem + "\n");
            bundle.WriteLine($"# {c.Subject}");
            bundle.WriteLine(pem);
            index.WriteLine(Csv(c.Thumbprint, Convert.ToHexString(SHA256.HashData(c.RawData)), c.Subject, c.Issuer, c.SerialNumber,
                Date(c.NotBefore), Date(c.NotAfter), (c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData)).ToString().ToLowerInvariant(),
                string.Join(" ", rec.Roles.Order()), rec.Files.Count.ToString(CultureInfo.InvariantCulture), "certs/" + rec.FileName));
        }
        result.UniqueCertificates = certs.Count;
        return result;
    }

    /// <summary>Build the chain offline with the local trust store and return the certificates not already embedded.</summary>
    internal static IEnumerable<(X509Certificate2 Cert, string Role)> ChainFromStore(X509Certificate2 leaf, List<X509Certificate2> embedded)
    {
        var found = new List<(X509Certificate2, string)>();
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
            chain.ChainPolicy.ExtraStore.AddRange(embedded.ToArray());
            chain.Build(leaf);
            foreach (var el in chain.ChainElements)
            {
                if (embedded.Any(e => e.Thumbprint == el.Certificate.Thumbprint)) continue;
                bool root = el.Certificate.SubjectName.RawData.AsSpan().SequenceEqual(el.Certificate.IssuerName.RawData);
                found.Add((el.Certificate, root ? "root (trust store)" : "chain (trust store)"));
            }
        }
        catch { }
        return found;
    }

    public static string Date(DateTime d) => d.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    static string SafeName(string s)
    {
        var sb = new StringBuilder();
        foreach (var ch in s)
            sb.Append(char.IsAsciiLetterOrDigit(ch) || ch is '-' or '.' ? ch : '_');
        var name = sb.ToString().Trim('_');
        if (name.Length > 60) name = name[..60];
        return name.Length == 0 ? "cert" : name;
    }

    public static string Csv(params string[] fields)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < fields.Length; i++)
        {
            if (i > 0) sb.Append(',');
            var f = fields[i] ?? "";
            if (f.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0) sb.Append('"').Append(f.Replace("\"", "\"\"")).Append('"');
            else sb.Append(f);
        }
        return sb.ToString();
    }
}
