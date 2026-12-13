using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sentinel.Signing;

public enum SigState
{
    /// <summary>Not evaluated yet.</summary>
    Pending,
    /// <summary>No executable path, or the file could not be read.</summary>
    NotAccessible,
    Unsigned,
    /// <summary>Signed, but the signer's certificate is not embedded (e.g. Linux kernel modules).</summary>
    SignedNoCertificate,
    /// <summary>Signed and the signer chains to a root in the local trust store.</summary>
    Trusted,
    /// <summary>Signed with a certificate that has expired and the signature carries no timestamp.</summary>
    Expired,
    /// <summary>Signed, but the chain does not reach a trusted root (self-signed, unknown CA, wrong usage...).</summary>
    Untrusted,
}

public sealed record TrustResult(SigState State, string Signer, string Detail)
{
    public static readonly TrustResult Pending = new(SigState.Pending, "", "");

    /// <summary>Short label for table cells.</summary>
    public string Label => State switch
    {
        SigState.Pending => "…",
        SigState.NotAccessible => "n/a",
        SigState.Unsigned => "unsigned",
        SigState.SignedNoCertificate => "signed*",
        SigState.Trusted => "trusted",
        SigState.Expired => "expired",
        SigState.Untrusted => "untrusted",
        _ => "?",
    };

    /// <summary>Sort rank: problems first.</summary>
    public int Rank => State switch
    {
        SigState.Untrusted => 0,
        SigState.Expired => 1,
        SigState.Unsigned => 2,
        SigState.SignedNoCertificate => 3,
        SigState.NotAccessible => 4,
        SigState.Trusted => 5,
        _ => 6,
    };
}

/// <summary>
/// Decides whether a file's signing certificate chains to a root in the local trust store
/// (Windows certificate store; OpenSSL store on Linux). This checks the certificate chain only:
/// the file's hash is not compared with the signed digest.
/// </summary>
public static class TrustEvaluator
{
    const string CodeSigningEku = "1.3.6.1.5.5.7.3.3";
    static readonly ConcurrentDictionary<string, (bool Trusted, bool TimeInvalid, string Detail)> ChainCache = new();

    public static TrustResult Evaluate(FileSignature sig)
    {
        if (!sig.IsSigned)
        {
            bool unreadable = sig.Note != null && (sig.Format == "unknown" || sig.Note.Contains("denied", StringComparison.OrdinalIgnoreCase));
            return new TrustResult(unreadable ? SigState.NotAccessible : SigState.Unsigned, "", sig.Note ?? "");
        }

        TrustResult? best = null;
        foreach (var block in sig.Blocks)
        {
            var pool = block.Info.AllCertificates().Select(c => c.Cert).ToList();
            bool timestamped = HasTimestamp(block.Info);
            foreach (var signer in block.Info.AllSigners())
            {
                TrustResult r;
                if (signer.Certificate is not { } cert)
                    r = new TrustResult(SigState.SignedNoCertificate, signer.Describe(), "signer certificate is not embedded in the file");
                else
                {
                    var (trusted, timeInvalid, detail) = Chain(cert, pool);
                    var name = cert.GetNameInfo(X509NameType.SimpleName, false);
                    if (!trusted) r = new TrustResult(SigState.Untrusted, name, detail);
                    else if (timeInvalid && !timestamped)
                        r = new TrustResult(SigState.Expired, name, $"certificate valid {cert.NotBefore:yyyy-MM-dd} to {cert.NotAfter:yyyy-MM-dd} and the signature has no timestamp");
                    else r = new TrustResult(SigState.Trusted, name, timeInvalid ? "chain trusted; certificate has expired but the signature is timestamped" : "chain trusted");
                }
                if (best == null || Better(r, best)) best = r;
            }
        }
        return best ?? new TrustResult(SigState.Untrusted, "", "no signer found");
    }

    /// <summary>Trusted beats expired beats signed-without-certificate beats untrusted.</summary>
    static bool Better(TrustResult a, TrustResult b) => Score(a.State) > Score(b.State);

    static int Score(SigState s) => s switch
    {
        SigState.Trusted => 4,
        SigState.Expired => 3,
        SigState.SignedNoCertificate => 2,
        SigState.Untrusted => 1,
        _ => 0,
    };

    static bool HasTimestamp(Pkcs7Info info) =>
        info.Timestamps.Count > 0 || info.CounterSigners.Count > 0;

    static (bool Trusted, bool TimeInvalid, string Detail) Chain(X509Certificate2 leaf, List<X509Certificate2> embedded)
    {
        var key = leaf.Thumbprint + ":" + string.Join(",", embedded.Select(c => c.Thumbprint).Order());
        return ChainCache.GetOrAdd(key, _ =>
        {
            try
            {
                using var chain = new X509Chain();
                var p = chain.ChainPolicy;
                p.RevocationMode = X509RevocationMode.NoCheck;  // offline: never contact the network
                p.DisableCertificateDownloads = true;
                // Expiry is judged separately: a timestamped signature outlives its certificate.
                p.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid | X509VerificationFlags.IgnoreCtlNotTimeValid;
                p.ApplicationPolicy.Add(new Oid(CodeSigningEku));
                p.ExtraStore.AddRange(embedded.ToArray());
                bool ok = chain.Build(leaf);
                bool timeInvalid = DateTime.Now > leaf.NotAfter || DateTime.Now < leaf.NotBefore;
                string detail = ok ? "chain trusted"
                    : string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim()).Where(s => s.Length > 0).Distinct());
                if (!ok && detail.Length == 0) detail = string.Join(", ", chain.ChainStatus.Select(s => s.Status));
                var root = chain.ChainElements.Count > 0 ? chain.ChainElements[^1].Certificate.GetNameInfo(X509NameType.SimpleName, false) : "";
                if (ok && root.Length > 0) detail += $" (root: {root})";
                return (ok, timeInvalid, detail);
            }
            catch (CryptographicException ex) { return (false, false, ex.Message); }
        });
    }
}

/// <summary>
/// Evaluates executables on a background thread and caches results by path, size and modification
/// time, so the process list can show signature state without blocking.
/// </summary>
public sealed class SignatureStatusCache : IDisposable
{
    readonly ConcurrentDictionary<string, TrustResult> _results = new();
    readonly BlockingCollection<(string Key, string ReadPath, string Display)> _queue = new();
    readonly ConcurrentDictionary<string, byte> _queued = new();
    readonly Thread _worker;
    int _version;

    public SignatureStatusCache()
    {
        _worker = new Thread(Work) { IsBackground = true, Name = "sentinel-signatures", Priority = ThreadPriority.BelowNormal };
        _worker.Start();
    }

    /// <summary>Changes whenever a new result is available.</summary>
    public int Version => Volatile.Read(ref _version);

    /// <summary>Returns the cached result, or Pending after queueing the file for evaluation.</summary>
    public TrustResult Get(string? readPath, string? displayPath)
    {
        if (readPath == null) return new TrustResult(SigState.NotAccessible, "", "executable not accessible");
        string key;
        try
        {
            var fi = new FileInfo(readPath);
            key = $"{displayPath ?? readPath}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}";
        }
        catch { return new TrustResult(SigState.NotAccessible, "", "executable not accessible"); }

        if (_results.TryGetValue(key, out var r)) return r;
        if (_queued.TryAdd(key, 0)) _queue.Add((key, readPath, displayPath ?? readPath));
        return TrustResult.Pending;
    }

    /// <summary>Synchronous evaluation (command-line use).</summary>
    public static TrustResult EvaluateNow(string? readPath, string? displayPath)
    {
        if (readPath == null) return new TrustResult(SigState.NotAccessible, "", "executable not accessible");
        try { return TrustEvaluator.Evaluate(SignatureReader.Read(readPath, displayPath)); }
        catch (Exception ex) { return new TrustResult(SigState.NotAccessible, "", ex.Message); }
    }

    void Work()
    {
        foreach (var (key, readPath, display) in _queue.GetConsumingEnumerable())
        {
            _results[key] = EvaluateNow(readPath, display);
            Interlocked.Increment(ref _version);
        }
    }

    public void Dispose() => _queue.CompleteAdding();
}
