using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

namespace Sentinel.Signing;

/// <summary>Identifies who produced a signature (SignerInfo.sid) and the certificate it resolved to, if embedded.</summary>
public sealed class SignerId
{
    public byte[]? IssuerRaw { get; init; }
    public byte[]? SerialRaw { get; init; }
    public byte[]? SubjectKeyId { get; init; }
    public string DigestAlgorithm { get; init; } = "";
    public X509Certificate2? Certificate { get; set; }
    /// <summary>PKCS#9 signingTime signed attribute (present on legacy timestamp countersignatures).</summary>
    public DateTime? SigningTime { get; init; }

    public string Issuer
    {
        get
        {
            if (IssuerRaw == null) return "";
            try { return new X500DistinguishedName(IssuerRaw).Name; } catch { return Convert.ToHexString(IssuerRaw); }
        }
    }

    public string Serial => SerialRaw == null ? "" : Convert.ToHexString(Pkcs7.TrimLeadingZeros(SerialRaw));

    public string Describe() => SubjectKeyId != null
        ? $"subjectKeyId {Convert.ToHexString(SubjectKeyId)}"
        : $"issuer \"{Issuer}\" serial {Serial}";
}

/// <summary>The parts of a CMS/PKCS#7 SignedData structure that matter for certificate extraction.</summary>
public sealed class Pkcs7Info
{
    public string ContentType { get; set; } = "";
    public List<X509Certificate2> Certificates { get; } = new();
    public List<SignerId> Signers { get; } = new();
    /// <summary>Legacy Authenticode timestamps (PKCS#9 countersignature); certificates live in the outer set.</summary>
    public List<SignerId> CounterSigners { get; } = new();
    /// <summary>RFC 3161 timestamp tokens (each a SignedData of its own).</summary>
    public List<Pkcs7Info> Timestamps { get; } = new();
    /// <summary>Additional Authenticode signatures (dual SHA-1/SHA-256 signing).</summary>
    public List<Pkcs7Info> Nested { get; } = new();
    /// <summary>Authenticode: the image digest the signature covers (SpcIndirectDataContent.messageDigest).</summary>
    public byte[]? ImageDigest { get; set; }
    public string? ImageDigestAlgorithm { get; set; }
    /// <summary>RFC 3161 token: the time asserted by the timestamp authority.</summary>
    public DateTime? TimestampTime { get; set; }

    /// <summary>When the file was signed, according to its timestamp (or a signing-time attribute).</summary>
    public DateTime? SigningTime =>
        Timestamps.Select(t => t.TimestampTime).FirstOrDefault(t => t.HasValue)
        ?? CounterSigners.Select(c => c.SigningTime).FirstOrDefault(t => t.HasValue)
        ?? Signers.Select(c => c.SigningTime).FirstOrDefault(t => t.HasValue);

    public string ContentDescription => ContentType switch
    {
        Pkcs7.OidSpcIndirectData => "Authenticode",
        Pkcs7.OidCtl => "catalog (CTL)",
        Pkcs7.OidData => "data",
        Pkcs7.OidTstInfo => "timestamp token",
        _ => ContentType,
    };

    /// <summary>Every certificate with the role it plays. Roles: signer, chain, timestamp-signer, timestamp-chain, nested-*.</summary>
    public IEnumerable<(X509Certificate2 Cert, string Role)> AllCertificates(string prefix = "")
    {
        foreach (var c in Certificates)
        {
            string role = Signers.Any(s => ReferenceEquals(s.Certificate, c)) ? "signer"
                : CounterSigners.Any(s => ReferenceEquals(s.Certificate, c)) ? "timestamp-signer"
                : "chain";
            yield return (c, prefix + role);
        }
        foreach (var t in Timestamps)
            foreach (var x in t.AllCertificates(prefix + "timestamp-"))
                yield return (x.Cert, x.Role.Replace("timestamp-timestamp-", "timestamp-"));
        foreach (var n in Nested)
            foreach (var x in n.AllCertificates(prefix + "nested-"))
                yield return x;
    }

    /// <summary>All signers in this structure and its nested signatures (not timestamps).</summary>
    public IEnumerable<SignerId> AllSigners()
    {
        foreach (var s in Signers) yield return s;
        foreach (var n in Nested)
            foreach (var s in n.AllSigners()) yield return s;
    }
}

/// <summary>Minimal CMS SignedData reader built on System.Formats.Asn1 (no external crypto packages).</summary>
public static class Pkcs7
{
    public const string OidSignedData = "1.2.840.113549.1.7.2";
    public const string OidData = "1.2.840.113549.1.7.1";
    public const string OidSpcIndirectData = "1.3.6.1.4.1.311.2.1.4";
    public const string OidCtl = "1.3.6.1.4.1.311.10.1";
    public const string OidTstInfo = "1.2.840.113549.1.9.16.1.4";
    const string OidNestedSignature = "1.3.6.1.4.1.311.2.4.1";
    const string OidRfc3161Timestamp = "1.3.6.1.4.1.311.3.3.1";
    const string OidCounterSignature = "1.2.840.113549.1.9.6";

    const string OidSigningTime = "1.2.840.113549.1.9.5";
    static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);

    /// <summary>
    /// eContent: Authenticode puts SpcIndirectDataContent directly in [0]; everything else (TSTInfo,
    /// data) wraps it in an OCTET STRING.
    /// </summary>
    static void ReadEncapsulatedContent(AsnReader content, Pkcs7Info info)
    {
        try
        {
            var tag = content.PeekTag();
            if (info.ContentType == OidSpcIndirectData && tag.HasSameClassAndValue(Asn1Tag.Sequence))
            {
                // SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo }
                var spc = content.ReadSequence();
                spc.ReadEncodedValue();
                var digestInfo = spc.ReadSequence();
                var alg = digestInfo.ReadSequence();
                info.ImageDigestAlgorithm = DigestName(alg.ReadObjectIdentifier());
                info.ImageDigest = digestInfo.ReadOctetString();
            }
            else if (info.ContentType == OidTstInfo && tag.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
            {
                // TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime GeneralizedTime, ... }
                var tst = new AsnReader(content.ReadOctetString(), AsnEncodingRules.BER).ReadSequence();
                tst.ReadEncodedValue();
                tst.ReadEncodedValue();
                tst.ReadEncodedValue();
                tst.ReadEncodedValue();
                info.TimestampTime = tst.ReadGeneralizedTime().LocalDateTime;
            }
        }
        catch { /* content is informational only */ }
    }

    static DateTime ReadTime(AsnReader r) =>
        r.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? r.ReadUtcTime().LocalDateTime : r.ReadGeneralizedTime().LocalDateTime;
    static readonly Asn1Tag Context1 = new(TagClass.ContextSpecific, 1);

    public static Pkcs7Info Parse(ReadOnlyMemory<byte> data) => Parse(data, 0);

    static Pkcs7Info Parse(ReadOnlyMemory<byte> data, int depth)
    {
        var info = new Pkcs7Info();
        var reader = new AsnReader(data, AsnEncodingRules.BER);
        var contentInfo = reader.ReadSequence();
        var type = contentInfo.ReadObjectIdentifier();
        if (type != OidSignedData) throw new FormatException($"not a PKCS#7 SignedData structure (content type {type})");
        var explicitContent = contentInfo.ReadSequence(Context0);
        var sd = explicitContent.ReadSequence();

        sd.ReadEncodedValue();                    // version
        sd.ReadEncodedValue();                    // digestAlgorithms
        var encap = sd.ReadSequence();
        info.ContentType = encap.ReadObjectIdentifier();
        if (encap.HasData) ReadEncapsulatedContent(encap.ReadSequence(Context0), info);

        if (sd.HasData && sd.PeekTag().HasSameClassAndValue(Context0))
        {
            var set = sd.ReadSetOf(skipSortOrderValidation: true, expectedTag: Context0);
            while (set.HasData)
            {
                var tag = set.PeekTag();
                var enc = set.ReadEncodedValue();
                if (!tag.HasSameClassAndValue(Asn1Tag.Sequence)) continue; // attribute certs etc.
                try { info.Certificates.Add(X509CertificateLoader.LoadCertificate(enc.Span)); }
                catch { /* skip malformed certificate */ }
            }
        }
        if (sd.HasData && sd.PeekTag().HasSameClassAndValue(Context1))
            sd.ReadEncodedValue();                // crls

        if (sd.HasData)
        {
            var signers = sd.ReadSetOf(skipSortOrderValidation: true);
            while (signers.HasData)
                info.Signers.Add(ReadSignerInfo(signers.ReadSequence(), info, depth));
        }

        foreach (var s in info.Signers) s.Certificate = FindCertificate(info.Certificates, s);
        foreach (var s in info.CounterSigners) s.Certificate = FindCertificate(info.Certificates, s);
        return info;
    }

    static SignerId ReadSignerInfo(AsnReader si, Pkcs7Info owner, int depth)
    {
        si.ReadEncodedValue(); // version
        byte[]? issuer = null, serial = null, ski = null;
        if (si.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var ias = si.ReadSequence();
            issuer = ias.ReadEncodedValue().ToArray();
            serial = ias.ReadIntegerBytes().ToArray();
        }
        else
        {
            ski = si.ReadOctetString(Context0);
        }

        var digest = si.ReadSequence().ReadObjectIdentifier();
        DateTime? signingTime = null;
        if (si.HasData && si.PeekTag().HasSameClassAndValue(Context0))
        {
            var signed = si.ReadSetOf(skipSortOrderValidation: true, expectedTag: Context0);
            while (signed.HasData)
            {
                var attr = signed.ReadSequence();
                var oid = attr.ReadObjectIdentifier();
                var values = attr.ReadSetOf(skipSortOrderValidation: true);
                if (oid == OidSigningTime && values.HasData)
                {
                    try { signingTime = ReadTime(values); } catch { }
                }
            }
        }
        si.ReadEncodedValue();  // signatureAlgorithm
        si.ReadEncodedValue();  // signature

        if (si.HasData && si.PeekTag().HasSameClassAndValue(Context1))
        {
            var attrs = si.ReadSetOf(skipSortOrderValidation: true, expectedTag: Context1);
            while (attrs.HasData)
            {
                var attr = attrs.ReadSequence();
                var oid = attr.ReadObjectIdentifier();
                var values = attr.ReadSetOf(skipSortOrderValidation: true);
                while (values.HasData)
                {
                    var value = values.ReadEncodedValue();
                    if (depth > 4) continue;
                    try
                    {
                        switch (oid)
                        {
                            case OidNestedSignature: owner.Nested.Add(Parse(value, depth + 1)); break;
                            case OidRfc3161Timestamp: owner.Timestamps.Add(Parse(value, depth + 1)); break;
                            case OidCounterSignature:
                                owner.CounterSigners.Add(ReadSignerInfo(new AsnReader(value, AsnEncodingRules.BER).ReadSequence(), owner, depth + 1));
                                break;
                        }
                    }
                    catch { /* tolerate a malformed unsigned attribute */ }
                }
            }
        }

        return new SignerId { IssuerRaw = issuer, SerialRaw = serial, SubjectKeyId = ski, DigestAlgorithm = DigestName(digest), SigningTime = signingTime };
    }

    internal static X509Certificate2? FindCertificate(IEnumerable<X509Certificate2> certs, SignerId id)
    {
        foreach (var c in certs)
        {
            if (id.SerialRaw != null && id.IssuerRaw != null)
            {
                if (!TrimLeadingZeros(c.SerialNumberBytes.Span).SequenceEqual(TrimLeadingZeros(id.SerialRaw))) continue;
                if (c.IssuerName.RawData.AsSpan().SequenceEqual(id.IssuerRaw) || c.IssuerName.Name == id.Issuer) return c;
            }
            else if (id.SubjectKeyId != null)
            {
                foreach (var ext in c.Extensions)
                    if (ext is X509SubjectKeyIdentifierExtension skiExt && skiExt.SubjectKeyIdentifierBytes.Span.SequenceEqual(id.SubjectKeyId))
                        return c;
            }
        }
        return null;
    }

    internal static ReadOnlySpan<byte> TrimLeadingZeros(ReadOnlySpan<byte> b)
    {
        int i = 0;
        while (i < b.Length - 1 && b[i] == 0) i++;
        return b[i..];
    }

    internal static byte[] TrimLeadingZeros(byte[] b) => TrimLeadingZeros(b.AsSpan()).ToArray();

    public static string DigestName(string oid) => oid switch
    {
        "1.2.840.113549.2.5" => "md5",
        "1.3.14.3.2.26" => "sha1",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.16.840.1.101.3.4.2.2" => "sha384",
        "2.16.840.1.101.3.4.2.3" => "sha512",
        "2.16.840.1.101.3.4.2.4" => "sha224",
        "2.16.840.1.101.3.4.2.8" => "sha3-256",
        _ => oid,
    };
}
