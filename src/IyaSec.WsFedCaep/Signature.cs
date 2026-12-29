// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace IyaSec.WsFed;

public sealed class SamlSignedXml : SignedXml
{
    public SamlSignedXml(XmlDocument document) : base(document) { }

    /// <summary>
    /// The element whose <c>ID</c> is <paramref name="idValue"/>, and only when no other element of
    /// the document carries that value as <c>ID</c>, <c>Id</c> or <c>id</c> (SignedXml's own lookup
    /// tries <c>Id</c> first, so a shadowing element would otherwise be the one digested).
    /// </summary>
    public override XmlElement? GetIdElement(XmlDocument? document, string idValue)
    {
        if (document?.DocumentElement == null || string.IsNullOrEmpty(idValue)) return null;
        var carriers = 0;
        foreach (XmlNode node in document.GetElementsByTagName("*"))
        {
            if (node is not XmlElement element) continue;
            foreach (var name in new[] { "ID", "Id", "id" })
                if (element.HasAttribute(name) && element.GetAttribute(name) == idValue) carriers++;
        }
        if (carriers != 1) return null;
        return XmlDoc.FindId(document.DocumentElement, idValue);
    }
}

public static class XmlSignature
{
    static XmlSignature() => SignedInfoDescription.Register();

    static bool IsC14N(string alg) => AlgorithmTable.Has(AlgorithmTable.XmlCanonicalization, alg);

    static bool IsTransform(string alg) => alg == Names.Enveloped || IsC14N(alg);

    static string AlgorithmOf(XmlElement parent, string local)
    {
        var el = XmlDoc.Child(parent, Names.Ds, local);
        return el == null ? "" : XmlDoc.Attr(el, "Algorithm");
    }

    public static string SignEnveloped(string xml, string elementId, RSA key, string certPem)
    {
        var doc = XmlDoc.Parse(xml, "the signed element");
        var target = XmlDoc.FindId(doc.DocumentElement, elementId) ?? throw new WsFedException("signature", "no element ID " + elementId);
        var signed = new SamlSignedXml(doc) { SigningKey = key };
        var reference = new Reference("#" + elementId);
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        reference.DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha256";
        signed.AddReference(reference);
        signed.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var certificate = X509Certificate2.CreateFromPem(certPem);
        var info = new KeyInfo();
        info.AddClause(new KeyInfoX509Data(certificate));
        signed.KeyInfo = info;
        signed.ComputeSignature();
        var sig = doc.ImportNode(signed.GetXml(), true);
        var issuer = XmlDoc.Child(target, Names.Saml, "Issuer");
        if (issuer != null) target.InsertAfter(sig, issuer);
        else target.AppendChild(sig);
        return doc.OuterXml;
    }

    public static string? VerifySigned(XmlElement el, IReadOnlyList<X509Certificate2> certs, string what)
    {
        var sigEl = XmlDoc.Child(el, Names.Ds, "Signature");
        if (sigEl == null) return null;
        var elementId = XmlDoc.Attr(el, "ID");
        if (elementId == "")
            throw new WsFedException("signature", what + " is signed but has no ID for the signature to refer to");
        var signedInfo = XmlDoc.Child(sigEl, Names.Ds, "SignedInfo") ?? throw new WsFedException("signature", what + "'s signature has no SignedInfo");
        var c14n = AlgorithmOf(signedInfo, "CanonicalizationMethod");
        if (!IsC14N(c14n))
        {
            var shown = c14n == "" ? "(none)" : c14n;
            throw new WsFedException("signature", what + "'s signature uses the canonicalization " + shown + ", which is refused");
        }
        var sigAlg = AlgorithmOf(signedInfo, "SignatureMethod");
        var method = SignatureAlgorithms.XmlMethodOf(sigAlg);
        if (method == null)
        {
            var shown = sigAlg == "" ? "(none)" : sigAlg;
            throw new WsFedException("signature", what + "'s signature uses " + shown + ", which is refused (accepted: " + string.Join(", ", SignatureAlgorithms.Xml.Select(m => m.Name)) + "; SHA-1 is not accepted)");
        }
        var refs = XmlDoc.Children(signedInfo, Names.Ds, "Reference");
        if (refs.Count != 1)
            throw new WsFedException("signature", what + "'s signature has " + refs.Count + " references; exactly one is accepted");
        var uri = XmlDoc.Attr(refs[0], "URI");
        if (uri != "#" + elementId)
        {
            var shown = uri == "" ? "(nothing)" : uri;
            throw new WsFedException("signature", what + "'s signature refers to " + shown + ", not to " + what + " itself (#" + elementId + ")");
        }
        var digestAlg = AlgorithmOf(refs[0], "DigestMethod");
        if (!AlgorithmTable.Has(AlgorithmTable.XmlDigest, digestAlg))
        {
            var shown = digestAlg == "" ? "(none)" : digestAlg;
            throw new WsFedException("signature", what + "'s signature digests with " + shown + ", which is refused");
        }
        var transforms = XmlDoc.Child(refs[0], Names.Ds, "Transforms");
        if (transforms != null)
        {
            foreach (var transform in XmlDoc.Children(transforms, Names.Ds, "Transform"))
            {
                var alg = XmlDoc.Attr(transform, "Algorithm");
                if (!IsTransform(alg))
                {
                    var shown = alg == "" ? "(none)" : alg;
                    throw new WsFedException("signature", what + "'s signature uses the transform " + shown + ", which is refused");
                }
            }
        }
        if (certs.Count == 0)
            throw new WsFedException("signature", "no signing certificate is known for the identity provider, so " + what + " cannot be verified");
        var doc = el.OwnerDocument ?? throw new WsFedException("signature", what + " has no document");
        var checker = new SamlSignedXml(doc);
        checker.LoadXml(sigEl);
        var verified = false;
        foreach (var cert in certs)
        {
            if (Checks(checker, method, cert))
            {
                verified = true;
                break;
            }
        }
        if (!verified)
            throw new WsFedException("signature", what + "'s signature does not verify against the identity provider's certificate: the signature does not verify");
        return CanonicalWithoutSignature(el);
    }

    /// <summary>
    /// SignedXml checks the reference digests and then the SignatureValue. RSA goes through its own
    /// RSA support (with this library's key-size floor); ECDSA, ML-DSA and SLH-DSA go through
    /// <see cref="SignedInfoDescription"/>, which hands the canonical SignedInfo octets to
    /// <see cref="SignatureAlgorithms.VerifyXml"/> with the configured certificate.
    /// </summary>
    static bool Checks(SignedXml checker, SignatureAlgorithms.XmlMethod method, X509Certificate2 cert)
    {
        try
        {
            if (method.Kind == "RSA")
            {
                using var rsa = cert.GetRSAPublicKey();
                if (rsa == null || rsa.KeySize < SignatureAlgorithms.MinRsaBits) return false;
                return checker.CheckSignature(rsa);
            }
            using var key = new CertificateKey(cert, method.Uri);
            return checker.CheckSignature(key);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    static string CanonicalWithoutSignature(XmlElement el)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(el.OuterXml);
        var sig = XmlDoc.Child(doc.DocumentElement, Names.Ds, "Signature");
        sig?.ParentNode?.RemoveChild(sig);
        var transform = new XmlDsigExcC14NTransform();
        transform.LoadInput(doc);
        using var stream = (Stream)transform.GetOutput()!;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }
}

/// <summary>The configured certificate and the SignatureMethod, as the key SignedXml hands to <see cref="SignedInfoDescription"/>.</summary>
public sealed class CertificateKey : AsymmetricAlgorithm
{
    public CertificateKey(X509Certificate2 certificate, string method)
    {
        Certificate = certificate;
        Method = method;
    }

    public X509Certificate2 Certificate { get; }
    public string Method { get; }
}

/// <summary>
/// The SignatureDescription for the XML Signature methods .NET does not implement (ECDSA with raw
/// r || s, ML-DSA, SLH-DSA). Its digest passes the canonical SignedInfo octets through unchanged,
/// because ML-DSA and SLH-DSA sign the octets themselves (pure, empty context) and ECDSA hashes them
/// in <see cref="SignatureAlgorithms.VerifyXml"/>. Registered with CryptoConfig for those URIs only.
/// </summary>
public sealed class SignedInfoDescription : SignatureDescription
{
    static int registered;
    static readonly object Gate = new();

    /// <summary>The SignatureMethod URIs this description is registered for (the Iya XML Signature rows).</summary>
    public static IReadOnlyList<string> Registered =>
        SignatureAlgorithms.Xml.Where(method => AlgorithmTable.Of(AlgorithmTable.XmlSignature, method.Uri) == CryptoProvider.Iya).Select(method => method.Uri).ToArray();

    public SignedInfoDescription()
    {
        // SignedXml refuses a key whose type is not KeyAlgorithm's.
        KeyAlgorithm = typeof(CertificateKey).AssemblyQualifiedName;
        DigestAlgorithm = typeof(PassThrough).AssemblyQualifiedName;
        DeformatterAlgorithm = typeof(Deformatter).AssemblyQualifiedName;
    }

    /// <summary>
    /// Registers the description once, process-wide, before any caller can use it: a second caller
    /// waits on the lock until the first has registered, rather than seeing the flag set early.
    /// </summary>
    public static void Register()
    {
        lock (Gate)
        {
            if (registered == 1) return;
            // Only the Iya rows of AlgorithmTable: a Standard SignatureMethod is SignedXml's own.
            CryptoConfig.AddAlgorithm(typeof(SignedInfoDescription), Registered.ToArray());
            registered = 1;
        }
    }

    public override HashAlgorithm CreateDigest() => new PassThrough();

    public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key) => new Deformatter(key);

    public override AsymmetricSignatureFormatter CreateFormatter(AsymmetricAlgorithm key) =>
        throw new CryptographicException("this library verifies these XML signatures and does not make them");

    sealed class PassThrough : HashAlgorithm
    {
        MemoryStream buffer = new();

        public override void Initialize() => buffer = new MemoryStream();

        protected override void HashCore(byte[] array, int ibStart, int cbSize) => buffer.Write(array, ibStart, cbSize);

        protected override byte[] HashFinal() => buffer.ToArray();
    }

    sealed class Deformatter : AsymmetricSignatureDeformatter
    {
        CertificateKey? key;

        public Deformatter(AsymmetricAlgorithm key) => SetKey(key);

        public override void SetKey(AsymmetricAlgorithm key) =>
            this.key = key as CertificateKey ?? throw new CryptographicException("the key is not a configured certificate");

        public override void SetHashAlgorithm(string strName) { }

        public override bool VerifySignature(byte[] rgbHash, byte[] rgbSignature) =>
            key != null && SignatureAlgorithms.VerifyXml(key.Method, key.Certificate, rgbHash, rgbSignature);
    }
}
