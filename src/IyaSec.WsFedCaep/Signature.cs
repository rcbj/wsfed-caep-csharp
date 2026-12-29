// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.ComponentModel;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace IyaSec.WsFed;

/// <summary>
/// SignedXml that resolves a same-document Reference only to the one element of the document that
/// carries its ID, and to nothing else. When no element or more than one carries it (as <c>ID</c>,
/// <c>Id</c> or <c>id</c>; SignedXml's own lookup tries <c>Id</c> first, so a shadowing element would
/// otherwise be the one digested), <see cref="GetIdElement"/> throws <see cref="CryptographicException"/>
/// rather than answer null, so a Reference to an object inside the signature does not resolve either.
///
/// <para>Where that exception surfaces. <see cref="SignedXml.LoadXml"/> can already resolve the
/// Reference, and throws it. Every <c>CheckSignature</c> overload and
/// <see cref="CheckSignatureReturningKey"/> declared here first clears <see cref="Resolved"/>, answers
/// false instead of throwing, and answers true only when the Reference resolved. Called through a
/// <see cref="SignedXml"/>-typed reference, SignedXml's own overloads run and the exception propagates.</para>
/// </summary>
public class SamlSignedXml : SignedXml
{
    public SamlSignedXml(XmlDocument document) : base(document) { }

    /// <summary>The element the last Reference resolved to, or null when none has resolved.</summary>
    public XmlElement? Resolved { get; private set; }

    /// <summary>
    /// The element whose <c>ID</c> is <paramref name="idValue"/>, when exactly one element of the
    /// document carries that value as <c>ID</c>, <c>Id</c> or <c>id</c>; otherwise it throws.
    /// </summary>
    public sealed override XmlElement? GetIdElement(XmlDocument? document, string idValue)
    {
        if (document?.DocumentElement == null || string.IsNullOrEmpty(idValue))
            throw new CryptographicException("the reference does not name an element of the document");
        var carriers = 0;
        foreach (XmlNode node in document.GetElementsByTagName("*"))
        {
            if (node is not XmlElement element) continue;
            foreach (var name in new[] { "ID", "Id", "id" })
                if (element.HasAttribute(name) && element.GetAttribute(name) == idValue) carriers++;
        }
        if (carriers != 1)
            throw new CryptographicException("the reference #" + idValue + " is carried by " + carriers + " elements; exactly one is accepted");
        var carrier = XmlDoc.FindId(document.DocumentElement, idValue);
        var chosen = Choose(document, idValue, carrier);
        if (chosen == null || !ReferenceEquals(chosen, carrier))
            throw new CryptographicException("the reference #" + idValue + " does not resolve to the element being checked");
        Resolved = chosen;
        return chosen;
    }

    /// <summary>
    /// The element to resolve to, given the document's one carrier of the ID (or null). Only the carrier
    /// itself or null is accepted; anything else is refused as if null.
    /// </summary>
    protected virtual XmlElement? Choose(XmlDocument document, string idValue, XmlElement? carrier) => carrier;

    /// <summary>
    /// SignedXml's check, true only when the Reference resolved to the one carrier of its ID; false,
    /// not an exception, when it did not.
    /// </summary>
    public new bool CheckSignature(AsymmetricAlgorithm key) => Checked(() => base.CheckSignature(key));

    /// <summary>As <see cref="SignedXml.CheckSignature()"/>, under this class's rule.</summary>
    public new bool CheckSignature() => Checked(() => base.CheckSignature());

    /// <summary>As <see cref="SignedXml.CheckSignature(KeyedHashAlgorithm)"/>, under this class's rule.</summary>
    public new bool CheckSignature(KeyedHashAlgorithm macAlg) => Checked(() => base.CheckSignature(macAlg));

    /// <summary>As <see cref="SignedXml.CheckSignature(X509Certificate2, bool)"/>, under this class's rule.</summary>
    public new bool CheckSignature(X509Certificate2 certificate, bool verifySignatureOnly) =>
        Checked(() => base.CheckSignature(certificate, verifySignatureOnly));

    /// <summary>As <see cref="SignedXml.CheckSignatureReturningKey"/>, under this class's rule.</summary>
    public new bool CheckSignatureReturningKey(out AsymmetricAlgorithm? signingKey)
    {
        AsymmetricAlgorithm? key = null;
        var ok = Checked(() => base.CheckSignatureReturningKey(out key));
        if (!ok) key?.Dispose();
        signingKey = ok ? key : null;
        return ok;
    }

    bool Checked(Func<bool> check)
    {
        Resolved = null;
        try
        {
            return check() && Resolved != null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

public static class XmlSignature
{
    /// <summary>The SignatureMethod URIs the shared descriptions are registered for (the Iya XML Signature rows).</summary>
    internal static readonly IReadOnlyList<string> IyaMethods =
        SignatureAlgorithms.Xml.Where(method => AlgorithmTable.Of(AlgorithmTable.XmlSignature, method.Uri) == CryptoProvider.Iya).Select(method => method.Uri).ToArray();

    static XmlSignature() => XmlSignatureDescriptions.Register(IyaMethods);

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
        // CryptoConfig is process-wide: check that SignedXml will get a description this library
        // relies on. SignedXml asks CryptoConfig.CreateFromName first (the names added with
        // AddAlgorithm, then CryptoConfig's built-in table, which holds no XML SignatureDescription),
        // and only on null its own known names (CryptoHelpers.CreateFromKnownName, in the Xml
        // assembly), which is where the RSA descriptions come from.
        if (!XmlSignatureDescriptions.Usable(method.Uri, AlgorithmTable.Of(AlgorithmTable.XmlSignature, method.Uri) == CryptoProvider.Standard))
            throw new WsFedException("signature", what + "'s signature uses " + method.Uri + ", and another implementation is registered in this process (CryptoConfig) for it or for an algorithm it uses, so it is not checked");
        var verified = false;
        foreach (var cert in certs)
        {
            // The signature check consumes only the element SignedXml resolved: the reference must
            // resolve to el itself, and to nothing else.
            var checker = new StrictSignedXml(el, elementId);
            if (Checks(checker, sigEl, method, cert) && ReferenceEquals(checker.Resolved, el))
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
    /// RSA support (with this library's key-size floor); ECDSA (P-256 or stronger), ML-DSA and
    /// SLH-DSA go through <see cref="XmlSignatureDescriptions"/>, with the certificate's ECDsa key
    /// or its subjectPublicKeyInfo (<see cref="XmlPqKey"/>).
    /// </summary>
    static bool Checks(SamlSignedXml checker, XmlElement signature, SignatureAlgorithms.XmlMethod method, X509Certificate2 cert)
    {
        try
        {
            // LoadXml already resolves the Reference, so a reference to no element or to several throws here.
            checker.LoadXml(signature);
            if (method.Kind == "RSA")
            {
                using var rsa = cert.GetRSAPublicKey();
                if (rsa == null || rsa.KeySize < SignatureAlgorithms.MinRsaBits) return false;
                return checker.CheckSignature(rsa);
            }
            if (method.Kind == "ECDSA")
            {
                using var ec = cert.GetECDsaPublicKey();
                if (ec == null || ec.KeySize < 256) return false;
                return checker.CheckSignature(ec);
            }
            using var key = new XmlPqKey(cert.PublicKey.ExportSubjectPublicKeyInfo());
            return checker.CheckSignature(key);
        }
        catch (Exception)
        {
            // A SignatureDescription that cannot make what SignedXml asks of it (a bare one throws
            // ArgumentNullException) is a signature that does not verify: VerifySigned's WsFedException.
            return false;
        }
    }

    /// <summary>
    /// <see cref="SamlSignedXml"/> whose Reference resolves to the element being consumed and to
    /// nothing else: the one carrier of the ID must be that element.
    /// </summary>
    sealed class StrictSignedXml : SamlSignedXml
    {
        readonly XmlElement target;
        readonly string id;

        internal StrictSignedXml(XmlElement target, string id) : base(target.OwnerDocument!)
        {
            this.target = target;
            this.id = id;
        }

        protected override XmlElement? Choose(XmlDocument document, string idValue, XmlElement? carrier) =>
            ReferenceEquals(document, target.OwnerDocument) && idValue == id && carrier != null &&
            ReferenceEquals(carrier, target) ? target : null;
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
/// A SignatureDescription over a <see cref="CertificateKey"/> for the XML Signature methods .NET
/// does not implement (ECDSA with raw r || s, ML-DSA, SLH-DSA). Its digest passes the canonical
/// SignedInfo octets through unchanged to <see cref="SignatureAlgorithms.VerifyXml"/>.
///
/// <para><b>Not for new code: it is no longer registered.</b> <see cref="Register"/> now registers the
/// descriptions shared with saml2-sp-csharp (<see cref="XmlSignatureDescriptions"/>), which take the
/// certificate's ECDsa key or its subjectPublicKeyInfo, not a <see cref="CertificateKey"/>; so a caller
/// that hands SignedXml a CertificateKey for these methods gets false. Use
/// <see cref="XmlSignature.VerifySigned"/>. The type stays, hidden from completion, so that code
/// naming it still builds, warnings-as-errors included.</para>
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class SignedInfoDescription : SignatureDescription
{
    /// <summary>The SignatureMethod URIs the shared descriptions are registered for (the Iya XML Signature rows).</summary>
    public static IReadOnlyList<string> Registered => XmlSignature.IyaMethods;

    public SignedInfoDescription()
    {
        // SignedXml refuses a key whose type is not KeyAlgorithm's.
        KeyAlgorithm = typeof(CertificateKey).AssemblyQualifiedName;
        DigestAlgorithm = typeof(PassThrough).AssemblyQualifiedName;
        DeformatterAlgorithm = typeof(Deformatter).AssemblyQualifiedName;
    }

    /// <summary>
    /// Registers, once and process-wide, the <see cref="XmlSignatureDescriptions"/> for the Iya rows
    /// of AlgorithmTable (a Standard SignatureMethod is SignedXml's own). CryptoConfig serves every
    /// SignedXml in the process, so this turns those methods on for all of them; see
    /// <see cref="XmlSignatureDescriptions"/>.
    /// </summary>
    public static void Register() => XmlSignatureDescriptions.Register(XmlSignature.IyaMethods);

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
