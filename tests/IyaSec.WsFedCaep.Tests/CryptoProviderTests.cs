// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml;
using System.Security.Cryptography.X509Certificates;
using IyaSec.WsFed;
using Xunit;

namespace IyaSec.WsFed.Tests;

/// <summary>
/// The algorithm table (<see cref="AlgorithmTable"/>): every algorithm the library verifies, signs
/// or decrypts has exactly one row, the Iya rows are the migration checklist, and the providers
/// share their process-wide registrations safely when Standard and Iya algorithms run at once.
/// </summary>
public class CryptoProviderTests
{
    static readonly string Vectors = Path.Combine(AppContext.BaseDirectory, "vectors");

    /// <summary>
    /// The Iya rows, each with what it waits for. Moving one to a standard library is flipping its
    /// row in AlgorithmTable and deleting its line here; adding one is adding both.
    /// </summary>
    static readonly string[] Checklist =
    {
        "jws ES256K", "jws EdDSA", "jws Ed25519",
        "jws ML-DSA-44", "jws ML-DSA-65", "jws ML-DSA-87", "jws SLH-DSA-SHA2-128s", "jws SLH-DSA-SHAKE-128s",
        "jws ML-DSA-44-ES256", "jws ML-DSA-65-ES256", "jws ML-DSA-65-ES384", "jws ML-DSA-87-ES384",
        "jws ML-DSA-44-Ed25519", "jws ML-DSA-65-Ed25519", "jws ML-DSA-87-Ed448",
        "xml-signature http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "xml-signature http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
        "xml-signature http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44",
        "xml-signature http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65",
        "xml-signature http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87",
        "xml-signature http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s",
        "xml-key-transport http://www.w3.org/2009/xmlenc11#rsa-oaep",
        "xml-key-transport http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
        "xml-key-transport http://www.w3.org/2026/08/xmldsig-more#ml-kem-512",
        "xml-key-transport http://www.w3.org/2026/08/xmldsig-more#ml-kem-768",
        "xml-key-transport http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024",
        "xml-key-agreement http://www.w3.org/2009/xmlenc11#ECDH-ES",
        "xml-key-wrap http://www.w3.org/2001/04/xmlenc#kw-aes128",
        "xml-key-wrap http://www.w3.org/2001/04/xmlenc#kw-aes192",
        "xml-key-wrap http://www.w3.org/2001/04/xmlenc#kw-aes256",
        "xml-content http://www.w3.org/2009/xmlenc11#aes128-gcm",
        "xml-content http://www.w3.org/2009/xmlenc11#aes192-gcm",
        "xml-content http://www.w3.org/2009/xmlenc11#aes256-gcm",
        "xml-content http://www.w3.org/2001/04/xmlenc#aes128-cbc",
        "xml-content http://www.w3.org/2001/04/xmlenc#aes192-cbc",
        "xml-content http://www.w3.org/2001/04/xmlenc#aes256-cbc",
    };

    [Fact]
    public void TheIyaRowsAreTheMigrationChecklistAndEachSaysWhatItWaitsFor()
    {
        var iya = AlgorithmTable.Rows.Where(row => row.Provider == CryptoProvider.Iya).ToList();
        Assert.Equal(Checklist.OrderBy(x => x, StringComparer.Ordinal), iya.Select(row => row.Kind + " " + row.Id).OrderBy(x => x, StringComparer.Ordinal));
        Assert.All(iya, row => Assert.False(string.IsNullOrWhiteSpace(row.MovesWhen), row.Id + " says nothing about what it waits for"));
        Assert.All(AlgorithmTable.Rows.Where(row => row.Provider == CryptoProvider.Standard), row => Assert.Null(row.MovesWhen));
        Assert.Equal(AlgorithmTable.Rows.Count, AlgorithmTable.Rows.Select(row => (row.Kind, row.Id)).Distinct().Count());
    }

    [Fact]
    public void EveryAlgorithmTheLibraryUsesHasARow()
    {
        Assert.All(SignatureAlgorithms.Jws, alg => Assert.True(AlgorithmTable.Has(AlgorithmTable.Jws, alg), alg));
        Assert.All(SignatureAlgorithms.Xml, method => Assert.True(AlgorithmTable.Has(AlgorithmTable.XmlSignature, method.Uri), method.Uri));
        Assert.All(XmlDecryption.GcmCiphers.Concat(XmlDecryption.CbcCiphers), uri => Assert.True(AlgorithmTable.Has(AlgorithmTable.XmlContent, uri), uri));
        // Only the Iya XML Signature methods get a registered description; a Standard one is SignedXml's.
        Assert.All(XmlSignature.IyaMethods, uri => Assert.Equal(CryptoProvider.Iya, AlgorithmTable.Of(AlgorithmTable.XmlSignature, uri)));
        Assert.All(AlgorithmTable.Rows.Where(row => row.Kind == AlgorithmTable.XmlSignature && row.Provider == CryptoProvider.Iya),
            row => Assert.Contains(row.Id, XmlSignature.IyaMethods));
    }

    [Fact]
    public void AnIdThatAnotherElementAlsoCarriesUnderAnyNameIsRefused()
    {
        var made = StubIdp.SignedAssertion();
        var cert = X509Certificate2.CreateFromPem(StubIdp.IdPCert);
        XmlElement Assertion(string sibling)
        {
            var doc = Parse("<w:Wrapper xmlns:w=\"urn:test\">" + sibling + made.Xml + "</w:Wrapper>");
            return (XmlElement)doc.DocumentElement!.LastChild!;
        }
        Assert.NotNull(XmlSignature.VerifySigned(Assertion(""), new[] { cert }, "the assertion"));
        foreach (var name in new[] { "Id", "id", "ID" })
        {
            var err = Assert.Throws<WsFedException>(() => XmlSignature.VerifySigned(Assertion("<w:Other " + name + "=\"" + made.Id + "\"/>"), new[] { cert }, "the assertion"));
            Assert.Equal("signature", err.Code);
            Assert.Contains("does not verify", err.Message);
        }
    }

    /// <summary>
    /// SignedXml's CryptoConfig registrations and Microsoft.IdentityModel's factory are process-wide:
    /// many threads, released together, verify JWS and XML signatures of Standard and Iya rows and
    /// decrypt, each getting its own verdict.
    /// </summary>
    [Fact]
    public void StandardAndIyaAlgorithmsRunTogether()
    {
        var jws = new[] { "RS256", "PS256", "ES256", "ES512", "ES256K", "EdDSA-ed25519", "EdDSA-ed448", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-44-ES256-draft07" }
            .SelectMany(name => new[] { (name + ".json", true), (name + "--sig-flipped.json", false) })
            .Select(item => (Node: JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, "jws", item.Item1)))!.AsObject(), Valid: item.Item2))
            .ToList();
        var xml = new[] { "rsa-sha256", "rsa-sha512", "ecdsa-sha256", "ml-dsa-44", "slh-dsa-sha2-128s" }
            .SelectMany(name => new[] { (name + ".json", true), (name + "--tampered.json", false) })
            .Select(item => (Node: JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, "xml", item.Item1)))!.AsObject(), Valid: item.Item2))
            .ToList();
        var enc = Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "outbound", "xmlenc"), "*.json")
            .Select(file => JsonDocument.Parse(File.ReadAllText(file)).RootElement.Clone()).ToList();
        var work = jws.Count + xml.Count + enc.Count;
        const int threads = 12;
        using var barrier = new Barrier(threads);
        var errors = new List<string>();
        var running = Enumerable.Range(0, threads).Select(t => new Thread(() =>
        {
            barrier.SignalAndWait();
            for (var step = 0; step < work; step++)
            {
                var index = (step + t * 7) % work;
                try
                {
                    if (index < jws.Count)
                    {
                        var (node, valid) = jws[index];
                        var keys = ((IEnumerable<object?>)JsonMaps.Parse(node["jwks"]!.ToJsonString())["keys"]!).Select(key => (Dictionary<string, object?>)key!).ToList();
                        var ok = Accepts(() => Jws.Verify((string)node["token"]!, keys));
                        if (ok != valid) lock (errors) errors.Add("jws " + node["alg"] + " " + valid);
                    }
                    else if (index < jws.Count + xml.Count)
                    {
                        var (node, valid) = xml[index - jws.Count];
                        var root = Parse((string)(node["assertion_xml"] ?? node["response_xml"])!).DocumentElement!;
                        var cert = X509Certificate2.CreateFromPem((string)node["certificate_pem"]!);
                        var ok = Accepts(() => XmlSignature.VerifySigned(root, new[] { cert }, "the message"));
                        if (ok != valid) lock (errors) errors.Add("xml " + node["method_uri"] + " " + valid);
                    }
                    else
                    {
                        var vector = enc[index - jws.Count - xml.Count];
                        var doc = new XmlDocument { PreserveWhitespace = true };
                        doc.LoadXml(vector.GetProperty("encrypted_xml").GetString()!);
                        var key = XmlDecryptionKey.FromPem(vector.GetProperty("recipient_private_key_pem").GetString()!);
                        if (XmlDecryption.DecryptElement(doc.DocumentElement!, key, false) != vector.GetProperty("plaintext_xml").GetString())
                            lock (errors) errors.Add("xmlenc " + vector.GetProperty("cipher").GetString());
                    }
                }
                catch (Exception ex)
                {
                    lock (errors) errors.Add(index + ": " + ex.Message);
                }
            }
        }) { IsBackground = true }).ToList();
        running.ForEach(thread => thread.Start());
        running.ForEach(thread => Assert.True(thread.Join(TimeSpan.FromMinutes(5)), "a thread did not finish"));
        Assert.Empty(errors);
    }

    /// <summary>
    /// Every check SamlSignedXml declares answers false for a signature whose Reference names an
    /// Object inside the signature, leaves <see cref="SamlSignedXml.Resolved"/> null, and returns no key.
    /// </summary>
    [Theory]
    [InlineData("CheckSignature()")]
    [InlineData("CheckSignature(X509Certificate2, true)")]
    [InlineData("CheckSignature(KeyedHashAlgorithm)")]
    [InlineData("CheckSignatureReturningKey")]
    public void EveryCheckOfSamlSignedXmlRefusesAnObjectReference(string overload)
    {
        const string id = "_object-reference";
        var cert = X509Certificate2.CreateFromPem(StubIdp.IdPCert);
        using var key = System.Security.Cryptography.RSA.Create();
        key.ImportFromPem(StubIdp.IdPKey);
        var doc = Parse(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_other\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\">" +
            "<saml:Issuer>https://idp.test</saml:Issuer>" + ProviderFixtures.SignatureOverAnObject(key, cert, id) + "</saml:Assertion>");
        var checker = new SamlSignedXml(doc);
        checker.LoadXml((XmlElement)doc.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!);
        // Plain SignedXml accepts it: the Reference resolves to the Object.
        var plain = new System.Security.Cryptography.Xml.SignedXml(doc);
        plain.LoadXml((XmlElement)doc.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!);
        Assert.True(plain.CheckSignature(cert, true));
        System.Security.Cryptography.AsymmetricAlgorithm? returned = null;
        var ok = overload switch
        {
            "CheckSignature()" => checker.CheckSignature(),
            "CheckSignature(X509Certificate2, true)" => checker.CheckSignature(cert, true),
            "CheckSignature(KeyedHashAlgorithm)" => checker.CheckSignature(new System.Security.Cryptography.HMACSHA256(new byte[32])),
            _ => checker.CheckSignatureReturningKey(out returned),
        };
        Assert.False(ok);
        Assert.Null(checker.Resolved);
        Assert.Null(returned);
    }

    sealed class ChoosesAnother : SamlSignedXml
    {
        public ChoosesAnother(XmlDocument document) : base(document) { }

        protected override XmlElement? Choose(XmlDocument document, string idValue, XmlElement? carrier) => document.DocumentElement;
    }

    /// <summary>A subclass whose Choose answers an element other than the carrier of the ID is refused.</summary>
    [Fact]
    public void AChooseThatAnswersAnotherElementIsRefused()
    {
        var cert = X509Certificate2.CreateFromPem(StubIdp.IdPCert);
        var made = StubIdp.SignedAssertion();
        var doc = Parse("<w:Wrapper xmlns:w=\"urn:test\">" + made.Xml + "</w:Wrapper>");
        var signature = (XmlElement)doc.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!;
        var honest = new SamlSignedXml(doc);
        honest.LoadXml(signature);
        Assert.True(honest.CheckSignature(cert, true));
        var checker = new ChoosesAnother(doc);
        var ok = true;
        try
        {
            // An enveloped-signature transform makes LoadXml resolve the Reference already.
            checker.LoadXml(signature);
            ok = checker.CheckSignature(cert, true);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            ok = false;
        }
        Assert.False(ok);
        Assert.Null(checker.Resolved);
    }

    /// <summary>
    /// The signature check consumes only the element SignedXml resolved: a signature whose
    /// reference SignedXml would resolve to something else (here an object inside the signature
    /// that carries the same ID as <c>Id</c>) is refused, although that signature is itself valid.
    /// </summary>
    [Fact]
    public void TheSignatureCheckConsumesOnlyTheElementSignedXmlResolved()
    {
        const string id = "_resolved-only";
        var cert = X509Certificate2.CreateFromPem(StubIdp.IdPCert);
        using var key = System.Security.Cryptography.RSA.Create();
        key.ImportFromPem(StubIdp.IdPKey);
        var signature = ProviderFixtures.SignatureOverAnObject(key, cert, id);
        var doc = Parse(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"" + id + "\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\">" +
            "<saml:Issuer>https://idp.test</saml:Issuer>" + signature + "<saml:Subject><saml:NameID>someone</saml:NameID></saml:Subject></saml:Assertion>");
        var assertion = doc.DocumentElement!;
        // SignedXml alone accepts it: the reference resolves to the object, whose digest matches.
        var plain = new System.Security.Cryptography.Xml.SignedXml(doc);
        plain.LoadXml((XmlElement)assertion.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!);
        Assert.True(plain.CheckSignature(cert.GetRSAPublicKey()!));
        var err = Assert.Throws<WsFedException>(() => XmlSignature.VerifySigned(assertion, new[] { cert }, "the assertion"));
        Assert.Equal("signature", err.Code);
        Assert.Contains("does not verify", err.Message);
        // So does SamlSignedXml used directly: it throws CryptographicException (LoadXml may already
        // resolve the reference) or answers false, and never resolves.
        var direct = new SamlSignedXml(doc);
        var directly = false;
        try
        {
            direct.LoadXml((XmlElement)assertion.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!);
            directly = direct.CheckSignature(cert.GetRSAPublicKey()!);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
        }
        Assert.False(directly);
        Assert.Null(direct.Resolved);
        // And a signature over the one carrier of its ID still verifies through it.
        var made = StubIdp.SignedAssertion();
        var good = Parse(made.Xml);
        var checker = new SamlSignedXml(good);
        checker.LoadXml((XmlElement)good.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]!);
        Assert.True(checker.CheckSignature(cert.GetRSAPublicKey()!));
        Assert.Equal(made.Id, checker.Resolved!.GetAttribute("ID"));
    }

    /// <summary>
    /// The key rules hold in every provider entry point, not only above them: RS256 with an RSA
    /// key of 1024 bits neither verifies nor signs, where the same check with 2048 bits does.
    /// </summary>
    [Fact]
    public void TheProvidersApplyTheKeyRulesThemselves() => ProviderFixtures.KeyRulesHold();

    /// <summary>
    /// Base64url segments are decoded strictly (RFC 7515 section 2): a last character whose unused
    /// bits are not zero names the same octets, and is refused for Standard and Iya rows alike.
    /// </summary>
    [Theory]
    // RS256 and ES256 are Standard rows. RS256-2048 is signed here (see Load): every segment of
    // the RS256 vectors (RSA-3072) is a multiple of four long, so it has no unused bits to alter.
    [InlineData("RS256-2048")]
    [InlineData("ES256")]
    [InlineData("EdDSA-ed25519")]
    [InlineData("ML-DSA-44")]
    public void Base64UrlSegmentsAreDecodedStrictly(string name)
    {
        var node = Load(name);
        var keys = ((IEnumerable<object?>)JsonMaps.Parse(node["jwks"]!.ToJsonString())["keys"]!).Select(key => (Dictionary<string, object?>)key!).ToList();
        var token = (string)node["token"]!;
        Jws.Verify(token, keys);
        var parts = token.Split('.');
        // A segment whose length is a multiple of four has no unused bits (an RSA-3072 signature).
        var tried = 0;
        for (var index = 0; index < 3; index++)
        {
            var altered = NonCanonical(parts[index]);
            if (altered == null) continue;
            tried++;
            var copy = (string[])parts.Clone();
            copy[index] = altered;
            var err = Assert.Throws<WsFedException>(() => Jws.Verify(string.Join('.', copy), keys));
            Assert.Equal("signature", err.Code);
            Assert.Contains("not base64url", err.Message);
        }
        Assert.True(tried > 0);
    }

    /// <summary>
    /// An interop vector by name, or <c>RS256-2048</c>: an RS256 token signed here with a fresh
    /// RSA-2048 key, in the vectors' shape. Its 256-octet signature is 342 characters long, so its
    /// last character has unused bits; so does the 2048-bit modulus in its JWK.
    /// </summary>
    static JsonObject Load(string name)
    {
        if (name != "RS256-2048") return JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, "jws", name + ".json")))!.AsObject();
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var key = rsa.ExportParameters(false);
        static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = B64(System.Text.Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"kid\":\"rs-2048\"}")) + "." +
            B64(System.Text.Encoding.UTF8.GetBytes("{\"iss\":\"https://issuer.example\",\"jti\":\"rs-2048\"}"));
        var signature = rsa.SignData(System.Text.Encoding.ASCII.GetBytes(input), System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        return new JsonObject
        {
            ["alg"] = "RS256",
            ["token"] = input + "." + B64(signature),
            ["jwks"] = new JsonObject
            {
                ["keys"] = new JsonArray(new JsonObject { ["kty"] = "RSA", ["kid"] = "rs-2048", ["n"] = B64(key.Modulus!), ["e"] = B64(key.Exponent!) }),
            },
        };
    }

    /// <summary>The segment with its last character's unused low bit set, or null when it has no unused bits.</summary>
    internal static string? NonCanonical(string segment)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        if (segment.Length % 4 == 0) return null;
        return segment[..^1] + alphabet[alphabet.IndexOf(segment[^1]) ^ 1];
    }

    static XmlDocument Parse(string xml)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml(xml);
        return doc;
    }

    static bool Accepts(Action call)
    {
        try
        {
            call();
            return true;
        }
        catch (WsFedException ex) when (ex.Code == "signature")
        {
            return false;
        }
    }
}
