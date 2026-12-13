// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Xml;
using Xunit;

namespace IyaSec.WsFed.Tests;

/// <summary>
/// The relying party's decryption key by type (RSA, EC, ML-KEM) through a sign-in, the metadata
/// that publishes it, <c>generate-keys --key-type</c>, and the key checks.
/// </summary>
public class WsFedDecryptionTests
{
    static string Metadata(RelyingParty rp) => rp.MetadataXml();

    static List<string> Methods(string metadata)
    {
        var doc = new XmlDocument();
        doc.LoadXml(metadata);
        return doc.GetElementsByTagName("EncryptionMethod", Names.Md).OfType<XmlElement>().Select(e => e.GetAttribute("Algorithm")).ToList();
    }

    [Theory]
    [InlineData("ec-p256")]
    [InlineData("ec-p384")]
    [InlineData("ec-p521")]
    [InlineData("ml-kem-512")]
    [InlineData("ml-kem-768")]
    [InlineData("ml-kem-1024")]
    public void EveryGeneratedKeyTypeDecryptsASignIn(string keyType)
    {
        var pair = X509Keys.CreateSelfSigned(new CertificateName { CommonName = "rp", Unit = StubIdp.Realm, Uri = StubIdp.Realm }, 30, keyType);
        Assert.Null(pair.PrivateKey);
        var rp = RpTests.MustRp(RpTests.Cfg(new() { ["privateKey"] = pair.PrivateKeyPem, ["certificate"] = pair.CertificatePem, ["wantAssertionsEncrypted"] = true }));
        var key = rp.Config.DecryptionKey!;
        Assert.Equal(keyType.StartsWith("ec", StringComparison.Ordinal) ? "EC" : "ML-KEM", key.KeyType);
        var made = StubIdp.SignedAssertion();
        var encrypted = TestXmlEnc.Encrypt(made.Xml, key, "http://www.w3.org/2009/xmlenc11#aes256-gcm").OuterXml;
        var who = RpTests.Post(rp, StubIdp.WResult(new WResultOptions { Token = encrypted, TokenSet = true }), "_r", null, null);
        Assert.True(who.Encrypted);
        Assert.Equal("alice-1234", who.NameId);
        using var other = keyType.StartsWith("ec", StringComparison.Ordinal) ? XmlDecryptionKey.FromEc(ECDsa.Create(ECCurve.NamedCurves.nistP256)) : XmlDecryptionKey.GenerateMlKem(keyType);
        if (other.Kind == key.Kind)
        {
            var wrong = TestXmlEnc.Encrypt(made.Xml, other, "http://www.w3.org/2009/xmlenc11#aes256-gcm").OuterXml;
            RpTests.Rejects(() => RpTests.Post(rp, StubIdp.WResult(new WResultOptions { Token = wrong, TokenSet = true }), "_r", null, null), "decryption", "^the encrypted content could not be decrypted$");
        }
        var methods = Methods(Metadata(rp));
        if (key.KeyType == "EC")
        {
            // iya-sts refuses metadata with an EC encryption key (rcbj/iya-sts#2710).
            Assert.Empty(methods);
            Assert.DoesNotContain("use=\"encryption\"", Metadata(rp));
            Assert.NotNull(rp.Config.SsfTlsClient());
        }
        else
        {
            Assert.Equal(XmlDecryption.KemPrefix + keyType, methods.Last());
            Assert.Null(rp.Config.SsfTlsClient());
        }
    }

    [Fact]
    public void RsaMetadataListsExactlyWhatIsAccepted()
    {
        var rp = RpTests.MustRp(RpTests.Cfg());
        Assert.Equal(new[] { "http://www.w3.org/2009/xmlenc11#aes256-gcm", "http://www.w3.org/2009/xmlenc11#aes192-gcm", "http://www.w3.org/2009/xmlenc11#aes128-gcm", XmlDecryption.RsaOaep, XmlDecryption.RsaOaepMgf1p }, Methods(Metadata(rp)));
        var cbc = RpTests.MustRp(RpTests.Cfg(new() { ["allowCbcEncryption"] = true }));
        Assert.Contains("http://www.w3.org/2001/04/xmlenc#aes128-cbc", Methods(Metadata(cbc)));
        RpTests.Rejects(() => RpTests.MustRp(RpTests.Cfg(new() { ["allowCbcEncryption"] = "yes" })), "config", "allowCbcEncryption must be true or false");
    }

    [Fact]
    public void OaepDigestAndMgfMayDiffer()
    {
        var rp = RpTests.MustRp(RpTests.Cfg());
        var made = StubIdp.SignedAssertion();
        var encrypted = TestXmlEnc.Encrypt(made.Xml, rp.Config.DecryptionKey!, "http://www.w3.org/2009/xmlenc11#aes256-gcm", XmlDecryption.RsaOaep, oaepDigest: "sha256", oaepMgf: "sha1").OuterXml;
        Assert.Equal("alice-1234", RpTests.Post(rp, StubIdp.WResult(new WResultOptions { Token = encrypted, TokenSet = true }), "_r", null, null).NameId);
    }

    [Fact]
    public void KeysAreCheckedWhenRead()
    {
        using var small = RSA.Create(1024);
        RpTests.Rejects(() => RpTests.MustRp(RpTests.Cfg(new() { ["privateKey"] = small.ExportPkcs8PrivateKeyPem() })), "config", "1024 bits; at least 2048");
        using var k1 = ECDsa.Create(ECCurve.CreateFromFriendlyName("secP256k1"));
        RpTests.Rejects(() => RpTests.MustRp(RpTests.Cfg(new() { ["privateKey"] = k1.ExportPkcs8PrivateKeyPem() })), "config", "secp256k1; ECDH-ES needs P-256");
        var kem = X509Keys.CreateSelfSigned(new CertificateName { CommonName = "rp" }, 30, "ml-kem-768");
        RpTests.Rejects(() => RpTests.MustRp(RpTests.Cfg(new() { ["privateKey"] = kem.PrivateKeyPem })), "config", "the certificate is not for the private key");
        Assert.Throws<WsFedException>(() => X509Keys.CreateSelfSigned(new CertificateName { CommonName = "rp" }, 30, "ed25519"));
        Assert.Equal(new[] { "rsa", "ec-p256", "ec-p384", "ec-p521", "ml-kem-512", "ml-kem-768", "ml-kem-1024" }, X509Keys.KeyTypes);
    }
}
