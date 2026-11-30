// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Xunit;

namespace IyaSec.WsFed.Tests;

public class X509Tests
{
    static readonly byte[] SkiOid = { 0x06, 0x03, 0x55, 0x1d, 0x0e };
    static readonly byte[] AkiOid = { 0x06, 0x03, 0x55, 0x1d, 0x23 };

    static byte[]? KeyIdAfter(byte[] cert, byte[] oid)
    {
        var at = IndexOf(cert, oid);
        if (at < 0) return null;
        var restAt = at + oid.Length;
        var marker = Array.IndexOf(cert, (byte)0x14, restAt);
        if (marker < 0 || marker + 21 > cert.Length) return null;
        return cert[(marker + 1)..(marker + 21)];
    }

    static int IndexOf(byte[] hay, byte[] needle)
    {
        for (var i = 0; i + needle.Length <= hay.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
                if (hay[i + j] != needle[j]) { match = false; break; }
            if (match) return i;
        }
        return -1;
    }

    static void AssertSelfSigned(X509Certificate2 cert)
    {
        var der = cert.RawData;
        var tbsEnd = Skip(der, SkipHeader(der, 0));
        var tbs = der[SkipHeader(der, 0)..tbsEnd];
        var sigStart = Skip(der, tbsEnd);
        var sigBody = SkipHeader(der, sigStart);
        var signature = der[(sigBody + 1)..Skip(der, sigStart)];
        using var rsa = cert.GetRSAPublicKey();
        Assert.NotNull(rsa);
        Assert.True(rsa!.VerifyHash(SHA256.HashData(tbs), signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    static int SkipHeader(byte[] data, int at)
    {
        var first = data[at + 1];
        if (first < 0x80) return at + 2;
        return at + 2 + (first & 0x7F);
    }

    static int Skip(byte[] data, int at)
    {
        var first = data[at + 1];
        if (first < 0x80) return at + 2 + first;
        var length = 0;
        var count = first & 0x7F;
        for (var i = 0; i < count; i++) length = length * 256 + data[at + 2 + i];
        return at + 2 + count + length;
    }

    [Fact]
    public void SignsItselfAndNamesItsKey()
    {
        var pair = X509Keys.CreateSelfSigned("rp", 30, 2048);
        AssertSelfSigned(pair.Certificate);
        var want = SHA1.HashData(pair.PrivateKey.ExportRSAPublicKey());
        var der = pair.Certificate.RawData;
        Assert.Equal(want, KeyIdAfter(der, SkiOid));
        Assert.Equal(want, KeyIdAfter(der, AkiOid));
    }

    [Fact]
    public void TwoCertificatesOfOneNameHaveDifferentKeyIdentifiers()
    {
        var one = X509Keys.CreateSelfSigned("localhost:3000", 30, 2048);
        var two = X509Keys.CreateSelfSigned("localhost:3000", 30, 2048);
        Assert.Equal(one.Certificate.Subject, two.Certificate.Subject);
        Assert.NotEqual(KeyIdAfter(one.Certificate.RawData, SkiOid), KeyIdAfter(two.Certificate.RawData, SkiOid));
    }

    static string Config(DirectoryInfo dir, string realm)
    {
        var config = Path.Combine(dir.FullName, "wsfed.json");
        File.WriteAllText(config, JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["realm"] = realm,
            ["replyUrl"] = "http://localhost:3000/wsfed",
            ["idpMetadata"] = "x",
            ["privateKey"] = "k.pem",
            ["certificate"] = "c.pem",
        }));
        return config;
    }

    static (string Cn, string Ou) Names(X509Certificate2 cert)
    {
        var cn = "";
        var ou = "";
        foreach (var rdn in cert.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            var oid = rdn.GetSingleElementType().Value;
            if (oid == "2.5.4.3") cn = rdn.GetSingleElementValue() ?? "";
            if (oid == "2.5.4.11") ou = rdn.GetSingleElementValue() ?? "";
        }
        return (cn, ou);
    }

    static bool SanUri(X509Certificate2 cert, string uri)
    {
        var san = cert.Extensions["2.5.29.17"];
        if (san == null) return false;
        var want = new byte[] { 0x86, (byte)uri.Length }.Concat(System.Text.Encoding.ASCII.GetBytes(uri)).ToArray();
        return san.RawData.AsSpan().IndexOf(want) >= 0;
    }

    /// <summary>
    /// As the Rust library's generate-keys (src/cli.rs): CN=the demo RP, OU=the realm and the realm
    /// as a subjectAltName URI, never a bare host or localhost as the name.
    /// </summary>
    [Fact]
    public void GenerateKeysNamesTheDemoRpAndTheRealm()
    {
        var dir = Directory.CreateTempSubdirectory("wsfed-x509-");
        try
        {
            var config = Config(dir, "http://localhost:3000/");
            var code = Cli.Main(new[] { "generate-keys", "--config", config, "--bits", "2048", "--realm", "https://rp.example/app/" }, new StringWriter());
            Assert.Equal(0, code);
            var cert = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir.FullName, "c.pem")));
            Assert.Equal(("wsfed-caep-csharp demo RP", "https://rp.example/app/"), Names(cert));
            Assert.True(SanUri(cert, "https://rp.example/app/"));
            AssertSelfSigned(cert);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void GenerateKeysMovesTheConfiguredRealmToThePublicUrl()
    {
        var dir = Directory.CreateTempSubdirectory("wsfed-x509-");
        try
        {
            var config = Config(dir, "http://localhost:3000/");
            var code = Cli.Main(new[] { "generate-keys", "--config", config, "--bits", "2048", "--public-url", "https://demo.example:8443", "--cn", "my RP" }, new StringWriter());
            Assert.Equal(0, code);
            var cert = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir.FullName, "c.pem")));
            Assert.Equal(("my RP", "https://demo.example:8443/"), Names(cert));
            Assert.True(SanUri(cert, "https://demo.example:8443/"));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void ANameThatIsNotAUriGetsNoSubjectAltName()
    {
        var pair = X509Keys.CreateSelfSigned(new CertificateName { CommonName = "rp", Unit = "my realm" }, 30, 2048);
        Assert.Null(pair.Certificate.Extensions["2.5.29.17"]);
        Assert.Equal(("rp", "my realm"), Names(pair.Certificate));
        AssertSelfSigned(pair.Certificate);
    }
}
