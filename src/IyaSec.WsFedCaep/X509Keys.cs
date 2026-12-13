// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace IyaSec.WsFed;

public sealed class KeyPair
{
    public string PrivateKeyPem { get; init; } = "";
    public string CertificatePem { get; init; } = "";
    public X509Certificate2 Certificate { get; init; } = null!;
    /// <summary>The key when it is RSA; null for an EC or ML-KEM key (read <see cref="PrivateKeyPem"/>).</summary>
    public RSA PrivateKey { get; init; } = null!;
}

/// <summary>What a generated certificate names: a common name, an organizational unit (empty: none) and a subjectAltName URI (empty: none).</summary>
public sealed class CertificateName
{
    public string CommonName { get; init; } = "";
    public string Unit { get; init; } = "";
    public string Uri { get; init; } = "";
}

public static class X509Keys
{
    /// <summary>The key types <c>wsfed-caep generate-keys --key-type</c> makes: each decrypts an assertion.</summary>
    public static readonly IReadOnlyList<string> KeyTypes = new[] { "rsa", "ec-p256", "ec-p384", "ec-p521", "ml-kem-512", "ml-kem-768", "ml-kem-1024" };

    /// <summary>
    /// A decryption key of <paramref name="keyType"/> (one of <see cref="KeyTypes"/>) and a certificate
    /// for it. <c>rsa</c> is <see cref="CreateSelfSigned(CertificateName, int, int)"/>; an EC key signs
    /// its own certificate (ECDSA with the curve's hash); an ML-KEM key cannot sign, so its certificate
    /// is signed by a one-time P-256 key that is then discarded: the certificate only carries the
    /// public key to the identity provider, which encrypts to its SubjectPublicKeyInfo.
    /// </summary>
    public static KeyPair CreateSelfSigned(CertificateName name, int days, string keyType, int bits = 0)
    {
        if (!KeyTypes.Contains(keyType)) throw new WsFedException("config", "the key type must be one of " + string.Join(", ", KeyTypes) + ", not " + keyType);
        if (keyType == "rsa") return CreateSelfSigned(name, days, bits);
        if (days <= 0) days = 1095;
        XmlDecryptionKey key;
        Org.BouncyCastle.Crypto.AsymmetricKeyParameter signer;
        string signature;
        if (keyType.StartsWith("ec-", StringComparison.Ordinal))
        {
            var curve = keyType switch { "ec-p384" => ECCurve.NamedCurves.nistP384, "ec-p521" => ECCurve.NamedCurves.nistP521, _ => ECCurve.NamedCurves.nistP256 };
            using var ec = ECDsa.Create(curve);
            key = XmlDecryptionKey.FromEc(ec);
            signer = Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(ec.ExportPkcs8PrivateKey());
            signature = keyType switch { "ec-p384" => "SHA384WITHECDSA", "ec-p521" => "SHA512WITHECDSA", _ => "SHA256WITHECDSA" };
        }
        else
        {
            key = XmlDecryptionKey.GenerateMlKem(keyType);
            using var oneTime = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            signer = Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(oneTime.ExportPkcs8PrivateKey());
            signature = "SHA256WITHECDSA";
        }
        var generator = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        serial[15] |= 1;
        generator.SetSerialNumber(new Org.BouncyCastle.Math.BigInteger(1, serial));
        var oids = new List<Org.BouncyCastle.Asn1.DerObjectIdentifier> { Org.BouncyCastle.Asn1.X509.X509Name.CN };
        var values = new List<string> { name.CommonName };
        if (!string.IsNullOrEmpty(name.Unit))
        {
            oids.Add(Org.BouncyCastle.Asn1.X509.X509Name.OU);
            values.Add(name.Unit);
        }
        var dn = new Org.BouncyCastle.Asn1.X509.X509Name(oids, values);
        generator.SetSubjectDN(dn);
        generator.SetIssuerDN(dn);
        var notBefore = DateTime.UtcNow.AddSeconds(-60);
        generator.SetNotBefore(notBefore);
        generator.SetNotAfter(notBefore.AddDays(days));
        generator.SetPublicKey(Org.BouncyCastle.Security.PublicKeyFactory.CreateKey(key.SubjectPublicKeyInfo()));
        generator.AddExtension(Org.BouncyCastle.Asn1.X509.X509Extensions.BasicConstraints, true, new Org.BouncyCastle.Asn1.X509.BasicConstraints(false));
        var usage = key.KeyType == "EC" ? Org.BouncyCastle.Asn1.X509.KeyUsage.DigitalSignature | Org.BouncyCastle.Asn1.X509.KeyUsage.KeyAgreement : Org.BouncyCastle.Asn1.X509.KeyUsage.KeyEncipherment;
        generator.AddExtension(Org.BouncyCastle.Asn1.X509.X509Extensions.KeyUsage, true, new Org.BouncyCastle.Asn1.X509.KeyUsage(usage));
        if (IsSanUri(name.Uri))
            generator.AddExtension(Org.BouncyCastle.Asn1.X509.X509Extensions.SubjectAlternativeName, false,
                new Org.BouncyCastle.Asn1.X509.GeneralNames(new Org.BouncyCastle.Asn1.X509.GeneralName(Org.BouncyCastle.Asn1.X509.GeneralName.UniformResourceIdentifier, name.Uri)));
        var made = generator.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory(signature, signer, new Org.BouncyCastle.Security.SecureRandom()));
        var der = made.GetEncoded();
        return new KeyPair
        {
            PrivateKeyPem = key.ExportPkcs8Pem(),
            CertificatePem = new string(PemEncoding.Write("CERTIFICATE", der)) + "\n",
            Certificate = X509CertificateLoader.LoadCertificate(der),
            PrivateKey = null!,
        };
    }

    public static KeyPair CreateSelfSigned(string commonName, int days = 0, int bits = 0) =>
        CreateSelfSigned(new CertificateName { CommonName = commonName }, days, bits);

    /// <summary>
    /// A self-signed certificate whose subject is <c>CN=</c> the common name and,
    /// when given, <c>OU=</c> the unit, with <see cref="CertificateName.Uri"/> as a
    /// subjectAltName URI when it is one: what <c>generate-keys</c> writes for a
    /// relying party, as the Rust library's <c>CertificateName</c>.
    /// </summary>
    public static KeyPair CreateSelfSigned(CertificateName name, int days = 0, int bits = 0)
    {
        var commonName = name.CommonName;
        if (days <= 0) days = 1095;
        if (bits == 0) bits = 3072;
        using var generated = RSA.Create(bits);
        var privateKey = RSA.Create();
        privateKey.ImportPkcs8PrivateKey(generated.ExportPkcs8PrivateKey(), out _);
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (serial[0] == 0) serial[0] = 1;
        var notBefore = DateTime.UtcNow.AddSeconds(-60);
        notBefore = new DateTime(notBefore.Year, notBefore.Month, notBefore.Day, notBefore.Hour, notBefore.Minute, notBefore.Second, DateTimeKind.Utc);
        var notAfter = notBefore.AddDays(days);
        var spki = privateKey.ExportSubjectPublicKeyInfo();
        var keyBits = SubjectPublicKeyBits(spki);
        var keyId = SHA1.HashData(keyBits);
        var extensions = Tlv(0xA3, Seq(
            Seq(Oid("2.5.29.14"), Tlv(0x04, Tlv(0x04, keyId))),
            Seq(Oid("2.5.29.35"), Tlv(0x04, Seq(Tlv(0x80, keyId)))),
            Seq(Oid("2.5.29.19"), Tlv(0x01, new byte[] { 0xFF }), Tlv(0x04, Seq())),
            Seq(Oid("2.5.29.15"), Tlv(0x01, new byte[] { 0xFF }), Tlv(0x04, Tlv(0x03, new byte[] { 0x05, 0xA0 }))),
            SubjectAltName(name.Uri)
        ));
        var sha256Rsa = Seq(Oid("1.2.840.113549.1.1.11"), new byte[] { 0x05, 0x00 });
        var tbs = Seq(
            Tlv(0xA0, Tlv(0x02, new byte[] { 0x02 })),
            Tlv(0x02, serial),
            sha256Rsa,
            DerName(commonName, name.Unit),
            Seq(DerTime(notBefore), DerTime(notAfter)),
            DerName(commonName, name.Unit),
            spki,
            extensions
        );
        var hashed = SHA256.HashData(tbs);
        var signature = privateKey.SignHash(hashed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var der = Seq(tbs, sha256Rsa, Tlv(0x03, Join(new byte[] { 0 }, signature)));
        var certificate = X509CertificateLoader.LoadCertificate(der);
        var keyPem = new string(PemEncoding.Write("PRIVATE KEY", privateKey.ExportPkcs8PrivateKey()));
        var certPem = new string(PemEncoding.Write("CERTIFICATE", der));
        return new KeyPair { PrivateKeyPem = keyPem + "\n", CertificatePem = certPem + "\n", Certificate = certificate, PrivateKey = privateKey };
    }

    static byte[] SubjectPublicKeyBits(byte[] spki)
    {
        var (body, _) = DerHeader(spki, 0);
        var (_, algEnd) = DerHeader(spki, body);
        var (bitsBody, bitsEnd) = DerHeader(spki, algEnd);
        return spki[(bitsBody + 1)..bitsEnd];
    }

    static (int start, int end) DerHeader(byte[] data, int at)
    {
        var first = data[at + 1];
        if (first < 0x80)
        {
            var start = at + 2;
            return (start, start + first);
        }
        var count = first & 0x7F;
        var length = 0;
        for (var i = 0; i < count; i++) length = length * 256 + data[at + 2 + i];
        var body = at + 2 + count;
        return (body, body + length);
    }

    static byte[] DerLen(int n)
    {
        if (n < 0x80) return new[] { (byte)n };
        var raw = new List<byte>();
        var value = n;
        while (value > 0)
        {
            raw.Insert(0, (byte)(value & 0xFF));
            value >>= 8;
        }
        raw.Insert(0, (byte)(0x80 | raw.Count));
        return raw.ToArray();
    }

    static byte[] Tlv(byte tag, params byte[][] content)
    {
        var body = Join(content);
        return Join(new[] { tag }, DerLen(body.Length), body);
    }

    static byte[] Seq(params byte[][] content) => Tlv(0x30, content);

    static byte[] Oid(string dotted)
    {
        var parts = dotted.Split('.').Select(int.Parse).ToArray();
        var body = new List<byte> { (byte)(parts[0] * 40 + parts[1]) };
        foreach (var number in parts.Skip(2))
        {
            var chunk = new List<byte> { (byte)(number & 0x7F) };
            var value = number >> 7;
            while (value > 0)
            {
                chunk.Insert(0, (byte)((value & 0x7F) | 0x80));
                value >>= 7;
            }
            body.AddRange(chunk);
        }
        return Tlv(0x06, body.ToArray());
    }

    static byte[] DerTime(DateTime moment)
    {
        var utc = moment.ToUniversalTime();
        var iso = utc.ToString("yyyyMMddHHmmss") + "Z";
        if (utc.Year < 2050) return Tlv(0x17, Encoding.ASCII.GetBytes(iso[2..]));
        return Tlv(0x18, Encoding.ASCII.GetBytes(iso));
    }

    static byte[] DerName(string commonName, string unit)
    {
        var cn = Tlv(0x31, Seq(Oid("2.5.4.3"), Tlv(0x0C, Encoding.UTF8.GetBytes(commonName))));
        if (string.IsNullOrEmpty(unit)) return Seq(cn);
        return Seq(cn, Tlv(0x31, Seq(Oid("2.5.4.11"), Tlv(0x0C, Encoding.UTF8.GetBytes(unit)))));
    }

    /// <summary>The subjectAltName extension naming <paramref name="uri"/>, or nothing when it is not a URI.</summary>
    static byte[] SubjectAltName(string uri)
    {
        if (!IsSanUri(uri)) return Array.Empty<byte>();
        return Seq(Oid("2.5.29.17"), Tlv(0x04, Seq(Tlv(0x86, Encoding.ASCII.GetBytes(uri)))));
    }

    /// <summary>An IA5 URI with a scheme: no whitespace, ASCII only.</summary>
    public static bool IsSanUri(string? uri) =>
        !string.IsNullOrEmpty(uri) && uri.Contains(':') && uri.All(c => c > ' ' && c < 0x7F);

    static byte[] Join(params byte[][] parts)
    {
        var len = parts.Sum(p => p.Length);
        var raw = new byte[len];
        var at = 0;
        foreach (var part in parts)
        {
            Buffer.BlockCopy(part, 0, raw, at, part.Length);
            at += part.Length;
        }
        return raw;
    }
}
