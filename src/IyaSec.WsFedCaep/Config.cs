// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace IyaSec.WsFed;

public sealed class Resolved
{
    public string Realm { get; set; } = "";
    public string ReplyUrl { get; set; } = "";
    public string IdPMetadata { get; set; } = "";
    public int ClockSkewMs { get; set; }
    public bool WantAssertionsEncrypted { get; set; }
    public bool AllowUnsolicited { get; set; }
    public bool RequestTokenType { get; set; }
    public bool SignalsSet { get; set; }
    public bool Signals { get; set; }
    public RSA? PrivateKey { get; set; }
    /// <summary>The private key PEM, kept so a PEP key can be compared with <c>SigningKey.PemThumbprint</c>.</summary>
    public string PrivateKeyPem { get; set; } = "";
    public X509Certificate2? Certificate { get; set; }
    public string IdPCa { get; set; } = "";
    public string IdPEntityId { get; set; } = "";
    /// <summary>The pep section after assertionKey is resolved to a path. Null when the section is absent.</summary>
    public Dictionary<string, object?>? Pep { get; set; }
    /// <summary>The realm-issued Shared Signals TLS client certificate, when both ssf members are set.</summary>
    public string SsfClientCertificate { get; set; } = "";
    public string SsfClientKey { get; set; } = "";

    /// <summary>
    /// The certificate chain and private key (PEM) the Shared Signals receiver
    /// authenticates with at the transmitter (mutual TLS):
    /// <c>ssf.clientCertificate</c> and <c>ssf.clientKey</c> when the
    /// configuration gives them (iya-sts's install script has the realm issue
    /// them), else the relying party's own <c>certificate</c> and
    /// <c>privateKey</c>. Null when there is neither. As Rust's
    /// <c>Resolved::ssf_tls_client</c>.
    /// </summary>
    public (string Certificate, string Key)? SsfTlsClient()
    {
        if (SsfClientCertificate != "" && SsfClientKey != "") return (SsfClientCertificate, SsfClientKey);
        if (Certificate == null || PrivateKey == null) return null;
        var cert = new string(PemEncoding.Write("CERTIFICATE", Certificate.RawData)) + "\n";
        var key = PrivateKeyPem != "" ? PrivateKeyPem : new string(PemEncoding.Write("PRIVATE KEY", PrivateKey.ExportPkcs8PrivateKey())) + "\n";
        return (cert, key);
    }
}

public static class WsfedConfig
{
    /// <summary>
    /// The refusal of a <c>pep</c> section by a build without the embedded PEP
    /// (the Rust crate's <c>pep</c> feature is <c>-p:IyaPep=true</c> here).
    /// </summary>
    public const string PepNotBuilt = "pep is configured, and this build has no embedded PEP (build IyaSec.WsFedCaep with -p:IyaPep=true; see docs/remote-pep.md)";

    public static Resolved Resolve(IDictionary<string, object?>? config, string? baseDir)
    {
        if (config == null) throw new WsFedException("config", "the configuration must be an object");
        if (string.IsNullOrEmpty(baseDir)) baseDir = Directory.GetCurrentDirectory();
        var realm = config.TryGetValue("realm", out var realmValue) ? realmValue as string ?? "" : "";
        if (string.IsNullOrWhiteSpace(realm)) throw new WsFedException("config", "realm is required");
        var reply = AbsoluteUrl(config.TryGetValue("replyUrl", out var replyValue) ? replyValue : null, "replyUrl");
        if (!config.TryGetValue("idpMetadata", out var rawMeta) || rawMeta is not string metaText || string.IsNullOrWhiteSpace(metaText))
            throw new WsFedException("config", "idpMetadata is required");
        var meta = IdpMetadataRef(metaText, baseDir);
        var skew = 60.0;
        var skewPresent = config.TryGetValue("clockSkewSeconds", out var skewValue) && skewValue != null;
        if (skewPresent)
        {
            if (!AsFloat(skewValue, out skew) || skew < 0 || skew > 600)
                throw new WsFedException("config", "clockSkewSeconds must be a number from 0 to 600");
        }
        int skewMs;
        if (!skewPresent) skewMs = 60 * 1000;
        else if (Whole(skewValue)) skewMs = (int)skew * 1000;
        else skewMs = (int)(skew * 1000);
        var signals = Flag(config, "signals", true, "signals");
        var want = Flag(config, "wantAssertionsEncrypted", false, "wantAssertionsEncrypted");
        var allow = Flag(config, "allowUnsolicited", false, "allowUnsolicited");
        var requestType = Flag(config, "requestTokenType", true, "requestTokenType");
        var resolved = new Resolved
        {
            Realm = realm,
            ReplyUrl = reply,
            IdPMetadata = meta,
            ClockSkewMs = skewMs,
            WantAssertionsEncrypted = want,
            AllowUnsolicited = allow,
            RequestTokenType = requestType,
        };
        if (!signals)
        {
            resolved.SignalsSet = true;
            resolved.Signals = false;
        }
        var keyPresent = config.TryGetValue("privateKey", out var keyValue) && keyValue != null;
        var certPresent = config.TryGetValue("certificate", out var certValue) && certValue != null;
        if (keyPresent != certPresent)
            throw new WsFedException("config", "privateKey and certificate go together: give both or neither");
        if (keyPresent && certPresent)
        {
            if (keyValue is not string keyText || certValue is not string certText)
                throw new WsFedException("config", "the private key or certificate cannot be read: not a string");
            var keyPem = Material(keyText, baseDir, "privateKey");
            var certPem = Material(certText, baseDir, "certificate");
            var privateKey = LoadPrivateKey(keyPem);
            var certificate = LoadCert(certPem);
            using var pub = certificate.GetRSAPublicKey() ?? throw new WsFedException("config", "the certificate is not for the private key");
            var a = pub.ExportParameters(false);
            var b = privateKey.ExportParameters(false);
            if (a.Modulus == null || b.Modulus == null || a.Exponent == null || b.Exponent == null || !a.Modulus.AsSpan().SequenceEqual(b.Modulus) || !a.Exponent.AsSpan().SequenceEqual(b.Exponent))
                throw new WsFedException("config", "the certificate is not for the private key");
            resolved.PrivateKey = privateKey;
            resolved.PrivateKeyPem = keyPem;
            resolved.Certificate = certificate;
        }
        else if (resolved.WantAssertionsEncrypted)
        {
            throw new WsFedException("config", "wantAssertionsEncrypted needs privateKey and certificate: the assertion is encrypted to them");
        }
        if (config.TryGetValue("idpCa", out var ca) && ca is string caText && caText != "")
            resolved.IdPCa = Material(caText, baseDir, "idpCa");
        if (config.TryGetValue("idpEntityId", out var id) && id is string idText && idText != "")
            resolved.IdPEntityId = idText;
        if (config.TryGetValue("ssf", out var ssfRaw) && ssfRaw is Dictionary<string, object?> ssf)
        {
            var clientCert = SsfText(ssf, "clientCertificate");
            var clientKey = SsfText(ssf, "clientKey");
            if (clientCert != null || clientKey != null)
            {
                if (clientCert == null || clientKey == null)
                    throw new WsFedException("config", "ssf.clientCertificate and ssf.clientKey go together: give both or neither");
                var certPem = Material(clientCert, baseDir, "ssf.clientCertificate");
                var keyPem = Material(clientKey, baseDir, "ssf.clientKey");
                var problem = ClientIdentityProblem(certPem, keyPem);
                if (problem != null)
                    throw new WsFedException("config", "ssf.clientCertificate and ssf.clientKey are not a TLS client identity: " + problem);
                resolved.SsfClientCertificate = certPem;
                resolved.SsfClientKey = keyPem;
            }
        }
        if (config.TryGetValue("pep", out var pepRaw) && pepRaw != null)
        {
#if !IYA_PEP
            // Refused rather than ignored, as the Rust crate without its `pep`
            // feature: a build without the PEP would otherwise run with every
            // decision the section asked for silently missing.
            throw new WsFedException("config", PepNotBuilt);
#else
            if (pepRaw is not Dictionary<string, object?> pepSection)
                throw new WsFedException("config", "pep must be an object");
            var section = new Dictionary<string, object?>(pepSection, StringComparer.Ordinal);
            if (section.TryGetValue("assertionKey", out var assertionKey) && assertionKey is string keyPath)
                section["assertionKey"] = AssertionKeyPath(keyPath, baseDir);
            resolved.Pep = section;
#endif
        }
        return resolved;
    }

    /// <summary>
    /// <c>file:</c> dropped. A relative path is taken from the configuration's directory.
    /// The PEP reads the file. A PEM and an absolute path are left as they are.
    /// </summary>
    public static string AssertionKeyPath(string key, string baseDir)
    {
        var path = key.StartsWith("file:", StringComparison.Ordinal) ? key[5..] : key;
        if (path == "" || path.Contains("-----BEGIN ", StringComparison.Ordinal) || Path.IsPathRooted(path))
            return path;
        return Path.Combine(baseDir, path);
    }

    static string? SsfText(Dictionary<string, object?> ssf, string name)
    {
        if (!ssf.TryGetValue(name, out var value) || value == null) return null;
        if (value is not string text || string.IsNullOrWhiteSpace(text))
            throw new WsFedException("config", "ssf." + name + " must be a PEM or a file path");
        return text.Trim();
    }

    static string? ClientIdentityProblem(string cert, string key)
    {
        try
        {
            if (!cert.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
                return "the certificate holds no CERTIFICATE block";
            var certificate = X509Certificate2.CreateFromPem(cert);
            var probe = "wsfed-tls-client"u8.ToArray();
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(key);
                var signature = rsa.SignData(probe, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using var pub = certificate.GetRSAPublicKey();
                if (pub == null || !pub.VerifyData(probe, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                    return "the private key does not match the certificate";
                return null;
            }
            catch (WsFedException) { throw; }
            catch (CryptographicException)
            {
                using var ec = ECDsa.Create();
                ec.ImportFromPem(key);
                var signature = ec.SignData(probe, HashAlgorithmName.SHA256);
                using var pub = certificate.GetECDsaPublicKey();
                if (pub == null || !pub.VerifyData(probe, signature, HashAlgorithmName.SHA256))
                    return "the private key does not match the certificate";
                return null;
            }
        }
        catch (Exception ex)
        {
            var message = (ex.Message ?? "").Trim();
            return message == "" ? "the client key cannot be read" : message;
        }
    }

    public static Resolved ReadFile(string path, IDictionary<string, object?>? overrides)
    {
        string raw;
        try { raw = File.ReadAllText(path); }
        catch (Exception ex) { throw new WsFedException("config", path + " cannot be read as JSON: " + ex.Message, ex); }
        Dictionary<string, object?> parsed;
        try { parsed = JsonMaps.Parse(raw); }
        catch (WsFedException) { throw; }
        catch (Exception ex) { throw new WsFedException("config", path + " cannot be read as JSON: " + ex.Message, ex); }
        if (overrides != null)
        {
            foreach (var pair in overrides)
                if (pair.Value != null) parsed[pair.Key] = pair.Value;
        }
        var full = Path.GetFullPath(path);
        return Resolve(parsed, Path.GetDirectoryName(full) ?? "");
    }

    public static RSA LoadPrivateKey(string pemText)
    {
        try
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pemText);
            return rsa;
        }
        catch (Exception ex)
        {
            throw new WsFedException("config", "the private key or certificate cannot be read: " + ex.Message, ex);
        }
    }

    public static X509Certificate2 LoadCert(string pemText)
    {
        try { return X509Certificate2.CreateFromPem(pemText); }
        catch (Exception ex)
        {
            throw new WsFedException("config", "the private key or certificate cannot be read: " + (pemText.Contains("-----BEGIN ") ? ex.Message : "not a PEM"), ex);
        }
    }

    static bool Flag(IDictionary<string, object?> config, string key, bool fallback, string what)
    {
        if (!config.TryGetValue(key, out var value) || value == null) return fallback;
        if (value is bool bit) return bit;
        throw new WsFedException("config", what + " must be true or false");
    }

    static string AbsoluteUrl(object? value, string what)
    {
        if (value is not string text || string.IsNullOrWhiteSpace(text))
            throw new WsFedException("config", what + " is required");
        if (!(text.StartsWith("https://", StringComparison.Ordinal) || text.StartsWith("http://", StringComparison.Ordinal)))
            throw new WsFedException("config", what + " must be an absolute http(s) URL, not " + text);
        var rest = text.StartsWith("https://", StringComparison.Ordinal) ? text[8..] : text[7..];
        if (rest.Length == 0 || rest.StartsWith('/'))
            throw new WsFedException("config", what + " must be an absolute http(s) URL, not " + text);
        return text;
    }

    static bool AsFloat(object? value, out double number)
    {
        switch (value)
        {
            case double d when !double.IsNaN(d): number = d; return true;
            case float f: number = f; return true;
            case int i: number = i; return true;
            case long l: number = l; return true;
            case JsonNumber n: number = n.Value; return true;
            default: number = 0; return false;
        }
    }

    static bool Whole(object? value) => value is int or long || (value is double d && d == Math.Truncate(d));

    static string Material(string value, string baseDir, string what)
    {
        if (value.StartsWith("env:", StringComparison.Ordinal))
        {
            var name = value[4..];
            var got = Environment.GetEnvironmentVariable(name);
            if (string.IsNullOrEmpty(got))
                throw new WsFedException("config", what + " environment variable " + name + " is not set");
            value = got;
        }
        if (value.StartsWith("file:", StringComparison.Ordinal)) value = value[5..];
        if (value.Contains("-----BEGIN ")) return value;
        var path = Path.IsPathRooted(value) ? value : Path.Combine(baseDir, value);
        try { return File.ReadAllText(path); }
        catch (Exception ex) { throw new WsFedException("config", what + " is neither a PEM nor a readable file (" + path + ")", ex); }
    }

    static string IdpMetadataRef(string value, string baseDir)
    {
        value = value.Trim();
        if (value.StartsWith("env:", StringComparison.Ordinal))
        {
            var name = value[4..];
            var got = Environment.GetEnvironmentVariable(name);
            if (string.IsNullOrEmpty(got))
                throw new WsFedException("config", "idpMetadata environment variable " + name + " is not set");
            value = got.Trim();
        }
        if (value.StartsWith("file:", StringComparison.Ordinal)) value = value[5..];
        if (value.StartsWith("http://", StringComparison.Ordinal) || value.StartsWith("https://", StringComparison.Ordinal) || value.StartsWith('<'))
            return value;
        if (Path.IsPathRooted(value)) return value;
        return Path.Combine(baseDir, value);
    }
}

sealed class JsonNumber
{
    public double Value { get; }
    public JsonNumber(double value) { Value = value; }
}
