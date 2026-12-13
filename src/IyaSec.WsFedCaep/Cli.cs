// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text.Json;

namespace IyaSec.WsFed;

public static class Cli
{
    public const string Usage = """
Usage:
  wsfed-caep generate-keys --config <wsfed.json> [--key-type <type>] [--realm <url>] [--public-url <url>] [--cn <name>] [--days <n>] [--bits <n>] [--force]
  wsfed-caep generate-keys --key <file> --cert <file> [--key-type <type>] [--realm <url>] [--cn <name>] [--days <n>] [--bits <n>] [--force]
      A new key and a certificate for it, written where the configuration's privateKey and
      certificate point (or to --key and --cert). Refuses to replace existing files without --force.
      --key-type: rsa (default; --bits 2048, 3072 or 4096), ec-p256, ec-p384, ec-p521 (ECDH-ES),
      ml-kem-512, ml-kem-768, ml-kem-1024 (the certificate is signed by a one-time key, because an
      ML-KEM key cannot sign; an ML-KEM key cannot be the Shared Signals TLS client key).
      The key decrypts encrypted assertions, and authenticates the Shared Signals receiver only when
      the configuration names no ssf.clientCertificate; WS-Federation itself signs nothing. The
      subject is CN=wsfed-caep-csharp demo RP (or --cn), OU=<realm>, and a subjectAltName URI is the
      realm. The realm is --realm, else the configuration's moved as the demo moves it: --public-url
      or PUBLIC_URL replaces its origin, else PORT replaces a loopback port.

  wsfed-caep metadata --config <wsfed.json> [--out <file>]
      This relying party's federation metadata, from the configuration (and its certificate, when it
      has one): give it to the identity provider. Written to --out, or to standard output.
""";

    public static int Main(string[] argv, TextWriter? output = null)
    {
        output ??= Console.Out;
        string command;
        Dictionary<string, string> args;
        try { (command, args) = Parse(argv); }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
        if (command == "" || args.ContainsKey("help") || command == "help")
        {
            output.WriteLine(Usage);
            return 0;
        }
        if (command == "generate-keys")
        {
            string key;
            string cert;
            CertificateName name;
            try { (key, cert, name) = KeyPaths(args); }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
            if (!args.ContainsKey("force") && (File.Exists(key) || File.Exists(cert)))
            {
                var which = File.Exists(key) ? key : cert;
                Console.Error.WriteLine(which + " already exists; pass --force to replace the key pair.");
                Console.Error.WriteLine("Replacing it means giving the identity provider the new metadata before it next encrypts to this relying party.");
                return 1;
            }
            var days = 1095;
            var bits = 3072;
            if (args.TryGetValue("days", out var daysText))
            {
                if (!int.TryParse(daysText, out days) || days <= 0)
                {
                    Console.Error.WriteLine("--days must be a positive whole number");
                    return 1;
                }
            }
            if (args.TryGetValue("bits", out var bitsText))
            {
                if (!int.TryParse(bitsText, out bits) || bits is not (2048 or 3072 or 4096))
                {
                    Console.Error.WriteLine("--bits must be 2048, 3072 or 4096");
                    return 1;
                }
            }
            var keyType = args.TryGetValue("key-type", out var typeText) ? typeText : "rsa";
            if (!X509Keys.KeyTypes.Contains(keyType))
            {
                Console.Error.WriteLine("--key-type must be one of " + string.Join(", ", X509Keys.KeyTypes));
                return 1;
            }
            KeyPair pair;
            try { pair = X509Keys.CreateSelfSigned(name, days, keyType, bits); }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(key))!);
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(cert))!);
                File.WriteAllText(key, pair.PrivateKeyPem);
                File.WriteAllText(cert, pair.CertificatePem);
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    File.SetUnixFileMode(cert, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
            output.WriteLine("Wrote the private key  " + key + " (mode 600)");
            output.WriteLine("Wrote the certificate  " + cert);
            output.WriteLine("  subject   " + pair.Certificate.Subject);
            return 0;
        }
        if (command == "metadata")
        {
            if (!args.TryGetValue("config", out var configPath) || configPath == "")
            {
                Console.Error.WriteLine("metadata needs --config");
                Console.Error.WriteLine();
                Console.Error.WriteLine(Usage);
                return 1;
            }
            try
            {
                var raw = JsonMaps.Parse(File.ReadAllText(configPath));
                raw.Remove("idpCa");
                var party = RelyingParty.Create(raw, Path.GetDirectoryName(Path.GetFullPath(configPath)));
                var xml = party.MetadataXml();
                if (args.TryGetValue("out", out var target) && target != "")
                {
                    var path = Path.GetFullPath(target);
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    File.WriteAllText(path, xml);
                    output.WriteLine("Wrote the relying party metadata to " + path);
                }
                else output.Write(xml);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
            return 0;
        }
        Console.Error.WriteLine("unknown command " + command);
        Console.Error.WriteLine();
        Console.Error.WriteLine(Usage);
        return 1;
    }

    static (string command, Dictionary<string, string> args) Parse(string[] argv)
    {
        if (argv.Length == 0) return ("", new Dictionary<string, string>());
        var command = argv[0];
        var args = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 1; i < argv.Length; i++)
        {
            var item = argv[i];
            if (!item.StartsWith("--", StringComparison.Ordinal))
                throw new InvalidOperationException("unexpected argument " + item + "\n\n" + Usage);
            var key = item[2..];
            if (key is "force" or "help")
            {
                args[key] = "true";
                continue;
            }
            if (i + 1 >= argv.Length || argv[i + 1].StartsWith("--", StringComparison.Ordinal))
                throw new InvalidOperationException("--" + key + " needs a value\n\n" + Usage);
            args[key] = argv[++i];
        }
        return (command, args);
    }

    /// <summary>The common name <c>generate-keys</c> gives the relying party's certificate.</summary>
    public const string DefaultCommonName = "wsfed-caep-csharp demo RP";

    /// <summary>
    /// The realm the demo serves for <paramref name="configured"/>, as the demo
    /// moves it: <c>--public-url</c> or <c>PUBLIC_URL</c> replaces the origin,
    /// else <c>PORT</c> replaces a loopback port.
    /// </summary>
    public static string RunningRealm(string configured, IReadOnlyDictionary<string, string> args)
    {
        var publicUrl = args.TryGetValue("public-url", out var given) && given != ""
            ? given
            : Environment.GetEnvironmentVariable("PUBLIC_URL") ?? "";
        publicUrl = publicUrl.TrimEnd('/');
        var port = int.TryParse(Environment.GetEnvironmentVariable("PORT"), out var parsed) && parsed is > 0 and < 65536 ? parsed : 0;
        return Endpoints.For(configured, "", publicUrl, publicUrl != "", port).realm;
    }

    static (string key, string cert, CertificateName name) KeyPaths(Dictionary<string, string> args)
    {
        args.TryGetValue("config", out var configPath);
        args.TryGetValue("key", out var key);
        args.TryGetValue("cert", out var cert);
        args.TryGetValue("cn", out var commonName);
        args.TryGetValue("realm", out var realm);
        key ??= "";
        cert ??= "";
        commonName ??= "";
        realm ??= "";
        if (!string.IsNullOrEmpty(configPath))
        {
            var raw = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(configPath)) ?? new();
            var baseDir = Path.GetDirectoryName(Path.GetFullPath(configPath)) ?? "";
            string At(JsonElement value, string what)
            {
                if (value.ValueKind != JsonValueKind.String) return "";
                var text = value.GetString() ?? "";
                if (text == "" || text.Contains("-----BEGIN "))
                    throw new InvalidOperationException(configPath + "'s " + what + " must be a file path for generate-keys to write to");
                if (text.StartsWith("file:", StringComparison.Ordinal)) text = text[5..];
                return Path.IsPathRooted(text) ? text : Path.Combine(baseDir, text);
            }
            if (key == "" && raw.TryGetValue("privateKey", out var keyEl)) key = At(keyEl, "privateKey");
            if (cert == "" && raw.TryGetValue("certificate", out var certEl)) cert = At(certEl, "certificate");
            if (realm == "" && raw.TryGetValue("realm", out var realmEl) && realmEl.ValueKind == JsonValueKind.String)
            {
                var configured = realmEl.GetString() ?? "";
                if (configured != "") realm = RunningRealm(configured, args);
            }
        }
        if (key == "" || cert == "")
            throw new InvalidOperationException("generate-keys needs --config, or --key and --cert\n\n" + Usage);
        key = Path.GetFullPath(key);
        cert = Path.GetFullPath(cert);
        if (commonName == "") commonName = DefaultCommonName;
        var name = new CertificateName { CommonName = Clip(commonName, 64), Unit = Clip(realm, 64), Uri = realm };
        return (key, cert, name);
    }

    public static string Clip(string value, int n)
    {
        var count = 0;
        var chars = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (count == n) break;
            chars += rune.Utf16SequenceLength;
            count++;
        }
        return value[..chars];
    }
}
