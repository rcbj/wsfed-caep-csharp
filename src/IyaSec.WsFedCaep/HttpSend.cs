// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace IyaSec.WsFed;

sealed class TlsMaterial
{
    public string? Ca { get; init; }
    public string? Cert { get; init; }
    public string? Key { get; init; }
}

sealed class HttpResult
{
    public int Status { get; init; }
    public string ContentType { get; init; } = "";
    public string Body { get; init; } = "";
}

// Every back-channel request. Safe from any thread: the clients are shared
// and reused (ClientFor). Send blocks the calling thread; SendAsync does not.
static class HttpSend
{
    public const int MaxBytes = 2 * 1024 * 1024;

    // Every fetch this library makes comes through here: the identity
    // provider's federation metadata (its signing keys) and the Shared Signals
    // transmitter (configuration, JWKS, stream and poll: the SETs and the
    // bearer token). None of them may travel in the clear off this machine, so
    // plain http is refused before any DNS lookup or connection unless the host
    // is loopback. Redirects are not followed (AllowAutoRedirect = false), so
    // the URL checked here is the only one ever dialled.
    public static HttpResult Send(string url, string? method, IDictionary<string, string>? headers, string? body, TlsMaterial? tls, string code)
    {
        method ??= "GET";
        var client = Checked(url, tls, code);
        using var request = Request(url, method, headers, body);
        HttpResponseMessage response;
        try { response = client.Send(request, HttpCompletionOption.ResponseHeadersRead); }
        catch (Exception ex) { throw Failure(ex, url, code); }
        using (response)
        {
            var stream = response.Content.ReadAsStream();
            var buffer = new byte[8192];
            using var raw = new MemoryStream();
            while (true)
            {
                int n;
                try { n = stream.Read(buffer, 0, buffer.Length); }
                catch (Exception ex) { throw new WsFedException(code, url + ": " + ex.Message, ex); }
                if (n == 0) break;
                if (raw.Length + n > MaxBytes)
                    throw new WsFedException(code, url + " answered more than " + MaxBytes + " bytes");
                raw.Write(buffer, 0, n);
            }
            return Result(response, raw.ToArray());
        }
    }

    /// <summary><see cref="Send"/> without blocking a thread: the same checks and clients, the exchange awaited.</summary>
    public static async Task<HttpResult> SendAsync(string url, string? method, IDictionary<string, string>? headers, string? body, TlsMaterial? tls, string code, CancellationToken cancel = default)
    {
        method ??= "GET";
        var client = Checked(url, tls, code);
        using var request = Request(url, method, headers, body);
        HttpResponseMessage response;
        try { response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { throw; }
        catch (Exception ex) { throw Failure(ex, url, code); }
        using (response)
        {
            await using var stream = await response.Content.ReadAsStreamAsync(cancel).ConfigureAwait(false);
            var buffer = new byte[8192];
            using var raw = new MemoryStream();
            while (true)
            {
                int n;
                try { n = await stream.ReadAsync(buffer, cancel).ConfigureAwait(false); }
                catch (OperationCanceledException) when (cancel.IsCancellationRequested) { throw; }
                catch (Exception ex) { throw new WsFedException(code, url + ": " + ex.Message, ex); }
                if (n == 0) break;
                if (raw.Length + n > MaxBytes)
                    throw new WsFedException(code, url + " answered more than " + MaxBytes + " bytes");
                raw.Write(buffer, 0, n);
            }
            return Result(response, raw.ToArray());
        }
    }

    static HttpClient Checked(string url, TlsMaterial? tls, string code)
    {
        RefuseUnsafeCharacters(url, code);
        if (!url.StartsWith("https://", StringComparison.Ordinal) && !url.StartsWith("http://", StringComparison.Ordinal))
            throw new WsFedException(code, url + " is not an http(s) URL");
        RefusePlainHttpOffLoopback(url, code);
        return ClientFor(url, tls, code);
    }

    static HttpResult Result(HttpResponseMessage response, byte[] raw)
    {
        var type = response.Content.Headers.ContentType?.ToString() ?? "";
        return new HttpResult { Status = (int)response.StatusCode, ContentType = type, Body = System.Text.Encoding.UTF8.GetString(raw) };
    }

    static WsFedException Failure(Exception ex, string url, string code)
    {
        var text = ex.ToString();
        if (text.Contains("Timeout", StringComparison.OrdinalIgnoreCase) || text.Contains("timed out", StringComparison.OrdinalIgnoreCase) || ex is TaskCanceledException)
            return new WsFedException(code, url + " did not answer within 15 s", ex);
        return new WsFedException(code, url + ": " + ex.Message, ex);
    }

    static HttpRequestMessage Request(string url, string method, IDictionary<string, string>? headers, string? body)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), url);
        if (headers != null)
        {
            foreach (var pair in headers)
            {
                if (pair.Key.Equals("content-type", StringComparison.OrdinalIgnoreCase) ||
                    pair.Key.Equals("content-length", StringComparison.OrdinalIgnoreCase))
                    continue;
                request.Headers.TryAddWithoutValidation(pair.Key, pair.Value);
            }
        }
        if (body != null)
        {
            var content = new StringContent(body);
            request.Content = content;
            content.Headers.ContentType = null;
            if (headers != null && headers.TryGetValue("content-type", out var ctype))
                content.Headers.TryAddWithoutValidation("content-type", ctype);
            else if (headers != null)
            {
                foreach (var pair in headers)
                    if (pair.Key.Equals("content-type", StringComparison.OrdinalIgnoreCase))
                        content.Headers.TryAddWithoutValidation(pair.Key, pair.Value);
            }
        }
        return request;
    }

    // The clients, shared by every thread and reused for every call. A client
    // is fixed by what its handler checks: the trust anchors, the host the name
    // check expects, and the client certificate; the key is a digest of those,
    // so no key material is kept as a dictionary key. The cache is bounded:
    // past the cap it is emptied (a client in use is not disposed, and is
    // collected once its requests end). Pooled connections are recycled every
    // two minutes, so a DNS change is seen.
    public const int MaxCachedClients = 64;
    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, HttpClient> Clients = new(StringComparer.Ordinal);

    static HttpClient ClientFor(string url, TlsMaterial? tls, string code)
    {
        var https = url.StartsWith("https://", StringComparison.Ordinal);
        var anchored = https && !string.IsNullOrEmpty(tls?.Ca);
        var identity = https && !string.IsNullOrEmpty(tls?.Cert) && !string.IsNullOrEmpty(tls?.Key);
        var host = anchored ? HostOf(url) : "";
        var material = (https ? "s" : "p") + "\n" + host + "\n" + (anchored ? tls!.Ca : "") + "\n" + (identity ? tls!.Cert + "\n" + tls.Key : "");
        var key = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(material)));
        if (Clients.TryGetValue(key, out var kept)) return kept;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };
        if (identity)
        {
            try
            {
                var clientCert = X509Certificate2.CreateFromPem(tls!.Cert!, tls.Key!);
                handler.SslOptions.ClientCertificates = new X509CertificateCollection { clientCert };
            }
            catch (Exception ex) { throw new WsFedException(code, url + ": " + ex.Message, ex); }
        }
        if (anchored)
        {
            X509Certificate2Collection trusted;
            try { trusted = TrustStore(tls!.Ca!); }
            catch { throw new WsFedException(code, url + ": the CA certificate cannot be read"); }
            handler.SslOptions.RemoteCertificateValidationCallback = (_, cert, _, errors) => Accept(cert, errors, trusted, host);
        }
        var built = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        if (Clients.Count >= MaxCachedClients) Clients.Clear();
        var winner = Clients.GetOrAdd(key, built);
        if (!ReferenceEquals(winner, built)) built.Dispose();
        return winner;
    }

    // A URL holding whitespace or a control character is refused before it is
    // parsed, rather than risk two parsers disagreeing on its host. The URL
    // itself is not repeated: it may carry a secret.
    internal static void RefuseUnsafeCharacters(string url, string code)
    {
        if (url == null) throw new WsFedException(code, "no URL was given");
        foreach (var ch in url)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch))
                throw new WsFedException(code, "the URL is refused: it contains whitespace or a control character");
        }
    }

    // A plain http URL is refused unless it names a loopback host: 127.0.0.0/8,
    // ::1 or the name localhost, where the bytes never leave the machine. A URL
    // with userinfo is never loopback, so "http://localhost:80@host/" cannot
    // pass as localhost. The URL is parsed with System.Uri, as HttpClient will
    // dial it, and no name is resolved. The message names the scheme and
    // host[:port] only: never userinfo, path, query or a secret.
    internal static void RefusePlainHttpOffLoopback(string url, string code)
    {
        if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) return;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            throw new WsFedException(code, "a plain http URL that cannot be parsed is refused; use https");
        if (uri.UserInfo.Length == 0 && IsLoopbackHost(uri)) return;
        var shown = uri.Host + (uri.IsDefaultPort ? "" : ":" + uri.Port);
        throw new WsFedException(code, "http://" + shown + " is refused: plain http is allowed only to a loopback host (127.0.0.0/8, ::1, localhost); use https");
    }

    internal static bool IsLoopbackHost(Uri uri)
    {
        switch (uri.HostNameType)
        {
            case UriHostNameType.Dns:
                return uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
            case UriHostNameType.IPv4:
            case UriHostNameType.IPv6:
                if (!IPAddress.TryParse(uri.Host.Trim('[', ']'), out var address)) return false;
                if (address.AddressFamily == AddressFamily.InterNetwork) return address.GetAddressBytes()[0] == 127;
                return address.Equals(IPAddress.IPv6Loopback);
            default:
                return false;
        }
    }

    // idpCa may be one certificate or a whole trust chain: iya-sts publishes its
    // listener chain (leaf, TLS issuing CA, intermediate, root) and the setup
    // script saves all of it. Every PEM block is read. The self-signed ones are
    // the trust anchors and the rest are intermediates the chain may be built
    // through. A file with no self-signed certificate keeps the old meaning:
    // every certificate in it is an anchor.
    internal static X509Certificate2Collection TrustStore(string pem)
    {
        var all = new X509Certificate2Collection();
        all.ImportFromPem(pem);
        if (all.Count == 0) throw new CryptographicException("no certificate");
        return all;
    }

    static bool SelfSigned(X509Certificate2 cert) => cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData);

    // The callback replaces the platform's whole decision, the name check
    // included, so it makes that check itself: a certificate that chains to the
    // configured anchors but names another host is refused. An IP literal must
    // match an IP address SAN.
    internal static bool Accept(X509Certificate? cert, SslPolicyErrors errors, X509Certificate2Collection ca, string host)
    {
        if (cert == null) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) return false;
        using (var leaf = new X509Certificate2(cert))
        {
            if (!NameMatches(leaf, host)) return false;
        }
        return Trusted(cert, ca);
    }

    internal static string HostOf(string url)
    {
        var host = new Uri(url).IdnHost;
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        return host;
    }

    internal static bool NameMatches(X509Certificate2 leaf, string host)
    {
        if (string.IsNullOrEmpty(host)) return false;
        try { return leaf.MatchesHostname(host, allowWildcards: true, allowCommonName: false); }
        catch { return false; }
    }

    internal static bool Trusted(X509Certificate? cert, X509Certificate2Collection ca)
    {
        if (cert == null) return false;
        using var leaf = new X509Certificate2(cert);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        var anchors = ca.Where(SelfSigned).ToList();
        if (anchors.Count == 0) anchors = ca.ToList();
        foreach (var item in ca)
        {
            if (anchors.Contains(item)) chain.ChainPolicy.CustomTrustStore.Add(item);
            else chain.ChainPolicy.ExtraStore.Add(item);
        }
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        return chain.Build(leaf);
    }
}
