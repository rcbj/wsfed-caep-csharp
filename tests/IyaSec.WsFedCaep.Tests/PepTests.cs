// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP's tests: built with -p:IyaPep=true (Directory.Build.props).
#if IYA_PEP

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using IyaSec.IyaPep;
using IyaSec.WsFed.Demo;
using Xunit;

namespace IyaSec.WsFed.Tests;

/// <summary>
/// The embedded PEP's subject, and the decisions the relying party gives.
/// These run; they do not skip when the package is present.
/// </summary>
public class PepTests
{
    const string ReadOnlyPolicy =
        "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" " +
        "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\">" +
        "<Target/><Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\">" +
        "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue>" +
        "<AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" " +
        "AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" " +
        "DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/>" +
        "</Match></AllOf></AnyOf></Target></Rule></Policy>";

    static readonly HashSet<int> Forbidden = BuildForbidden();

    [Fact]
    public void SubjectIdIsTheNameClaimElseTheNameId()
    {
        var login = LoginOf("alice");
        login.Attributes[EmbeddedPep.NameClaim] = new List<string> { "alice" };
        login.Attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] = new List<string> { "urn:uuid:alice" };
        var subject = EmbeddedPep.SubjectOf(login);
        Assert.Equal("alice", subject.Id);
        Assert.Equal("user", subject.Kind);
        Assert.Equal("urn:uuid:alice", subject.Properties.Get("nameidentifier")!.Text);
        Assert.NotEqual(subject.Id, subject.Properties.Get("nameidentifier")!.Text);
    }

    [Fact]
    public void AnEmptyNameClaimFallsThroughToTheNameId()
    {
        var login = LoginOf("from-nameid");
        login.Attributes[EmbeddedPep.NameClaim] = new List<string> { "", "  " };
        Assert.Equal("from-nameid", EmbeddedPep.SubjectOf(login).Id);
    }

    [Fact]
    public void PropertiesUseFriendlyNameElseTheLastSegmentThenAuthentication()
    {
        var login = LoginOf("alice");
        login.AuthnContextClassRef = "urn:example:acr";
        login.AuthnInstant = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        login.Attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"] = new List<string> { "alice@example.com" };
        login.AttributeFriendlyNames["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"] = "mail";
        login.Attributes["urn:oid:0.9.2342.19200300.100.1.1"] = new List<string> { "dropped" };
        login.Attributes["http://example.test/role"] = new List<string> { "one", "", "two" };
        login.Attributes["http://example.test/z-first"] = new List<string> { "later" };
        login.Attributes["http://example.test/a-first"] = new List<string> { "earlier" };
        login.AttributeFriendlyNames["http://example.test/z-first"] = "shared";
        login.AttributeFriendlyNames["http://example.test/a-first"] = "shared";
        login.Attributes[EmbeddedPep.AuthenticationMethodClaim] = new List<string> { "pwd", "" };
        login.Attributes["http://example.test/acr"] = new List<string> { "from-attribute" };
        var properties = EmbeddedPep.SubjectOf(login).Properties;
        Assert.Equal("alice@example.com", properties.Get("mail")!.Text);
        Assert.Null(properties.Get("emailaddress"));
        Assert.Null(properties.Get("urn:oid:0.9.2342.19200300.100.1.1"));
        Assert.Equal(new[] { "one", "two" }, properties.Get("role")!.Items.Select(item => item.Text).ToArray());
        Assert.Equal("earlier", properties.Get("shared")!.Text);
        Assert.Equal("urn:example:acr", properties.Get("acr")!.Text);
        Assert.Equal(new[] { "pwd" }, properties.Get("amr")!.Items.Select(item => item.Text).ToArray());
        Assert.Equal(1_700_000_000, (long)properties.Get("auth_time")!.Int);
    }

    [Fact]
    public void ASingleAuthenticationMethodIsStillAnArray()
    {
        var login = LoginOf();
        login.Attributes[EmbeddedPep.AuthenticationMethodClaim] = new List<string> { "pwd" };
        var amr = EmbeddedPep.SubjectOf(login).Properties.Get("amr")!;
        Assert.True(amr.IsArray);
        Assert.Equal(new[] { "pwd" }, amr.Items.Select(item => item.Text).ToArray());
    }

    [Fact]
    public void NoPepSectionIsUnavailable()
    {
        var party = RelyingParty.Create(Base(), Path.GetTempPath());
        var decision = party.Decide(LoginOf(), EmbeddedPep.AccessOf("read", "order", "42"));
        Assert.Equal(DecisionKind.Unavailable, decision.Kind);
        Assert.Equal(403, decision.HttpStatus);
        Assert.Contains("no pep section is configured", decision.Why);
    }

    [Fact]
    public void ASessionThatEndedOrIsUntrackedIsDenied()
    {
        var party = RelyingParty.Create(Base(), Path.GetTempPath());
        var receiver = new SignalsReceiver("http://127.0.0.1:9", (_, _) => { });
        var login = LoginOf();
        receiver.Track("local", login);
        var endedLogin = LoginOf();
        endedLogin.SessionNotOnOrAfter = DateTimeOffset.UtcNow.AddSeconds(-5);
        var ended = party.DecideSession(receiver, "local", endedLogin, EmbeddedPep.AccessOf("read", "order", "42"));
        Assert.Equal(DecisionKind.Deny, ended.Kind);
        Assert.Equal(403, ended.HttpStatus);
        Assert.Contains("session has ended", ended.Why);
        var missing = party.DecideSession(receiver, "other", login, EmbeddedPep.AccessOf("read", "order", "42"));
        Assert.Equal(DecisionKind.Deny, missing.Kind);
        Assert.Contains("no signed-in session", missing.Why);
        Assert.True(receiver.IsTracked("local"));
    }

    [Fact]
    public void PepMustBeAnObject()
    {
        var config = Base();
        config["pep"] = "local";
        var error = Assert.Throws<WsFedException>(() => RelyingParty.Create(config, Path.GetTempPath()));
        Assert.Contains("pep must be an object", error.Message);
    }

    [Fact]
    public void ThePepKeyMustDifferFromTheRelyingPartyKey()
    {
        var dir = Directory.CreateTempSubdirectory("wsfed-pep-");
        try
        {
            var key = Path.Combine(dir.FullName, "same.pem");
            File.WriteAllText(key, StubIdp.RpKey);
            var config = Base();
            config["pep"] = SlowSection(key);
            var error = Assert.Throws<WsFedException>(() => RelyingParty.Create(config, dir.FullName));
            Assert.Contains("pep.assertionKey is the relying party's privateKey", error.Message);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void ASectionWithoutAModeIsLocalAndUsesTheLibraryDefaults()
    {
        var dir = Directory.CreateTempSubdirectory("wsfed-pep-");
        RelyingParty? party = null;
        try
        {
            var key = Path.Combine(dir.FullName, "pep.pem");
            File.WriteAllText(key, StubIdp.IdPKey);
            var config = Base();
            config["idpCa"] = StubIdp.IdPCert;
            config["pep"] = SlowSection(key);
            party = RelyingParty.Create(config, dir.FullName);
            var pep = party.Pep ?? throw new InvalidOperationException("no pep");
            var section = pep.Config();
            Assert.Equal(Mode.Local, section.Mode);
            Assert.Equal(StubIdp.IdPEntity, section.PdpUrl);
            Assert.Equal(StubIdp.Realm, section.Application);
            Assert.EndsWith("pep.pem", section.AssertionKey);
            Assert.Contains("BEGIN", section.TlsCa);
            Assert.True(section.Signals);
            Assert.True(pep.Status().Running);
        }
        finally
        {
            party?.Pep?.Stop();
            dir.Delete(true);
        }
    }

    [Fact]
    public void TheReceiverRefusesATlsClientKeyThatIsThePepKey()
    {
        var dir = Directory.CreateTempSubdirectory("wsfed-pep-");
        RelyingParty? party = null;
        try
        {
            var key = Path.Combine(dir.FullName, "pep.pem");
            File.WriteAllText(key, StubIdp.IdPKey);
            var section = SlowSection(key);
            section["mode"] = "central";
            section["pdpUrl"] = "http://127.0.0.1:9";
            var config = Base();
            config["pep"] = section;
            party = RelyingParty.Create(config, dir.FullName);
            var pep = party.Pep ?? throw new InvalidOperationException("no pep");
            var error = Assert.Throws<WsFedException>(() => new SignalsReceiver(
                "http://127.0.0.1:9",
                (_, _) => { },
                new ReceiverOptions { Key = StubIdp.IdPKey, Cert = StubIdp.IdPCert, Pep = pep }));
            Assert.Contains("the receiver's TLS client key is pep.assertionKey", error.Message);
            Assert.Equal(Mode.Central, pep.Config().Mode);
        }
        finally
        {
            party?.Pep?.Stop();
            dir.Delete(true);
        }
    }

    [Fact]
    public void LocalModeFailsClosedThenDecidesInProcess()
    {
        using var pdp = new OrdersPdp();
        var dir = Directory.CreateTempSubdirectory("wsfed-pep-");
        RelyingParty? party = null;
        try
        {
            var config = Base();
            config["signals"] = false;
            config["pep"] = new Dictionary<string, object?>
            {
                ["name"] = "pep-demo",
                ["mode"] = "local",
                ["signals"] = false,
                ["pollIntervalMs"] = 1000,
                ["heartbeatIntervalMs"] = 60000,
                ["assertionKey"] = EcPkcs8(Path.Combine(dir.FullName, "pep.pem")),
                ["pdpUrl"] = pdp.Url,
            };
            party = RelyingParty.Create(config, dir.FullName);
            Assert.Equal(DecisionKind.Unavailable, party.Decide(LoginOf(), EmbeddedPep.AccessOf("read", "order", "42")).Kind);
            pdp.PoliciesUp = true;
            var deadline = DateTime.UtcNow.AddSeconds(15);
            var held = false;
            while (DateTime.UtcNow < deadline)
            {
                if (party.Pep!.Status().HoldsPolicy)
                {
                    held = true;
                    break;
                }
                Thread.Sleep(100);
            }
            Assert.True(held, party.Pep!.Status().LastError);
            Assert.True(party.Decide(LoginOf(), EmbeddedPep.AccessOf("read", "order", "42")).IsPermit);
            Assert.Equal(DecisionKind.Deny, party.Decide(LoginOf(), EmbeddedPep.AccessOf("write", "order", "42")).Kind);
            Assert.Equal(0, pdp.Evaluations);
            Assert.True(pdp.Policies > 0);
        }
        finally
        {
            party?.Pep?.Stop();
            dir.Delete(true);
        }
    }

    [Fact]
    public void DemoRoutesAskThePepAndStaySignedOutAt401()
    {
        var party = RelyingParty.Create(Base(), Path.GetTempPath());
        var app = new App(party, null);
        var unsigned = app.Handle("GET", "/orders/42", new Dictionary<string, string>(), Array.Empty<byte>());
        var unsignedPage = Encoding.UTF8.GetString(unsigned.body);
        Assert.Equal(401, unsigned.status);
        Assert.Contains("<h1>Sign in</h1>", unsignedPage);
        Assert.Contains("Order 42", unsignedPage);
        Assert.Contains("Attribute-protected", unsignedPage);

        // The PEP status is for a signed-in browser only, as in the Rust demo.
        var signedOut = app.Handle("GET", "/pep-status", new Dictionary<string, string>(), Array.Empty<byte>());
        Assert.Equal(401, signedOut.status);
        Assert.Equal("sign in first", Encoding.UTF8.GetString(signedOut.body));
        var forged = app.Handle("GET", "/pep-status", new Dictionary<string, string> { ["cookie"] = "wsfed_caep_csharp_sid=not-a-session" }, Array.Empty<byte>());
        Assert.Equal(401, forged.status);

        var login = app.Handle("GET", "/login", new Dictionary<string, string>(), Array.Empty<byte>());
        Assert.Equal(302, login.status);
        var location = Field(login.headers, "location");
        var pending = Cookie(login.headers, "wsfed_caep_csharp_pending");
        var query = RelyingParty.FirstMap(new Uri(location).Query.TrimStart('?'));
        var made = StubIdp.SignedAssertion();
        var result = StubIdp.WResult(new WResultOptions { Token = made.Xml, TokenSet = true });
        var form = "wa=" + Uri.EscapeDataString("wsignin1.0")
            + "&wresult=" + Uri.EscapeDataString(result)
            + "&wctx=" + Uri.EscapeDataString(query["wctx"]);
        var reply = app.Handle("POST", "/wsfed", new Dictionary<string, string> { ["cookie"] = "wsfed_caep_csharp_pending=" + pending }, Encoding.UTF8.GetBytes(form));
        Assert.Equal(303, reply.status);
        var sid = Cookie(reply.headers, "wsfed_caep_csharp_sid");
        var home = app.Handle("GET", "/", new Dictionary<string, string> { ["cookie"] = "wsfed_caep_csharp_sid=" + sid }, Array.Empty<byte>());
        var homePage = Encoding.UTF8.GetString(home.body);
        Assert.Contains("Signed in as <strong>alice-1234</strong>", homePage);
        Assert.Contains("role=\"tablist\"", homePage);
        Assert.Contains(">Identity</a>", homePage);
        Assert.Contains("CAEP &amp; RISC events", homePage);
        Assert.Contains(">Policy enforcement</a>", homePage);
        Assert.Contains(StubIdp.IdPEntity, homePage);

        var order = app.Handle("GET", "/orders/42", new Dictionary<string, string> { ["cookie"] = "wsfed_caep_csharp_sid=" + sid }, Array.Empty<byte>());
        var orderPage = Encoding.UTF8.GetString(order.body);
        Assert.Equal(403, order.status);
        Assert.Contains("no pep section is configured", orderPage);
        Assert.Contains("could not decide", orderPage);
        var status = app.Handle("GET", "/pep-status", new Dictionary<string, string> { ["cookie"] = "wsfed_caep_csharp_sid=" + sid }, Array.Empty<byte>());
        Assert.Equal(200, status.status);
        Assert.Contains("\"configured\":false", Encoding.UTF8.GetString(status.body).Replace(" ", ""));
    }

    static Login LoginOf(string nameId = "alice") => new() { NameId = nameId };

    static Dictionary<string, object?> Base() => new()
    {
        ["realm"] = StubIdp.Realm,
        ["replyUrl"] = StubIdp.Reply,
        ["privateKey"] = StubIdp.RpKey,
        ["certificate"] = StubIdp.RpCert,
        ["idpMetadata"] = StubIdp.IdPMetadata(),
    };

    static Dictionary<string, object?> SlowSection(string key) => new()
    {
        ["name"] = "pep-demo",
        ["assertionKey"] = key,
        ["timeoutMs"] = 500,
        ["pollIntervalMs"] = 60000,
        ["fallbackPollMs"] = 60000,
        ["heartbeatIntervalMs"] = 60000,
    };

    static string EcPkcs8(string path)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(path, ec.ExportPkcs8PrivateKeyPem());
        return path;
    }

    static string Field(List<HeaderField> headers, string name)
    {
        foreach (var header in headers)
            if (header.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) return header.Value;
        return "";
    }

    static string Cookie(List<HeaderField> headers, string name)
    {
        foreach (var header in headers)
        {
            if (!header.Name.Equals("set-cookie", StringComparison.OrdinalIgnoreCase)) continue;
            var pair = header.Value.Split(';', 2)[0];
            var cut = pair.IndexOf('=');
            if (cut > 0 && pair[..cut] == name) return pair[(cut + 1)..];
        }
        return "";
    }

    static HashSet<int> BuildForbidden()
    {
        var ports = new HashSet<int> { 3000, 8081 };
        for (var port = 18481; port <= 18495; port++) ports.Add(port);
        return ports;
    }

    static int FreePort()
    {
        for (var attempt = 0; attempt < 32; attempt++)
        {
            var tcp = new TcpListener(IPAddress.Loopback, 0);
            tcp.Start();
            var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            tcp.Stop();
            if (!Forbidden.Contains(port)) return port;
        }
        throw new InvalidOperationException("no loopback port outside the reserved set");
    }

    sealed class OrdersPdp : IDisposable
    {
        readonly HttpListener _listener = new();
        readonly Thread _thread;
        readonly object _gate = new();
        int _policies;
        int _evaluations;
        volatile bool _up;

        public string Url { get; }
        public bool PoliciesUp { get => _up; set => _up = value; }
        public int Policies { get { lock (_gate) return _policies; } }
        public int Evaluations { get { lock (_gate) return _evaluations; } }

        public OrdersPdp()
        {
            var port = FreePort();
            Url = "http://127.0.0.1:" + port;
            _listener.Prefixes.Add(Url + "/");
            _listener.Start();
            _thread = new Thread(Serve) { IsBackground = true };
            _thread.Start();
        }

        void Serve()
        {
            while (_listener.IsListening)
            {
                HttpListenerContext ctx;
                try { ctx = _listener.GetContext(); }
                catch { return; }
                // The handler runs on its own thread, one per request: test
                // classes run in parallel here and some block pool threads, and
                // an answer queued behind them could outlast the PEP's timeout.
                new Thread(() => Handle(ctx)) { IsBackground = true }.Start();
            }
        }

        void Handle(HttpListenerContext ctx)
        {
            try
            {
                using var raw = new MemoryStream();
                ctx.Request.InputStream.CopyTo(raw);
                var path = ctx.Request.Url?.AbsolutePath ?? "/";
                var auth = ctx.Request.Headers["Authorization"] ?? "";
                if (path != "/oauth2/token" && !auth.StartsWith("DPoP ", StringComparison.Ordinal))
                {
                    Send(ctx, 401, "{\"error\":\"invalid_token\"}");
                    return;
                }
                if (ctx.Request.HttpMethod == "POST" && path == "/oauth2/token")
                {
                    Send(ctx, 200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
                    return;
                }
                if (ctx.Request.HttpMethod == "POST" && path == "/xacml/pep/register")
                {
                    Send(ctx, 201, "{\"registered\":true}");
                    return;
                }
                if (ctx.Request.HttpMethod == "POST" && path == "/xacml/pep/heartbeat")
                {
                    Send(ctx, 200, "{\"acknowledged\":true,\"current\":true}");
                    return;
                }
                if (ctx.Request.HttpMethod == "GET" && path == "/xacml/pep/authzen-catalogue")
                {
                    Send(ctx, 200, "{\"syncToken\":\"c1\",\"rows\":[{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}],\"settings\":{\"obligationsProfile\":false}}");
                    return;
                }
                if (ctx.Request.HttpMethod == "GET" && path == "/xacml/pep/policies")
                {
                    bool up;
                    lock (_gate)
                    {
                        _policies++;
                        up = _up;
                    }
                    if (!up)
                    {
                        Send(ctx, 503, "{\"error\":\"server_error\",\"error_description\":\"not now\"}");
                        return;
                    }
                    var document = ReadOnlyPolicy.Replace("\\", "\\\\").Replace("\"", "\\\"");
                    Send(ctx, 200, "{\"syncToken\":\"p1\",\"root\":\"orders\",\"policies\":[{\"name\":\"orders\",\"policyId\":\"orders\",\"kind\":\"Policy\",\"version\":\"1.0\",\"isRoot\":true,\"description\":\"\",\"combiningAlgId\":\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\",\"document\":\"" + document + "\"}],\"withheld\":[],\"note\":\"\"}");
                    return;
                }
                if (ctx.Request.HttpMethod == "POST" && path == "/admin-api/pep-audit")
                {
                    Send(ctx, 200, "{\"acknowledged\":0}");
                    return;
                }
                if (ctx.Request.HttpMethod == "POST" && path == "/access/v1/evaluation")
                {
                    lock (_gate) _evaluations++;
                    Send(ctx, 200, "{\"decision\":true}");
                    return;
                }
                Send(ctx, 404, "{\"error\":\"not_found\"}");
            }
            catch
            {
                try { ctx.Response.Abort(); } catch { /* the client already left */ }
            }
        }

        static void Send(HttpListenerContext ctx, int status, string json)
        {
            var raw = Encoding.UTF8.GetBytes(json);
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = "application/json";
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw);
            ctx.Response.Close();
        }

        public void Dispose()
        {
            _listener.Close();
        }
    }
}
#endif
