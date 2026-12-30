// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP's tests: built with -p:IyaPep=true (Directory.Build.props).
#if IYA_PEP

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using IyaSec.IyaPep;
using Xunit;

namespace IyaSec.WsFed.Tests;

/// <summary>
/// The AuthZEN table, decided in process. The catalogue, cases and compiled
/// policies are test resources. These run; they do not skip.
/// </summary>
public class AuthzenTests
{
    const string AccessSubject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
    const string XsString = "http://www.w3.org/2001/XMLSchema#string";
    const string StubPepDn = "uid=pep-wsfed-authzen,ou=users,dc=example,dc=com";

    static readonly HashSet<int> Forbidden = BuildForbidden();
    static readonly JsonSerializerOptions Json = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    [Fact]
    public void TheTableCoversWhatItMustAndMatchesItsCompiledPolicies()
    {
        var table = Load("test_authzen.json");
        var documents = Load("test_authzen_policies.json");
        var cases = ArrayOf(table, "cases");
        var phases = Strings(table["phases"]);
        var seen = new HashSet<string>();
        foreach (var item in cases)
        {
            var one = Obj(item, "case");
            var id = Text(one, "id");
            Assert.True(seen.Add(id), "case " + id + " twice");
            var expect = Text(one, "expect");
            Assert.True(expect is "Permit" or "Deny" or "Unavailable", id);
            Assert.Contains(Text(one, "phase"), phases);
            LoginFor(table, one["login"], StubIdp.Realm);
            AccessFor(one["access"]);
        }
        var policies = documents["policies"] as JsonObject ?? new JsonObject();
        foreach (var item in ArrayOf(table, "policies"))
        {
            var policy = Obj(item, "policy");
            var name = Text(policy, "name");
            var held = policies[name] as JsonObject;
            var policyId = held?["policyId"]?.GetValue<string>();
            Assert.False(string.IsNullOrEmpty(policyId), name + " is not compiled");
            var alfa = string.Join("\n", Strings(policy["alfa"]));
            Assert.Contains("id = \"" + policyId + "\"", alfa);
        }
        var kinds = new List<(string Object, string Type)>();
        foreach (var item in ArrayOf(table, "catalogue"))
        {
            var row = Obj(item, "row");
            var dataType = row["dataType"];
            var type = dataType is JsonValue value && value.GetValueKind() == JsonValueKind.String
                ? value.GetValue<string>() : "string";
            kinds.Add((Text(row, "object"), type));
        }
        foreach (var wanted in new[] { "integer", "double", "boolean", "dateTime" })
            Assert.Contains(kinds, kind => kind.Type == wanted);
        foreach (var obj in new[] { "subject", "resource", "action", "context" })
            Assert.Contains(kinds, kind => kind.Object == obj);
    }

    [Fact]
    public void EveryCaseAnswersAsTheTableSaysInLocalMode()
    {
        var table = Load("test_authzen.json");
        var documents = Load("test_authzen_policies.json");
        using var pdp = new AuthzenPdp(table);
        var receiver = new SignalsReceiver("http://127.0.0.1:1", (_, _) => { });
        var failures = new List<string>();
        var ran = 0;
        var dir = Directory.CreateTempSubdirectory("wsfed-authzen-");
        try
        {
            foreach (var phase in Strings(table["phases"]))
            {
                pdp.Serve(phase, PulledPolicies(table, documents, phase, StubIdp.Realm));
                RelyingParty? party = null;
                try
                {
                    var key = Path.Combine(dir.FullName, "pep-" + phase + ".pem");
                    party = RelyingParty.Create(Config(pdp.Url, EcPkcs8(key)), dir.FullName);
                    WaitFor(party);
                    foreach (var item in Cases(table, phase))
                    {
                        ran++;
                        var one = Obj(item, "case");
                        var decision = RunCase(table, party, receiver, one, StubIdp.Realm);
                        if (!AsExpected(decision, one, out var answer))
                        {
                            var detail = decision.Kind == DecisionKind.Permit ? "" : decision.Why;
                            failures.Add(Text(one, "id") + " (" + phase + "): got " + answer + " (" + detail + "), want " + Text(one, "expect"));
                        }
                    }
                }
                finally
                {
                    party?.Pep?.Stop();
                }
            }
            Assert.Equal(ArrayOf(table, "cases").Count, ran);
            Assert.True(failures.Count == 0, failures.Count + " of " + ran + " cases:\n" + string.Join("\n", failures));
            Assert.Equal(0, pdp.Evaluations);
        }
        finally
        {
            dir.Delete(true);
        }
    }

    static JsonObject Load(string name)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "resources", name);
        return JsonNode.Parse(File.ReadAllText(path)) as JsonObject
            ?? throw new InvalidOperationException(name + " is not an object");
    }

    static Dictionary<string, object?> Config(string pdpUrl, string key) => new()
    {
        ["realm"] = StubIdp.Realm,
        ["replyUrl"] = StubIdp.Reply,
        ["signals"] = false,
        ["idpMetadata"] = StubIdp.IdPMetadata(),
        ["pep"] = new Dictionary<string, object?>
        {
            ["name"] = "pep-wsfed-authzen",
            ["mode"] = "local",
            ["assertionKey"] = key,
            ["pdpUrl"] = pdpUrl,
            ["pollIntervalMs"] = 1000,
            ["heartbeatIntervalMs"] = 60000,
            ["supportedObligations"] = new List<string> { "step-up" },
        },
    };

    static void WaitFor(RelyingParty party)
    {
        var pep = party.Pep ?? throw new InvalidOperationException("no pep");
        var deadline = DateTimeOffset.UtcNow.AddSeconds(90);
        while (DateTimeOffset.UtcNow < deadline)
        {
            var status = pep.Status();
            if (status.Registered && status.HoldsPolicy) return;
            Thread.Sleep(200);
        }
        var last = pep.Status();
        throw new InvalidOperationException("the " + pep.Config().Name + " PEP never registered and held the policy: " + last.LastError);
    }

    static Decision RunCase(JsonObject table, RelyingParty party, SignalsReceiver receiver, JsonObject one, string application)
    {
        var login = LoginFor(table, one["login"], application);
        var access = AccessFor(one["access"]);
        var session = one["session"];
        if (session is not JsonValue text || text.GetValueKind() != JsonValueKind.String)
            return party.Decide(login, access);
        var localId = "authzen-" + Text(one, "id");
        receiver.Track(localId, login);
        if (text.GetValue<string>() == "ended") receiver.Untrack(localId);
        return party.DecideSession(receiver, localId, login, access);
    }

    static bool AsExpected(Decision decision, JsonObject one, out string answer)
    {
        var label = decision.Kind switch
        {
            DecisionKind.Permit => "Permit",
            DecisionKind.Deny => "Deny",
            _ => "Unavailable",
        };
        if (label == "Permit")
        {
            var handed = decision.Obligations.Select(item => item.Kind).OrderBy(item => item, StringComparer.Ordinal).ToList();
            answer = label + " " + string.Join(",", handed);
            if (Text(one, "expect") != "Permit") return false;
            var wanted = Strings(one["obligations"]).OrderBy(item => item, StringComparer.Ordinal).ToList();
            return handed.SequenceEqual(wanted);
        }
        answer = label;
        return Text(one, "expect") == label;
    }

    static Login LoginFor(JsonObject table, JsonNode? specNode, string application)
    {
        var spec = specNode as JsonObject ?? throw new InvalidOperationException("a login names its base");
        var logins = table["logins"] as JsonObject ?? throw new InvalidOperationException("a login names its base");
        var baseName = Text(spec, "base");
        var basis = logins[baseName] as JsonObject ?? throw new InvalidOperationException("a login names its base");
        var login = new Login
        {
            NameIdFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            Issuer = "https://iya-sts.test",
            Realm = application,
            TrustVersion = "2005/02",
            AssertionId = "_authzen",
            NotOnOrAfter = DateTimeOffset.UtcNow.AddHours(1),
            SessionIndex = "authzen-session",
        };
        foreach (var pair in Overlay(basis["claims"] as JsonObject, spec["claims"] as JsonObject))
            login.Attributes[ClaimUri(table, pair.Key)] = Strings(pair.Value);
        var amr = Strings(Pick(spec, basis, "amr"));
        if (amr.Count > 0)
            login.Attributes[EmbeddedPep.AuthenticationMethodClaim] = amr;
        foreach (var pair in Overlay(basis["friendly"] as JsonObject, spec["friendly"] as JsonObject))
        {
            if (pair.Value is not JsonValue friendly || friendly.GetValueKind() != JsonValueKind.String)
                throw new InvalidOperationException("friendly " + pair.Key);
            login.AttributeFriendlyNames[ClaimUri(table, pair.Key)] = friendly.GetValue<string>();
        }
        var authTime = Pick(spec, basis, "auth_time");
        if (authTime is not JsonValue stamp || stamp.GetValueKind() != JsonValueKind.Number || !stamp.TryGetValue<long>(out var seconds))
            throw new InvalidOperationException("auth_time");
        login.AuthnInstant = DateTimeOffset.FromUnixTimeSeconds(seconds);
        var nameId = Pick(spec, basis, "name_id");
        if (nameId is not JsonValue named || named.GetValueKind() != JsonValueKind.String)
            throw new InvalidOperationException("name_id");
        login.NameId = named.GetValue<string>();
        if (spec["session_over"] is JsonValue over && over.GetValueKind() == JsonValueKind.True)
            login.SessionNotOnOrAfter = DateTimeOffset.UtcNow.AddSeconds(-1);
        var acr = Pick(spec, basis, "acr");
        if (acr is JsonValue acrText && acrText.GetValueKind() == JsonValueKind.String)
            login.AuthnContextClassRef = acrText.GetValue<string>();
        return login;
    }

    static Access AccessFor(JsonNode? specNode)
    {
        var spec = Obj(specNode, "access");
        return EmbeddedPep.AccessOf(Text(spec, "action"), Text(spec, "type"), Text(spec, "id"), Bag(spec["resource"]), Bag(spec["action_properties"]), Bag(spec["context"]));
    }

    static JNode? Bag(JsonNode? node)
    {
        if (node is not JsonObject) return null;
        using var doc = JsonDocument.Parse(node.ToJsonString());
        return EmbeddedPep.ToNode(JsonMaps.FromElement(doc.RootElement));
    }

    static List<Dictionary<string, object?>> PulledPolicies(JsonObject table, JsonObject documents, string phase, string application)
    {
        var held = documents["policies"] as JsonObject ?? new JsonObject();
        var rows = new List<Dictionary<string, object?>>();
        foreach (var item in ArrayOf(table, "policies"))
        {
            var policy = Obj(item, "policy");
            if (Text(policy, "phase") != phase) continue;
            var name = Text(policy, "name");
            var compiled = held[name] as JsonObject;
            var policyId = compiled?["policyId"]?.GetValue<string>();
            var document = compiled?["document"]?.GetValue<string>();
            if (string.IsNullOrEmpty(policyId) || document == null)
                throw new InvalidOperationException("test_authzen_policies.json has no " + name);
            rows.Add(new Dictionary<string, object?>
            {
                ["name"] = name,
                ["policyId"] = policyId,
                ["kind"] = compiled?["kind"]?.GetValue<string>() ?? "",
                ["version"] = compiled?["version"]?.GetValue<string>() ?? "",
                ["isRoot"] = Text(policy, "role") != "referenced",
                ["description"] = "",
                ["document"] = document.Replace("{{application}}", application, StringComparison.Ordinal),
            });
        }
        rows.Sort((left, right) => ((bool)right["isRoot"]!).CompareTo((bool)left["isRoot"]!));
        return rows;
    }

    static IEnumerable<JsonNode?> Cases(JsonObject table, string phase) =>
        ArrayOf(table, "cases").Where(item => item is JsonObject one && Text(one, "phase") == phase);

    static Dictionary<string, JsonNode?> Overlay(JsonObject? basis, JsonObject? over)
    {
        var map = new Dictionary<string, JsonNode?>(StringComparer.Ordinal);
        if (basis != null)
            foreach (var pair in basis) map[pair.Key] = pair.Value;
        if (over != null)
        {
            foreach (var pair in over)
            {
                if (pair.Value == null || pair.Value.GetValueKind() == JsonValueKind.Null) map.Remove(pair.Key);
                else map[pair.Key] = pair.Value;
            }
        }
        return map;
    }

    static JsonNode? Pick(JsonObject spec, JsonObject basis, string key)
    {
        if (spec.ContainsKey(key)) return spec[key];
        if (basis.ContainsKey(key)) return basis[key];
        return null;
    }

    static string ClaimUri(JsonObject table, string shortName)
    {
        var claims = table["claims"] as JsonObject;
        var value = claims?[shortName];
        if (value is not JsonValue text || text.GetValueKind() != JsonValueKind.String)
            throw new InvalidOperationException("no claim called " + shortName);
        return text.GetValue<string>();
    }

    static JsonArray ArrayOf(JsonObject table, string key) => table[key] as JsonArray ?? new JsonArray();

    static JsonObject Obj(JsonNode? node, string what) =>
        node as JsonObject ?? throw new InvalidOperationException(what);

    static string Text(JsonObject node, string key)
    {
        if (node[key] is JsonValue value && value.GetValueKind() == JsonValueKind.String)
            return value.GetValue<string>();
        throw new InvalidOperationException(key);
    }

    static List<string> Strings(JsonNode? node)
    {
        var list = new List<string>();
        if (node is not JsonArray array) return list;
        foreach (var item in array)
            if (item is JsonValue value && value.GetValueKind() == JsonValueKind.String)
                list.Add(value.GetValue<string>());
        return list;
    }

    static string EcPkcs8(string path)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(path, ec.ExportPkcs8PrivateKeyPem());
        return path;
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

    static string PipAnswer(JsonArray? directory, string query)
    {
        var subject = "";
        var subjectAt = query.IndexOf("subject:subject-id", StringComparison.Ordinal);
        if (subjectAt >= 0)
        {
            var valueAt = query.IndexOf("<AttributeValue", subjectAt, StringComparison.Ordinal);
            if (valueAt >= 0)
            {
                var span = Between(query, valueAt, "\">", "</AttributeValue>");
                if (span != null) subject = span.Value.Text;
            }
        }
        JsonObject? person = null;
        if (directory != null)
        {
            foreach (var entry in directory)
            {
                if (entry is JsonObject row && row["username"]?.GetValue<string>() == subject)
                {
                    person = row;
                    break;
                }
            }
        }
        var attributes = person?["attributes"] as JsonObject;
        var parts = new StringBuilder();
        var cursor = 0;
        while (true)
        {
            var designator = Between(query, cursor, "<AttributeDesignator", "/>");
            if (designator == null) break;
            cursor = designator.Value.End;
            var body = designator.Value.Text;
            var attributeId = Between(body, 0, "AttributeId=\"", "\"")?.Text ?? "";
            var category = Between(body, 0, "Category=\"", "\"")?.Text ?? "";
            var dataType = Between(body, 0, "DataType=\"", "\"")?.Text ?? "";
            var value = attributes?[attributeId]?.GetValue<string>();
            if (value == null || category != AccessSubject || dataType != XsString) continue;
            parts.Append("<Attribute AttributeId=\"").Append(attributeId).Append("\" IncludeInResult=\"false\">");
            parts.Append("<AttributeValue DataType=\"").Append(XsString).Append("\">").Append(value).Append("</AttributeValue></Attribute>");
        }
        return "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\">"
            + "<Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"" + AccessSubject + "\">"
            + parts + "</Attributes></PIPResponse>";
    }

    readonly struct Span
    {
        public string Text { get; init; }
        public int End { get; init; }
    }

    static Span? Between(string text, int start, string opener, string closer)
    {
        if (start < 0 || start > text.Length) return null;
        var at = text.IndexOf(opener, start, StringComparison.Ordinal);
        if (at < 0) return null;
        var value = at + opener.Length;
        var stop = text.IndexOf(closer, value, StringComparison.Ordinal);
        if (stop < 0) return null;
        return new Span { Text = text[value..stop], End = stop };
    }

    sealed class AuthzenPdp : IDisposable
    {
        readonly HttpListener _listener = new();
        readonly Thread _thread;
        readonly object _gate = new();
        readonly JsonArray _rows;
        readonly JsonArray? _directory;
        string _token = "";
        List<Dictionary<string, object?>> _policies = new();
        List<string> _fga = new();
        int _evaluations;

        public string Url { get; }
        public int Evaluations { get { lock (_gate) return _evaluations; } }

        public AuthzenPdp(JsonObject table)
        {
            _rows = table["catalogue"]?.DeepClone() as JsonArray ?? new JsonArray();
            _directory = table["directory"]?.DeepClone() as JsonArray;
            var port = FreePort();
            Url = "http://127.0.0.1:" + port;
            _listener.Prefixes.Add(Url + "/");
            _listener.Start();
            _thread = new Thread(Serve) { IsBackground = true };
            _thread.Start();
        }

        public void Serve(string phase, List<Dictionary<string, object?>> policies)
        {
            lock (_gate)
            {
                _token = "authzen-" + phase;
                _policies = policies;
                _fga = phase == "application" ? new List<string> { StubIdp.Realm } : new List<string>();
            }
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
                var text = Encoding.UTF8.GetString(raw.ToArray());
                var path = ctx.Request.Url?.AbsolutePath ?? "/";
                if (path == "/oauth2/token")
                {
                    Send(ctx, 200, "application/json", "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
                    return;
                }
                if (path == "/xacml/pep/register")
                {
                    Send(ctx, 201, "application/json", "{\"registered\":true,\"identity\":\"" + StubPepDn + "\"}");
                    return;
                }
                if (path == "/xacml/pep/heartbeat")
                {
                    Send(ctx, 200, "application/json", "{\"acknowledged\":true,\"current\":true}");
                    return;
                }
                if (path == "/xacml/pep/authzen-catalogue")
                {
                    JsonArray applications;
                    JsonNode rows;
                    lock (_gate)
                    {
                        applications = new JsonArray(_fga.Select(item => (JsonNode)JsonValue.Create(item)!).ToArray());
                        rows = _rows.DeepClone()!;
                    }
                    var body = new JsonObject
                    {
                        ["syncToken"] = "authzen-rows-" + applications.Count,
                        ["rows"] = rows,
                        ["fgaApplications"] = applications,
                        ["settings"] = new JsonObject { ["obligationsProfile"] = true },
                    };
                    Send(ctx, 200, "application/json", body.ToJsonString());
                    return;
                }
                if (path == "/xacml/pep/policies")
                {
                    string sync;
                    List<Dictionary<string, object?>> held;
                    lock (_gate)
                    {
                        sync = _token;
                        held = _policies;
                    }
                    string? root = null;
                    foreach (var row in held)
                    {
                        if (row.TryGetValue("isRoot", out var flag) && flag is true && row.TryGetValue("name", out var name) && name is string named && named != "")
                        {
                            root = named;
                            break;
                        }
                    }
                    var body = new Dictionary<string, object?>
                    {
                        ["syncToken"] = sync,
                        ["root"] = root,
                        ["policies"] = held,
                        ["withheld"] = new List<object?>(),
                        ["note"] = "",
                    };
                    Send(ctx, 200, "application/json", JsonSerializer.Serialize(body, Json));
                    return;
                }
                if (path == "/xacml/pip")
                {
                    Send(ctx, 200, "application/xml", PipAnswer(_directory, text));
                    return;
                }
                if (path == "/admin-api/pep-audit")
                {
                    Send(ctx, 200, "application/json", "{\"acknowledged\":0}");
                    return;
                }
                if (path == "/access/v1/evaluation")
                {
                    lock (_gate) _evaluations++;
                    Send(ctx, 500, "application/json", "{\"error\":\"server_error\"}");
                    return;
                }
                Send(ctx, 404, "application/json", "{\"error\":\"not_found\"}");
            }
            catch
            {
                try { ctx.Response.Abort(); } catch { /* the client already left */ }
            }
        }

        static void Send(HttpListenerContext ctx, int status, string contentType, string payload)
        {
            var raw = Encoding.UTF8.GetBytes(payload);
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = contentType;
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw);
            ctx.Response.Close();
        }

        public void Dispose() => _listener.Close();
    }
}
#endif
