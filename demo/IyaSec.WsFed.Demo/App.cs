// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.WsFed.Demo;

public sealed class HeaderField
{
    public string Name { get; }
    public string Value { get; }
    public HeaderField(string name, string value) { Name = name; Value = value; }
}

// GET /live-status is JSON: signedIn, subject, receiver, and the accepted Shared
// Signals events (type and jti). It never includes tokens or assertions.
public sealed class App
{
    public const string Styles =
        "/* SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC */\n" +
        "/* SPDX-License-Identifier: MIT */\n" +
        "body { font-family: sans-serif; margin: 2rem; }\n" +
        "a.button, button { padding: 0.4rem 0.8rem; }\n" +
        ".page-tabs { display: flex; gap: 0.25rem; border-bottom: 1px solid var(--line); margin: 1rem 0; }\n" +
        ".page-tab { padding: 0.5rem 0.9rem; color: var(--muted); text-decoration: none; border: 1px solid transparent; border-bottom: none; border-radius: 6px 6px 0 0; margin-bottom: -1px; }\n" +
        ".page-tab[aria-selected=\"true\"] { color: var(--fg); border-color: var(--line); background: var(--bg); font-weight: 600; }\n" +
        ".page-tab .count:not(:empty) { display: inline-block; min-width: 1.4em; padding: 0 0.35em; margin-left: 0.25em; border-radius: 999px; background: var(--accent); color: var(--bg); font-size: 0.75rem; text-align: center; }\n";

    static readonly byte[] Gif = Convert.FromBase64String("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7");

    public RelyingParty Party { get; }
    public SignalsReceiver? Receiver { get; set; }
    // The signed-in users, each under their own session id. A session lives
    // SessionLifetime (or less, when the identity provider's SessionNotOnOrAfter
    // says so); the cookie carries the same Max-Age, an expired session is
    // never answered, and each sign-in sweeps the expired ones away.
    readonly Dictionary<string, Held> _sessions = new();
    // The newest MaxLiveEvents accepted events, for GET /live-status.
    readonly Queue<(string Type, string Jti)> _events = new();

    /// <summary>How long a demo session lives at most.</summary>
    public static readonly TimeSpan SessionLifetime = TimeSpan.FromHours(8);
    /// <summary>How many accepted events /live-status keeps; older ones are dropped.</summary>
    public const int MaxLiveEvents = 200;

    sealed record Held(Login Login, DateTimeOffset Expires);
    string _receiverState = "not configured";
    readonly byte[] _secret = RandomNumberGenerator.GetBytes(32);
    readonly string _replyPath;
    readonly string _secure;

    public App(RelyingParty party, SignalsReceiver? receiver)
    {
        Party = party;
        Receiver = receiver;
        var path = "/wsfed";
        if (Uri.TryCreate(party.Config.ReplyUrl, UriKind.Absolute, out var reply) && reply.AbsolutePath != "")
            path = reply.AbsolutePath;
        _replyPath = path;
        _secure = replyScheme(party.Config.ReplyUrl) == "https" ? "; Secure" : "";
        // The route table is built here, before any request thread reads it.
        Routes();
    }

    static string replyScheme(string url) => Uri.TryCreate(url, UriKind.Absolute, out var parsed) ? parsed.Scheme : "";

    static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static string Sign(byte[] secret, string value)
    {
        using var hmac = new HMACSHA256(secret);
        return value + "." + B64(hmac.ComputeHash(Encoding.UTF8.GetBytes(value)));
    }

    static string Unsign(byte[] secret, string signed)
    {
        var cut = signed.LastIndexOf('.');
        if (cut <= 0) return "";
        var value = signed[..cut];
        var again = Sign(secret, value);
        var left = Encoding.ASCII.GetBytes(again);
        var right = Encoding.ASCII.GetBytes(signed);
        if (left.Length != right.Length || !CryptographicOperations.FixedTimeEquals(left, right)) return "";
        return value;
    }

    static Dictionary<string, string> Cookies(string header)
    {
        var jar = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in header.Split(';'))
        {
            var cut = part.IndexOf('=');
            if (cut < 0) continue;
            var name = part[..cut].Trim();
            var value = part[(cut + 1)..].Trim();
            if (name != "" && value != "" && !jar.ContainsKey(name)) jar[name] = value;
        }
        return jar;
    }

    static string Esc(string value) => value.Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal).Replace("\"", "&quot;", StringComparison.Ordinal);

    public void Drop(string id) { lock (_sessions) _sessions.Remove(id); }

    /// <summary>What GET /live-status reports as receiver.</summary>
    public void SetReceiverState(string state) { lock (_sessions) _receiverState = state; }

    /// <summary>
    /// Records an accepted Shared Signals event for GET /live-status; every
    /// signed-in user sees the list. iya-sts main sets the WS-Federation
    /// assertion's SessionIndex to the assertion id, while the CAEP
    /// session-revoked subject names the sign-on session, so the index finds
    /// nobody and the end callback is not asked to drop this login. Then this
    /// demo ends the sessions of the PERSON (or email) the event names, and
    /// nobody else's.
    /// </summary>
    public void Remember(SignalEvent evt)
    {
        var receiver = Receiver;
        List<string> ended;
        lock (_sessions)
        {
            _events.Enqueue((evt.Type, evt.Jti));
            while (_events.Count > MaxLiveEvents) _events.Dequeue();
            ended = UnmatchedRevocation(evt, _sessions.Select(pair => (pair.Key, pair.Value.Login)));
            foreach (var id in ended) _sessions.Remove(id);
        }
        foreach (var id in ended) receiver?.Untrack(id);
    }

    /// <summary>
    /// The local sessions a session-revoked that matched no provider session is
    /// about: those of the person, or else the email, its subject names. An
    /// event that names neither, or names someone not signed in here, ends nothing.
    /// </summary>
    public static List<string> UnmatchedRevocation(SignalEvent evt, IEnumerable<(string Sid, Login Login)> sessions)
    {
        var found = new List<string>();
        if (evt.Type != Events.Catalog["session_revoked"] || evt.Sessions.Count > 0) return found;
        evt.Subject.TryGetValue("person", out var person);
        evt.Subject.TryGetValue("email", out var email);
        if (string.IsNullOrEmpty(person) && string.IsNullOrEmpty(email)) return found;
        foreach (var (sid, login) in sessions)
        {
            var tracked = MemorySessionIndex.TrackedFrom(sid, login, null, null);
            var samePerson = !string.IsNullOrEmpty(person) && tracked.Person == person;
            var sameEmail = !string.IsNullOrEmpty(email) && tracked.Email.Equals(email, StringComparison.OrdinalIgnoreCase);
            if (samePerson || sameEmail) found.Add(sid);
        }
        return found;
    }

    // The signed-in user of a session id, or null when there is none or it has expired.
    Login? Current(string sid)
    {
        if (sid == "") return null;
        lock (_sessions)
        {
            if (!_sessions.TryGetValue(sid, out var held)) return null;
            if (held.Expires > DateTimeOffset.UtcNow) return held.Login;
            _sessions.Remove(sid);
        }
        Receiver?.Untrack(sid);
        return null;
    }

    (int, List<HeaderField>, byte[]) LiveStatus(string sid)
    {
        Login? who = null;
        List<Dictionary<string, string>> events;
        string state;
        lock (_sessions)
        {
            if (sid != "" && _sessions.TryGetValue(sid, out var held) && held.Expires > DateTimeOffset.UtcNow) who = held.Login;
            events = _events.Select(item => new Dictionary<string, string> { ["type"] = item.Type, ["jti"] = item.Jti }).ToList();
            state = _receiverState;
        }
        var body = new Dictionary<string, object?>
        {
            ["signedIn"] = who != null,
            ["subject"] = who == null ? null : DisplayName(who),
            ["receiver"] = state,
            ["events"] = events,
        };
#if IYA_PEP
        var pep = EmbeddedPep.StatusMap(Party.Pep);
        if (pep != null) body["pep"] = pep;
#else
        body["pep"] = new Dictionary<string, object?> { ["enabled"] = false, ["why"] = NoPep };
#endif
        return (200, new List<HeaderField> { new("content-type", "application/json"), new("cache-control", "no-store") }, JsonSerializer.SerializeToUtf8Bytes(body));
    }

    string Pending(string value, int age)
    {
        var secure = _secure == "" ? "; Secure" : _secure;
        return "wsfed_caep_csharp_pending=" + value + "; Path=" + _replyPath + "; HttpOnly; SameSite=None" + secure + "; Max-Age=" + age;
    }

    // One request, as the handlers below see it.
    sealed record Req(string Method, string Target, Dictionary<string, string> Jar, string Sid, byte[] Body);

    // The handlers, keyed by "METHOD /path" ("* /path" for any method). A table lookup picks the
    // handler, so no handler is guarded by comparing the request's own path or method string in this
    // code (CodeQL cs/user-controlled-bypass).
    Dictionary<string, Func<Req, (int, List<HeaderField>, byte[])>>? _routes;

    Dictionary<string, Func<Req, (int, List<HeaderField>, byte[])>> Routes()
    {
        if (_routes != null) return _routes;
        var routes = new Dictionary<string, Func<Req, (int, List<HeaderField>, byte[])>>
        {
            ["GET /healthz"] = _ => (200, new List<HeaderField> { new("content-type", "text/plain") }, Encoding.UTF8.GetBytes("ok")),
            ["GET /live-status"] = req => LiveStatus(req.Sid),
            ["GET /login"] = StartLogin,
            ["POST /logout"] = EndSession,
            ["POST /signals/verify"] = VerifySignals,
            ["GET /FederationMetadata/2007-06/FederationMetadata.xml"] = _ => (200, new List<HeaderField> { new("content-type", "application/samlmetadata+xml") }, Encoding.UTF8.GetBytes(Party.MetadataXml())),
            ["GET /"] = HomePage,
            ["GET /styles.css"] = _ => (200, new List<HeaderField> { new("content-type", "text/css") }, Encoding.UTF8.GetBytes(Styles)),
            ["GET /attribute-protected"] = req => Enforce(req, "attribute-protected", "attr1"),
            ["GET /orders/42"] = req => Enforce(req, "order", "42"),
            ["POST /orders/42"] = req => Enforce(req, "order", "42"),
            ["PUT /orders/42"] = req => Enforce(req, "order", "42"),
            ["PATCH /orders/42"] = req => Enforce(req, "order", "42"),
            ["DELETE /orders/42"] = req => Enforce(req, "order", "42"),
            ["GET /pep-status"] = PepStatus,
        };
        // The reply path takes the sign-in response (POST) and wsignoutcleanup1 (any method).
        routes["POST " + _replyPath] = req => SignOutCleanup(req) ?? Reply(req);
        routes["* " + _replyPath] = req => SignOutCleanup(req) ?? NotFound(req);
        _routes = routes;
        return routes;
    }

    public (int status, List<HeaderField> headers, byte[] body) Handle(string method, string target, IDictionary<string, string> headers, byte[] body)
    {
        var path = target;
        var q = path.IndexOf('?');
        if (q >= 0) path = path[..q];
        if (path == "") path = "/";
        headers.TryGetValue("cookie", out var cookieHeader);
        var jar = Cookies(cookieHeader ?? "");
        jar.TryGetValue("wsfed_caep_csharp_sid", out var sidCookie);
        var sid = Unsign(_secret, sidCookie ?? "");
        method = method.ToUpperInvariant();
        var req = new Req(method, target, jar, sid, body);
        var table = Routes();
        var handler = table.GetValueOrDefault(method + " " + path) ?? table.GetValueOrDefault("* " + path) ?? NotFound;
        return handler(req);
    }

    static (int, List<HeaderField>, byte[]) NotFound(Req req) =>
        (404, new List<HeaderField> { new("content-type", "text/plain") }, Encoding.UTF8.GetBytes("Not found"));

    // An exception's message stays in the log: it can carry configuration and server details (CodeQL
    // cs/information-exposure-through-exception).
    static (int, List<HeaderField>, byte[]) Failed(string where, Exception ex)
    {
        Console.Error.WriteLine("demo: " + where + ": " + ex);
        return (500, new List<HeaderField> { new("content-type", "text/plain") }, Encoding.UTF8.GetBytes(where + " failed; the reason is in the demo's log."));
    }

    (int, List<HeaderField>, byte[]) StartLogin(Req req)
    {
        try
        {
            var request = Party.Login(new LoginOptions { RelayState = "/", ForceAuthn = PromptLogin(req.Target) });
            return (302, new List<HeaderField>
            {
                new("location", request.Url),
                new("set-cookie", Pending(Sign(_secret, request.Id), 600)),
            }, Array.Empty<byte>());
        }
        catch (Exception ex)
        {
            return Failed("sign-in", ex);
        }
    }

    (int, List<HeaderField>, byte[])? SignOutCleanup(Req req)
    {
        if (!Party.IsSignOutCleanup(new ReplyRequest { Method = req.Method, Url = req.Target })) return null;
        if (req.Sid != "")
        {
            Drop(req.Sid);
            Receiver?.Untrack(req.Sid);
        }
        return (200, new List<HeaderField>
        {
            new("content-type", "image/gif"),
            new("set-cookie", "wsfed_caep_csharp_sid=; Path=/; HttpOnly; Max-Age=0" + _secure),
        }, Gif);
    }

    (int, List<HeaderField>, byte[]) Reply(Req req)
    {
        req.Jar.TryGetValue("wsfed_caep_csharp_pending", out var pendingCookie);
        var pending = Unsign(_secret, pendingCookie ?? "");
        IReadOnlyList<string>? ids = pending == "" ? null : new[] { pending };
        Login who;
        try { who = Party.HandleReply(new ReplyRequest { Method = "POST", Url = req.Target, Body = Encoding.UTF8.GetString(req.Body) }, ids); }
        catch { return (400, new List<HeaderField> { new("content-type", "text/plain") }, Encoding.UTF8.GetBytes("Sign-in failed.")); }
        var sessionId = B64(RandomNumberGenerator.GetBytes(24));
        var expires = DateTimeOffset.UtcNow + SessionLifetime;
        if (who.SessionNotOnOrAfter is { } until && until < expires) expires = until;
        var maxAge = (long)Math.Max(0, (expires - DateTimeOffset.UtcNow).TotalSeconds);
        List<string> swept;
        lock (_sessions)
        {
            var now = DateTimeOffset.UtcNow;
            swept = _sessions.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToList();
            foreach (var id in swept) _sessions.Remove(id);
            _sessions[sessionId] = new Held(who, expires);
        }
        foreach (var id in swept) Receiver?.Untrack(id);
        Receiver?.Track(sessionId, who, expires);
        var next = "/";
        if (who.RelayState != null && who.RelayState.StartsWith('/') && !who.RelayState.StartsWith("//")) next = who.RelayState;
        return (303, new List<HeaderField>
        {
            new("location", next),
            new("set-cookie", Pending("", 0)),
            new("set-cookie", "wsfed_caep_csharp_sid=" + Sign(_secret, sessionId) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + maxAge + _secure),
        }, Array.Empty<byte>());
    }

    (int, List<HeaderField>, byte[]) EndSession(Req req)
    {
        if (req.Sid != "")
        {
            Drop(req.Sid);
            Receiver?.Untrack(req.Sid);
        }
        var origin = "/";
        if (Uri.TryCreate(Party.Config.ReplyUrl, UriKind.Absolute, out var reply))
            origin = reply.Scheme + "://" + reply.Authority + "/";
        try
        {
            var location = Party.Logout(origin);
            return (303, new List<HeaderField>
            {
                new("location", location),
                new("set-cookie", "wsfed_caep_csharp_sid=; Path=/; HttpOnly; Max-Age=0" + _secure),
            }, Array.Empty<byte>());
        }
        catch (Exception ex)
        {
            return Failed("sign-out", ex);
        }
    }

    (int, List<HeaderField>, byte[]) HomePage(Req req)
    {
        Login? who = null;
        if (req.Sid != "") who = Current(req.Sid);
        if (who == null)
        {
            var signedOut = "<p><a href=\"/login\">Sign in with WS-Federation</a></p>";
            return (200, new List<HeaderField> { new("content-type", "text/html; charset=utf-8") }, Encoding.UTF8.GetBytes(Shell(signedOut, null)));
        }
        var tab = TabOf(QueryOf(req.Target, "tab"));
        List<(string Type, string Jti)> seen;
        lock (_sessions) seen = _events.ToList();
        var identity = "<p>Signed in as <strong>" + Esc(DisplayName(who)) + "</strong> by " + Esc(who.Issuer) + ".</p><form method=\"post\" action=\"/logout\"><button>Sign out</button></form>";
        var panel = tab switch
        {
            "events" => EventsPanel(QueryOf(req.Target, "verify"), seen),
            "pep" => PolicyPanel(),
            _ => identity,
        };
        var page = SectionTabs(tab, seen.Count) + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" + panel + "</div>";
        return (200, new List<HeaderField> { new("content-type", "text/html; charset=utf-8"), new("cache-control", "no-store") }, Encoding.UTF8.GetBytes(Shell(page, who)));
    }

    static string TabOf(string asked) => asked is "events" or "pep" ? asked : "identity";

    static string QueryOf(string target, string name)
    {
        var cut = target.IndexOf('?');
        if (cut < 0 || cut + 1 >= target.Length) return "";
        foreach (var part in target[(cut + 1)..].Split('&'))
        {
            if (part.Length == 0) continue;
            var eq = part.IndexOf('=');
            var key = Uri.UnescapeDataString((eq < 0 ? part : part[..eq]).Replace("+", " ", StringComparison.Ordinal));
            if (!key.Equals(name, StringComparison.Ordinal)) continue;
            if (eq < 0) return "";
            return Uri.UnescapeDataString(part[(eq + 1)..].Replace("+", " ", StringComparison.Ordinal));
        }
        return "";
    }

    static string SectionTabs(string active, int count)
    {
        var shown = count == 0 ? "" : count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var events = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
        return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"
            + TabLink("identity", "Identity", active)
            + TabLink("events", events, active)
            + TabLink("pep", "Policy enforcement", active)
            + "</nav>";
    }

    static string TabLink(string id, string label, string active)
    {
        var selected = id == active ? "true" : "false";
        return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
    }

    static string EventsPanel(string verify, List<(string Type, string Jti)> items)
    {
        var notice = verify switch
        {
            "sent" => "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>",
            "refused" => "<p class=\"problem\">The transmitter refused the verification request.</p>",
            _ => "",
        };
        var list = "";
        for (var i = items.Count - 1; i >= 0; i--)
        {
            var jti = items[i].Jti.Length == 0 ? "" : "<p><small>jti " + Esc(items[i].Jti) + "</small></p>";
            list += "<li class=\"log-item\"><p>" + Esc(items[i].Type) + "</p>" + jti + "</li>";
        }
        if (list.Length == 0) list = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
        return notice
            + "<form id=\"verify-form\" method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>"
            + "<ul class=\"log\" id=\"log\">" + list + "</ul>";
    }

    (int, List<HeaderField>, byte[]) VerifySignals(Req req)
    {
        if (req.Sid == "" || Current(req.Sid) == null)
            return (303, new List<HeaderField> { new("location", "/"), new("cache-control", "no-store") }, Array.Empty<byte>());
        var outcome = "refused";
        var receiver = Receiver;
        if (receiver != null)
        {
            try
            {
                receiver.Verify("demo-" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
                outcome = "sent";
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ssf: verification request refused: " + ex.Message);
            }
        }
        return (303, new List<HeaderField> { new("location", "/?tab=events&verify=" + outcome), new("cache-control", "no-store") }, Array.Empty<byte>());
    }

    string PolicyPanel()
    {
#if IYA_PEP
        var status = EmbeddedPep.StatusMap(Party.Pep);
        if (status == null)
            return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
        return "<h2>Policy enforcement</h2>" + PepPanes(status);
#else
        return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
#endif
    }

    static string PepPanes(IReadOnlyDictionary<string, object?> status)
    {
        var local = PepField(status, "mode") as string == "local";
        var decisions = new StringBuilder();
        decisions.Append(PepFact("Decisions", PepText(PepField(status, "decisions"))));
        decisions.Append(PepFact("Allowed", PepText(PepField(status, "allowed"))));
        decisions.Append(PepFact("Denied", PepText(PepField(status, "refused"))));
        decisions.Append(PepFact("Unavailable (no decision; refused)", PepText(PepField(status, "unavailable"))));
        decisions.Append(PepFact("Stopped by an obligation", PepText(PepField(status, "undischargeable"))));
        decisions.Append(PepFact("Mean time per decision", PepMicros(PepField(status, "meanDecisionMicros"))));
        decisions.Append(PepFact("Slowest decision", PepMicros(PepField(status, "maxDecisionMicros"))));
        if (!local)
            decisions.Append(PepFact("Permit cache", PepText(PepField(status, "permitCacheEntries")) + " held, " + PepText(PepField(status, "permitCacheHits")) + " answered from it"));
        var policy = new StringBuilder();
        policy.Append(PepFact("Policies held", local ? PepText(PepField(status, "policyCount")) : "\u2014 (central mode: iya-sts decides)"));
        policy.Append(PepFact("Last policy update", PepAgo(PepField(status, "sincePolicyUpdateMs"))));
        policy.Append(PepFact("Last pull (changed or not)", PepAgo(PepField(status, "sinceLastPullMs"))));
        policy.Append(PepFact("Next scheduled pull", PepAhead(PepField(status, "untilNextPullMs"))));
        policy.Append(PepFact("Pulls", PepText(PepField(status, "pulls")) + " (" + PepText(PepField(status, "pullsChanged")) + " brought changes, " + PepText(PepField(status, "pullFailures")) + " failed)"));
        policy.Append(PepFact("Policy-change events", PepText(PepField(status, "eventsReceived")) + " acted on, " + PepText(PepField(status, "eventsIgnored")) + " for another PEP; last " + PepAgo(PepField(status, "sinceLastEventMs"))));
        policy.Append(PepFact("Catalogue claims sent", PepText(PepField(status, "catalogueSubjectProperties"))));
        if (local) policy.Append(PepFact("Policy set version", PepText(PepField(status, "syncToken"))));
        policy.Append(PepFact("Catalogue version", PepText(PepField(status, "catalogueToken"))));
        var up = PepAhead(PepField(status, "uptimeMs"));
        if (up.StartsWith("in ", StringComparison.Ordinal)) up = up[3..];
        var who = new StringBuilder();
        who.Append(PepFact("Name", PepText(PepField(status, "name"))));
        who.Append(PepFact("Mode", PepText(PepField(status, "mode"))));
        who.Append(PepFact("Application", PepText(PepField(status, "application"))));
        who.Append(PepFact("iya-sts", PepText(PepField(status, "pdpUrl"))));
        who.Append(PepFact("Registered", PepText(PepField(status, "registered"))));
        who.Append(PepFact("Running", PepText(PepField(status, "running")) + " (up " + up + ")"));
        who.Append(PepFact("Policy-change events on the stream", PepText(PepField(status, "eventStream"))));
        who.Append(PepFact("Protocol version", PepText(PepField(status, "protocolVersion"))));
        who.Append(PepFact("Key thumbprint", PepText(PepField(status, "keyThumbprint"))));
        var control = new StringBuilder();
        control.Append(PepFact("Heartbeats", PepText(PepField(status, "heartbeats")) + " (" + PepText(PepField(status, "heartbeatFailures")) + " failed)"));
        control.Append(PepFact("Last heartbeat", PepAgo(PepField(status, "sinceLastHeartbeatMs"))));
        control.Append(PepFact("Next heartbeat", PepAhead(PepField(status, "untilNextHeartbeatMs"))));
        control.Append(PepFact("Registrations", PepText(PepField(status, "registrations"))));
        control.Append(PepFact("Decision records", PepText(PepField(status, "recordsQueued")) + " queued, " + PepText(PepField(status, "recordsShipped")) + " sent, " + PepText(PepField(status, "recordsDropped")) + " dropped"));
        var html = new StringBuilder();
        if (PepField(status, "lastError") is string problem && problem.Length > 0)
            html.Append("<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">").Append(Esc(problem)).Append("</p></details>");
        html.Append(PepPane("pep-decisions", "Decisions", decisions.ToString()));
        html.Append(PepPane("pep-cached-policy", "Cached policy", policy.ToString()));
        html.Append(PepPane("pep-the-pep", "The PEP", who.ToString()));
        html.Append(PepPane("pep-control-plane", "Control plane", control.ToString()));
        return html.ToString();
    }

    static string PepPane(string id, string title, string rows) =>
        "<details class=\"card pane\" id=\"" + id + "\" open><summary><h2>" + Esc(title) + "</h2></summary><table class=\"facts\">" + rows + "</table></details>";

    static string PepFact(string label, string value) =>
        "<tr><th>" + Esc(label) + "</th><td>" + Esc(value) + "</td></tr>";

    static object? PepField(IReadOnlyDictionary<string, object?> status, string key) =>
        status.TryGetValue(key, out var value) ? value : null;

    static string PepText(object? value)
    {
        if (value == null) return "\u2014";
        if (value is string text) return text.Length == 0 ? "\u2014" : text;
        if (value is bool bit) return bit ? "yes" : "no";
        return Convert.ToString(value, CultureInfo.InvariantCulture) ?? "\u2014";
    }

    static string PepAgo(object? value) => PepWhen(value, true);

    static string PepAhead(object? value) => PepWhen(value, false);

    static string PepWhen(object? value, bool ago)
    {
        var ms = PepWhole(value);
        if (ms == null) return "\u2014";
        var seconds = ms.Value < 0 ? 0 : ms.Value / 1000;
        if (seconds == 0) return ago ? "just now" : "now";
        string text;
        if (seconds < 120) text = seconds.ToString(CultureInfo.InvariantCulture) + " s";
        else if (seconds < 7200) text = (seconds / 60).ToString(CultureInfo.InvariantCulture) + " min " + (seconds % 60).ToString(CultureInfo.InvariantCulture) + " s";
        else text = (seconds / 3600).ToString(CultureInfo.InvariantCulture) + " h " + ((seconds % 3600) / 60).ToString(CultureInfo.InvariantCulture) + " min";
        return ago ? text + " ago" : "in " + text;
    }

    static string PepMicros(object? value)
    {
        var n = PepWhole(value);
        if (n == null || n < 0) return "\u2014";
        if (n >= 1000) return (n.Value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " ms";
        return n.Value.ToString(CultureInfo.InvariantCulture) + " \u00B5s";
    }

    static long? PepWhole(object? value)
    {
        switch (value)
        {
            case null:
            case string:
            case bool:
                return null;
            case int n:
                return n;
            case long n:
                return n;
            case uint n:
                return n;
            default:
                try { return Convert.ToInt64(value, CultureInfo.InvariantCulture); }
                catch (Exception) { return null; }
        }
    }

    /// <summary>Stops the receiver and the embedded PEP. Safe when either was never started.</summary>
    public void Stop()
    {
        try { Receiver?.Stop(); }
        catch (Exception ex) { Console.Error.WriteLine("ssf: stop: " + ex.Message); }
#if IYA_PEP
        try { Party.Pep?.Stop(); }
        catch (Exception ex) { Console.Error.WriteLine("pep: stop: " + ex.Message); }
#endif
    }

    (int, List<HeaderField>, byte[]) Enforce(Req req, string resourceType, string resourceId)
    {
        Login? who = null;
        if (req.Sid != "") who = Current(req.Sid);
        if (who == null)
        {
            var unsigned = Shell("<h1>Sign in</h1><p>Sign in to continue.</p>", null);
            return (401, new List<HeaderField> { new("content-type", "text/html; charset=utf-8") }, Encoding.UTF8.GetBytes(unsigned));
        }
#if !IYA_PEP
        // Built without the embedded PEP: nothing can be decided, and only a
        // Permit is ever a 200.
        var unbuilt = "<h1>No decision</h1><p class=\"problem\">" + NoPep + ".</p>";
        return (403, new List<HeaderField> { new("content-type", "text/html; charset=utf-8"), new("cache-control", "no-store") }, Encoding.UTF8.GetBytes(Shell(unbuilt, who)));
#else
        var action = resourceType == "order" && req.Method != "GET" ? "write" : "read";
        var access = EmbeddedPep.AccessOf(action, resourceType, resourceId);
        var decision = Receiver == null
            ? Party.Decide(who, access)
            : Party.DecideSession(Receiver, req.Sid, who, access);
        string body;
        if (decision.IsPermit)
        {
            if (resourceType == "order")
            {
                var note = decision.Obligations.Count == 0 ? "" : "<p><small>" + decision.Obligations.Count + " obligation(s) to discharge.</small></p>";
                body = "<h1>Order " + Esc(resourceId) + "</h1><p>The PEP permitted <code>" + Esc(action) + "</code>.</p>" + note;
            }
            else
            {
                body = "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>" +
                    "<p><small>The demo application's policy permits <code>read</code> on <code>attribute-protected</code> " +
                    "when your directory attribute <code>attr1</code> is <code>abc123</code>. The PEP asked iya-sts's PIP for it: " +
                    "it is not in your security token.</small></p>";
            }
        }
        else if (decision.Kind == DecisionKind.Deny)
        {
            var reason = Esc(decision.Why);
            body = resourceType == "order"
                ? "<h1>Not allowed</h1><p class=\"problem\">The PEP denied <code>" + Esc(action) + "</code> on order " + Esc(resourceId) + ": " + reason + "</p>"
                : "<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: " + reason + "</p>";
        }
        else
        {
            body = "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + Esc(decision.Why) + "</p>";
        }
        var headers = new List<HeaderField> { new("content-type", "text/html; charset=utf-8"), new("cache-control", "no-store") };
        return (decision.HttpStatus, headers, Encoding.UTF8.GetBytes(Shell(body, who)));
#endif
    }

    const string NoPep = "this demo was built without the embedded PEP (-p:IyaPep=true)";

    // For a signed-in browser only, like the page that shows it (as the Rust demo).
    (int, List<HeaderField>, byte[]) PepStatus(Req req)
    {
        Login? who = null;
        if (req.Sid != "") who = Current(req.Sid);
        if (who == null)
            return (401, new List<HeaderField> { new("content-type", "text/plain; charset=utf-8"), new("cache-control", "no-store") }, Encoding.UTF8.GetBytes("sign in first"));
#if IYA_PEP
        var status = EmbeddedPep.StatusMap(Party.Pep);
        var body = status == null
            ? new Dictionary<string, object?> { ["configured"] = false }
            : status;
#else
        var body = new Dictionary<string, object?> { ["configured"] = false, ["enabled"] = false, ["why"] = NoPep };
#endif
        return (200, new List<HeaderField> { new("content-type", "application/json"), new("cache-control", "no-store") }, JsonSerializer.SerializeToUtf8Bytes(body));
    }

    string Shell(string main, Login? who)
    {
        var nav = "<nav class=\"site-nav\" aria-label=\"Demo pages\">" +
            "<a href=\"/\">Home</a>" +
            "<a href=\"/orders/42\">Order 42</a>" +
            "<a href=\"/attribute-protected\">Attribute-protected</a>" +
            "</nav>";
        var menu = who == null ? "" : UserMenu(who);
        return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
            "<title>WS-Federation</title><link rel=\"stylesheet\" href=\"/styles.css\"></head><body>" +
            "<header class=\"topbar\"><a href=\"/\">wsfed-caep demo</a>" + nav + menu + "</header>" +
            "<main>" + main + "</main></body></html>";
    }

    static string UserMenu(Login login)
    {
        var name = Esc(DisplayName(login));
        var initial = "?";
        foreach (var ch in DisplayName(login))
        {
            if (char.IsLetterOrDigit(ch)) { initial = Esc(char.ToUpperInvariant(ch).ToString()); break; }
        }
        return "<details class=\"acct-menu\"><summary aria-label=\"Account menu\">" +
            "<span class=\"avatar\" aria-hidden=\"true\">" + initial + "</span>" +
            "<span class=\"menu-name\" title=\"" + name + "\">" + name + "</span>" +
            "<span class=\"caret\" aria-hidden=\"true\">▾</span></summary>" +
            "<div class=\"menu\" role=\"menu\"><p class=\"menu-head\">Signed in</p>" +
            "<a class=\"menu-row\" role=\"menuitem\" href=\"/login?prompt=login\">Sign in with another account</a>" +
            "<form method=\"post\" action=\"/logout\"><button class=\"menu-row\" type=\"submit\" role=\"menuitem\">" +
            "Sign out " + name + "</button></form></div></details>";
    }

    static string DisplayName(Login login)
    {
        var named = AttributeNamed(login, "username", "upn", "name", "preferred_username");
        return named != "" ? named : login.NameId;
    }

    static string AttributeNamed(Login login, params string[] names)
    {
        var attributes = login.Attributes ?? new Dictionary<string, List<string>>();
        var friendly = login.AttributeFriendlyNames ?? new Dictionary<string, string>();
        foreach (var wanted in names)
        {
            foreach (var key in attributes.Keys.OrderBy(item => item, StringComparer.Ordinal))
            {
                var last = key;
                foreach (var sep in new[] { '/', ':', '#' })
                {
                    var cut = last.LastIndexOf(sep);
                    if (cut >= 0) last = last[(cut + 1)..];
                }
                friendly.TryGetValue(key, out var label);
                if (!last.Equals(wanted, StringComparison.OrdinalIgnoreCase) &&
                    !(label ?? "").Equals(wanted, StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var value in attributes[key])
                    if (!string.IsNullOrEmpty(value)) return value;
            }
        }
        return "";
    }

    static bool PromptLogin(string target)
    {
        var cut = target.IndexOf('?');
        if (cut < 0) return false;
        foreach (var part in target[(cut + 1)..].Split('&'))
        {
            var eq = part.IndexOf('=');
            var name = eq < 0 ? part : part[..eq];
            var value = eq < 0 ? "" : Uri.UnescapeDataString(part[(eq + 1)..].Replace("+", " ", StringComparison.Ordinal));
            if (name == "prompt" && value == "login") return true;
        }
        return false;
    }
}

public static class DemoHost
{
    public static int Serve(int port, Func<App> getApp)
    {
        var listener = new HttpListener();
        listener.Prefixes.Add("http://+:" + port + "/");
        listener.Start();
        Console.WriteLine("wsfed-caep demo on port " + port);
        using var term = PosixSignalRegistration.Create(PosixSignal.SIGTERM, _ => StopListening(listener));
        using var intr = PosixSignalRegistration.Create(PosixSignal.SIGINT, _ => StopListening(listener));
        // The application (the relying party and its Shared Signals receiver) is
        // built once, before the first request is served, so concurrent requests
        // share one object. A failure is kept: every request but /healthz is
        // then answered 503.
        App? holder = null;
        try { holder = getApp(); }
        catch (Exception ex) { Console.Error.WriteLine("demo: not ready: " + ex); }
        try
        {
            ServeOn(listener, holder);
        }
        finally
        {
            try { listener.Close(); } catch (Exception) { }
            holder?.Stop();
        }
        return 0;
    }

    /// <summary>The accept loop: until the listener closes, each request is answered on the thread pool.</summary>
    public static void ServeOn(HttpListener listener, App? holder)
    {
        while (listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = listener.GetContext(); }
            catch (HttpListenerException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (InvalidOperationException) { break; }
            // Each request is handled on the thread pool, so several users are
            // served at once; the App's state is under its own lock.
            ThreadPool.UnsafeQueueUserWorkItem(_ => Answer(ctx, holder), null);
        }
    }

    static void Answer(HttpListenerContext ctx, App? holder)
    {
        try
        {
            var path = ctx.Request.Url?.AbsolutePath ?? "/";
            if (path == "/healthz" && ctx.Request.HttpMethod.Equals("GET", StringComparison.OrdinalIgnoreCase))
            {
                Write(ctx, 200, new List<HeaderField> { new("content-type", "text/plain") }, Encoding.UTF8.GetBytes("ok"));
                return;
            }
            if (holder == null)
            {
                Write(ctx, 503, new List<HeaderField> { new("content-type", "text/plain") }, Encoding.UTF8.GetBytes("not ready; the reason is in the demo's log\n"));
                return;
            }
            using var raw = new MemoryStream();
            ctx.Request.InputStream.CopyTo(raw);
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string? name in ctx.Request.Headers)
            {
                if (name == null) continue;
                headers[name.ToLowerInvariant()] = ctx.Request.Headers[name] ?? "";
            }
            var target = ctx.Request.Url?.PathAndQuery ?? "/";
            var (status, fields, payload) = holder.Handle(ctx.Request.HttpMethod, target, headers, raw.ToArray());
            Write(ctx, status, fields, payload);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("demo: " + ex.Message);
            try { ctx.Response.Abort(); } catch (Exception) { }
        }
    }

    static void StopListening(HttpListener listener)
    {
        try { listener.Stop(); }
        catch (Exception) { }
    }

    static void Write(HttpListenerContext ctx, int status, List<HeaderField> fields, byte[] payload)
    {
        ctx.Response.StatusCode = status;
        foreach (var field in fields)
        {
            if (field.Name.Equals("content-type", StringComparison.OrdinalIgnoreCase))
                ctx.Response.ContentType = field.Value;
            else
                ctx.Response.Headers.Add(field.Name, field.Value);
        }
        ctx.Response.ContentLength64 = payload.Length;
        if (payload.Length > 0) ctx.Response.OutputStream.Write(payload);
        ctx.Response.Close();
    }

    public static (string realm, string reply) EndpointsFor(string realm, string reply, string publicUrl, bool given, int port) =>
        Endpoints.For(realm, reply, publicUrl, given, port);

    public static (RelyingParty party, Dictionary<string, object?> raw) LoadParty(string path, int port, string publicUrl, bool given)
    {
        var raw = JsonMaps.Parse(File.ReadAllText(path));
        var realm = raw.GetValueOrDefault("realm") as string ?? "";
        var reply = raw.GetValueOrDefault("replyUrl") as string ?? "";
        (realm, reply) = EndpointsFor(realm, reply, publicUrl, given, port);
        var overrides = new Dictionary<string, object?>();
        if (realm != "") overrides["realm"] = realm;
        if (reply != "") overrides["replyUrl"] = reply;
        return (RelyingParty.FromFile(path, overrides), raw);
    }

    public static int Run(string[] argv)
    {
        var port = 3000;
        var text = Environment.GetEnvironmentVariable("PORT");
        if (!string.IsNullOrEmpty(text) && int.TryParse(text, out var fromEnv)) port = fromEnv;
        for (var i = 0; i < argv.Length; i++)
        {
            if (argv[i] == "--port" && i + 1 < argv.Length && int.TryParse(argv[i + 1], out var fromArg))
                port = fromArg;
        }
        string publicUrl;
        bool given;
        try { (publicUrl, given) = PublicUrl(argv); }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
        var path = ConfigPath(argv);
        App? holder = null;
        try
        {
            return Serve(port, () =>
            {
                if (holder != null) return holder;
                var (party, raw) = LoadParty(path, port, publicUrl, given);
                var app = new App(party, null);
                var ssfBlock = raw.GetValueOrDefault("ssf") as Dictionary<string, object?>;
                var transmitterOf = ssfBlock?.GetValueOrDefault("transmitter") as string ?? "";
                var tlsClient = party.Config.SsfTlsClient();
                if (raw.GetValueOrDefault("signals") is false) app.SetReceiverState("not configured (signals are off)");
                else if (transmitterOf == "") app.SetReceiverState("not configured (no ssf block in the configuration file)");
                else if (tlsClient == null) app.SetReceiverState("not running: no TLS client identity (ssf.clientCertificate and ssf.clientKey, or the relying party's key pair)");
                if (raw.GetValueOrDefault("signals") is not false)
                {
                    if (ssfBlock is Dictionary<string, object?> ssf && ssf.GetValueOrDefault("transmitter") is string transmitter && transmitter != "" && tlsClient is { } client)
                    {
                        if (ssf.ContainsKey("addSubjects") && ssf["addSubjects"] is not bool)
                            throw new WsFedException("config", "ssf.addSubjects must be true or false");
                        var addSubjects = ssf.GetValueOrDefault("addSubjects") is bool flag ? flag : true;
                        var interval = 5000;
                        if (ssf.GetValueOrDefault("pollIntervalMs") is long n && n > 0) interval = (int)n;
                        else if (ssf.GetValueOrDefault("pollIntervalMs") is double d && d > 0) interval = (int)d;
                        try
                        {
                            var opts = new ReceiverOptions { PollIntervalMs = interval, AddSubjects = addSubjects };
#if IYA_PEP
                            opts.Pep = party.Pep;
#endif
                            if (!string.IsNullOrEmpty(party.Config.IdPCa)) opts.Ca = party.Config.IdPCa;
                            opts.Cert = client.Certificate;
                            opts.Key = client.Key;
                            var receiver = new SignalsReceiver(transmitter, (ids, _) =>
                            {
                                foreach (var id in ids) app.Drop(id);
                            }, opts);
                            receiver.On("*", app.Remember);
                            app.Receiver = receiver;
                            try { receiver.Start(); }
                            catch
                            {
                                app.Receiver = null;
                                throw;
                            }
                            var streamId = receiver.Stream?.GetValueOrDefault("stream_id") as string ?? "";
                            app.SetReceiverState("polling stream " + streamId + " at " + transmitter);
                        }
                        catch (Exception ex)
                        {
                            app.SetReceiverState("not running; the reason is in the demo's log");
                            Console.WriteLine("ssf: not started: " + ex.Message);
                        }
                    }
                }
                holder = app;
                return app;
            });
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }


    static (string url, bool given) PublicUrl(string[] argv)
    {
        var given = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PUBLIC_URL"));
        var publicUrl = (Environment.GetEnvironmentVariable("PUBLIC_URL") ?? "").TrimEnd('/');
        for (var i = 0; i < argv.Length; i++)
        {
            if (argv[i] != "--public-url") continue;
            if (i + 1 >= argv.Length || argv[i + 1] == "") throw new InvalidOperationException("--public-url is empty");
            publicUrl = argv[i + 1].TrimEnd('/');
            given = true;
        }
        return (publicUrl, given);
    }

    static string ConfigPath(string[] argv)
    {
        var configured = Environment.GetEnvironmentVariable("WSFED_CONFIG") ?? "";
        for (var i = 0; i < argv.Length; i++)
        {
            if (argv[i] == "--config" && i + 1 < argv.Length) configured = argv[i + 1];
        }
        return configured == "" ? "demo/wsfed.json" : configured;
    }
}
