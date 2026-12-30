// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.WsFed;

public static class Events
{
    const string Caep = "https://schemas.openid.net/secevent/caep/event-type/";
    const string Risc = "https://schemas.openid.net/secevent/risc/event-type/";
    const string Ssf = "https://schemas.openid.net/secevent/ssf/event-type/";

    public static readonly IReadOnlyDictionary<string, string> Catalog = new Dictionary<string, string>
    {
        ["session_revoked"] = Caep + "session-revoked",
        ["token_claims_change"] = Caep + "token-claims-change",
        ["credential_change"] = Caep + "credential-change",
        ["assurance_level_change"] = Caep + "assurance-level-change",
        ["device_compliance_change"] = Caep + "device-compliance-change",
        ["session_established"] = Caep + "session-established",
        ["session_presented"] = Caep + "session-presented",
        ["risk_level_change"] = Caep + "risk-level-change",
        ["account_credential_change_required"] = Risc + "account-credential-change-required",
        ["account_purged"] = Risc + "account-purged",
        ["account_disabled"] = Risc + "account-disabled",
        ["account_enabled"] = Risc + "account-enabled",
        ["identifier_changed"] = Risc + "identifier-changed",
        ["identifier_recycled"] = Risc + "identifier-recycled",
        ["credential_compromise"] = Risc + "credential-compromise",
        ["opt_in"] = Risc + "opt-in",
        ["opt_out_initiated"] = Risc + "opt-out-initiated",
        ["opt_out_cancelled"] = Risc + "opt-out-cancelled",
        ["opt_out_effective"] = Risc + "opt-out-effective",
        ["recovery_activated"] = Risc + "recovery-activated",
        ["recovery_information_changed"] = Risc + "recovery-information-changed",
        ["sessions_revoked"] = Risc + "sessions-revoked",
        ["verification"] = Ssf + "verification",
        ["stream_updated"] = Ssf + "stream-updated",
    };

    public static readonly IReadOnlyList<string> CaepEvents = Catalog.Values.Where(value => value.StartsWith(Caep, StringComparison.Ordinal)).ToList();
    public static readonly IReadOnlyList<string> RiscEvents = Catalog.Values.Where(value => value.StartsWith(Risc, StringComparison.Ordinal)).ToList();

    public static readonly string[] DefaultRequested =
    {
        Catalog["session_revoked"], Catalog["credential_change"], Catalog["assurance_level_change"],
        Catalog["token_claims_change"], Catalog["account_disabled"], Catalog["account_enabled"],
        Catalog["account_purged"], Catalog["credential_compromise"], Catalog["sessions_revoked"],
        Catalog["account_credential_change_required"],
    };

    public static readonly string[] DefaultEnding =
    {
        Catalog["session_revoked"], Catalog["account_disabled"], Catalog["account_purged"],
        Catalog["credential_compromise"], Catalog["sessions_revoked"],
    };

    public static Dictionary<string, string> SubjectOf(object? subId, string issuer)
    {
        if (subId is not Dictionary<string, object?> item) return new Dictionary<string, string>();
        var fmt = Str(item, "format");
        if (fmt == "") fmt = Str(item, "subject_type");
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (fmt == "complex" || (fmt == "" && (item.ContainsKey("user") || item.ContainsKey("session"))))
        {
            var user = Simple(item.GetValueOrDefault("user"), issuer);
            var session = Simple(item.GetValueOrDefault("session"), issuer);
            if (user.GetValueOrDefault("sub") is { Length: > 0 } person) result["person"] = person;
            if (user.GetValueOrDefault("email") is { Length: > 0 } email) result["email"] = email;
            var sessionId = session.GetValueOrDefault("opaque");
            if (string.IsNullOrEmpty(sessionId)) sessionId = session.GetValueOrDefault("sub");
            if (!string.IsNullOrEmpty(sessionId)) result["idp_session"] = sessionId!;
            return result;
        }
        var one = Simple(item, issuer);
        if (one.GetValueOrDefault("sub") is { Length: > 0 } sub) result["person"] = sub;
        // A bare opaque identifier names the person (their sub), never a
        // session: only a complex subject's "session" names one.
        else if (one.GetValueOrDefault("opaque") is { Length: > 0 } bare) result["person"] = bare;
        if (one.GetValueOrDefault("email") is { Length: > 0 } mail) result["email"] = mail;
        return result;
    }

    static Dictionary<string, string> Simple(object? identifier, string issuer)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (identifier is not Dictionary<string, object?> item) return result;
        var fmt = Str(item, "format");
        if (fmt == "") fmt = Str(item, "subject_type");
        switch (fmt)
        {
            case "iss_sub":
                if (item.GetValueOrDefault("sub") is string sub && (item.GetValueOrDefault("iss") == null || Equals(item["iss"], issuer)))
                    result["sub"] = sub;
                break;
            case "email":
                if (item.GetValueOrDefault("email") is string email) result["email"] = email;
                break;
            case "opaque":
                if (item.GetValueOrDefault("id") is string id) result["opaque"] = id;
                break;
            case "aliases":
                if (item.GetValueOrDefault("identifiers") is List<object?> list)
                    foreach (var child in list)
                        foreach (var pair in Simple(child, issuer)) result[pair.Key] = pair.Value;
                break;
        }
        return result;
    }

    static string Str(Dictionary<string, object?> item, string key) => item.GetValueOrDefault(key) as string ?? "";
}

public sealed class Session
{
    public string LocalId { get; set; } = "";
    public string Person { get; set; } = "";
    public string Email { get; set; } = "";
    public string IdPSession { get; set; } = "";
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>Names no person, address or session.</summary>
    public override string ToString() => "Session([redacted])";
}

/// <summary>
/// The sessions the Shared Signals receiver tracks. Each record is sealed (AES-256-GCM,
/// <see cref="TokenCacheEnvelope"/>) under a random key held only in this process's memory, and
/// kept under the HMAC-SHA-256 of its local id; the person, address and IdP session it is found
/// by are kept only as HMACs, so a lookup hashes what it is asked for. A record is live until its
/// <c>SessionNotOnOrAfter</c>, and never longer than <see cref="TokenCacheOptions.AbsoluteLifetime"/>
/// (30 days by default, <c>0</c> for no cap), checked at read: set that cap to at least the
/// application's own session lifetime, or a session without <c>SessionNotOnOrAfter</c> stops being
/// found by a Shared Signals event while the application still honours it. A record that expires
/// or that the bound drops (an expired one first, otherwise the oldest added) is raised on <see cref="Dropped"/>, which the
/// receiver turns into a Remove Subject as untracking does. <see cref="Add"/> keeps a sealed copy,
/// never the caller's <see cref="Session"/>.
/// </summary>
public sealed class MemorySessionIndex
{
    sealed class Held
    {
        public string Sealed = "";
        public string Person = "";
        public string Email = "";
        public string IdPSession = "";
        public long Until;
        // When this index first tracked the session (Unix ms): an event
        // ends only sessions tracked at or before its cut-off.
        public long Tracked;
        public LinkedListNode<string>? Node;
    }

    const string Space = "wsfed-session-index";
    readonly object _gate = new();
    readonly Dictionary<string, Held> _sessions = new(StringComparer.Ordinal);
    // The order sessions were added in: the bound drops the head, and a
    // removal unlinks its node, both in constant time.
    readonly LinkedList<string> _order = new();
    // The sessions with an expiry, earliest first (an item whose session has
    // gone or changed is stale and skipped): the bound drops an expired
    // session before a live one.
    readonly PriorityQueue<(string Slot, long Until), long> _expiring = new();
    // How many sessions each hashed person and hashed address has, so "has
    // this person another session?" costs nothing.
    readonly Dictionary<string, int> _people = new(StringComparer.Ordinal);
    readonly Dictionary<string, int> _emails = new(StringComparer.Ordinal);
    readonly int _max;
    readonly TokenCacheOptions _options;
    readonly MemoryCacheKeyProvider _keys = new();
    static readonly string[] MailAttributes =
    {
        "urn:oid:0.9.2342.19200300.100.1.3", "mail", "email",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    };

    public MemorySessionIndex(int maxEntries = 0) : this(maxEntries, null) { }

    /// <summary>An index of at most <paramref name="maxEntries"/> sessions, with this absolute lifetime cap.</summary>
    public MemorySessionIndex(int maxEntries, TokenCacheOptions? options)
    {
        _max = maxEntries <= 0 ? 100000 : maxEntries;
        _options = options ?? new TokenCacheOptions();
    }

    /// <summary>
    /// Raised, outside the index's lock, with each record that expired or that the bound dropped
    /// (never for <see cref="Remove"/> or <see cref="Take"/>).
    /// </summary>
    public event Action<Session>? Dropped;

    // A test's clock for the first-tracked time; null is the real one.
    internal Func<long>? TrackClock { get; set; }

    public void Add(Session session)
    {
        var email = session.Email.ToLowerInvariant();
        var slot = Hash(session.LocalId);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var until = long.MaxValue;
        if (session.ExpiresAt != null) until = session.ExpiresAt.Value.ToUnixTimeMilliseconds();
        if (_options.AbsoluteLifetime > TimeSpan.Zero) until = Math.Min(until, now + (long)_options.AbsoluteLifetime.TotalMilliseconds);
        var held = new Held
        {
            Sealed = Seal(slot, session.LocalId, session.Person, email, session.IdPSession, session.ExpiresAt),
            Person = session.Person == "" ? "" : Hash("p\0" + session.Person),
            Email = email == "" ? "" : Hash("e\0" + email),
            IdPSession = session.IdPSession == "" ? "" : Hash("i\0" + session.IdPSession),
            Until = until,
            Tracked = TrackClock?.Invoke() ?? now,
        };
        var dropped = new List<(string Slot, string Sealed)>();
        lock (_gate)
        {
            if (_sessions.TryGetValue(slot, out var previous))
            {
                held.Node = previous.Node;
                // The first-tracked time survives a re-add of the same sign-in
                // (the same person and IdP session); a local id reused for
                // another sign-in is tracked from now.
                if (previous.Person == held.Person && previous.IdPSession == held.IdPSession) held.Tracked = previous.Tracked;
                Count(previous, -1);
            }
            else
            {
                while (_sessions.Count >= _max && Victim(now) is { } victim)
                {
                    if (_sessions.TryGetValue(victim, out var gone)) dropped.Add((victim, gone.Sealed));
                    Drop(victim);
                }
                held.Node = _order.AddLast(slot);
            }
            _sessions[slot] = held;
            Count(held, 1);
            if (until != long.MaxValue) _expiring.Enqueue((slot, until), until);
            if (_expiring.Count > 2 * _sessions.Count + 1024) Reindex();
        }
        Raise(dropped);
    }

    // What the bound drops: the session that expired first, when one has;
    // otherwise the oldest added. Under _gate.
    string? Victim(long now)
    {
        while (_expiring.TryPeek(out var item, out _))
        {
            if (!_sessions.TryGetValue(item.Slot, out var held) || held.Until != item.Until)
            {
                _expiring.Dequeue();
                continue;
            }
            if (item.Until <= now)
            {
                _expiring.Dequeue();
                return item.Slot;
            }
            break;
        }
        return _order.First?.Value;
    }

    void Reindex()
    {
        _expiring.Clear();
        foreach (var (slot, held) in _sessions)
        {
            if (held.Until != long.MaxValue) _expiring.Enqueue((slot, held.Until), held.Until);
        }
    }

    void Count(Held held, int by)
    {
        Bump(_people, held.Person, by);
        Bump(_emails, held.Email, by);
    }

    static void Bump(Dictionary<string, int> counts, string key, int by)
    {
        if (key.Length == 0) return;
        var next = counts.GetValueOrDefault(key) + by;
        if (next <= 0) counts.Remove(key);
        else counts[key] = next;
    }

    /// <summary>Whether the index holds a session of this person (an expired one not yet dropped counts).</summary>
    internal bool HoldsPerson(string person)
    {
        var key = Hash("p\0" + person);
        lock (_gate) return _people.ContainsKey(key);
    }

    /// <summary>Whether the index holds a session for this address (an expired one not yet dropped counts).</summary>
    internal bool HoldsEmail(string email)
    {
        var key = Hash("e\0" + email.ToLowerInvariant());
        lock (_gate) return _emails.ContainsKey(key);
    }

    public void Remove(string localId)
    {
        var slot = Hash(localId);
        lock (_gate) Drop(slot);
    }

    /// <summary>
    /// Tracked and not past its expiry. An expired row is left in place, for the next lookup to
    /// drop through <see cref="Dropped"/> or for <see cref="Take"/> to return.
    /// </summary>
    public bool Contains(string localId)
    {
        var slot = Hash(localId);
        lock (_gate)
        {
            if (!_sessions.TryGetValue(slot, out var held)) return false;
            return held.Until > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        }
    }

    /// <summary>
    /// Takes the session only while the index still tracks it from at or
    /// before <paramref name="cutoffMs"/>: false when the local id now holds a
    /// sign-in tracked after it (re-added since it was selected), which stays.
    /// True when it was taken, or is no longer held.
    /// </summary>
    internal bool TakeIfTrackedBy(string localId, long cutoffMs, out Session? taken)
    {
        var slot = Hash(localId);
        Held? held;
        taken = null;
        lock (_gate)
        {
            if (!_sessions.TryGetValue(slot, out held)) return true;
            if (held.Tracked > cutoffMs) return false;
            Drop(slot);
        }
        taken = Open(slot, held.Sealed);
        return true;
    }

    /// <summary>Removes the row even when it has expired, so untrack always forgets it.</summary>
    public Session? Take(string localId)
    {
        var slot = Hash(localId);
        Held? held;
        lock (_gate)
        {
            if (!_sessions.TryGetValue(slot, out held)) return null;
            Drop(slot);
        }
        return Open(slot, held.Sealed);
    }

    public List<string> ByPerson(string person)
    {
        var wanted = Hash("p\0" + person);
        return Find(session => session.Person == wanted);
    }

    public List<string> ByEmail(string email)
    {
        var wanted = Hash("e\0" + email.ToLowerInvariant());
        return Find(session => session.Email == wanted);
    }

    public List<string> ByIdPSession(string idpSession)
    {
        var wanted = Hash("i\0" + idpSession);
        return Find(session => session.IdPSession == wanted);
    }

    /// <summary>
    /// Every session of the people who own this provider session's sessions, and the provider
    /// session's own sessions (one with no known owner still ends).
    /// </summary>
    internal List<string> ByOwnersOfIdPSession(string idpSession)
    {
        var wanted = Hash("i\0" + idpSession);
        HashSet<string> owners;
        lock (_gate)
        {
            owners = _sessions.Values.Where(held => held.IdPSession == wanted && held.Person != "").Select(held => held.Person).ToHashSet(StringComparer.Ordinal);
        }
        // The provider session's own sessions too, so one with no known owner
        // still ends.
        if (owners.Count == 0) return Find(session => session.IdPSession == wanted);
        return Find(session => session.IdPSession == wanted || owners.Contains(session.Person));
    }

    // The matches are opened (one decryption each) to give back their local
    // ids; the others are compared by hash only.
    List<string> Find(Func<Held, bool> match)
    {
        var matched = new List<(string Slot, string Sealed)>();
        var dropped = new List<(string Slot, string Sealed)>();
        lock (_gate)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            for (var node = _order.First; node != null;)
            {
                var next = node.Next;
                if (_sessions.TryGetValue(node.Value, out var value))
                {
                    if (value.Until <= now)
                    {
                        dropped.Add((node.Value, value.Sealed));
                        Drop(node.Value);
                    }
                    else if (match(value))
                    {
                        matched.Add((node.Value, value.Sealed));
                    }
                }
                node = next;
            }
        }
        Raise(dropped);
        var list = new List<string>();
        foreach (var (slot, sealedRecord) in matched)
        {
            if (Open(slot, sealedRecord) is { } session) list.Add(session.LocalId);
        }
        return list;
    }

    void Drop(string slot)
    {
        if (!_sessions.Remove(slot, out var held)) return;
        if (held.Node != null) _order.Remove(held.Node);
        Count(held, -1);
    }

    void Raise(List<(string Slot, string Sealed)> dropped)
    {
        var handler = Dropped;
        if (handler == null) return;
        foreach (var (slot, sealedRecord) in dropped)
        {
            if (Open(slot, sealedRecord) is { } session) handler(session);
        }
    }

    string Hash(string value) => TokenCacheSlots.Session(_keys, value);

    string Seal(string slot, string localId, string person, string email, string idpSession, DateTimeOffset? expiresAt)
    {
        var doc = new System.Text.Json.Nodes.JsonObject
        {
            ["l"] = localId, ["p"] = person, ["e"] = email, ["i"] = idpSession,
        };
        if (expiresAt != null) doc["x"] = expiresAt.Value.ToUnixTimeMilliseconds();
        var plain = System.Text.Encoding.UTF8.GetBytes(doc.ToJsonString());
        try
        {
            return TokenCacheEnvelope.Seal(_keys, Space, slot, plain);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
        }
    }

    Session? Open(string slot, string sealedRecord)
    {
        var plain = TokenCacheEnvelope.Open(_keys, Space, slot, sealedRecord);
        if (plain == null) return null;
        try
        {
            if (System.Text.Json.Nodes.JsonNode.Parse(plain) is not System.Text.Json.Nodes.JsonObject doc) return null;
            DateTimeOffset? expires = doc["x"] is { } x ? DateTimeOffset.FromUnixTimeMilliseconds(x.GetValue<long>()) : null;
            return new Session
            {
                LocalId = doc["l"]?.GetValue<string>() ?? "",
                Person = doc["p"]?.GetValue<string>() ?? "",
                Email = doc["e"]?.GetValue<string>() ?? "",
                IdPSession = doc["i"]?.GetValue<string>() ?? "",
                ExpiresAt = expires,
            };
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>Says how many sessions, never whose.</summary>
    public override string ToString()
    {
        lock (_gate) return "MemorySessionIndex(" + _sessions.Count + " sessions)";
    }

    /// <summary>When the index first tracked this session (Unix ms), or null when it holds none.</summary>
    internal long? TrackedAt(string localId)
    {
        var slot = Hash(localId);
        lock (_gate) return _sessions.TryGetValue(slot, out var held) ? held.Tracked : null;
    }

    public static Session TrackedFrom(string localId, Login? login, string? subjectAttribute, DateTimeOffset? expiresAt)
    {
        if (string.IsNullOrEmpty(subjectAttribute)) subjectAttribute = Names.DefaultSubjectAttribute;
        var person = "";
        if (login?.Attributes != null && login.Attributes.TryGetValue(subjectAttribute, out var people) && people.Count > 0)
            person = people[0];
        var email = "";
        if (login?.Attributes != null)
        {
            foreach (var name in MailAttributes)
            {
                if (login.Attributes.TryGetValue(name, out var values) && values.Count > 0 && values[0] != "")
                {
                    email = values[0];
                    break;
                }
            }
        }
        if (email == "" && login?.NameIdFormat == "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress") email = login.NameId;
        return new Session
        {
            LocalId = localId,
            Person = person,
            Email = email,
            IdPSession = login?.SessionIndex ?? "",
            ExpiresAt = expiresAt ?? login?.SessionNotOnOrAfter,
        };
    }
}

public interface ISignalsLog
{
    void Info(string message);
    void Warn(string message);
    void Error(string message);
}

public sealed class SignalEvent
{
    public string Type { get; set; } = "";
    public object? Payload { get; set; }
    public Dictionary<string, string> Subject { get; set; } = new();
    public string Jti { get; set; } = "";
    public List<string> Sessions { get; set; } = new();
    public bool Ended { get; set; }
    public double? Iat { get; set; }
    public string? Txn { get; set; }
}

public delegate void EndSessions(IReadOnlyList<string> ids, SignalEvent evt);
public delegate void SignalHandler(SignalEvent evt);

public sealed class ReceiverOptions
{
    public string? Ca { get; set; }
    public string? Cert { get; set; }
    public string? Key { get; set; }
    public Func<Dictionary<string, string>>? Headers { get; set; }
    public IReadOnlyList<string>? EventsRequested { get; set; }
    public IReadOnlyList<string>? EndOn { get; set; }
    public MemorySessionIndex? Index { get; set; }
    public string SubjectAttribute { get; set; } = "";
    public string Description { get; set; } = "";
    public int PollIntervalMs { get; set; }
    public int MaxEvents { get; set; }
    public ISignalsLog? Log { get; set; }
    /// <summary>Add Subject and Remove Subject. On unless the caller sets false.</summary>
    public bool AddSubjects { get; set; } = true;
#if IYA_PEP
    /// <summary>The embedded PEP, when the receiver should keep its stream state.</summary>
    public IyaSec.IyaPep.Pep? Pep { get; set; }
#endif
}

public static class Jws
{
    static IReadOnlyList<string> Supported => SignatureAlgorithms.Jws;

    public static (Dictionary<string, object?> header, Dictionary<string, object?> payload) Verify(string token, IReadOnlyList<Dictionary<string, object?>> keys)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) throw new WsFedException("signature", "the SET is not a compact JWS");
        var headerRaw = B64(parts[0], "header");
        var payloadRaw = B64(parts[1], "payload");
        Dictionary<string, object?> header;
        Dictionary<string, object?> payload;
        try
        {
            header = JsonMaps.ParseObject(headerRaw);
            payload = JsonMaps.ParseObject(payloadRaw);
        }
        catch (Exception ex) { throw new WsFedException("signature", "the SET's header or payload is not JSON", ex); }
        var alg = header.GetValueOrDefault("alg") as string ?? "";
        if (!Supported.Contains(alg))
        {
            var shown = alg == "" ? "(no alg)" : alg;
            throw new WsFedException("signature", "the SET is signed with " + shown + ", which this receiver does not verify (" + string.Join(", ", Supported) + ")");
        }
        if (header.ContainsKey("crit"))
            throw new WsFedException("signature", "the SET's header has a crit member this receiver does not understand");
        // A date the token library cannot read would fail the signature check
        // and send the receiver to fetch the keys again: refused here instead,
        // as a malformed SET.
        foreach (var claim in new[] { "iat", "nbf", "exp" })
        {
            if (payload.TryGetValue(claim, out var date) && date is double fraction && !(double.IsFinite(fraction) && fraction > -9.2e18 && fraction < 9.2e18))
                throw new WsFedException("validation", "the SET's " + claim + " is a number this receiver cannot read");
        }
        var kid = header.GetValueOrDefault("kid") as string ?? "";
        var kty = SignatureAlgorithms.JwsKeyType(alg)!;
        var candidates = new List<Dictionary<string, object?>>();
        foreach (var key in keys)
        {
            if (kid != "" && (key.GetValueOrDefault("kid") as string ?? "") != kid) continue;
            if ((key.GetValueOrDefault("kty") as string ?? "") != kty) continue;
            var use = key.GetValueOrDefault("use") as string ?? "";
            if (use != "" && use != "sig") continue;
            var keyAlg = key.GetValueOrDefault("alg") as string ?? "";
            if (keyAlg != "" && keyAlg != alg) continue;
            candidates.Add(key);
        }
        if (candidates.Count == 0)
        {
            var suffix = kid == "" ? "" : " with kid " + kid;
            throw new WsFedException("signature", "the transmitter publishes no " + kty + " signing key" + suffix);
        }
        var signature = B64(parts[2], "signature");
        // The key rules stay here, above both providers; JsonWebTokenHandler then parses and
        // verifies the token with the keys that pass them (JoseProviders, AlgorithmTable).
        var fitting = candidates
            .Select(jwk => (Func<string, string?>)(name => jwk.GetValueOrDefault(name) as string))
            .Where(member => SignatureAlgorithms.JwkFits(alg, member, signature))
            .ToList();
        if (JoseProviders.VerifyCompact(token, alg, fitting) >= 0) return (header, payload);
        throw new WsFedException("signature", "the SET's signature does not verify against the transmitter's keys");
    }

    /// <summary>Strict base64url (RFC 7515 section 2): the URL-safe alphabet, no padding, and zero unused bits.</summary>
    static byte[] B64(string value, string what) =>
        SignatureAlgorithms.B64Url(value) ?? throw new WsFedException("signature", "the SET's " + what + " is not base64url");
}

public sealed class SignalsReceiver
{
    const string PollMethod = "urn:ietf:rfc:8936";
    public string Transmitter { get; }
    readonly EndSessions _onEnd;
    readonly TlsMaterial? _tls;
    readonly Func<Dictionary<string, string>>? _headers;
    readonly List<string> _eventsRequested;
    readonly List<string> _endOn;
    readonly MemorySessionIndex _index;
    readonly string _subjectAttribute;
    readonly string _description;
    readonly int _pollIntervalMs;
    readonly int _maxEvents;
    readonly ISignalsLog _log;
    readonly bool _addSubjects;
#if IYA_PEP
    readonly IyaSec.IyaPep.Pep? _pep;
    IyaSec.IyaPep.EventStream? _pepStream;
#endif
    readonly object _health = new();
    long _subjectsAdded;
    long _subjectsRemoved;
    long _subjectsRefused;
    long _subjectsFailed;
    string _subjectsLastError = "";
    readonly object _gate = new();
    readonly object _pollGate = new();
    Dictionary<string, object?>? _config;
    Dictionary<string, object?>? _stream;
    List<Dictionary<string, object?>> _keys = new();
    DateTimeOffset _keysAt;
    bool _running;
    // Every Stop bumps the epoch (under _gate). A Start that sees it move while
    // it discovered the stream (a Stop during Start) does not start polling;
    // a second Start while one is under way returns at once.
    int _epoch;
    bool _starting;
    List<string> _ack = new();
    Dictionary<string, Dictionary<string, string>> _errs = new();
    readonly Dictionary<string, List<SignalHandler>> _handlers = new();
    Flight? _inflight;
    CancellationTokenSource? _stop;
    Task? _loop;

    sealed class Flight
    {
        public ManualResetEventSlim Done { get; } = new(false);
        public bool Result;
        public Exception? Error;
    }

    public SignalsReceiver(string transmitter, EndSessions onEnd, ReceiverOptions? opts = null)
    {
        if (onEnd == null) throw new WsFedException("config", "onEndSessions is required");
        if (!(transmitter.StartsWith("http://", StringComparison.Ordinal) || transmitter.StartsWith("https://", StringComparison.Ordinal)))
            throw new WsFedException("config", "transmitter must be an http(s) URL");
        opts ??= new ReceiverOptions();
        Transmitter = transmitter.TrimEnd('/');
        _onEnd = onEnd;
        if (opts.Ca != null || opts.Cert != null || opts.Key != null)
            _tls = new TlsMaterial { Ca = opts.Ca, Cert = opts.Cert, Key = opts.Key };
        _headers = opts.Headers;
        _eventsRequested = (opts.EventsRequested ?? Events.DefaultRequested).ToList();
        _endOn = (opts.EndOn ?? Events.DefaultEnding).ToList();
        _index = opts.Index ?? new MemorySessionIndex();
        // A session that expires in the index (or that its bound drops) leaves
        // the stream as an untracked one does.
        _index.Dropped += SubjectsGone;
        _subjectAttribute = opts.SubjectAttribute;
        _description = opts.Description;
        _pollIntervalMs = opts.PollIntervalMs == 0 ? 5000 : opts.PollIntervalMs;
        _maxEvents = opts.MaxEvents == 0 ? 50 : opts.MaxEvents;
        _log = opts.Log ?? new ConsoleLog();
        _addSubjects = opts.AddSubjects;
#if IYA_PEP
        Pep? kept = null;
        if (opts.Pep != null)
        {
            // The receiver's TLS key and the PEP's assertion key are different
            // credentials. SigningKey.PemThumbprint is the comparison; a key that
            // is not a PEM compares as nothing and is not refused here.
            var client = SigningKey.PemThumbprint(opts.Key);
            var theirs = opts.Pep.KeyThumbprint();
            if (!string.IsNullOrEmpty(client) && !string.IsNullOrEmpty(theirs) && client == theirs)
                throw new WsFedException("config", "the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own");
            if (EmbeddedPep.WantsEvents(opts.Pep))
            {
                kept = opts.Pep;
                var policyPep = opts.Pep;
                if (!_eventsRequested.Contains(Pep.PoliciesChangedEvent))
                    _eventsRequested.Add(Pep.PoliciesChangedEvent);
                var eventName = Pep.PoliciesChangedEvent;
                On(eventName, evt =>
                {
                    try { policyPep.OnPolicyEvent(EmbeddedPep.PayloadNode(evt.Payload)); }
                    catch (Exception ex)
                    {
                        _log.Warn("ssf: a handler for " + eventName + " threw (the SET is still acknowledged): " + ex.Message);
                    }
                });
            }
        }
        _pep = kept;
#endif
    }

    public Dictionary<string, object?>? Stream { get { lock (_gate) return _stream; } }

    public void Track(string localId, Login? login, DateTimeOffset? expiresAt = null)
    {
        var session = MemorySessionIndex.TrackedFrom(localId, login, _subjectAttribute, expiresAt);
        // The add and its Add Subject call, and a removal and its decision to
        // send Remove Subject, are one step each under _trackGate, and the
        // calls leave in the order they were queued: a Remove decided while
        // this person had no session is never sent after the Add of a session
        // tracked meanwhile.
        lock (_trackGate)
        {
            _index.Add(session);
            QueueSubject(true, session);
        }
        SendSubjectCalls();
    }

    public void Untrack(string localId) => Forget(localId);

    /// <summary>Tracked, not untracked, not past its expiry, and not ended by an event.</summary>
    public bool IsTracked(string localId) => _index.Contains(localId);

    /// <summary>What Add Subject and Remove Subject have done since the receiver was made.</summary>
    public Dictionary<string, object?> SubjectsHealth()
    {
        lock (_health)
        {
            return new Dictionary<string, object?>
            {
                ["added"] = _subjectsAdded,
                ["removed"] = _subjectsRemoved,
                ["refused"] = _subjectsRefused,
                ["failed"] = _subjectsFailed,
                ["last_error"] = _subjectsLastError,
            };
        }
    }

    public SignalsReceiver On(string eventType, SignalHandler handler)
    {
        lock (_gate)
        {
            if (!_handlers.TryGetValue(eventType, out var list))
            {
                list = new List<SignalHandler>();
                _handlers[eventType] = list;
            }
            list.Add(handler);
        }
        return this;
    }

    /// <summary>The index of the signed-in sessions this receiver tracks.</summary>
    public MemorySessionIndex SessionIndex => _index;

    /// <summary>Whether the receiver is polling.</summary>
    public bool Running
    {
        get
        {
            lock (_gate) return _running;
        }
    }

    /// <summary>
    /// Discovers the transmitter, creates or finds the stream, and starts
    /// polling. Safe from several threads: one starts, the others return. A
    /// <see cref="Stop"/> while this runs wins, and polling does not start.
    /// </summary>
    public void Start()
    {
        int mine;
        lock (_gate)
        {
            if (_running || _starting) return;
            _starting = true;
            mine = _epoch;
        }
        try
        {
            StartAs(mine);
        }
        finally
        {
            lock (_gate) _starting = false;
        }
    }

    void StartAs(int mine)
    {
        var config = Discover();
        lock (_gate) _config = config;
        Jwks(true);
        var stream = EnsureStream();
        var delivery = stream.GetValueOrDefault("delivery") as Dictionary<string, object?>;
        if (Str(delivery, "endpoint_url") == "") throw new WsFedException("ssf", "the stream has no poll endpoint_url");
        lock (_gate)
        {
            if (_epoch != mine) return;
        }
#if IYA_PEP
        EventStream? reported = null;
        if (_pep != null)
        {
            bool carried;
            if (stream.GetValueOrDefault("events_delivered") is List<object?>)
                carried = Carries(stream, "events_delivered");
            else if (stream.GetValueOrDefault("events_requested") is List<object?>)
                carried = Carries(stream, "events_requested");
            else
                carried = true;
            reported = carried ? EventStream.Requested : EventStream.Excluded;
            ReportPepStream(reported);
        }
#endif
        var started = false;
        lock (_gate)
        {
            _stream = stream;
#if IYA_PEP
            if (reported != null) _pepStream = reported;
#endif
            if (_running || _epoch != mine) return;
            _running = true;
            started = true;
            _stop = new CancellationTokenSource();
            var token = _stop.Token;
            var delivered = stream.GetValueOrDefault("events_delivered") as List<object?>;
            _log.Info("ssf: polling stream " + Str(stream, "stream_id") + " at " + Str(delivery, "endpoint_url") + ", delivering " + (delivered?.Count ?? 0) + " event type(s)");
            _loop = Task.Run(() => Loop(token));
        }
        // The application itself is a subject for the life of the receiver.
        // A person is added at sign-in and removed when their last sign-in ends.
#if IYA_PEP
        if (started && _addSubjects && _pep != null)
        {
            string? application = null;
            try { application = _pep.Config().Application; }
            catch (Exception) { application = null; }
            if (!string.IsNullOrEmpty(application))
                SendSubject(true, new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = application });
        }
#else
        _ = started;
#endif
    }

    public void Stop()
    {
        ReportPepDown();
        Task? loop;
        lock (_gate)
        {
            _epoch++;
            _running = false;
            _stop?.Cancel();
            loop = _loop;
        }
        try { loop?.Wait(TimeSpan.FromSeconds(20)); } catch (AggregateException) { }
    }

    /// <summary>
    /// Asks the transmitter for a verification event on this stream (SSF 1.0
    /// section 8.1.4). The event arrives on the stream like any other,
    /// carrying <paramref name="state"/> back when one was given. Needs a
    /// started receiver.
    /// </summary>
    public void Verify(string state = "")
    {
        string endpoint;
        string streamId;
        lock (_gate)
        {
            endpoint = Str(_config, "verification_endpoint");
            streamId = Str(_stream, "stream_id");
        }
        if (endpoint == "") throw new WsFedException("ssf", "the transmitter publishes no verification_endpoint");
        if (streamId == "") throw new WsFedException("ssf", "the receiver has no stream yet: start it first");
        var body = new Dictionary<string, object?> { ["stream_id"] = streamId };
        if (!string.IsNullOrEmpty(state)) body["state"] = state;
        var (status, _) = Call("POST", endpoint, body);
        if (status != 200 && status != 204) throw new WsFedException("ssf", "verification answered " + status);
    }

    void Loop(CancellationToken token)
    {
        try
        {
            while (true)
            {
                bool running;
                lock (_gate) running = _running;
                if (!running || token.IsCancellationRequested) return;
                var delay = _pollIntervalMs;
                try
                {
                    if (PollOnce()) delay = 0;
                }
                catch (Exception ex)
                {
                    _log.Warn("ssf: poll failed: " + ex.Message);
                    delay = Math.Min(_pollIntervalMs * 4, 60000);
                }
                if (token.WaitHandle.WaitOne(delay)) return;
                lock (_gate) running = _running;
                if (!running) return;
            }
        }
        finally { }
    }

    public bool PollOnce()
    {
        SendSubjectCalls();
        Flight current;
        var owner = false;
        lock (_pollGate)
        {
            if (_inflight != null) current = _inflight;
            else
            {
                current = new Flight();
                _inflight = current;
                owner = true;
            }
        }
        if (!owner)
        {
            current.Done.Wait();
            if (current.Error != null) throw current.Error;
            return current.Result;
        }
        try
        {
            current.Result = PollNow();
            ReportPepCurrent();
        }
        catch (Exception ex)
        {
            ReportPepDown();
            current.Error = ex;
        }
        finally
        {
            lock (_pollGate) { if (_inflight == current) _inflight = null; }
            current.Done.Set();
        }
        if (current.Error != null) throw current.Error;
        return current.Result;
    }

    bool PollNow()
    {
        Dictionary<string, object?>? delivery;
        string rawUrl;
        List<string> ack;
        Dictionary<string, Dictionary<string, string>> setErrs;
        lock (_gate)
        {
            delivery = _stream?.GetValueOrDefault("delivery") as Dictionary<string, object?>;
            rawUrl = Str(delivery, "endpoint_url");
            ack = _ack.ToList();
            _ack = new List<string>();
            setErrs = _errs;
            _errs = new Dictionary<string, Dictionary<string, string>>();
        }
        var body = new Dictionary<string, object?> { ["maxEvents"] = _maxEvents, ["returnImmediately"] = true };
        if (ack.Count > 0) body["ack"] = ack;
        if (setErrs.Count > 0) body["setErrs"] = setErrs;
        int status;
        object? parsed;
        try { (status, parsed) = Call("POST", rawUrl, body); }
        catch
        {
            Restore(ack, setErrs);
            throw;
        }
        if (status != 200)
        {
            Restore(ack, setErrs);
            var text = JsonSerializer.Serialize(parsed);
            if (text.Length > 300) text = text[..300];
            throw new WsFedException("ssf", "the poll answered " + status + ": " + text);
        }
        var payload = parsed as Dictionary<string, object?> ?? new Dictionary<string, object?>();
        if (payload.GetValueOrDefault("sets") is Dictionary<string, object?> sets)
        {
            foreach (var pair in sets)
            {
                var text = pair.Value as string ?? "";
                try { Handle(pair.Key, text); }
                catch (Exception ex)
                {
                    _log.Warn("ssf: SET " + pair.Key + " refused: " + ex.Message);
                    var code = ex is WsFedException ws && ws.Code == "signature" ? "invalid_key" : "invalid_request";
                    lock (_gate) _errs[pair.Key] = new Dictionary<string, string> { ["err"] = code, ["description"] = ex.Message };
                    continue;
                }
                lock (_gate) _ack.Add(pair.Key);
            }
        }
        return payload.GetValueOrDefault("moreAvailable") is true;
    }

    void Restore(List<string> ack, Dictionary<string, Dictionary<string, string>> setErrs)
    {
        lock (_gate)
        {
            ack.AddRange(_ack);
            _ack = ack;
            foreach (var pair in _errs) setErrs[pair.Key] = pair.Value;
            _errs = setErrs;
        }
    }

    void Handle(string jti, string token)
    {
        var keys = Jwks(false);
        Dictionary<string, object?> header;
        Dictionary<string, object?> payload;
        try { (header, payload) = Jws.Verify(token, keys); }
        catch (Exception ex)
        {
            var message = ex.Message;
            if (message.Contains("publishes no") || message.Contains("does not verify"))
            {
                keys = Jwks(true);
                (header, payload) = Jws.Verify(token, keys);
            }
            else throw;
        }
        if (header.TryGetValue("typ", out var typ) && typ != null && !string.Equals(typ.ToString(), "secevent+jwt", StringComparison.OrdinalIgnoreCase))
            throw new WsFedException("validation", "the SET's typ is " + typ);
        string issuer;
        Dictionary<string, object?>? stream;
        lock (_gate)
        {
            issuer = Str(_config, "issuer");
            stream = _stream;
        }
        if ((payload.GetValueOrDefault("iss") as string ?? "") != issuer)
            throw new WsFedException("validation", "the SET was issued by " + payload.GetValueOrDefault("iss") + ", not " + issuer);
        var wantList = Strings(stream?.GetValueOrDefault("aud"));
        var audList = Strings(payload.GetValueOrDefault("aud"));
        if (wantList.Count > 0 && !audList.Any(item => wantList.Contains(item)))
            throw new WsFedException("validation", "the SET is for " + string.Join(", ", audList) + ", not this stream");
        if (payload.GetValueOrDefault("jti") != null && (payload["jti"] as string ?? "") != jti)
            throw new WsFedException("validation", "the SET's jti is not the one it was delivered under");
        if (payload.GetValueOrDefault("events") is not Dictionary<string, object?> events || events.Count == 0)
            throw new WsFedException("validation", "the SET carries no events");
        foreach (var pair in events)
        {
            object? sub = payload.GetValueOrDefault("sub_id");
            if (sub == null && pair.Value is Dictionary<string, object?> bodyMap) sub = bodyMap.GetValueOrDefault("subject");
            var subject = Events.SubjectOf(sub, issuer);
            var cutoff = Cutoff(payload);
            var sessions = SessionsFor(pair.Key, subject, cutoff, out var newer);
            var ends = _endOn.Contains(pair.Key) && sessions.Count > 0;
            if (ends)
            {
                BeforeEnding?.Invoke();
                // The library's own removals first, so the sessions end
                // whatever the application's callback does. Each is taken
                // only if the index still tracks it from at or before the
                // cut-off: a sign-in re-added under the same local id since it
                // was selected is newer than the event, and stays.
                newer += sessions.RemoveAll(localId => !Forget(localId, cutoff));
                ends = sessions.Count > 0;
            }
            // One line per event, a count only, so a lagging clock or a wrong iat shows.
            if (newer > 0) _log.Info("ssf: kept " + newer + " session(s) signed in after the " + pair.Key + " event's cut-off");
            var evt = new SignalEvent { Type = pair.Key, Payload = pair.Value, Subject = subject, Jti = jti, Sessions = sessions, Ended = ends };
            if (payload.GetValueOrDefault("iat") is double d) evt.Iat = d;
            else if (payload.GetValueOrDefault("iat") is long n) evt.Iat = n;
            if (payload.GetValueOrDefault("txn") is string txn) evt.Txn = txn;
            if (ends)
            {
                // A callback that throws is logged, and the SET is still
                // acknowledged.
                try { _onEnd(sessions, evt); }
                catch (Exception ex)
                {
                    _log.Error("ssf: onEndSessions threw for " + pair.Key + " (the sessions are ended and SET " + jti + " is still acknowledged): " + ex.Message);
                }
            }
            List<SignalHandler> handlers;
            lock (_gate)
            {
                handlers = new List<SignalHandler>();
                if (_handlers.TryGetValue(pair.Key, out var typed)) handlers.AddRange(typed);
                if (_handlers.TryGetValue("*", out var star)) handlers.AddRange(star);
            }
            foreach (var handler in handlers)
            {
                try { handler(evt); }
                catch (Exception ex)
                {
                    _log.Error("ssf: a handler for " + pair.Key + " threw (SET " + jti + " is still acknowledged): " + ex.Message);
                }
            }
        }
    }

    // The latest tracked time (Unix ms) a session an event ends may have:
    // min(iat, arrival) + 60 s, so a SET delivered late does not end a sign-in
    // made after the event. A missing, non-numeric or out-of-range iat counts
    // as the arrival.
    internal static long Cutoff(Dictionary<string, object?> payload)
    {
        var arrival = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var at = arrival;
        var seconds = double.NaN;
        var raw = payload.GetValueOrDefault("iat");
        if (raw is long whole) seconds = whole;
        else if (raw is double fraction) seconds = fraction;
        if (double.IsFinite(seconds) && seconds > 0 && seconds < 253_402_300_799) at = Math.Min(arrival, (long)(seconds * 1000));
        return at + 60_000;
    }

    // The sessions an event names that the index tracked at or before the
    // cut-off; how many it left out for being newer is the caller's to log.
    List<string> SessionsFor(string eventType, Dictionary<string, string> subject, long cutoffMs, out int excluded)
    {
        var found = SessionsFor(eventType, subject);
        excluded = found.RemoveAll(localId => _index.TrackedAt(localId) is { } tracked && tracked > cutoffMs);
        return found;
    }

    List<string> SessionsFor(string eventType, Dictionary<string, string> subject)
    {
        if (eventType == Events.Catalog["verification"] || eventType == Events.Catalog["stream_updated"]) return new List<string>();
        // Only a session-revoked narrows to the session the subject names; an
        // account-wide event ends every session of the person, even when its
        // subject also names one session.
        var idp = subject.TryGetValue("idp_session", out var named) ? named : "";
        if (idp != "" && eventType == Events.Catalog["session_revoked"]) return _index.ByIdPSession(idp);
        if (subject.TryGetValue("person", out var person) && person != "") return _index.ByPerson(person);
        if (subject.TryGetValue("email", out var email) && email != "") return _index.ByEmail(email);
        // Naming only a provider session, an account-wide event ends every
        // session of its owners.
        if (idp != "") return _index.ByOwnersOfIdPSession(idp);
        return new List<string>();
    }

    Dictionary<string, object?> Discover()
    {
        var rawUrl = Transmitter + "/.well-known/ssf-configuration";
        var (status, parsed) = Call("GET", rawUrl, null);
        var config = parsed as Dictionary<string, object?>;
        if (status != 200 || config == null || Str(config, "configuration_endpoint") == "" || Str(config, "jwks_uri") == "")
            throw new WsFedException("ssf", rawUrl + " answered " + status + " without a usable transmitter configuration");
        if (config.GetValueOrDefault("delivery_methods_supported") is List<object?> supported && !supported.Contains(PollMethod))
            throw new WsFedException("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
        return config;
    }

    List<Dictionary<string, object?>> Jwks(bool force)
    {
        lock (_gate)
        {
            if (!force && _keys.Count > 0 && DateTimeOffset.UtcNow - _keysAt < TimeSpan.FromHours(1)) return _keys;
        }
        string uri;
        lock (_gate) uri = Str(_config, "jwks_uri");
        var (status, parsed) = Call("GET", uri, null);
        var body = parsed as Dictionary<string, object?>;
        var keys = new List<Dictionary<string, object?>>();
        if (body?.GetValueOrDefault("keys") is List<object?> list)
            foreach (var item in list)
                if (item is Dictionary<string, object?> key) keys.Add(key);
        if (status != 200 || (body == null || !body.ContainsKey("keys")) && keys.Count == 0 && body?.ContainsKey("keys") != true)
        {
            if (status != 200 || body == null || !body.ContainsKey("keys"))
                throw new WsFedException("ssf", "the transmitter's JWKS answered " + status);
        }
        lock (_gate)
        {
            _keys = keys;
            _keysAt = DateTimeOffset.UtcNow;
        }
        return keys;
    }

    Dictionary<string, object?> EnsureStream()
    {
        var endpoint = "";
        lock (_gate) endpoint = Str(_config, "configuration_endpoint");
        var (status, parsed) = Call("GET", endpoint, null);
        if (status == 200)
        {
            var all = parsed switch
            {
                List<object?> list => list,
                Dictionary<string, object?> one => new List<object?> { one },
                _ => new List<object?>(),
            };
            foreach (var item in all)
            {
                if (item is not Dictionary<string, object?> stream || Str(stream, "stream_id") == "") continue;
                var delivery = stream.GetValueOrDefault("delivery") as Dictionary<string, object?>;
                if (Str(delivery, "method") == PollMethod) return WithRequestedEvents(stream, endpoint);
            }
        }
        else if (status != 404)
        {
            var text = JsonSerializer.Serialize(parsed);
            if (text.Length > 300) text = text[..300];
            throw new WsFedException("ssf", "listing the streams at " + endpoint + " answered " + status + ": " + text);
        }
        var body = new Dictionary<string, object?>
        {
            ["delivery"] = new Dictionary<string, object?> { ["method"] = PollMethod },
            ["events_requested"] = _eventsRequested,
        };
        if (_description != "") body["description"] = _description;
        (status, parsed) = Call("POST", endpoint, body);
        var created = parsed as Dictionary<string, object?>;
        if ((status != 200 && status != 201) || created == null || Str(created, "stream_id") == "")
        {
            var text = JsonSerializer.Serialize(parsed);
            if (text.Length > 300) text = text[..300];
            throw new WsFedException("ssf", "creating a stream at " + endpoint + " answered " + status + ": " + text);
        }
        return created;
    }

    /// <summary>
    /// A stream found rather than created can predate an event type this
    /// receiver asks for now. PATCH merges the missing types in. A transmitter
    /// that refuses leaves the stream as it was; the receiver still starts.
    /// </summary>
    Dictionary<string, object?> WithRequestedEvents(Dictionary<string, object?> found, string endpoint)
    {
        var requested = EventNames(found.GetValueOrDefault("events_requested"))
            ?? EventNames(found.GetValueOrDefault("events_delivered"));
        if (requested == null) return found;
        var missing = _eventsRequested.Where(item => !requested.Contains(item)).ToList();
        if (missing.Count == 0) return found;
        var streamId = Str(found, "stream_id");
        var body = new Dictionary<string, object?>
        {
            ["stream_id"] = streamId,
            ["events_requested"] = requested.Concat(missing).ToList(),
        };
        try
        {
            var (status, parsed) = Call("PATCH", endpoint, body);
            if (status == 200 && parsed is Dictionary<string, object?> next && Str(next, "stream_id") == streamId)
            {
                if (!next.ContainsKey("delivery") && found.GetValueOrDefault("delivery") != null)
                    next["delivery"] = found["delivery"];
                return next;
            }
            var text = JsonSerializer.Serialize(parsed);
            if (text.Length > 300) text = text[..300];
            _log.Error("ssf: adding " + string.Join(", ", missing) + " to stream " + streamId + " answered " + status + ": " + text);
        }
        catch (Exception ex)
        {
            _log.Error("ssf: adding " + string.Join(", ", missing) + " to stream " + streamId + " failed: " + ex.Message);
        }
        return found;
    }

    // Called between selecting the sessions an event ends and ending them;
    // a test re-adds a sign-in there.
    internal Action? BeforeEnding { get; set; }

    bool Forget(string localId, long cutoffMs)
    {
        bool taken;
        lock (_trackGate)
        {
            taken = _index.TakeIfTrackedBy(localId, cutoffMs, out var session);
            if (session != null) SubjectsGone(session);
        }
        if (taken) SendSubjectCalls();
        return taken;
    }

    void Forget(string localId)
    {
        lock (_trackGate)
        {
            var session = _index.Take(localId);
            if (session != null) SubjectsGone(session);
        }
        SendSubjectCalls();
    }

    // Also what the index's Dropped raises, on whichever thread made the
    // lookup that found a session expired: it only queues, and the call is
    // sent at the next poll, Track or Untrack, never over HTTP on that thread.
    void SubjectsGone(Session session)
    {
        lock (_trackGate)
        {
            var others = session.Person != "" ? _index.HoldsPerson(session.Person)
                : session.Email != "" && _index.HoldsEmail(session.Email);
            if (!others) QueueSubject(false, session);
        }
    }

    const int MaxSubjectCalls = 1000;
    readonly object _trackGate = new();
    readonly object _subjectLock = new();
    readonly object _sendGate = new();
    readonly List<(bool Add, Session Session)> _subjectCalls = new();

    void QueueSubject(bool add, Session session)
    {
        if (!_addSubjects) return;
        lock (_subjectLock)
        {
            if (_subjectCalls.Count >= MaxSubjectCalls)
            {
                _subjectCalls.RemoveAt(0);
                _log.Warn("ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest");
            }
            _subjectCalls.Add((add, session));
        }
    }

    // One sender at a time, so the calls leave in the order they were queued.
    // A caller that finds another sending returns at once and leaves its calls
    // to that one, so no caller waits behind another's HTTP calls. A sender
    // sends only what was queued when it took the gate, and once more for
    // what arrived while it sent; anything later goes with the next Track,
    // Untrack or poll, so no caller is kept sending.
    void SendSubjectCalls()
    {
        for (var pass = 0; pass < 2; pass++)
        {
            if (!Monitor.TryEnter(_sendGate)) return;
            try
            {
                int count;
                lock (_subjectLock) count = _subjectCalls.Count;
                for (var i = 0; i < count; i++)
                {
                    (bool Add, Session Session) next;
                    lock (_subjectLock)
                    {
                        if (_subjectCalls.Count == 0) break;
                        next = _subjectCalls[0];
                        _subjectCalls.RemoveAt(0);
                    }
                    SubjectCall(next.Add, next.Session);
                }
            }
            finally
            {
                Monitor.Exit(_sendGate);
            }
            lock (_subjectLock)
            {
                if (_subjectCalls.Count == 0) return;
            }
        }
    }

    void SubjectCall(bool add, Session session)
    {
        if (!_addSubjects || !_running) return;
        string issuer;
        lock (_gate) issuer = Str(_config, "issuer");
        Dictionary<string, object?>? subject = null;
        if (session.Person != "" && issuer != "")
            subject = new Dictionary<string, object?> { ["format"] = "iss_sub", ["iss"] = issuer, ["sub"] = session.Person };
        else if (session.Email != "")
            subject = new Dictionary<string, object?> { ["format"] = "email", ["email"] = session.Email };
        if (subject == null) return;
        SendSubject(add, subject);
    }

    void SendSubject(bool add, Dictionary<string, object?> subject)
    {
        var name = add ? "add_subject_endpoint" : "remove_subject_endpoint";
        string endpoint;
        string streamId;
        lock (_gate)
        {
            endpoint = Str(_config, name);
            streamId = Str(_stream, "stream_id");
        }
        if (endpoint == "" || endpoint == "null" || streamId == "" || streamId == "null") return;
        var body = new Dictionary<string, object?> { ["stream_id"] = streamId, ["subject"] = subject };
        if (add) body["verified"] = true;
        var what = add ? "adding" : "removing";
        var fmt = subject.GetValueOrDefault("format") as string ?? "";
        try
        {
            var (status, parsed) = Call("POST", endpoint, body);
            var text = JsonSerializer.Serialize(parsed);
            if (text.Length > 300) text = text[..300];
            var line = "ssf: " + what + " a subject (" + fmt + ") on stream " + streamId + " answered " + status + ": " + text;
            if (status >= 200 && status < 300)
            {
                lock (_health)
                {
                    if (add) _subjectsAdded++;
                    else _subjectsRemoved++;
                }
                return;
            }
            lock (_health)
            {
                if (status >= 400 && status < 500) _subjectsRefused++;
                else _subjectsFailed++;
                _subjectsLastError = line;
            }
            if (status == 403) _log.Warn(line);
            else _log.Error(line);
        }
        catch (Exception ex)
        {
            var line = "ssf: " + what + " a subject (" + fmt + ") on stream " + streamId + " failed: " + ex.Message;
            lock (_health)
            {
                _subjectsFailed++;
                _subjectsLastError = line;
            }
            _log.Error(line);
        }
    }

#if IYA_PEP
    void ReportPepDown() => ReportPepStream(_pep != null ? EventStream.Down : null);

    void ReportPepCurrent() => ReportPepStream(_pepStream);

    void ReportPepStream(EventStream? state)
    {
        if (_pep == null || state == null) return;
        try { _pep.SetEventStream(state); }
        catch (Exception ex) { _log.Warn("ssf: the PEP was not told the stream state: " + ex.Message); }
    }

    static bool Carries(Dictionary<string, object?> stream, string name)
    {
        if (stream.GetValueOrDefault(name) is not List<object?> listed) return false;
        return listed.Any(item => (item?.ToString() ?? "") == Pep.PoliciesChangedEvent);
    }
#else
    // Without the embedded PEP (-p:IyaPep=true) there is no PEP to tell about the stream.
    void ReportPepDown()
    {
    }

    void ReportPepCurrent()
    {
    }
#endif

    static List<string>? EventNames(object? value)
    {
        if (value is not List<object?> list) return null;
        return list.Select(item => item?.ToString() ?? "").ToList();
    }

    (int status, object? parsed) Call(string method, string rawUrl, object? body)
    {
        var headers = new Dictionary<string, string> { ["accept"] = "application/json" };
        if (_headers != null)
            foreach (var pair in _headers()) headers[pair.Key] = pair.Value;
        string? payload = null;
        if (body != null)
        {
            payload = JsonSerializer.Serialize(body);
            headers["content-type"] = "application/json";
        }
        var answer = HttpSend.Send(rawUrl, method, headers, payload, _tls, "ssf");
        object? parsed = null;
        if (answer.Body != "")
        {
            try
            {
                using var doc = JsonDocument.Parse(answer.Body);
                parsed = JsonMaps.FromElement(doc.RootElement);
            }
            catch { parsed = answer.Body; }
        }
        return (answer.Status, parsed);
    }

    static string Str(Dictionary<string, object?>? map, string key) => map?.GetValueOrDefault(key) as string ?? "";

    static List<string> Strings(object? value) => value switch
    {
        null => new List<string>(),
        string text when text != "" => new List<string> { text },
        string => new List<string>(),
        List<object?> list => list.Select(item => item?.ToString() ?? "").ToList(),
        _ => new List<string> { value.ToString() ?? "" },
    };

    sealed class ConsoleLog : ISignalsLog
    {
        public void Info(string message) => Console.WriteLine(message);
        public void Warn(string message) => Console.Error.WriteLine(message);
        public void Error(string message) => Console.Error.WriteLine(message);
    }
}
