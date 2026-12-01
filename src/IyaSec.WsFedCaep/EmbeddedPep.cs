// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Compiled only with the embedded PEP (-p:IyaPep=true), as the Rust crate's
// `pep` feature.
#if IYA_PEP

using IyaSec.IyaPep;

namespace IyaSec.WsFed;

/// <summary>
/// Wires <c>IyaSec.IyaPep</c> into this relying party. The PEP knows no
/// WS-Federation. This class fills the pep section's defaults, refuses a key
/// this library already uses, and turns a validated sign-in into the PEP's
/// subject. Thumbprints come from <see cref="SigningKey.PemThumbprint"/>.
/// </summary>
public static class EmbeddedPep
{
    /// <summary>The claim iya-sts puts the person's username in. It is the PEP subject id.</summary>
    public const string NameClaim = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";

    /// <summary>The claim that says how the person authenticated. Its values are amr.</summary>
    public const string AuthenticationMethodClaim = "http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod";

    const string SegmentChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$@:-";

    public static string Detail(Exception err)
    {
        if (err is PepException pep && pep.Detail != "") return pep.Detail;
        var text = (err.Message ?? "").Trim();
        return text == "" ? "the decision failed" : text;
    }

    /// <summary>
    /// The PEP for <paramref name="config"/>'s pep section, or null when there
    /// is no section. Does not start it. <paramref name="issuer"/> is the
    /// identity provider's entityID, the default pdpUrl. application defaults
    /// to the realm.
    /// </summary>
    public static Pep? Build(Resolved config, string? issuer)
    {
        if (config.Pep == null) return null;
        var body = new Dictionary<string, object?>(config.Pep, StringComparer.Ordinal);
        if (!body.ContainsKey("signals"))
            body["signals"] = !(config.SignalsSet && !config.Signals);
        if (!body.ContainsKey("tlsCa") && config.IdPCa.Contains("-----BEGIN", StringComparison.Ordinal))
            body["tlsCa"] = config.IdPCa;
        Pep pep;
        try
        {
            pep = Pep.Create(PepConfig.FromJson(ToNode(body), issuer ?? "", config.Realm));
        }
        catch (WsFedException) { throw; }
        catch (Exception ex) { throw new WsFedException("config", Detail(ex), ex); }
        if (config.PrivateKeyPem != "")
        {
            var thumbprint = SigningKey.PemThumbprint(config.PrivateKeyPem);
            var theirs = pep.KeyThumbprint();
            if (!string.IsNullOrEmpty(thumbprint) && !string.IsNullOrEmpty(theirs) && thumbprint == theirs)
                throw new WsFedException("config", "pep.assertionKey is the relying party's privateKey (its signing and decryption key); the PEP needs a key of its own");
        }
        return pep;
    }

    /// <summary>Whether a receiver given this PEP asks for pep-policies-changed.</summary>
    public static bool WantsEvents(Pep pep)
    {
        var section = pep.Config();
        return section.Mode == Mode.Local || section.PermitCacheMs > 0;
    }

    public static bool Segment(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 64) return false;
        foreach (var ch in text)
            if (SegmentChars.IndexOf(ch) < 0) return false;
        return true;
    }

    /// <summary>
    /// FriendlyName, else the Name's last segment, when the catalogue can declare it.
    /// The set is [A-Za-z0-9_$@:-], 1 to 64. A dot is not in it, so an OID with no
    /// usable segment is left out.
    /// </summary>
    public static string? PropertyName(string? name, string? friendly)
    {
        if (Segment(friendly)) return friendly;
        var last = name ?? "";
        var slash = last.LastIndexOf('/');
        if (slash >= 0) last = last[(slash + 1)..];
        return Segment(last) ? last : null;
    }

    /// <summary>
    /// The PEP subject for a validated sign-in. The id is the name claim, else
    /// the NameID. nameidentifier is never the id. No request header is read.
    /// </summary>
    public static Subject SubjectOf(Login login)
    {
        var properties = JNode.Object();
        var attributes = login.Attributes ?? new Dictionary<string, List<string>>();
        var friendly = login.AttributeFriendlyNames ?? new Dictionary<string, string>();
        foreach (var name in attributes.Keys.OrderBy(key => key, StringComparer.Ordinal))
        {
            friendly.TryGetValue(name, out var label);
            var key = PropertyName(name, label);
            if (key == null || properties.Get(key) != null) continue;
            var node = PropertyNode(attributes[name]);
            if (node != null) properties.Set(key, node);
        }
        if (!string.IsNullOrEmpty(login.AuthnContextClassRef))
            properties.Set("acr", JNode.FromString(login.AuthnContextClassRef));
        if (attributes.TryGetValue(AuthenticationMethodClaim, out var methods))
        {
            var node = PropertyNode(methods);
            if (node != null)
                properties.Set("amr", node.IsArray ? node : JNode.Array(node));
        }
        // A default AuthnInstant is unset. A real assertion always carries one.
        if (login.AuthnInstant != default)
            properties.Set("auth_time", JNode.FromInt(login.AuthnInstant.ToUnixTimeSeconds()));
        var identifier = "";
        if (attributes.TryGetValue(NameClaim, out var names))
        {
            foreach (var name in names)
            {
                if (name.Trim() != "")
                {
                    identifier = name;
                    break;
                }
            }
        }
        if (identifier == "" && login.NameId != "") identifier = login.NameId;
        return Subject.User(identifier, properties);
    }

    static JNode? PropertyNode(IReadOnlyList<string>? values)
    {
        if (values == null) return null;
        var kept = new List<string>();
        foreach (var value in values)
            if (!string.IsNullOrEmpty(value)) kept.Add(value);
        if (kept.Count == 0) return null;
        if (kept.Count == 1) return JNode.FromString(kept[0]);
        return JNode.Array(kept.Select(JNode.FromString).ToArray());
    }

    public static bool SessionEnded(Login login) =>
        login.SessionNotOnOrAfter != null && login.SessionNotOnOrAfter <= DateTimeOffset.UtcNow;

    public static Access AccessOf(string action, string resourceType, string resourceId, JNode? resourceProperties = null, JNode? actionProperties = null, JNode? context = null)
    {
        var access = Access.Of(action, resourceType, resourceId);
        if (resourceProperties != null) access.ResourceProperties = resourceProperties;
        if (actionProperties != null) access.ActionProperties = actionProperties;
        if (context != null) access.Context = context;
        return access;
    }

    /// <summary>pep.Status() as a map a health page can write. It holds no secret.</summary>
    public static Dictionary<string, object?>? StatusMap(Pep? pep)
    {
        if (pep == null) return null;
        try
        {
            var status = pep.Status();
            return new Dictionary<string, object?>
            {
                ["name"] = status.Name,
                ["mode"] = status.Mode.AsString(),
                ["application"] = status.Application,
                ["registered"] = status.Registered,
                ["running"] = status.Running,
                ["holdsPolicy"] = status.HoldsPolicy,
                ["policyCount"] = status.PolicyCount,
                ["syncToken"] = status.SyncToken,
                ["decisions"] = status.Decisions,
                ["allowed"] = status.Allowed,
                ["refused"] = status.Refused,
                ["unavailable"] = status.Unavailable,
                ["undischargeable"] = status.Undischargeable,
                ["recordsQueued"] = status.RecordsQueued,
                ["recordsShipped"] = status.RecordsShipped,
                ["recordsDropped"] = status.RecordsDropped,
                ["keyThumbprint"] = status.KeyThumbprint,
                ["lastError"] = status.LastError,
                ["pdpUrl"] = status.PdpUrl,
                ["protocolVersion"] = status.ProtocolVersion,
                ["eventStream"] = status.EventStream.AsString(),
                ["eventsReceived"] = status.EventsReceived,
                ["eventsIgnored"] = status.EventsIgnored,
                ["catalogueToken"] = status.CatalogueToken,
                ["catalogueSubjectProperties"] = status.CatalogueSubjectProperties,
                ["pulls"] = status.Pulls,
                ["pullsChanged"] = status.PullsChanged,
                ["pullFailures"] = status.PullFailures,
                ["heartbeats"] = status.Heartbeats,
                ["heartbeatFailures"] = status.HeartbeatFailures,
                ["registrations"] = status.Registrations,
                ["permitCacheEntries"] = status.PermitCacheEntries,
                ["permitCacheHits"] = status.PermitCacheHits,
                ["meanDecisionMicros"] = status.MeanDecisionMicros,
                ["maxDecisionMicros"] = status.MaxDecisionMicros,
                ["uptimeMs"] = status.Uptime,
                ["sincePolicyUpdateMs"] = status.SincePolicyUpdate,
                ["sinceLastPullMs"] = status.SinceLastPull,
                ["untilNextPullMs"] = status.UntilNextPull,
                ["sinceLastHeartbeatMs"] = status.SinceLastHeartbeat,
                ["untilNextHeartbeatMs"] = status.UntilNextHeartbeat,
                ["sinceLastEventMs"] = status.SinceLastEvent,
            };
        }
        catch
        {
            return new Dictionary<string, object?> { ["error"] = "status could not be read" };
        }
    }

    public static JNode? PayloadNode(object? payload) => payload == null ? JNode.Object() : ToNode(payload);

    public static JNode ToNode(object? value)
    {
        switch (value)
        {
            case null: return JNode.Null();
            case bool bit: return JNode.FromBool(bit);
            case string text: return JNode.FromString(text);
            case int number: return JNode.FromInt(number);
            case long number: return JNode.FromInt(number);
            case double number: return Whole(number) ? JNode.FromInt((long)number) : JNode.FromFloat(number);
            case JsonNumber number: return Whole(number.Value) ? JNode.FromInt((long)number.Value) : JNode.FromFloat(number.Value);
            case JNode node: return node;
            case Dictionary<string, object?> map:
                var obj = JNode.Object();
                foreach (var pair in map)
                    obj.Set(pair.Key, ToNode(pair.Value));
                return obj;
            case IDictionary<string, object?> map:
                var generic = JNode.Object();
                foreach (var pair in map)
                    generic.Set(pair.Key, ToNode(pair.Value));
                return generic;
            case List<object?> list:
                return JNode.Array(list.Select(ToNode).ToArray());
            case IEnumerable<object?> list:
                return JNode.Array(list.Select(ToNode).ToArray());
            case System.Collections.IEnumerable list:
                var items = new List<JNode>();
                foreach (var item in list) items.Add(ToNode(item));
                return JNode.Array(items.ToArray());
            default:
                return JNode.FromString(value.ToString() ?? "");
        }
    }

    static bool Whole(double number) => !double.IsNaN(number) && !double.IsInfinity(number) && number == Math.Truncate(number);
}
#endif
