// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.WsFed;

/// <summary>
/// Where the demo serves a configured realm and reply URL: a public URL
/// replaces their origin, else a port replaces a loopback one. The demo and
/// <c>generate-keys</c> (whose certificate names the realm the demo serves)
/// both move them this way.
/// </summary>
public static class Endpoints
{
    public static (string realm, string reply) For(string realm, string reply, string publicUrl, bool given, int port)
    {
        if (given && publicUrl != "") return (MoveOrigin(realm, publicUrl), MoveOrigin(reply, publicUrl));
        if (port > 0) return (OnPort(realm, port), OnPort(reply, port));
        return (realm, reply);
    }

    static bool Loopback(string host)
    {
        host = host.Trim().TrimStart('[').TrimEnd(']');
        return host == "localhost" || host == "127.0.0.1" || host == "::1";
    }

    static string OnPort(string raw, int port)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var parsed)) return raw;
        if (!Loopback(parsed.Host)) return raw;
        var bare = parsed.Host.TrimStart('[').TrimEnd(']');
        var host = bare.Contains(':') ? "[" + bare + "]:" + port : bare + ":" + port;
        return parsed.Scheme + "://" + host + parsed.AbsolutePath + parsed.Query + parsed.Fragment;
    }

    static string MoveOrigin(string value, string publicUrl)
    {
        var text = publicUrl.EndsWith('/') ? publicUrl : publicUrl + "/";
        if (!Uri.TryCreate(text, UriKind.Absolute, out var baseUrl)) return value;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var next)) return value;
        var builder = new UriBuilder(next) { Scheme = baseUrl.Scheme, Host = baseUrl.Host, Port = baseUrl.Port };
        return builder.Uri.ToString();
    }
}
