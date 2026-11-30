// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using IyaSec.WsFed;
using Xunit;

namespace IyaSec.WsFed.Tests;

/// <summary>Resolved.SsfTlsClient(), as the Rust library's Resolved::ssf_tls_client (src/config.rs).</summary>
public class SsfTlsClientTests
{
    static Dictionary<string, object?> Base() => new()
    {
        ["realm"] = StubIdp.Realm,
        ["replyUrl"] = StubIdp.Reply,
        ["idpMetadata"] = "https://idp.example/FederationMetadata/2007-06/FederationMetadata.xml",
    };

    [Fact]
    public void TheRealmIssuedIdentityComesFirstThenTheRelyingPartysOwnThenNone()
    {
        Assert.Null(WsfedConfig.Resolve(Base(), "").SsfTlsClient());

        var rp = X509Keys.CreateSelfSigned("rp", 30, 2048);
        var own = Base();
        own["privateKey"] = rp.PrivateKeyPem;
        own["certificate"] = rp.CertificatePem;
        var fromRp = WsfedConfig.Resolve(own, "").SsfTlsClient();
        Assert.NotNull(fromRp);
        Assert.Equal(rp.Certificate.RawData, System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(fromRp.Value.Certificate).RawData);
        Assert.Contains("PRIVATE KEY", fromRp.Value.Key);

        var issued = X509Keys.CreateSelfSigned("ssf client", 30, 2048);
        var both = new Dictionary<string, object?>(own)
        {
            ["ssf"] = new Dictionary<string, object?>
            {
                ["clientCertificate"] = issued.CertificatePem,
                ["clientKey"] = issued.PrivateKeyPem,
            },
        };
        var fromSsf = WsfedConfig.Resolve(both, "").SsfTlsClient();
        Assert.NotNull(fromSsf);
        Assert.Equal(issued.CertificatePem.Trim(), fromSsf.Value.Certificate.Trim());
        Assert.Equal(issued.PrivateKeyPem.Trim(), fromSsf.Value.Key.Trim());
    }
}
