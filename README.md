<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

Server-side WS-Federation relying party for C#. It accepts SAML 2.0 bearer assertions, reads identity-provider federation metadata, writes relying-party metadata, verifies XML signatures, decrypts encrypted assertions, and remembers assertion ids so a bearer token cannot be replayed. A Shared Signals poll receiver for CAEP and RISC is included. The relying party does not start that receiver.

License: MIT. Package `IyaSec.WsFedCaep`, namespace `IyaSec.WsFed`, `net10.0`. A pull request merged into `main` publishes the package to nuget.org after the test workflow succeeds on that commit. A direct push does not. The key comes from nuget.org Trusted Publishing (`NuGet/login` trades the workflow's GitHub OIDC token for a one-hour API key); the `NUGET_USER` repository secret is the nuget.org profile name that owns the policy for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `develop` and `main` are the same commit when this tree is published; nothing here creates a remote.

## Usage

```csharp
var party = RelyingParty.FromFile("wsfed.json", null);
var request = party.Login(new LoginOptions { RelayState = "/" });
var who = party.HandleReply(new ReplyRequest { Method = "POST", Url = "/wsfed", Body = body }, new[] { request.Id });
var metadata = party.MetadataXml();
```

JSON keys match the Node configuration: `realm`, `replyUrl`, `idpMetadata`, `privateKey`, `certificate`, `idpCa`, `idpEntityId`, `clockSkewSeconds`, `wantAssertionsEncrypted`, `allowUnsolicited`, `requestTokenType`, `signals`, `ssf`. `file:` and `env:` prefixes are accepted. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`.

`signals` omitted or `true` is on. The resolved configuration omits the key in that case (`SignalsSet` stays false). `false` is kept, does not start a receiver, and does not require transmitter metadata. Sign-in is unchanged either way: WS-Federation does not send OAuth scopes. Any other value raises a config error whose message is `signals must be true or false`.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-csharp-demo \
  wsfed-caep generate-keys --config demo/wsfed.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-csharp-demo \
  wsfed-caep metadata --config demo/wsfed.json
```

The generated certificate is `CN=wsfed-caep-csharp demo RP` (or `--cn`), `OU=` the realm (cut at 64 characters), with the realm as a subjectAltName URI. The realm is `--realm`, else the configuration's, moved to `--public-url` (or `PUBLIC_URL`, else `PORT`) as the demo moves it. The Shared Signals client certificate is issued by the realm: its common name is the application identifier (the URL the relying party is registered at). The issue label is `wsfed-caep-csharp demo SSF receiver` (iya-sts allows 40 characters, so the label does not include the reply URL). See [docs/remote-pep.md](docs/remote-pep.md).

**The embedded PEP is optional**, as the Rust crate's `pep` feature. A plain `dotnet build` has none and refuses a `pep` section (`WsfedConfig.PepNotBuilt`). `-p:IyaPep=true` builds it in, against `IyaSec.IyaPep` packed from the `iya-pep-csharp` commit in `iya-pep.commit` (`scripts/pack_iya_pep.sh iya-pep.commit /nupkg`). The images and the released package are built with it; the package carries `IyaSec.IyaPep.dll` itself. See [docs/remote-pep.md](docs/remote-pep.md).

**Plain http.** Federation metadata from a URL and every Shared Signals transmitter call (configuration, JWKS, stream, poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys and Shared Signals carry SETs and the bearer token. Redirects are not followed. A URL with userinfo is never loopback, and a URL holding whitespace or a control character is refused. The `WsFedException` keeps the fetch's code (`metadata`, `ssf`) and its message names the scheme and host only. There is no opt-out. The relying party's own realm and reply URL may stay http: they are never fetched.

## Signature algorithms

Security Event Tokens (`Jws.Verify`) verify with every algorithm in `SignatureAlgorithms.Jws`: RS256, RS384, RS512, PS256, PS384, PS512 (RSA, 2048 bits or more), ES256, ES384, ES512, ES256K (RFC 8812), EdDSA (RFC 8037) on Ed25519 and Ed448 (the published key's `crv` decides, and must be the curve of the key used), `Ed25519`, ML-DSA-44, ML-DSA-65, ML-DSA-87 (FIPS 204, `AKP` keys of RFC 9964), SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s (FIPS 205), and the composites ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384, ML-DSA-44-Ed25519, ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 (draft-ietf-jose-pq-composite-sigs; both the -07 and the -03 ECDSA encodings are read, and both halves must verify). The algorithm comes from this list and the key, never from the token alone: the key's `kty` must suit it, and an `AKP` key's `alg` must name it.

XML signatures on assertions and responses verify with every method in `SignatureAlgorithms.Xml`, against the configured identity provider certificate only (never the KeyInfo certificate alone): `rsa-sha256`, `rsa-sha384`, `rsa-sha512` and `ecdsa-sha256`, `ecdsa-sha384` (RFC 9231, `http://www.w3.org/2001/04/xmldsig-more#…`; ECDSA on P-256 or stronger, SignatureValue the raw `r || s`, DER also read), and `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s` (`http://www.w3.org/2026/08/xmldsig-more#…`, pure, empty context, over the canonical SignedInfo; the certificate's key is id-ml-dsa-* or id-slh-dsa-sha2-128s, RFC 9881 and RFC 9909). The post-quantum URIs come from draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft, and may change. SHA-1 is refused. A Reference with no canonicalization transform (as on iya-sts's ECDSA signatures) is canonicalized with inclusive Canonical XML 1.0, as XMLDSig requires.

`SignedXml` checks the reference digests; for the ECDSA and post-quantum methods it hands the SignedInfo octets to `SignedInfoDescription`, a `SignatureDescription` registered with `CryptoConfig` for those URIs only.

RSA and ECDSA on the NIST curves use .NET's own cryptography. Ed25519, Ed448, secp256k1, ML-DSA and SLH-DSA use [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0 (MIT): .NET 10 has no EdDSA, its `MLDsa` needs OpenSSL 3.5 or a recent Windows build (`MLDsa.IsSupported` is false on Ubuntu 24.04's OpenSSL 3.0 and on macOS), and its `SlhDsa` is still `[Experimental]` (SYSLIB5006). The test suite runs every vector in `tests/*/vectors` (made by iya-sts's signer; see its README) and fails when a listed algorithm has no vector that verifies.

## Thread safety

Build **one `RelyingParty` and one `SignalsReceiver` per process** and share them across every request thread. Each user's state (the pending request id, the login) belongs in that user's own session, never in a shared field.

| Object | Shared across threads? | |
|---|---|---|
| `RelyingParty` | Yes | `Login`, `HandleReply`, `IsSignOutCleanup`, `Logout`, `RefreshMetadata` and `Decide` may run at once. An assertion is accepted once, whichever thread presents it. |
| `IReplayCache` / `MemoryReplayCache` | Yes | `MemoryReplayCache` is per process. Several processes behind a load balancer pass their own `IReplayCache` over a shared store to `RelyingParty.Create` or `FromFile`; its `CheckAndRecord` must be one atomic insert-if-absent. |
| `MemorySessionIndex` | Yes | Every member takes one lock. |
| `SignalsReceiver` | Yes | `Track`, `Untrack`, `On`, `PollOnce`, `Start` and `Stop` may run at once. Concurrent `Start` calls start one poll; a `Stop` during `Start` wins. |
| The back channel | Yes | One `HttpClient` per trust setting, reused for every call, its connections recycled every two minutes. `RefreshMetadata` and the receiver's calls block the calling thread; `RefreshMetadataAsync` does not. |
| `Login`, `LoginRequest` | No | Values for one sign-in. |

## Tests

```bash
docker build --target test .
```

The suite runs in a container.

`dotnet test` covers the stub IdP (a signed SAML assertion the library accepts), replay, metadata, the self-signed certificate, the SSF poll receiver, the setup script's signals behavior, the setup script writing the whole trust chain where `idpCa` points, the library taking that file as its trust store (and refusing a chain from another root, or a certificate that chains to it but names another host), the embedded PEP (subject mapping, a local decision, and the AuthZEN table; those tests do not skip), the demo handler, and `GET /live-status`. No live iya-sts.

## The iya-sts TLS trust chain (`idpCa`)

`idpCa` names the file that holds the iya-sts TLS listener CA trust chain; the demo's is `generated/idp-ca.pem` (relative to `demo/`). `scripts/configure_iya_sts.py`, the install script, writes it on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS issuing CA, intermediate, root), or the chain the TLS handshake presents when that path is missing. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. `scripts/trust_chain.py --config demo/wsfed.json --idp https://host:port` refreshes the file by itself.

The install script never prints a generated test-user password: it writes it to `demo/generated/<user>.password` (created mode 0600) and prints only that path. No line it or the live script prints carries anything derived from a password or secret.

The library reads every certificate in that file. The self-signed ones are the trust anchors and the others are intermediates the server's chain may be built through; a file with no self-signed certificate trusts every certificate in it, as a one-certificate file always did. The metadata fetch and the Shared Signals receiver both use it. The server's certificate must also name the host in the URL: a DNS name must match a DNS SAN and an IP literal such as `127.0.0.1` an IP address SAN. A certificate that chains to the file but names another host is refused.

The demo image carries the file from build time: the Dockerfile copies `demo/` after the build, and `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated` (no keys, no metadata). A build before the install script has run (a fresh clone, CI's `--target test`) copies nothing from `demo/generated` and still succeeds. Run the install script, then build the demo image; after running it against a different iya-sts, rebuild.

## Live sign-in

`python3 scripts/live_iya_sts.py` is the live half, on the host's Python. It starts a fresh iya-sts (main, memory mode, no persistence, no clustering) unless `IYA_STS_URL` is already set; `IYA_STS_IMAGE` starts one from an image you already have. It follows the install order: it copies the checkout to a scratch build context, points that copy's `demo/wsfed.json` at this iya-sts and demo port (leaving `idpCa` as written), builds the demo image, runs `wsfed-caep generate-keys` inside it, runs `scripts/configure_iya_sts.py` on the host (standard library only), which writes the trust chain where `idpCa` names it, builds the image again so it carries that chain, and runs it. It never fetches or mounts a CA for the demo; only the key pair and the IdP metadata are mounted. The .NET SDK never runs on the host. The script signs in through `/authn-api`, emits credential-change, then session-revoked, and requires `GET /live-status` to show both. That JSON is `signedIn`, `subject`, `receiver`, and `events` of `type` and `jti`. It has no tokens. session-revoked leaves `signedIn` false. The last thing it prints is JSON with `"ok": true`.

```sh
python3 scripts/live_iya_sts.py
IYA_STS_IMAGE=iya-sts-live:main LIVE_STS_PORT=18525 LIVE_DEMO_PORT=18625 python3 scripts/live_iya_sts.py
```

The defaults are 18525 for iya-sts and 18625 for the demo. Do not bind host ports 3000, 8081, or 18481 to 18495. The containers are `iya-sts-live-wsfed-caep-csharp` and `wsfed-caep-csharp-live-demo`, and the script removes both. Secrets reach `docker run` as `-e NAME`, never on the command line.

iya-sts main sets the WS-Federation assertion SessionIndex to the assertion id. The CAEP session-revoked subject names the sign-on session, so the index finds nobody. The demo ends its one session from the event handler (`App.Remember` in `demo/IyaSec.WsFed.Demo/App.cs`). That is demo code.

[`.github/workflows/nightly.yml`](.github/workflows/nightly.yml) runs `docker build --target test .` and then the live script at 07:38 UTC (`38 7 * * *`), and on `workflow_dispatch`. Push and pull-request CI stays in `tests.yml`.

## Layout

`src/IyaSec.WsFedCaep/` library. `demo/` HTTP handler. `src/IyaSec.WsFed.Cli/` command line. `scripts/configure_iya_sts.py` registers the demo with iya-sts and writes the `idpCa` trust chain; the container `PORT` wins over the shell `PORT`, and an explicit public URL wins over both. `scripts/trust_chain.py` fetches the chain. `scripts/live_iya_sts.py` is the live sign-in. `Dockerfile` and comment-free `docker-compose.yml` use `network_mode: host`, `ENV PORT=3000`, and a health check of `http://127.0.0.1:${PORT}/healthz`.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. Loopback realm and reply URLs follow the running port. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `200` and `ok` before the identity provider is dialed. `GET /live-status` is described under Live sign-in. The page links to `/login`, which redirects with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL handles the POST and sign-out cleanup. `POST /logout` signs out. Demo JSON uses `file:` placeholders and omits `signals`. Do not commit `demo/generated`.

```sh
docker compose up --build
```
