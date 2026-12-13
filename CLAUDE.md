<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

C# port of the server-side WS-Federation relying party. Package `IyaSec.WsFedCaep`, namespace `IyaSec.WsFed`, target `net10.0`. License MIT (`LICENSE`). A pull request merged into `main` publishes the package to nuget.org after the test workflow succeeds on that commit. A direct push does not. The key comes from nuget.org Trusted Publishing (`NuGet/login` trades the workflow's GitHub OIDC token for a one-hour API key); the `NUGET_USER` repository secret is the nuget.org profile name that owns the policy for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. When this tree is published, `develop` and `main` are the same commit.

## Usage

`RelyingParty.FromFile("wsfed.json", null)`, then `Login` and `HandleReply`. JSON keys are the Node keys. Public metadata is `MetadataXml()`.

The party accepts SAML 2.0 assertions with bearer confirmation `urn:oasis:names:tc:SAML:2.0:cm:bearer`. It reads IdP metadata, writes RP metadata, verifies XML signatures (every method is in the README section "Signature algorithms"), decrypts encrypted elements, and caches assertion ids. Status success is `urn:oasis:names:tc:SAML:2.0:status:Success`. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`. `wsfed-caep generate-keys` writes a self-signed RSA key pair. The subject key identifier is the SHA-1 of the PKCS#1 public key.

Signature algorithms: the README section "Signature algorithms" (also the docs site's home page) is the one list of what is verified, per the documentation standard; keep it in step with the code and do not repeat the list elsewhere. `SignatureAlgorithms.cs` is the same file in the four C# libraries: change it in all of them. `SignedXml` checks the digests; the ECDSA and post-quantum methods reach `SignatureAlgorithms.VerifyXml` through `SignedInfoDescription`, registered with `CryptoConfig` for those URIs only. `SignatureVectorTests` runs iya-sts's interop vectors in `tests/*/vectors` (data only) and fails when a listed algorithm or XML method has no vector that verifies. iya-sts omits the exc-c14n transform on ECDSA XML signatures (rcbj/iya-sts#2692), so its ECDSA assertion, always nested in the RSTR, fails its digest here; that is correct XML Signature behaviour: do not "fix" it by assuming exclusive canonicalization.

What the library signs and encrypts: the same README section's `### Signed by the library` (WS-Federation signs nothing; only `X509Keys`' self-signed certificate) and the README's [Encryption algorithms](README.md#encryption-algorithms) section (what `XmlEncryption.DecryptElement` accepts and refuses, and what `Metadata.Write` advertises). Both are read from the code: change them with `Encryption.cs`, `Token.cs`, `Metadata.cs`, `X509Keys.cs` or `Config.cs`.

## signals

Omitted or `true` means on. The resolved configuration leaves `SignalsSet` false in that case, which is the omitted key. `false` sets `SignalsSet` and `Signals` false. It does not start the receiver and does not require transmitter metadata. The relying party never starts the receiver itself; `SignalsReceiver` is separate. `Stop` waits until the background poll loop has finished. Sign-in does not change when signals are off, because WS-Federation does not send OAuth scopes. A non-boolean raises a config error: `signals must be true or false`. The shipped demo omits the key.

**Plain http (#18).** `HttpSend.Send` is the one place every fetch goes through (metadata URL, SSF configuration, JWKS, stream and poll). `RefusePlainHttpOffLoopback` parses with `System.Uri`, as `HttpClient` dials, and refuses plain `http://` to a host that is not loopback (`127.0.0.0/8`, `::1`, `localhost`) before connecting, without resolving a name, naming only the scheme and host[:port]; userinfo is never loopback, and `RefuseUnsafeCharacters` refuses whitespace and control characters first. Redirects are not followed (`AllowAutoRedirect = false`), so the checked URL is the only one dialled. No opt-out. `PlainHttpTests` covers it; `http://0.0.0.0:<port>` reaches a 127.0.0.1 listener on Linux, so an empty backlog proves no connection was opened.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `dotnet test --nologo` in `mcr.microsoft.com/dotnet/sdk:10.0`. GitHub Actions uses that command. Do not run the .NET SDK on the host. The demo image does not run the suite.

The suite covers the stub IdP (a signed SAML assertion the library accepts), replay, metadata, the self-signed certificate, the SSF poll receiver, the setup script's signals behavior, the trust chain (`TrustChainTests`: the script writes all four certificates where `idpCa` points, and the library builds a leaf-only server chain through that file's intermediates, and refuses a certificate that chains to it but names another host), the embedded PEP (`PepTests`, `AuthzenTests`: subject mapping, key separation through `SigningKey.PemThumbprint`, a local decision with `evaluations == 0`, and every AuthZEN case; they do not skip), the demo handler, and `GET /live-status` (`LiveStatusTests`). No live iya-sts. XML signatures are verified with `System.Security.Cryptography.Xml.SignedXml`; the stub IdP signs with exclusive canonicalization and RSA-SHA256. This tree does not wrap another WS-Federation relying party. The PEP is optional (`-p:IyaPep=true`, `IYA_PEP`, `Directory.Build.props`); without it a `pep` section is refused (`WsfedConfig.PepNotBuilt`). `scripts/pack_iya_pep.sh` packs `IyaSec.IyaPep` from the commit `iya-pep.commit` names into `/nupkg` in the test stage, the demo build stage and `publish.yml`; the test stage runs the suite with and then without the PEP, and the released package carries `IyaSec.IyaPep.dll` (`PrivateAssets="all"`). `generate-keys` writes `CN=wsfed-caep-csharp demo RP, OU=<realm>` with the realm as a subjectAltName URI (`--realm`, `--public-url`) (`docs/remote-pep.md`). The library version in `VERSION` is not raised for that dependency.

### idpCa: the iya-sts TLS listener CA trust chain

`idpCa` (demo: `generated/idp-ca.pem`, relative to `demo/`) is the whole chain, not one certificate. `scripts/configure_iya_sts.py` writes it on every run through `save_trust_chain()` in `scripts/trust_chain.py` (`GET /tls/server-certificate`, else the handshake chain) and prints the path, the anchor's subject and SHA-256. `HttpSend.TrustStore` reads every PEM block; self-signed certificates go in the `CustomTrustStore`, the rest in the `ExtraStore`; no self-signed certificate means every one is an anchor. `HttpSend.Accept` also checks the name, because the custom callback replaces the platform's whole decision: a `RemoteCertificateNameMismatch`, or a host `MatchesHostname` rejects (no common-name fallback; an IP literal needs an IP SAN), is refused even when the chain builds. The demo Dockerfile copies `demo/` after the publish step and `.dockerignore` admits only `demo/generated/idp-ca.pem`, so the image carries the chain from build time and a build without it still succeeds. Rebuild after re-running the install script against a different iya-sts.

The install script never prints a generated test-user password: it writes it to `demo/generated/<user>.password` (created mode 0600) and prints only that path. No line it or the live script prints carries anything derived from a password or secret.

### Live sign-in and nightly

`python3 scripts/live_iya_sts.py` is the live half, on the host's Python. It starts a fresh iya-sts (main, memory mode, persistence and clustering off, no workers) unless `IYA_STS_URL` is set, or from `IYA_STS_IMAGE` when that is set. Order: copy the checkout to a scratch build context, rewrite that copy's `demo/wsfed.json` (ssf transmitter, `pollIntervalMs` 1000, loopback realm and reply; never `idpCa`), build the demo image, `wsfed-caep generate-keys` inside it, `python3 scripts/configure_iya_sts.py` on the host (standard library only, no `wsfed_caep` Python import, no .NET on the host), build again (the image now carries the chain), and run with only `rp.key`, `rp.crt` and `idp-metadata.xml` mounted. It checks that the image's chain is the one the script wrote. It signs in through `/authn-api`, emits credential-change and then session-revoked through `/admin-api/caep/emit`, and requires `GET /live-status` to show both, with `signedIn` false after the second. Secrets go to docker as `-e NAME`. Ports default to `LIVE_STS_PORT=18525` and `LIVE_DEMO_PORT=18625`; never 3000, 8081, or 18481 to 18495. Containers: `iya-sts-live-wsfed-caep-csharp`, `wsfed-caep-csharp-live-demo`. A second run against an already-registered relying party needs a fresh iya-sts.

`GET /live-status` is JSON: `signedIn`, `subject`, `receiver`, and `events` (`type` as the full CAEP URI, and `jti`). No tokens or assertions. iya-sts main sets the assertion SessionIndex to the assertion id, so a session-revoked event finds nobody in the index. `App.Remember` then ends the demo's one session and untracks it. That is demo code; the library is unchanged there.

`.github/workflows/nightly.yml` runs `docker build --target test .` and then `python3 scripts/live_iya_sts.py` at 07:38 UTC (`38 7 * * *`), and on `workflow_dispatch`. `tests.yml` has no schedule.

## Layout

`src/IyaSec.WsFedCaep/` library. `demo/` handler and `demo/IyaSec.WsFed.Demo`. `src/IyaSec.WsFed.Cli`. `scripts/configure_iya_sts.py` registers the demo with iya-sts and writes the `idpCa` chain; the container `PORT` wins over the shell `PORT`, and an explicit public URL wins over both. `scripts/live_iya_sts.py` is the live sign-in. `Dockerfile` builds in an SDK stage and runs on `dotnet/runtime:10.0`; and comment-free `docker-compose.yml` use `network_mode: host`, `ENV PORT=3000`, and a health check of `http://127.0.0.1:${PORT}/healthz`.

## Demo

`PORT` defaults to 3000. Loopback realm and reply URLs follow the running port. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `200` and `ok`. `GET /live-status` is described above. The page links to `/login`, which redirects with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL handles the POST and sign-out cleanup. `POST /logout` signs out. `App.Handle` looks handlers up in a table keyed by `METHOD /path` (`* /path` for any method), not an if-chain on the request (CodeQL cs/user-controlled-bypass). Responses never carry an exception message: the demo logs it and says the reason is in its log. Demo JSON uses `file:` placeholders. Do not commit `demo/generated`.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
