<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether a signed-in person may do something to a resource in your application, through an embedded Remote PEP. The PEP itself is the shared [`IyaSec.IyaPep`](https://github.com/rcbj/iya-pep-csharp) package, assembly `IyaSec.IyaPep` 0.1.0, namespace `IyaSec.IyaPep`. This library builds it from the configuration, turns a validated WS-Federation sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is a Permit, a Deny or Unavailable. Unavailable (no policy held yet, iya-sts unreachable or answering badly, or an engine fault) is a refusal. `Decision.HttpStatus` is 200 only for a Permit and 403 for a Deny and an Unavailable. `Decide` and `DecideSession` do not throw once the package is installed. A configuration with no `pep` section answers Unavailable, `no pep section is configured`.

Thumbprints are `SigningKey.PemThumbprint`. This library does not compute its own.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable, and a Permit cache is emptied | decisions continue with the policies held |
| Policy changes | at once | on `pep-policies-changed`, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

`local` is the default when a `pep` section omits `mode`. Both modes answer the same request the same way: `local` maps the request through the realm's catalogue exactly as iya-sts does.

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API. For the demo, one command does steps 1 to 6:

```sh
python3 scripts/configure_iya_sts.py --pep central
```

or `--pep local`. A bare `--pep` is local. The account name is `pep-wsfed-csharp`. The application's display name stays `wsfed-caep-csharp demo`. The policy id this script writes is `urn:example:wsfedcsharp-orders`.

### 1. Register the application

Register the WS-Federation relying party as usual. Its identifier is the `application` the PEP is bound to (`realm`, the wtrealm, by default). The PEP's default `pdpUrl` is the identity provider's entityID after metadata refresh. iya-sts publishes the realm issuer as the WS-Federation entityID (the service base plus `/realm/<id>`). The passive endpoint is the base plus `/wsfed`, and metadata may be a file, so neither is a better source. An entityID that is not an http(s) URL needs `pdpUrl` set. The relying party starts the PEP after `RefreshMetadata`, so the issuer is `Idp.EntityId`.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own:

```bash
api users/create '{"username":"pep-wsfed-csharp","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-wsfed-csharp","displayName":"pep-wsfed-csharp"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-wsfed-csharp"}'
```

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. The certificate request's CN is `pep-wsfed-csharp`, never `localhost` and never another language's demo name. Only the request leaves the machine:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-wsfed-csharp -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-wsfed-csharp", csr: $csr, application: "<application id>"}')"
```

An EC P-256 key is preferred; RSA of 2048 bits or more is accepted. The key must be the PEP's own. This library refuses a `pep.assertionKey` whose `SigningKey.PemThumbprint` equals the relying party's `privateKey` (`pep.assertionKey is the relying party's privateKey (its signing and decryption key); the PEP needs a key of its own`) or the Shared Signals TLS client key (`the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own`). A thumbprint that cannot be read is not a match, and is not refused.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN attribute catalogue. The install script adds the row the demo's policy reads:

| `object` | `property` | `attributeId` |
|---|---|---|
| `subject` | `acr` | `urn:example:acr` |

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

### 5. Write the policy

The policy that decides is the application's own fine-grained authorization policy when the application enforces it, and otherwise the realm's root policy. A `local` PEP is sent that policy and everything it references. The demo policy permits `read` on an `order` when the sign-in's `acr` arrived, permits `read` on `attribute-protected` when the directory attribute `attr1` is `abc123` (the PEP asks iya-sts's PIP), and denies everything else.

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed`. The install script does that when the list is non-empty and the event is missing.

## Dependency

The PEP is optional, as the Rust crate's `pep` feature is:

- **A plain build has no PEP.** `dotnet build` needs nothing beyond nuget.org. A configuration with a `pep` section is refused when it is resolved: `pep is configured, and this build has no embedded PEP (build IyaSec.WsFedCaep with -p:IyaPep=true; see docs/remote-pep.md)` (`WsfedConfig.PepNotBuilt`). A `pep: null` is no section. `RelyingParty.PepBuilt` says which build this is. Without the PEP, `RelyingParty.Pep`, `Decide` and `DecideSession` do not exist.
- **`-p:IyaPep=true` builds it in** (the `IYA_PEP` constant, `Directory.Build.props`), against `IyaSec.IyaPep` packed from [iya-pep-csharp](https://github.com/rcbj/iya-pep-csharp) at the commit `iya-pep.commit` names. The pin is a full SHA, never a branch.

  ```sh
  sh scripts/pack_iya_pep.sh iya-pep.commit /nupkg
  dotnet build -p:IyaPep=true
  ```

  `nuget.config` lets `IyaSec.IyaPep` come only from `/nupkg`, never from nuget.org.
- **The images and the release build with it.** The test image runs the suite twice: with the PEP, where none of its tests is skipped, and then without it, where a `pep` section must be refused. The demo image is built with the PEP. `publish.yml` packs `IyaSec.IyaPep` the same way and packs this library with `-p:IyaPep=true`. The package carries `IyaSec.IyaPep.dll` in its own `lib` folder rather than depending on a package nuget.org does not serve.

JSON members are camelCase (`pdpUrl`, `assertionKey`, `pollIntervalMs`).

## Configure

Add a `pep` section. The PEP is off unless it is present. A present value that is not an object is refused: `pep must be an object`.

```json
"pep": {
  "name": "pep-wsfed-csharp",
  "mode": "local",
  "assertionKey": "file:generated/pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account. |
| `mode` | `local` | `local` or `central`. |
| `assertionKey` | required | A filesystem path to the PEP's PEM (`file:` is stripped). A relative path is read from the configuration directory. A PEM string and an absolute path are left as they are. The PEP rereads the path on `ReloadKey`, so pass a path, not the PEM text. |
| `pdpUrl` | the identity provider's entityID | iya-sts. |
| `application` | `realm` | The application the PEP is bound to. |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | the library's `signals` | Omitted or `true` is on. `false` is off. The package's own default is false, so this library sets the member from the relying-party configuration before `PepConfig.FromJson`. |
| `pollIntervalMs` | 15000 | `local`: the poll while the stream does not carry the policy event. |
| `fallbackPollMs` | 300000 | `local`: the poll while the stream carries the event. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 | `central` only, at most 60000. |
| `permitCacheMaxEntries` | 10000 | The most Permits the `central` cache holds, from 1 to 1000000. The least recently used is evicted first. |
| `supportedObligations` | `[]` | Obligation types the application discharges. |
| `decisionRecords` | `true` | `local`: send each decision to the audit log. |
| `tlsCa` | `idpCa`, when that PEM contains `-----BEGIN` | Trust anchors for iya-sts's TLS. |

`RelyingParty.Create` and `FromFile` call `RefreshMetadata` and then `Pep.Start`. `Register` swallows a failure, so a dead PDP does not fail `Start`.

## Decide

```csharp
var decision = party.Decide(who, EmbeddedPep.AccessOf("read", "order", "42"));
if (decision.HttpStatus != 200) { /* 403: Deny or Unavailable */ }
```

The subject id is the name claim `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` when it has a non-empty value, otherwise `NameId`. `nameidentifier` is a property, never the id. Attribute properties use `FriendlyName`, else the name's last segment, charset `[A-Za-z0-9_$@:-]`, length 1 to 64. A dot is not in that set, so an OID with no usable segment is dropped. Empty values are skipped. One remaining value is a string; several are a list. `acr` comes from `AuthnContextClassRef` and overwrites an attribute of that name. `amr` comes from the authentication-method claim and is always an array. `auth_time` is `AuthnInstant` as epoch seconds; a default `0001-01-01` is treated as unset.

`DecideSession` denies, without asking, a session the receiver no longer tracks (`no signed-in session`) or one whose `SessionNotOnOrAfter` is now or past (`the identity provider's session has ended`). A null `SessionNotOnOrAfter` is not denied for that reason.

## Add Subject and Remove Subject

On by default (`ssf.addSubjects`, and the receiver's `AddSubjects`). The receiver adds the person at sign-in and removes them when their last sign-in ends. A refusal is counted once and never fails the sign-in. The application itself is added at start, as an opaque subject `{format: opaque, id: application}`, and is never removed. The application subject is added only when add-subject is on and the PEP wants events (`local`, or `permitCacheMs` greater than 0). The person subject is `iss_sub` when both the person and the issuer are known, otherwise email, with `verified` true. Calls happen only while the receiver is running and the transmitter publishes the endpoint. A 403 is a warning. Other failures are errors. Nothing is retried, and nothing is thrown to the caller.

## Policy-change events

A receiver given a PEP that wants events also requests `urn:iya:sts:secevent:event-type:pep-policies-changed` (`Pep.PoliciesChangedEvent`), verifies the SET like any other, and hands the payload to `Pep.OnPolicyEvent`. A handler exception is logged and the SET is still acknowledged. On start the receiver reports `requested` when the stream carries the event, otherwise `excluded`. On stop, and on a failed poll, it reports `down`. A successful poll reports the start state again. `EventStream` is `none`, `requested`, `excluded` or `down`.

## Credentials

The relying-party key pair, the PEP assertion key and the Shared Signals TLS client key are three keys.

`scripts/configure_iya_sts.py` issues `ssf.clientCertificate` and `ssf.clientKey` with `POST /admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`). The label is `wsfed-caep-csharp demo SSF receiver`. iya-sts allows 40 characters, so the label does not include the reply URL. The realm sets the certificate's common name to the application identifier, which is the URL the relying party is registered at. The API has no CN parameter, so the certificate is never `CN=localhost` and the label cannot force a different CN. The one-time password that opens the issued key is not printed. The key file is mode 0600.

`wsfed-caep generate-keys` names the relying party's own certificate `CN=wsfed-caep-csharp demo RP` (or `--cn`), `OU=` the realm (cut at 64 characters), with the realm as a subjectAltName URI. The realm is `--realm`, else the configuration's, moved as the demo moves it: `--public-url` or `PUBLIC_URL` replaces its origin, else `PORT` replaces a loopback port. That certificate is the Shared Signals client certificate only when the configuration names no `ssf.clientCertificate`.

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

`GET /orders/42` is `read` on resource type `order`, id `42`. Any other method on that path is `write` and the demo policy denies it. `GET /attribute-protected` is `read` on type `attribute-protected`, id `attr1`, and the policy requires `attr1` equal to `abc123`. Both answer 401, with `<h1>Sign in</h1>`, when nobody is signed in. The navigation links Home, Order 42 and Attribute-protected. The shell shows the username: a username, upn, name or preferred_username claim, otherwise `NameId`. A permit says `<h1>Order 42</h1>` or `<h1>Allowed</h1>`. A deny says `<h1>Not allowed</h1>` and, for an order, `The PEP denied` the action; otherwise `The PEP denied it`. Unavailable says `<h1>No decision</h1>` and `could not decide`. `GET /pep-status` answers 401 `sign in first` when nobody is signed in; otherwise it is `{"configured": false}` or the status map. `GET /live-status` includes that map when a PEP is configured, and no secret.

The status map is `name`, `mode`, `application`, `registered`, `running`, `holdsPolicy`, `policyCount`, `syncToken`, `decisions`, `allowed`, `refused`, `unavailable`, `keyThumbprint`, `lastError`, `pdpUrl`, `eventStream`, `eventsReceived`, `catalogueSubjectProperties`. A status that cannot be read is `{error: status could not be read}`.

The demo takes its TLS client identity from `Resolved.SsfTlsClient()`: `ssf.clientCertificate` and `ssf.clientKey` when both are set, and otherwise the relying party's certificate and private key. `SignalsReceiver.Verify(state)` asks the transmitter for an SSF 1.0 section 8.1.4 verification event on the stream. It stops the receiver and the PEP on shutdown.

## Live sign-in

`python3 scripts/live_iya_sts.py --pep` (or `LIVE_PEP=1`) runs the install script with `--pep central`, checks the protected pages, then runs the same image again with `WSFED_CONFIG=/app/demo/wsfed.pep-local.json` and requires a policy flip to arrive as `pep-policies-changed` inside 30 seconds. Ports stay 18525 and 18625. The containers stay `iya-sts-live-wsfed-caep-csharp` and `wsfed-caep-csharp-live-demo`. The image's `demo/generated` holds only `idp-ca.pem`. The PEP key and the Shared Signals client key are mounted. `keysInImage` in the result is false. Do not bind host ports 3000, 8081, or 18481 to 18495.

The unit suite is `docker build --target test .`. It includes the PEP tests, and those tests do not skip. That build is the gate. This page does not claim a live run against iya-sts.
