---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

Every signature an iya-sts identity provider can put on what this library receives is verified by `SignatureAlgorithms.cs`: JWS on Security Event Tokens (`SignatureAlgorithms.Jws`) and XML Signature on the WS-Federation token, a SAML 2.0 assertion (`SignatureAlgorithms.Xml`). The verifier takes the algorithm from these lists and the key, never from the token alone (RFC 8725). Nothing else is accepted.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | Security Event Tokens (`Jws.Verify`) | `RSA` key, 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | Security Event Tokens (`Jws.Verify`) | `RSA` key, 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | Security Event Tokens (`Jws.Verify`) | `RSA` key, 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens (`Jws.Verify`) | `RSA` key, 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens (`Jws.Verify`) | `RSA` key, 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens (`Jws.Verify`) | `RSA` key, 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens (`Jws.Verify`) | `EC` key on `P-256`; signature `r \|\| s`, never DER |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens (`Jws.Verify`) | `EC` key on `P-384`; signature `r \|\| s`, never DER |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens (`Jws.Verify`) | `EC` key on `P-521`; signature `r \|\| s`, never DER |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens (`Jws.Verify`) | `EC` key on `secp256k1`; `r \|\| s` |
| `EdDSA` | Ed25519 or Ed448 (RFC 8037) | Security Event Tokens (`Jws.Verify`) | `OKP` key; its `crv` (`Ed25519` or `Ed448`) decides, and must be the curve of the key |
| `Ed25519` | Ed25519 (RFC 9864 name) | Security Event Tokens (`Jws.Verify`) | `OKP` key on `Ed25519` only; iya-sts never sends this name in a JWS, other transmitters may |
| `ML-DSA-44` | ML-DSA-44 (FIPS 204), pure, empty context | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same (RFC 9964) |
| `ML-DSA-65` | ML-DSA-65 (FIPS 204), pure, empty context | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same (RFC 9964) |
| `ML-DSA-87` | ML-DSA-87 (FIPS 204), pure, empty context | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same (RFC 9964) |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; draft name |
| `ML-DSA-44-ES256` | Composite: ML-DSA-44 + ECDSA P-256 | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-65-ES256` | Composite: ML-DSA-65 + ECDSA P-256 | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-65-ES384` | Composite: ML-DSA-65 + ECDSA P-384 | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07) |
| `ML-DSA-87-ES384` | Composite: ML-DSA-87 + ECDSA P-384 | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-44-Ed25519` | Composite: ML-DSA-44 + Ed25519 | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-07 and -03) |
| `ML-DSA-65-Ed25519` | Composite: ML-DSA-65 + Ed25519 | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-03 only) |
| `ML-DSA-87-Ed448` | Composite: ML-DSA-87 + Ed448 (SHAKE256 pre-hash, 64 octets) | Security Event Tokens (`Jws.Verify`) | `AKP` key whose `alg` is the same; both halves must verify; draft name (-03 only) |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS #1 v1.5, SHA-256 (RFC 9231) | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA PKCS #1 v1.5, SHA-384 (RFC 9231) | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA PKCS #1 v1.5, SHA-512 (RFC 9231) | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA, SHA-256 (RFC 9231) | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | EC certificate key of 256 bits or more (P-256, P-384, P-521); SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA, SHA-384 (RFC 9231) | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | EC certificate key of 256 bits or more (P-256, P-384, P-521); SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44, pure, empty context | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | certificate key id-ml-dsa-44 (`2.16.840.1.101.3.4.3.17`, RFC 9881); draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65, pure, empty context | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | certificate key id-ml-dsa-65 (`2.16.840.1.101.3.4.3.18`, RFC 9881); draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87, pure, empty context | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | certificate key id-ml-dsa-87 (`2.16.840.1.101.3.4.3.19`, RFC 9881); draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s, pure, empty context | the SAML assertion in the sign-in response (`XmlSignature.VerifySigned`) | certificate key id-slh-dsa-sha2-128s (`2.16.840.1.101.3.4.3.20`, RFC 9909); draft URI |

- **Keys:** a SET's key comes from the transmitter's JWKS, chosen by `kid` when the header has one; a key whose own `alg` names another algorithm is skipped. The key must fit the algorithm: `kty`, the `EC` curve, the `OKP` `crv`, and the `AKP` key's `alg`. RSA under 2048 bits is refused (`SignatureAlgorithms.MinRsaBits`).
- **Composites:** draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both accepted (an ECDSA half as `0x04 || x || y` with a DER signature, or `x || y` with `r || s`); both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped.
- **Names:** `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered by RFC 9964, `ES256K` by RFC 8812, `EdDSA` by RFC 8037 and `Ed25519` by RFC 9864; the `SLH-DSA-*` JWS names and the composite names are draft names. The post-quantum XML URIs come from draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft, and may change.
- **Refused:** an unsigned SET, `alg` `none`, `HS256`/`HS384`/`HS512`, any other RFC 9864 name (`Ed448`, `ESP256`, ...), a `crit` header, and the SHA-1 XML methods (`rsa-sha1`, `ecdsa-sha1`) or any SignatureMethod not in the table.
- **Certificates:** XML signatures are checked against the identity provider's certificate, configured or read from its metadata, never the KeyInfo certificate alone. That certificate may hold an RSA key (2048 bits or more), an EC key of 256 bits or more (P-256, P-384, P-521), an ML-DSA key (`2.16.840.1.101.3.4.3.17`-`.19`) or an SLH-DSA-SHA2-128s key (`2.16.840.1.101.3.4.3.20`), parameters absent. The key must be the one the SignatureMethod names; the ECDSA hash is the method's, not the curve's.
- **Signing:** the relying party makes no XML signature of its own; `XmlSignature.SignEnveloped` (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`, exclusive canonicalization, SHA-256 digest) is there for the test suite's stub identity provider.
- **Canonicalization:** `SignedXml` checks the digests. A Reference whose Transforms list no canonicalization (iya-sts's ECDSA signatures list only `enveloped-signature`) is serialized with inclusive Canonical XML 1.0, in the context of the document, as XML Signature requires. DigestMethod is SHA-256, SHA-384 or SHA-512. The ECDSA and post-quantum methods reach `SignatureAlgorithms.VerifyXml` through `SignedInfoDescription`, registered with `CryptoConfig` for those URIs only.
- **iya-sts ECDSA tokens ([rcbj/iya-sts#2692](https://github.com/rcbj/iya-sts/issues/2692)):** until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested, and in WS-Federation it is always nested in the RSTR: iya-sts omits the exclusive-c14n transform, so the assertion is canonicalized inclusively with the RSTR's namespace declarations. Use an RSA or post-quantum signing key for the WS-Federation realm until then. This library follows XML Signature and does not work around it.
- **Runtime:** .NET 10 (`net10.0`). RSA and ECDSA on the NIST curves use .NET's own `System.Security.Cryptography`; Ed25519, Ed448, secp256k1, ML-DSA and SLH-DSA use [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0 (MIT), because .NET 10 has no EdDSA, its `MLDsa` needs OpenSSL 3.5 or a recent Windows (`MLDsa.IsSupported` is false on Ubuntu 24.04's OpenSSL 3.0 and on macOS), and its `SlhDsa` is still `[Experimental]` (SYSLIB5006). The result is the same on every operating system .NET 10 runs on. XML signatures use `System.Security.Cryptography.Xml` 10.0.15.
- **Interop:** `tests/IyaSec.WsFedCaep.Tests/vectors` holds vectors produced by iya-sts's own signer (data only; see its README). `SignatureVectorTests` runs every one through `Jws.Verify` or `XmlSignature.VerifySigned`; `EveryListedAlgorithmHasAVectorThatVerifies` and `EveryListedXmlMethodHasAVectorThatVerifies` fail if an allowed algorithm has no passing vector.

### Signed by the library

WS-Federation itself signs nothing here: the sign-in redirect (`wa=wsignin1.0`, `RelyingParty`) and sign-out are plain query strings, and the relying-party metadata `Metadata.Write` writes is unsigned.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| The relying-party certificate (`X509Keys.CreateSelfSigned`, run by `generate-keys`) | RSA: `sha256WithRSAEncryption` (RSA PKCS#1 v1.5, SHA-256, OID `1.2.840.113549.1.1.11`), self-signed. EC: ECDSA with SHA-256/384/512 by the curve, self-signed (BouncyCastle). ML-KEM: an ML-KEM key cannot sign, so the certificate is signed (ECDSA P-256, SHA-256) by a one-time key that is discarded: it only carries the public key to the identity provider | the key's | `--key-type` `rsa` (2048, 3072 or 4096 bits), `ec-p256`, `ec-p384`, `ec-p521`, `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` | `--key-type`, default `rsa`; `--bits`, default 3072; any other size is refused |
| TLS client authentication on the Shared Signals stream (mutual TLS) | .NET's TLS stack signs the handshake (`HttpSend`); the library does not | — | `ssf.clientKey` (PEM RSA or EC), else `privateKey` when it is RSA or EC (an ML-KEM key cannot authenticate TLS) (`Config.SsfTlsClient`) | `ssf.clientCertificate` / `ssf.clientKey` |

- The embedded PEP (a `pep` section) signs its own RFC 7523 assertion and DPoP proofs in the optional `IyaSec.IyaPep` package, not here: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more, from `pep.assertionKey`. `EmbeddedPep` refuses a PEP key that is `privateKey`.

## Encryption algorithms

The library decrypts; it never encrypts. Decryption is `XmlDecryption.DecryptElement` (`XmlDecryption.cs`, the same file as in saml2-sp-csharp) with the relying party's `privateKey` matching `certificate` (`Config.LoadDecryptionKey`, PEM PKCS#8, PKCS#1 or SEC 1): RSA of 2048 bits or more, EC P-256/P-384/P-521, or ML-KEM-512/768/1024. iya-sts itself encrypts no WS-Federation token (OUTBOUND_SPEC §7); this is for identity providers that do.

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion`, or a bare `xenc:EncryptedData`, as the RSTR's token (`Token`) | **RSA**: `http://www.w3.org/2009/xmlenc11#rsa-oaep` with any DigestMethod (`xmldsig#sha1`, `xmlenc#sha256`, `xmldsig-more#sha384`, `xmlenc#sha512`) and any MGF (`xmlenc11#mgf1sha1`, `mgf1sha224`, `mgf1sha256`, `mgf1sha384`, `mgf1sha512`; SHA-1 when absent) — the two need not match (BouncyCastle's OAEP) — and `OAEPparams`; `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1-SHA-1). **EC**: `xmlenc#kw-aes128`, `#kw-aes192`, `#kw-aes256` under `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES` with `xenc11:ConcatKDF` (SHA-256/384/512) and the originator's `dsig11:ECKeyValue` on the same curve. **ML-KEM**: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` with `KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF hmac-sha256/384/512, `Info`, `KeyLength` = the content cipher's key length): content key = HKDF(ML-KEM.Decaps(CipherValue)), nothing wrapped. The first `xenc:EncryptedKey` that fits the key is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm`; `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` only with `allowCbcEncryption` (only the last padding octet is read, XML Encryption §5.2, so ISO 10126 padding as Apache Santuario sends is accepted) | `rsa-1_5`, a key method that does not fit the key, an EC key off P-256/384/521, an HKDF KeyLength that is not the cipher's, an unknown PRF or digest, 3DES and any other content algorithm, AES-CBC unless allowed | `privateKey` and `certificate`; `allowCbcEncryption` (default `false`); `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion. Without `privateKey`, an encrypted token is refused |
| `saml:EncryptedID` in the assertion's Subject | as above | as above | as above | as above |
| `saml:EncryptedAttribute` in an AttributeStatement | as above | as above | as above | as above |

- **One error.** Every failure that depends on the ciphertext or the key (wrong key, bad tag, bad padding, a ciphertext or content key of the wrong length) is the one `WsFedException` (`decryption`) `the encrypted content could not be decrypted`, so a CBC padding oracle has nothing to read; a refused algorithm, which the sender names in the clear, is named. AES-CBC has no integrity of its own and is decrypted before the assertion's signature can be checked; leave it off unless the identity provider can send nothing else.
- **Published encryption key.** `Metadata.Write` (the `metadata` command) puts `certificate` in a `KeyDescriptor use="encryption"` for an RSA or ML-KEM key, listing exactly what is accepted: the AES-GCM ciphers, AES-CBC only when allowed, and the key's methods (`rsa-oaep` and `rsa-oaep-mgf1p`, or the `ml-kem-*` URI). **An EC key is not published**: iya-sts refuses metadata with an EC `use="encryption"` key (rcbj/iya-sts#2710); give its certificate to the identity provider by hand.
- **An ML-KEM key.** `wsfed-caep generate-keys --key-type ml-kem-768` writes one. With OpenSSL 3.5: `openssl genpkey -algorithm ML-KEM-768 -out rp.key`, `openssl pkey -in rp.key -pubout -out rp.pub`, then `openssl x509 -new -force_pubkey rp.pub -subj "/CN=rp" -key <any signing key> -days 1095 -extfile <(printf 'keyUsage=critical,keyEncipherment') -out rp.crt`.
- **Tests.** `XmlEncryptionTests` (the same file as in saml2-sp-csharp) decrypts every iya-sts vector in `tests/IyaSec.WsFedCaep.Tests/outbound/xmlenc` (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256), requires another key or a changed octet to fail with the one error, round-trips every accepted key method and content cipher through an encryptor written apart from the library, and fails if an accepted algorithm has no passing test. `WsFedDecryptionTests` signs in with every generated key type.
- No JWE is sent or accepted. TLS is .NET's (`HttpSend`).

**Other cryptography:** the sign-in request id is 20 bytes from `RandomNumberGenerator` (`RelyingParty`); assertion ids are remembered until they expire (`Replay`, no hashing); a SHA-1 subject key identifier in the generated certificate (`X509Keys`, an identifier, not a signature); a SHA-256 of the TLS settings as the key of the cached HTTP clients (`HttpSend`, not a secret).
