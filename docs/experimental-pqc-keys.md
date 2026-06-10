# EXPERIMENTAL: Post-Quantum (ML-DSA) Key-Based Signing in cosign

> **Status: experimental, fork-only.** This work lives on the
> `enable-pqc-ciphers` branch of `anithapriyanatarajan/cosign`. It is **not**
> wired into Fulcio, Rekor, or the keyless flow. It exists to exercise the
> *key-based* generate → sign → verify path end-to-end with a NIST
> post-quantum signature scheme, including when the key material is stored in a
> Kubernetes Secret (`k8s://namespace/secret`).

## 1. What this adds

`cosign generate-key-pair` gains an experimental `--signing-algorithm` flag.
When set to `ml-dsa-65`, cosign generates a **ML-DSA-65 (FIPS 204)**
post-quantum key pair instead of the default ECDSA P-256 pair.

This works for all three `generate-key-pair` destinations:

| Destination | Example | Result |
|-------------|---------|--------|
| Local files | `cosign generate-key-pair --signing-algorithm ml-dsa-65` | `cosign.key` + `cosign.pub` (ML-DSA-65 PEM) |
| KMS | *(not supported for PQC)* | rejected |
| Kubernetes Secret | `cosign generate-key-pair --signing-algorithm ml-dsa-65 k8s://ns/secret` | Secret with `cosign.key`/`cosign.pub`/`cosign.password` |

The matching **sign** and **verify** paths for `k8s://` references can now
consume an ML-DSA key, because the secret reader detects the post-quantum
public key and loads a CIRCL-backed signer/verifier instead of the classical
x509 loader.

## 2. Why ML-DSA-65 and why CIRCL

- **Algorithm:** ML-DSA-65 is the NIST-standardized lattice signature scheme
  (FIPS 204), CSOR OID `2.16.840.1.101.3.4.3.18`. The protobuf-specs
  `PublicKeyDetails` enum already reserves `ML_DSA_65 = 21` (marked
  experimental / "not yet fully functional").
- **Library:** Go 1.26's standard library has `crypto/mlkem` (a KEM, for
  encryption) but **no `crypto/mldsa`** (signatures). The `crypto/mldsa`
  proposal (golang/go#77626) is not scheduled. So we use
  [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl)
  (`sign/mldsa/mldsa65`) — a **pure-Go** implementation.
- **Policy fit:** sigstore's `POLICY.md` says it will accept experimental PRs
  for NIST-standardized/candidate algorithms using "well-known and vetted Go
  libraries" and will **not** accept C-implementation bindings. CIRCL is
  pure-Go, so this approach is policy-compatible.

## 3. Files changed / added

### Added

| File | Purpose |
|------|---------|
| `pkg/cosign/keys_pqc.go` | All experimental PQC logic: keygen, custom PKCS#8/SPKI encode-decode, and `signature.SignerVerifier`/`Verifier` wrappers. |
| `pkg/cosign/pqc_experiment_test.go` | Unit tests proving generate → sign → verify → tamper-reject and password round-trip. |
| `docs/experimental-pqc-keys.md` | This document. |

### Modified

| File | Change |
|------|--------|
| `cmd/cosign/cli/options/generate_key_pair.go` | Adds the `--signing-algorithm` flag (`SigningAlgorithm` field). |
| `cmd/cosign/cli/generate_key_pair.go` | Passes `o.SigningAlgorithm` into `GenerateKeyPairCmd`; adds usage example. |
| `cmd/cosign/cli/generate/generate_key_pair.go` | `GenerateKeyPairCmd` takes `signingAlgorithm`; the local-file and `k8s://` branches both honor it. |
| `pkg/cosign/kubernetes/secret.go` | `KeyPairSecret` takes `signingAlgorithm` and branches to `GeneratePQCKeyPair` vs `GenerateKeyPair`. |
| `pkg/signature/keys.go` | `SignerVerifierFromKeyRef` and `PublicKeyFromKeyRefWithHashAlgo` detect a PQC public key in the secret and load the CIRCL-backed signer/verifier. |
| `test/e2e_test.go`, `cmd/cosign/cli/generate/generate_key_pair_test.go`, `test/e2e_kms_test.go` | Updated call sites for the new parameter. |
| `go.mod` / `go.sum` | Add `github.com/cloudflare/circl v1.6.1`. |

## 4. How it works

### 4.1 Encoding (why custom ASN.1)

Go's `crypto/x509` cannot marshal ML-DSA keys, so `keys_pqc.go` provides a
minimal ASN.1 encoder/decoder:

- **Private key** → PKCS#8 `OneAsymmetricKey`: the raw CIRCL private bytes go
  in the `privateKey` OCTET STRING under the ML-DSA-65 OID. The DER is then
  encrypted with the password via `secure-systems-lab/encrypted` and PEM-wrapped
  as `SIGSTORE PRIVATE KEY` (`SigstorePrivateKeyPemType`) — identical to the
  classical cosign private key envelope.
- **Public key** → `SubjectPublicKeyInfo`: the raw CIRCL public bytes go in the
  `subjectPublicKey` BIT STRING under the same OID, PEM-wrapped as
  `PUBLIC KEY`. OpenSSL parses this as `ML-DSA-65`.

This keeps the **Secret format unchanged**: `secret()` still writes
`cosign.key`, `cosign.pub`, and `cosign.password` as opaque bytes.

### 4.2 Generation flow

```mermaid
flowchart TD
    A["generate-key-pair --signing-algorithm ml-dsa-65"] --> B{destination?}
    B -->|local file| C[GeneratePQCKeyPair]
    B -->|k8s://ns/secret| D[KeyPairSecret signingAlgorithm]
    D --> E{IsExperimentalPQCAlgorithm?}
    E -->|yes| C
    E -->|no| F[GenerateKeyPair ECDSA]
    C --> G[(cosign.key / cosign.pub / cosign.password)]
    F --> G
```

### 4.3 Consume (sign / verify) flow for `k8s://`

The reader cannot tell ML-DSA from ECDSA by the private-key PEM type (both use
`SIGSTORE PRIVATE KEY`). It distinguishes them by inspecting the **stored
public key** (`cosign.pub`) via `IsExperimentalPQCPublicKeyPEM`, which checks
for the ML-DSA-65 OID in the SPKI.

```mermaid
flowchart TD
    A["sign/verify --key k8s://ns/secret"] --> B[GetKeyPairSecret]
    B --> C{IsExperimentalPQCPublicKeyPEM cosign.pub}
    C -->|yes| D[LoadPQCSignerVerifier / LoadPQCVerifier<br/>CIRCL ML-DSA-65]
    C -->|no| E[LoadPrivateKey / LoadPublicKeyRaw<br/>classical x509 + sigstore]
    D --> F[signature.SignerVerifier / Verifier]
    E --> F
```

### 4.4 The signer/verifier adapter

`MLDSA65SignerVerifier` implements sigstore's `signature.SignerVerifier`:

- `SignMessage` reads the full message and calls `priv.Sign(rand, msg,
  crypto.Hash(0))`. ML-DSA signs the message directly — there is **no
  pre-hash**, so any hash option passed by the caller is ignored.
- `VerifySignature` reads the signature and message and calls
  `mldsa65.Verify(pub, msg, nil, sig)`.
- `PublicKey` returns the `*mldsa65.PublicKey`.

## 5. Public API (in `pkg/cosign`)

| Symbol | Purpose |
|--------|---------|
| `ExperimentalMLDSA65 = "ml-dsa-65"` | The `--signing-algorithm` value. |
| `IsExperimentalPQCAlgorithm(string) bool` | True for experimental PQC algorithm names. |
| `GeneratePQCKeyPair(algorithm string, pf PassFunc) (*KeysBytes, error)` | Generate an ML-DSA-65 key pair as PEM. |
| `LoadPQCPrivateKey(pem, password []byte) (crypto.Signer, error)` | Decode/decrypt a private key. |
| `LoadPQCPublicKey(pem []byte) (*mldsa65.PublicKey, error)` | Decode a public key. |
| `LoadPQCSignerVerifier(pem, password []byte) (signature.SignerVerifier, error)` | Signer+verifier for sign/verify paths. |
| `LoadPQCVerifier(pem []byte) (signature.Verifier, error)` | Verifier for verify paths. |
| `IsExperimentalPQCPublicKeyPEM(pem []byte) bool` | Detect a PQC public key by its OID. |

## 6. Try it

### Local files

```bash
# Generate (set COSIGN_PASSWORD or answer the prompt)
cosign generate-key-pair --signing-algorithm ml-dsa-65

# Inspect with OpenSSL (should report "ML-DSA-65")
openssl pkey -pubin -in cosign.pub -text -noout | head
```

### Kubernetes Secret

```bash
# Generate into a secret
cosign generate-key-pair --signing-algorithm ml-dsa-65 k8s://default/cosign-pqc

# Sign / verify a blob using the k8s key
cosign sign-blob   --key k8s://default/cosign-pqc ./artifact.txt > sig
cosign verify-blob --key k8s://default/cosign-pqc --signature sig ./artifact.txt
```

> **Note on immutability:** k8s Secrets are created with `Immutable: true`
> (Kubernetes ≥ 1.21). Re-running generation against an existing secret updates
> it where allowed but may fail if the secret is immutable — delete and recreate
> the secret to rotate the key.

## 7. Limitations / out of scope

- **No transparency log / keyless.** Rekor and Fulcio do not understand ML-DSA
  signatures; this is intentionally key-based only. The value is to let the
  signer/verifier ecosystem exercise PQC readiness **while transparency support
  is still in progress**.
- **No KMS support** for PQC keygen.
- **sigstore/sigstore registry gap.** The upstream `algorithm_registry.go`
  supports only classical algorithms, so the standard `LoadSigner`/`LoadVerifier`
  cannot handle ML-DSA. We bypass it with the CIRCL adapter above. A real
  upstream landing depends on Go's `crypto/mldsa` decision.
- **OCI 1.1 impact is separate.** ML-DSA signatures (~3.3 KB) and public keys
  (~2.7 KB) are larger than classical ones; storing them as OCI referrers has
  registry-side implications that are independent of the transparency-log work
  and are not addressed here.

## 8. Measured sizes (ML-DSA-65)

| Item | Size |
|------|------|
| Private key (encrypted PEM) | ~7.7 KB |
| Public key (PEM) | ~2.7 KB |
| Signature | 3309 bytes |

## 9. Tests

```bash
go test ./pkg/cosign/ -run PQC -count=1
go test ./pkg/cosign/kubernetes/ ./cmd/cosign/cli/generate/... -count=1
```

`pkg/cosign/pqc_experiment_test.go` covers:

- `TestExperimentalPQCKeyBasedWorkflow` — generate → sign → verify → tamper-reject.
- `TestExperimentalPQCRoundTripWithPassword` — wrong password fails, correct succeeds.
- `TestExperimentalPQCRejectsUnknownAlgorithm` — unsupported names are rejected.
