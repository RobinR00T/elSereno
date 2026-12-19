# Cryptographic inventory

Every place ElSereno uses cryptography, what a large quantum computer
would do to it, and what moves first. Built on 2026-12-19 from the Go
imports of `main` at 4ef45b0 (`crypto/*` and `golang.org/x/crypto/*`,
test files excluded) and the release pipeline. Re-run the search below
when a PR adds a crypto import; the AI review instructions flag one.

```bash
grep -rhoE '"(crypto/[a-z0-9/]+|golang.org/x/crypto/[a-z0-9/]+)"' --include='*.go' --exclude='*_test.go' . \
  | sort | uniq -c | sort -rn
```

Owner: the repository maintainer. Toolchain: Go 1.26 (`go.mod`),
`golang.org/x/crypto` v0.60.0.

## How to read the risk column

- **Quantum-broken**: public-key schemes based on RSA or elliptic curves
  (key exchange and signatures). Shor's algorithm breaks them. Data
  recorded today can be decrypted later ("harvest now, decrypt later")
  when the key exchange is not post-quantum.
- **Quantum-weakened, acceptable**: symmetric ciphers, MACs and hashes
  with 256-bit keys or outputs. Grover's algorithm halves the security
  level; 256 bits leave 128, which is the accepted target.

## 1. Key exchange (data in transit)

| Use | Code | Algorithm | Risk | Status |
|---|---|---|---|---|
| `serve` over TLS | `internal/web/server.go` `serverTLSConfig` | TLS 1.2+, Go default groups: **X25519MLKEM768** (hybrid post-quantum) first, then X25519, P-256 | Hybrid: safe against harvest-now-decrypt-later with a modern client | Guarded by `internal/web/server_tls_test.go` |
| Postgres client | `internal/db/pool.go` (pgx) | Go TLS client defaults (X25519MLKEM768 offered) | Depends on the server: a Postgres built on OpenSSL older than 3.5 negotiates classical X25519 | Check the server's OpenSSL |
| Webhook and canary delivery | `internal/outputs/webhook/sink.go`, `internal/canary/canary.go` | Go TLS client defaults | Depends on the receiver | No action in this repo |
| OIDC JWKS fetch | `internal/web/auth/jwks.go` | Go TLS client defaults | Depends on the identity provider | No action in this repo |
| Probes that fingerprint TLS devices (CWMP, OPC UA HTTPS, PBX HTTP, MQTT, exposure checks) | `internal/protocols/*`, `internal/exposure/cleartext.go` | Whatever the device offers; `InsecureSkipVerify` by design | Not a confidentiality channel: no operator secret is sent | Out of scope for migration |
| OFF: credential reuse over SSH | `offensive/creds/reuse.go` | `golang.org/x/crypto/ssh` client defaults; host key pinned by SHA-256 fingerprint (`--ssh-host-key`) or explicitly acknowledged as unverified (THREAT-MODEL T-OFF-3, held since 2026-12-19) | x/crypto v0.60.0 puts `mlkem768x25519-sha256` first in its default key exchanges (`ssh/common.go`) | Keep x/crypto current; no change needed |

## 2. Signatures and authentication

| Use | Code | Algorithm | Risk | Status |
|---|---|---|---|---|
| OIDC JWT verification | `internal/web/auth/jwt.go` | RS256/384/512, ES256/384/512; HS* refused | Quantum-broken | Follows the identity provider; add ML-DSA (`alg` values from the JOSE PQC drafts) when providers ship it |
| Release signing | `release.yml` (cosign keyless) | Sigstore: ECDSA P-256 | Quantum-broken | Follows Sigstore's roadmap |
| Build provenance | `release.yml` (`actions/attest-build-provenance`) | Sigstore: ECDSA P-256 | Quantum-broken | Follows Sigstore and GitHub |
| Signed git tags | `RELEASING.md`, `scripts/audit.sh` section 12 | The maintainer's GPG key | Quantum-broken if RSA or ECC | Move when OpenPGP PQC keys are supported by `git` and GitHub |
| Webhook and canary signatures | `X-Elsereno-Signature`, HMAC-SHA256 | Symmetric | Acceptable | None |
| Offensive confirmation tokens | `offensive/confirm/confirm.go`, HMAC-SHA256 | Symmetric | Acceptable | None |
| Simulator certificate | `simulators/opcuahttps/main.go`, ECDSA self-signed | Test-only | n/a | None |

## 3. Data at rest

| Use | Code | Algorithm | Risk | Status |
|---|---|---|---|---|
| Vault master key from passphrase | `internal/creds/vault.go` | Argon2id (t=3, 64 MiB, p=4) | Acceptable | None |
| Vault entries | `internal/creds/vault.go` | AES-256-GCM, random nonce per write | Acceptable | None |
| Backup archives | `internal/backup/backup.go` | AES-256-GCM, key by HKDF-SHA256 (`elsereno/backup/v1`) | Acceptable | None |
| Audit chain | `internal/audit/canonical.go` | HMAC-SHA256 over the JCS form, key by HKDF from the vault | Acceptable | None |
| Fingerprints, IDs, idempotency keys, SARIF fingerprints | many (`crypto/sha256`, 94 imports) | SHA-256 | Acceptable | None |
| Randomness | `crypto/rand` only (CLAUDE.md, gosec G404) | OS CSPRNG | n/a | None |

## 4. What moves first

1. Keep post-quantum key exchange on `serve`: never set
   `CurvePreferences` without X25519MLKEM768 (test in place).
2. T-OFF-3 (SSH host key) is closed: keep the pin path as the default in the docs.
3. Ask the vendors on the critical path for dates: Sigstore (release
   signatures), GitHub (attestations, tag verification), the OIDC
   providers operators use (ML-DSA JWTs), and Postgres builds with
   OpenSSL 3.5 or later (hybrid key exchange).
4. Re-check this inventory on every Go minor release: the standard
   library is where most of the migration arrives.

References: NIST CSWP 39, *Considerations for Achieving Crypto Agility*;
NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).
