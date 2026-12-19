# Security policy

## Reporting a vulnerability

Please report suspected security vulnerabilities by email to
**daniel.solis@zynap.com** with the subject line `[elsereno security]`.
Please **do not** open a public GitHub issue for vulnerabilities.

We aim to acknowledge reports within 72 hours and to provide a remediation
timeline within 14 days.

## Supported versions

Until the 0.1.0 release, only `main` is supported. After 1.0.0, the latest
minor line is supported for security fixes.

## Threat model (summary)

ElSereno is operated by a single authorised operator on a workstation or
jump host, against targets where explicit authorisation exists. The threat
surface includes:

- **Target-controlled bytes**: responses from scanned hosts are adversarial.
  All rendering goes through `internal/render.SafeBytes`; all logging of
  target-derived strings goes through `internal/telemetry.SafeField`.
- **Credential leakage**: API keys, vault passphrases, and web tokens must
  never be emitted to logs, argv, herestrings, or (where avoidable) env
  vars. See PITF-016 and PITF-032.
- **Audit integrity**: the audit log is a JCS hash chain. Tombstone purge
  preserves the chain; compact is a declared, auditable operation that
  skips metadata entries (ADR-013, ADR-015).
- **Supply chain**: `goreleaser` builds are reproducible (`-trimpath`,
  `-buildvcs=false`); releases are signed with `cosign`; SBOM via
  `cyclonedx-gomod`; SLSA L3 provenance via `slsa-github-generator`.
- **Subprocess exec**: only via `internal/exec.SafeCommand` with a typed
  `CommandSpec{Name, Flags, Positional}` and deterministic `--` separator
  (ADR-024).

The full, living threat model is
[`docs/security/THREAT-MODEL.md`](docs/security/THREAT-MODEL.md); the
cryptographic inventory is
[`docs/security/CRYPTO-INVENTORY.md`](docs/security/CRYPTO-INVENTORY.md).

## Patch policy

How fast a vulnerability in ElSereno or in what it depends on gets a
verified fix on `main`:

| Class | Target |
|---|---|
| Critical, reachable from a network input (a probe response, `serve`, the Postgres link) | Fix merged within 24 hours of the advisory |
| Exploited in the wild, or reachable by govulncheck's call graph | Within 7 days |
| Present in the module graph but not reachable | Next weekly dependency cycle |

- **Prioritise by exploitation, not by CVSS alone.** Use the EPSS
  probability (FIRST) and an SSVC decision (CISA) next to the CVSS base
  score; govulncheck's reachability analysis decides "reachable".
- **Verify the fix where it runs.** A fix counts when govulncheck on
  `main` no longer reports it and the released binary or image carries
  the fixed version (`elsereno version`, the SBOM of the release), not
  when the PR is opened.
- **Wait before adopting new releases.** Dependabot proposes version
  updates only after a cooldown (3 days for patch, 7 for minor, 14 for
  major) and Renovate waits 3 days; security updates are not delayed.
  `scripts/audit.sh` fails if an ecosystem loses its cooldown.
- **Pin what runs in CI.** Every GitHub Action is pinned to a full
  commit SHA and every CI tool installed with `go install` to a
  version; `scripts/audit.sh` fails on an unpinned action.
- The time from advisory to verified fix is tracked as M1 in
  [`docs/security/METRICS.md`](docs/security/METRICS.md).

## Security review of changes

Every pull request to `main` gets an advisory AI security review
(`.github/workflows/ai-security-review.yml`) that checks the change
against the invariants of the threat model. It does not block merges
yet; the path to a required check is in the threat model, section 5.

## Security controls (excerpt)

- Postgres TLS required when not loopback (ADR-021).
- Web dashboard: Bearer for `/api/v1/*`, cookie + CSRF (HKDF from vault
  master key) for HTML (ADR-014, ADR-017).
- Vault: AES-GCM + Argon2id, unlock-once in `memguard.LockedBuffer`,
  zeroised on SIGINT/SIGTERM or `vault lock` (ADR-018).
- `serve` rate limits per client IP (100/min, loopback exempt, IPv6 by /64) **and** per
  Bearer token or `X-Operator` name (300/min): 429 with `Retry-After: 60`,
  `/healthz` and `/readyz` exempt, `X-Forwarded-For` ignored (PITF-100).
  The token is counted before auth, so the token cap only slows one
  runaway token; behind a same-host reverse proxy every client is
  exempt loopback, so rate limit in that proxy.
- Rand only via `crypto/rand`.
- `http.Server` with full timeouts (5s/30s/30s/120s, 16 KiB header limit).
- Audit entries are canonicalised with JCS (RFC 8785) over
  `id, occurred_at, actor, event_type, payload, prev_hash`.
- `crypto/rand` for all cryptographic material.

## Responsible use

ElSereno is a tool for authorised security work. Operators are responsible
for obtaining and documenting authorisation for any target. See `LEGAL.md`
for the acceptable-use policy and applicable legal framing.
