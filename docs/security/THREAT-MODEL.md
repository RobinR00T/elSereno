# ElSereno threat model

The living threat model of the repository. `docs/SECURITY.md` describes
each control in depth; this file lists what an attacker wants, where
they can get in, what stops them today and what is still open. A pull
request that adds an entry point, a dependency with network or file
access, a new secret or a new write path updates this file in the same
PR (checklist item in `.github/pull_request_template.md`).

Last reviewed: 2026-12-19, against `main` at 4ef45b0 plus branch `claude/defenders-2026-12-19` (T-OFF-3 closed, T-OFF-4, T-WEB-5 and T-OUT-1 added).

## 1. Scope and assumptions

- One authorised operator runs ElSereno on a workstation or jump host
  against targets they are authorised to assess (`LEGAL.md`,
  `scope.yaml`).
- The host itself is trusted. An attacker with the operator's user
  account wins (they can read `~/.elsereno/` and attach to the process);
  the vault narrows what they get while it is locked.
- Every scanned device, every byte it returns and every string it
  writes is adversarial.
- Two builds matter: the default build (read-only probes) and the
  `offensive` build tag (writes to ICS, credential checks, dial and SMS
  intent). Anything in section 4 tagged OFF exists only in the
  offensive build.

## 2. Assets

| Asset | Where | Why it matters |
|---|---|---|
| Vault master key and stored credentials | `internal/creds/vault.go`, `~/.elsereno/vault.v1.bin` | Unlocks device credentials and derives the audit HMAC key |
| Audit chain | `internal/audit/`, `~/.elsereno/audit.jsonl` | Evidence of what the operator did; tampering hides misuse |
| Findings | NDJSON files, Postgres (`internal/repo/`) | A map of a client's exposed industrial assets |
| Scope file | `scope.yaml`, `internal/scope/` | Decides what may be touched; widening it is the first step of misuse |
| Release artefacts | `release.yml`, goreleaser, cosign, SLSA | Users run what we ship |
| CI token and secrets | `.github/workflows/` | A write token or a key in a hijacked job |

## 3. Entry points

| ID | Entry point | Code | Who can reach it |
|---|---|---|---|
| E1 | Device responses to probes (38 protocol plugins) | `internal/protocols/*` | Any scanned host, and anyone on the path |
| E2 | `serve` HTTP API and dashboard | `internal/web/` | Loopback by default; the network with `--addr` plus TLS plus `--i-know-what-im-doing` |
| E3 | `mcp serve` on stdio | `internal/mcpserver/` | The AI assistant the operator connects, which reads device text |
| E4 | Config, scope and input files | `internal/config/`, `internal/inputs/`, `internal/scope/` | Whoever can write those files |
| E5 | Postgres connection | `internal/db/pool.go` | The database and the network path to it |
| E6 | Webhook output | `internal/outputs/webhook/sink.go` | The receiving endpoint |
| E7 | Dependencies and toolchain | `go.mod`, `go.sum`, workflows | Upstream maintainers and registries |
| E8 | Pull requests and CI | `.github/workflows/` | Anyone who opens a PR on this public repo |

## 4. Threats, controls and gaps

Status: **held** (a control exists and is tested), **partial** (a control
exists with a known hole), **open** (designed or documented, not built).

| ID | Threat | Control today | Status | Gap or next step |
|---|---|---|---|---|
| T-IN-1 | A device response injects terminal escapes or log lines (E1) | `internal/render.SafeBytes`, `internal/telemetry.SafeField`, redacting log writer (`internal/telemetry/redactwriter.go`) | held | None known |
| T-IN-2 | A device response crashes or hangs a parser (E1) | Probe deadlines; fuzz targets run in `make ci` (30 s each) and in the nightly `fuzz-long` job | partial | Coverage of fuzz targets per plugin is not tracked; see METRICS.md |
| T-IN-3 | Device text steers the AI assistant through `mcp serve` (E3) | `internal/untrusted` wraps every string ElSereno did not write and flags `instruction_like` and `role_markup`; tools are read-only; a decision from source `mcp` is refused by a database CHECK (migration 00023) | held | The assistant can still be misled into a wrong *proposal*; a person decides |
| T-WEB-1 | A web page in the operator's browser drives the loopback API (E2) | Browser guard: Host check against DNS rebinding (421), cross-origin writes refused (403), non-JSON writes refused (415) (PITF-092) | held | Dev mode has no authentication: any local process can call the API |
| T-WEB-2 | Unauthenticated reads when bound beyond loopback (E2) | OIDC Bearer JWT (RS*/ES* only, no HS*) for role routes | partial | `/metrics`, `/admin/security` and read-only `GET /api/v1` routes are served without a token even with OIDC (docs/SECURITY.md section 4) |
| T-WEB-3 | Request floods (E2) | Per-IP and per-token rate limits, full server timeouts, 16 KiB header cap | partial | Behind a same-host reverse proxy every client is loopback and exempt |
| T-WEB-5 | Password spraying or a tool retrying the same refused call against `serve` (E2), at a rate under the per-IP cap | `AuthFailureGuard` (`internal/web/middleware/authfail.go`): 10 `401`/`403` from one source in 5 minutes gives `429` for the rest of the window, before auth, and one `auth_failure_burst` security event (UTC, source, count, window) on stderr (`authfail_test.go`, `authfail_log_test.go`) | partial | Loopback is counted and reported but not held: behind a same-host proxy the hold belongs in the proxy |
| T-OUT-1 | The binary or `serve` talks to a destination the operator did not expect (a mistyped sink URL, a compromised config) | Every non-target destination is listed in docs/MANUAL.md section 18; `ELSERENO_EGRESS_ALLOW` makes them deny by default, checked before any dial and on every redirect (`internal/egress`, tests in `egress_test.go`, `httpclient/egress_test.go`, `tracer_egress_test.go`) | partial | Opt-in: unset means no limit. Postgres (`DATABASE_URL`) is not covered; scan traffic is governed by `--scope`, not by this list |
| T-WEB-4 | Downgraded or non-quantum-safe TLS on `serve` (E2) | `serverTLSConfig` (`internal/web/server.go`): TLS 1.2 floor, Go default key exchanges with X25519MLKEM768 first; `server_tls_test.go` | held | None known |
| T-SEC-1 | Secrets leak through argv, env or logs | PITF-016, PITF-032, redaction in telemetry | partial | PITF-032 enforcement is documented as not built (docs/SECURITY.md section 6) |
| T-SEC-2 | Offline attack on a stolen vault file | Argon2id (t=3, 64 MiB, p=4), AES-256-GCM, memguard for the key in memory | held | Passphrase rotation has no guided flow |
| T-AUD-1 | Audit entries rewritten or dropped | JCS (RFC 8785) canonical form, HMAC-SHA256 chain, `audit verify-file` | partial | No vault or creds verb emits audit events yet; the Postgres audit writer is not wired; purge and compact are stubs |
| T-DB-1 | Findings intercepted or altered on the way to Postgres (E5) | Outside loopback, `applyTLSPolicy` (`internal/db/pool.go`) refuses no TLS and refuses `sslmode=require`, which encrypts without verifying the peer; `verify-ca` or `verify-full` is needed | held | None known |
| T-OFF-1 | OFF: a write reaches a device outside scope | `-tags offensive`, scope gate per protocol, write gates, mandatory audit (docs/SECURITY.md sections 8 and 9) | held | None known |
| T-OFF-2 | OFF: credential checks over TLS without peer verification | `creds check-http` tries only published defaults; `creds-check reuse` over HTTP-Basic refuses an unverified TLS link unless `--tls-pin` (leaf pin) or `--insecure-tls` (explicit acknowledgement) is given (PITF-107) | held | `--insecure-tls` remains an operator choice |
| T-OFF-3 | OFF: a reused password is sent over SSH to an unverified host | `--ssh-host-key SHA256:<base64>` pins the host key; a different key ends the handshake before the password leaves (`ErrHostKeyMismatch`). `CheckSSH` refuses to dial with neither a pin nor the `--insecure-tls` acknowledgement (`ErrHostKeyUnverified`), and every audited attempt records its channel (`offensive/creds/reuse.go`, tests in `reuse_test.go`) | held | `--insecure-tls` remains an operator choice, recorded as `ssh-host-key-unverified (acknowledged)` |
| T-OFF-4 | OFF: a large move (credential use, exploit, write) runs against an undeclared target, or a tool pivots on its own | No autonomous pivot: every offensive action is named by the operator, single-target, scope-checked in code, no redirects, names resolved once and pinned; `mcp serve` tools are read-only. `creds-check http` and `reuse`, `exploit run`, `write modbus send` and `proxy listen` refuse to run without `--scope` (64) and refuse an out-of-scope target (77) before any connection; the human gates (`--confirm-authorized`, `--accept-writes` with the confirm token) stay on top (`TestScope_LargeMovesNeedScope`, `TestScope_NetworkCommandsRefuseOutOfScope`) | held | The scope file is the operator's: a too-wide `ranges` list is not caught |
| T-SC-1 | A moved tag or branch changes what a workflow runs (E7, E8) | Every action pinned to a full commit SHA; `scripts/audit.sh` section 3 fails on an unpinned `uses:`; CI tools installed at pinned versions | held | `release.yml` still takes the `latest` GoReleaser; `benchstat` is pinned to a pseudo-version (golang.org/x/perf publishes no tags) and bumped by hand |
| T-SC-2 | A hijacked upstream release is adopted the same day (E7) | Dependabot `cooldown:` on every ecosystem (3/7/14 days), checked by `scripts/audit.sh`; Renovate `minimumReleaseAge` 3 days; security updates not delayed | held | Auto-merge for minor and patch stays on; the cooldown is what delays it |
| T-SC-3 | A known-vulnerable dependency ships | govulncheck (pinned), OSV-Scanner, dependency review, Trivy, Scorecard, CodeQL | held | Median time from advisory to fix is not yet measured (METRICS.md) |
| T-SC-4 | A fork PR runs code with repo secrets (E8) | Workflows that read PR code use `pull_request`; `auto-approve-dependabot.yml` uses `pull_request_target` but checks out nothing | held | Keep it that way; the AI review instructions flag a change here |
| T-REL-1 | A tampered release | Reproducible builds, cosign keyless signatures, CycloneDX SBOM, SLSA L3 provenance, signed tags | held | None known |

## 5. Review on every change

1. **Advisory now.** `.github/workflows/ai-security-review.yml` runs an
   AI security review on every non-draft PR to `main`, using
   `.github/security-review/instructions.txt`, which encodes the
   invariants above. It never fails the PR and it skips when the
   `ANTHROPIC_API_KEY` secret is absent (always the case on fork PRs).
2. **Required later.** After 30 days or 20 reviewed PRs, compare its
   findings with CodeQL and human review. If the signal holds, remove
   `continue-on-error`, mark the check required in branch protection,
   and handle exceptions with the `security-review-exception` label
   plus a reason in the PR body.
3. **Back-test.** Before making it required, run it against the PRs
   that introduced the last 10 security fixes in `CHANGELOG.md`
   (PITF-087 and PITF-092 among them) and record how many it would
   have caught.

## 6. Out of scope

Physical access to the operator's host; a malicious operator with a
valid scope; denial of service against scanned devices caused by the
operator's own scan rate (documented in `docs/OPERATIONS.md`).

Decoy credentials are not used: elSereno holds no service credentials an
attacker would harvest and replay against the network, and what it does
hold sits in the vault, where whoever has the passphrase also sees the
real ones, so a decoy there would signal nothing. The existing tripwire
is the canary webhook on a scope violation (`internal/canary`).
