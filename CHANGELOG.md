# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **README and manual quick install ran a path that does not exist.** The
  archive unpacks `elsereno` and `elsereno-offensive` into the current
  directory, not into `elsereno_<version>_<os>_<arch>/`.
- **`scripts/release-smoke.sh` looked for an image that does not exist.**
  It asked GHCR for `:vX.Y.Z` and expected `version` to print the `v`;
  release images and binaries use the version without it, so the script
  stopped at the pull.

### Documentation

- Install docs, README, manuals and ROADMAP point at v2.65.0. INSTALL.md
  says that the deb, rpm and apk packages are covered by the signed
  `checksums.txt`, not by an attestation of their own.

## [2.65.0] - 2026-12-25

### Added

- **`triage --list`: attacker-first order.** Prints every finding, one
  per line, with `quick_win` (high or critical on a service with no
  authentication, what a fast automated pentest run exploits first)
  first, then strategic, utility and routine, highest score first in
  each bucket. `docs/exposure-auditing.md` maps the existing checks
  (no-auth plugins, `opcua probe-anon`, `vnc probe`, `s7
  probe-protection`, `opcua probe-write`, `plaintext-check`,
  `creds-check http` and `reuse`) to that order. No new technique.
- **`ELSERENO_EGRESS_ALLOW`: deny-by-default egress to third parties.**
  Set (even empty), it refuses any request from the OSINT inputs, the
  webhook, Jira and GitHub sinks, the canary, the OIDC JWKS fetch, `tui
  --watch` and the OTLP exporter to a host not on the list, before the
  dial and on every redirect; loopback always passes. Unset changes
  nothing. Package `internal/egress`; recipe `egress`; every outbound
  destination listed in MANUAL section 18. Postgres and scan traffic are
  out of its reach (`DATABASE_URL`, `--scope`).

- **`zones rate`: risk by OT zone.** Groups NDJSON findings by the zones
  of a YAML file (CIDRs, longest prefix wins; consequence 1-5; target
  security level 0-4, printed only; tolerable risk 1-25, default 8; and
  the conduits that join zones) and ranks them per zone by likelihood
  (1-5, the score in bands of 20) x consequence, with a fix line: how far
  the likelihood has to drop, or that the consequence alone exceeds
  tolerable and a compensating control on the conduits is needed.
  Findings in no zone are rated with consequence 5. `--json` for data.
  Package `internal/zones`; example `examples/zones.yaml` and recipe
  `scan-zones`. A triage aid, not a risk assessment.
- **Evidence coverage and data gaps in the exports.** Each exposure
  counts its independent evidence sources (`scan`, `rescan`, `review`,
  `measurement`), its scan observations and the SHA-256 observation hash
  of its newest finding. The Markdown export adds "Evidence coverage" and
  "Data gaps" sections; SARIF results carry `evidence_sources`,
  `evidence_source_count`, `observations`, `observation_sha256` and
  `data_gaps`. The report says that raw payloads are not stored with
  findings.
- **Exploitability evidence instead of assumed difficulty.** A review
  decision or proposal can state a `basis` for an acceptance
  (`difficulty_assumed`, `difficulty_measured`, `other`) and carry an
  `evidence` record: `achieved` (none, disruption, read, write,
  code_execution), `successes` of `attempts`, `deployments` tested,
  `minutes` and `human_help` (none, guided, expert).
  `difficulty_measured` is refused without evidence, and refused when
  the evidence measures a success rate of one half or more; a basis is
  refused on any status other than `accepted`. Migration 00024 adds the
  two columns to `finding_review_events` and enforces "measured needs
  evidence" and "basis only on accepted" in the database; its downgrade
  refuses while any row holds a basis or evidence. Decisions written
  before it read as "basis not stated". The evidence is typed in by the
  person who measured it in their own test environment: nothing in
  ElSereno attempts exploitation to fill it in.
- **`GET /api/v1/reviews/exploitability`** (viewer; `?limit=` 1..5000,
  default 100, per list; 503 without `DATABASE_URL`). `priority`: open
  exposures ordered by reliability x exposed x importance, each with the
  three terms and where they came from. Reliability is successes over
  attempts of the newest measurement a person recorded, 3/attempts when
  none succeeded (rule of three), and 1 when nothing was measured, so
  difficulty nobody measured never lowers a priority. Exposed is the
  number of targets with the same protocol; importance is
  `impact_class`/100 (the score/100 without that factor). `parked`:
  exposures accepted on `difficulty_assumed` or with no basis, oldest
  decision first, as the list to look at again. `chains`: addresses with
  two or more exposures open or parked, with a combined score
  100 x (1 - product of (1 - score/100)) and `escalates` when that
  reads as a higher severity than any member. The combined score is a
  prompt to review them together, not a measurement that the chain
  works.
- **Basis and evidence in the other surfaces.** `propose_finding_status`
  (MCP) takes `basis` and `evidence`, and the server instructions tell
  the assistant not to propose an acceptance on difficulty without
  saying whether it was measured, and not to invent evidence. The
  review history (API and MCP) returns both, with `deployments` wrapped
  as untrusted text. The SARIF export adds `review_basis` and
  `exploitability_evidence` to a result's properties. The dashboard's
  review form has a basis selector (assumed or other); evidence is
  recorded through the API.

- **`vnc probe` and the opt-in `vnc` plugin: does a VNC server ask for a
  password?** They read the RFB ProtocolVersion and the security types
  the server offers before any credential, and flag type 1 (None):
  anybody who reaches the port gets the desktop. The client writes only
  its 12-byte version, never chooses a type, never answers the VNC
  Authentication challenge and never sends a password; a banner that is
  not RFB gets nothing. The reason string of a refusal is escaped and
  capped at 512 bytes. Spec-grounded (RFC 6143, IANA registry, nmap
  `vnc.lua`), not validated against a capture; opt-in (`DefaultPort 0`),
  run with `--plugin vnc --target host:5900`. Mapped in the five
  standards catalogues. The default build now registers 38 plugins
  (32 default sweep + 6 opt-in). A closed port gives no finding (an
  error, like the other plugins); a port that answers without RFB is a
  low, unconfirmed finding.
- **`elsereno mcp serve`: findings for an AI assistant over MCP.** A
  Model Context Protocol server on stdin/stdout (Go SDK
  `github.com/modelcontextprotocol/go-sdk` v1.9.1, new dependency) with
  six read-only tools (`list_findings`, `get_finding`, `explain_score`,
  `triage`, `standards_for`, `posture`) and `propose_finding_status`.
  No tool contacts a device, runs a scan or reaches the offensive build.
  Sources: an NDJSON file (`--findings`, read-only) or `DATABASE_URL`.
- **The assistant proposes, a person decides.** Migration 00023 adds
  `finding_review_events`, append-only (a trigger refuses UPDATE), where
  a decision from source `mcp` is refused by a CHECK and each proposal
  can be answered once (unique index). Statuses: `open`, `fixed`,
  `accepted`, `false_positive`; a finding marked fixed counts as open
  again when a later scan sees it.
- **Read guard for text a device wrote.** `internal/untrusted` wraps
  every string ElSereno did not write as `{"untrusted", "flags"}`:
  invalid UTF-8 replaced, invisible characters removed, control
  characters escaped, truncated, and flagged `instruction_like` or
  `role_markup` when it reads like an instruction to an assistant. Used
  by `mcp serve` and the review API.
- **Review queue and posture in the dashboard.** `serve` gains the
  panels *Posture* and *Review queue* and the routes `GET
  /api/v1/reviews/pending`, `GET /api/v1/findings/{id}/reviews`, `POST
  /api/v1/findings/{id}/review` (operator role; 401 without an
  identity, 409 for a proposal already answered) and `GET
  /api/v1/posture`; 503 without `DATABASE_URL`. The assistant's reason
  is rendered as text with its flags as badges.
- **`scan --output-format sarif` and `scan --fail-on <severity>`.** A
  SARIF 2.1.0 log (one rule per protocol, location `tcp://addr:port`,
  `security-severity` = score/10, a stable endpoint fingerprint) and
  exit code 3 when a completed scan has a finding at or above the
  threshold; every finding is still written. 3 is not a sysexits code,
  so CI can tell "found something" from "failed to run".
- **Export and trend from the dashboard.** `GET
  /api/v1/findings/export?format=sarif|markdown&status=open|all`
  (viewer) downloads the newest finding of each target and protocol
  with its effective status: SARIF 2.1.0 with `review_status` and
  `first_seen` in each result's properties, or a Markdown summary and
  table (`internal/outputs/markdown`). `GET /api/v1/trend?days=` (1..365,
  default 30) returns, per UTC day, the target/protocol pairs seen for
  the first time by severity and the `fixed` decisions, the mean time to
  remediate per severity (first sighting to first fixed decision, with
  the number of samples) and the open backlog. The Posture panel gains
  four export links and a new *Trend* panel draws the series. Both
  routes need `DATABASE_URL` (503 without it).

### Security

- **`serve` throttles failed-auth bursts per source (T-WEB-5).** Ten
  `401`/`403` answers to one IP (or IPv6 /64) in five minutes get `429`
  with `Retry-After: 300` for the rest of the window, before auth, and
  one `auth_failure_burst` security event on stderr (UTC `at`, `source`,
  `count`, `window`, `held`). Loopback is counted and reported, not held.
  Catches password spraying and patterned retries that stay under the
  per-IP rate limit. `internal/web/middleware/authfail.go`.
- **SSH host-key pinning for `creds-check reuse` (T-OFF-3 closed).**
  `--ssh-host-key SHA256:<base64>` (as printed by `ssh-keygen -lf`) pins
  the device's host key; another key ends the handshake before the
  password is sent. Without a pin or `--insecure-tls`, `CheckSSH`
  refuses to dial (`ErrHostKeyUnverified`); the library no longer
  ignores host keys by default. Every audited attempt records its
  channel (pinned fingerprint, TLS pin, or acknowledged unverified).
- **Mandatory scope for large moves (offensive build).**
  `creds-check http`, `creds-check reuse`, `exploit run`,
  `write modbus send` and `proxy listen` exit 64 without `--scope`,
  before the vault, credentials or confirm token are read; an
  out-of-scope target still exits 77 before any connection. The human
  gates stay on top. ElSereno has no autonomous pivoting: every
  offensive action is named by the operator. Threat model T-OFF-4.
- **Living threat model, crypto inventory and security metrics.**
  `docs/security/THREAT-MODEL.md` (assets, eight entry points, 20
  threats with control, status and gap), `CRYPTO-INVENTORY.md` (every
  crypto import, its quantum risk and what moves first) and
  `METRICS.md` (seven metrics with definition, source and baseline).
- **`serve` pins its TLS policy and guards post-quantum key exchange.**
  `serverTLSConfig` sets TLS 1.2 as the floor and leaves the Go default
  groups, X25519MLKEM768 first; `internal/web/server_tls_test.go` fails
  if a client stops negotiating it, if TLS 1.1 is accepted or if
  `CurvePreferences` is set.
- **Advisory AI security review on every pull request**
  (`.github/workflows/ai-security-review.yml`): `pull_request` only,
  skipped without the `ANTHROPIC_API_KEY` secret (fork PRs), never
  fails the PR; it reviews against the threat model's invariants
  (`.github/security-review/instructions.txt`). PR template item for
  keeping the threat model current.
- **Every GitHub Action pinned to a commit SHA** (69 references,
  including three that tracked a branch: `securego/gosec@master`,
  `aquasecurity/trivy-action@master`, `trufflesecurity/trufflehog@main`),
  and CI tools installed at fixed versions (govulncheck v1.11.0, gosec
  v2.30.0, goimports v0.54.0, go-licenses v1.6.0, cyclonedx-gomod
  v1.12.0, slsa-verifier v2.7.1, gremlins v0.9.2). `scripts/audit.sh`
  section 3 fails on an unpinned action.
- **Wait before adopting new releases.** Dependabot `cooldown:` on
  gomod, github-actions and docker (3/7/14 days patch/minor/major;
  security updates not delayed), checked by `scripts/audit.sh`.
  Renovate waits 3 days and its patch auto-merge no longer sets
  `requiredStatusChecks: null`, which merged without CI.
- **Patch policy** in `SECURITY.md`: critical and network-reachable
  within 24 hours, exploited or reachable within 7 days, priority by
  EPSS and SSVC next to CVSS, a fix counts once verified on `main` and
  in the release.
- **Toolchain go1.26.12** (was go1.26.10) and **golang.org/x/net 0.65.0**
  (was 0.62.0; the fixes are in 0.64.0) for five advisories govulncheck reaches from `serve` and
  the scanner: GO-2026-7037, GO-2026-7039, GO-2026-7049, GO-2026-7051
  and GO-2026-7052 (CPU and memory exhaustion in `net/http` and
  `mime/multipart` parsing, IDNA processing and trailers, and an HTTP/2
  proxy connection pooled under the wrong authority). go.mod and the
  Dockerfile builder image (`golang:1.26.12-alpine3.24`). The x/net
  update raises x/crypto, x/sync, x/sys, x/term and x/text with it.
- **GO-2026-6859** is fixed by the same toolchain (first in go1.26.11):
  a header race in `http.MaxBytesReader` that can crash the HTTP/1
  server; `serve` reaches it, and the new review `POST` uses
  `MaxBytesReader`.

### Fixed

- **`GET /api/v1/schedules/{id}/runs` ignored its documented cap.**
  With `--scan-store=memory`, `limit` went unbounded into the size of
  the result: a huge value made the request panic, and a smaller one
  could exhaust the process memory (viewer role with OIDC, any local
  process in dev mode). Both stores now share one cap of 1000. With
  `--scan-store=db`, a `limit` over 1000 returned 1000 runs without
  `next_before`, so a paginating client stopped early; it now gets the
  cursor.

- **Nightly `mutation` job.** Since 2026-12-01 it ended every night at
  about 85 of the module's 5957 mutants, with the runner shut down
  ("The runner has received a shutdown signal", exit 143): the whole
  module is more than half a day on one runner. Each night now mutates
  a slice of 8 packages that moves with the day of the year, with two
  workers and a 45-minute budget, and still uploads the report. It
  stays report-only.

- **Dashboard buttons did nothing under the CSP.** `serve` sends
  `script-src 'self' 'nonce-…'` without `unsafe-inline`, which blocks
  every `onclick=`/`onchange=`/`onsubmit=` attribute and every `style=`
  attribute; the 41 inline handlers (Cancel of a scan job, Run scan,
  schedules, theme, bulk actions, filters) and the 61 inline styles were
  dead. They are now `data-on*` and `data-style` attributes, wired by a
  nonced script through a delegated listener (no `eval`; arguments
  limited to `event`, `true`, `false` and `this.dataset.*`) and applied
  through the CSSOM. `refreshAudit` and `runDiff` were never exported, so
  the audit filter and the diff form never worked; they are now. A test
  fails on any inline handler or style left in the page and on any
  `data-on*` function the page does not define. Checked in a browser
  against the real CSP.
- **`GET /api/v1/audit/cadence` returned 500 on every call against
  Postgres.** `($1 || ' days')::interval` concatenated an integer
  parameter with text; now `make_interval(days => $1)`. Covered by a new
  integration test.
- **`profinetcm`: a silent UDP port no longer gives a finding** (it is an
  error, like a closed TCP port in the other plugins), and a reply that
  is not DCE/RPC is a low finding (38) without the PROFINET risk and
  impact; it scored high 64 (PITF-117).
- **FAQ: the OIDC answer** said it was not supported; `serve` validates
  a Bearer JWT (RS256/ES256) and maps the `roles`, `groups` or
  `https://elsereno/roles` claim to viewer, operator or admin.

- **`exploit run` sends exactly the bytes it authorised.** The harness
  built the payload once to hash it for the confirm gate and again
  after the gate to return it, so a module whose `Build` was not pure
  (or that later rewrote the slice it returned) could get one payload
  authorised and another sent. `exploits.Run` now calls `Build` once,
  hashes a private copy, authorises that hash and returns that same
  copy. No registered module was shown to be impure; both build
  deterministic 18 and 24 byte payloads.
- **`exploit run` refuses before the gate** a payload that is empty or
  larger than 4096 bytes (`exploits.MaxPayloadBytes`,
  `ErrEmptyPayload`, `ErrPayloadTooLarge`); `exploit dry-run` applies
  the same checks. A context cancelled before the gate builds, audits
  and sends nothing; one cancelled while the gate audits returns the
  cancellation instead of the payload (the `offensive_allowed` row
  stays, nothing is dialled).
- **Manual and cheatsheet exploit examples did not run:** they used a
  lowercase id (`cve-2015-5374`, exit 64: ids are matched as listed),
  port 102 and the wrong device for CVE-2015-5374 (it is SIPROTEC 4 /
  EN100 on UDP/50000).
- **Concurrent dashboard/API/schedule scans no longer add up their
  per-host caps against one device.** Every plugin run of every
  `serve` job built its own scanner and per-host pacer, so with
  `--scan-pool 2` two jobs against the same PLC opened two connections
  to it at once, with no profile and no retries. `serve` now builds one
  `HostPacer` and one rate limiter for the whole process, shared by
  every job. The in-flight cap stays per plugin run; two `serve`
  processes still do not share a budget.
- **`scan --retries -1` panicked** (nil pointer dereference in the
  scanner, reproduced on v2.64.0); a negative `--rate` silently lifted
  the rate cap and a negative `--max-concurrent` was ignored. All
  negative pacing values now exit 64, and the scanner treats a negative
  `MaxRetries` as no retry.

### Changed

- **Narrower CI tokens and pinned images.** Workflows are read-only by
  default and each job names what it writes; `audit` no longer holds
  `security-events: write`, which it never used. Base images are pinned
  by digest in `Dockerfile` and `Dockerfile.goreleaser`, and `benchstat`
  by version. The `GO_VERSION` and `ALPINE_VERSION` build args of
  `Dockerfile` are gone: with a digest they would change nothing.

- **Releases are signed with Cosign v3.** The next release carries
  `checksums.txt.bundle` in the Sigstore bundle format and no longer the
  bare `checksums.txt.sig`: Cosign v3 refuses to sign a blob without
  `--bundle`. Verify with Cosign v3 (v2.6 also needs
  `--new-bundle-format`); published releases are unchanged. A manual run
  of the release workflow now signs and verifies the snapshot checksums.
- **Breaking (offensive build):** the large moves listed under Security
  need `--scope`; scripts that ran them without one now exit 64. The
  write and proxy examples in the docs use IP literals, which `--scope`
  requires for those verbs.
- **Triage reads `auth_state` as a risk factor (higher is worse).**
  `quick_win` asked for `auth_state` ≤ 10, a scale no plugin uses
  (plugins give 90-95 when the service asks for no authentication), so
  no finding was ever a quick win and a critical without authentication
  fell into `strategic`. It now asks for ≥ 90 (`triage.NoAuthThreshold`).
  `explain` dropped its own copy of the rules and uses
  `triage.BucketFindings` like `triage`, the API and the dashboard.
  Bucket counts change: the EXAMPLES scan goes from 0/0/3/3 to 2/0/3/1.

- **Dependencies.** pgx 5.13.0, goose 3.30.2, OpenTelemetry 1.48.0,
  validator 10.30.6, bubbletea 1.3.11, lipgloss 1.1.1 and
  golang.org/x/crypto 0.62.0, with their indirect updates.
- **Dependabot ignores `github.com/charmbracelet/x/exp/teatest`.** The
  module exists only as a pseudo-version of the `charmbracelet/x`
  monorepo; Dependabot mapped it to the root tag `v0.1.0`, which does
  not contain the package, and the weekly gomod job failed with
  `dependency_file_not_resolvable` (30-11, 07-12 and 08-12-2026), so
  the grouped minor/patch PR was not refreshed. Bump it by hand with
  `go get github.com/charmbracelet/x/exp/teatest@latest`.
- **One pacing resolver for every entry point.** `scanner.ResolvePace`
  (profile, config caps, explicit overrides; an unset flag differs from
  an explicit 0) replaces the Cobra-bound resolution, and `scan`,
  `discover`, `serve` and `tui --input` all build their scanner from
  it. `serve` and `tui` gain `--profile`, `--inter-probe-delay` and
  `--max-conns-per-host`; `tui` refuses them without `--input`. Dashboard
  scans now run at the `normal` profile like `scan` (2 retries on a
  timeout, previously 0); the TUI `--input` scan now honours
  `scanner.max_concurrent_*` from the config (previously ignored).
  `serve` prints the pace of its scan jobs at startup.
- **`scanner.HostKey`** keys the per-host budget by the unmapped
  address, so `::ffff:192.0.2.1` and `192.0.2.1` share one budget in
  callers that do not go through `Dedupe` (discover).

### Documentation

- **`WHATSNEW.md`:** a short, user-facing summary per version, linked from
  the README. The README quick install, the Spanish use-case manual and the
  ROADMAP pointed at v1.15.0 as the latest release; they now point at
  v2.64.0 (the manual's plugin count goes from 17 to 37, checked against a
  v2.64.0 build).

## [2.64.0] - 2026-11-08

### Security

- **Audit-chain downgrade closed with strict verification (PITF-108).**
  A local attacker with write access to `~/.elsereno/audit.jsonl` but
  without the vault key could rewrite the unkeyed tail of the chain and
  pass `audit verify-file`. New `audit verify-file --strict` (and
  `audit.VerifyFileKeyedStrict`) rejects any non-keyed entry, giving a
  tamper-proof guarantee over a fully-keyed chain. The misleading
  "tamper-proof" docstring is corrected to state the real tamper-evident
  limit of the unkeyed tail.
- **Postgres TLS gate now requires a verified peer, not just encryption
  (PITF-107).** With `database.tls_required=always`/`auto`, a DSN of
  `sslmode=require` (encrypt, no certificate check) was accepted and
  left the connection MITM-able. The gate now rejects an unverified
  `*tls.Config` (`ErrTLSUnverified`); use `sslmode=verify-full`.
- **`creds-check reuse` no longer ships credentials over unverified TLS
  by default (PITF-107).** The http-basic verb sends the operator's real
  credentials; it now requires `--tls-pin <sha256>` (pins the device
  leaf certificate, works with self-signed) or an explicit
  `--insecure-tls` acknowledgement, and ssh likewise requires the
  acknowledgement.
- **`serve` zeroizes the vault master key on exit.** A `defer vault.Lock`
  covers the graceful-shutdown (first-signal) path, and `memguard.Purge`
  on the second-signal hard-exit path honours the declared "zeroized on
  SIGINT/SIGTERM" invariant.
- **Go toolchain bumped to 1.26.10 for GO-2026-6809** (crypto/x509
  distrusts compromised intermediate certificates). govulncheck reached
  it through the TLS handshake in `plaintext-check`; the stdlib fix lands
  in go1.26.10. `go.mod` `toolchain` and the Dockerfile builder image
  move together; the `go` directive (minimum 1.26.0) is unchanged.
- **Hardening sweep of the audit's low-severity findings
  (PITF-109/110/111).** A malformed line in a `creds-check` secret file
  no longer appears verbatim in the error (line number only, PITF-109).
  The CSP nonce fails the request closed on a `crypto/rand` error instead
  of serving a predictable zero nonce. The Modbus write proxy rejects a
  zero-FC allowlist entry (a blank or `fc: 0` row) instead of treating it
  as a write-everything wildcard, at both the match gate and the loader
  (PITF-111). `dial batch`/`dial wardial` reject an unrecognised
  `--disposition` before it can reach the audit chain. `telemetry.SafeField`
  now escapes backslashes so a literal `\n` cannot be confused with an
  escaped newline. The SSE writer strips CR/LF from the event kind and
  frames every payload line as its own `data:` field, so a stray newline
  cannot inject fields or events. The package docs for `internal/web`
  stopped claiming a cookie/CSRF/login auth layer that is designed but
  not wired (PITF-110); auth today is Bearer-token only.

### Added

- **Port catalogue and IT-port sweep.** `internal/exposure/ports.go`
  catalogues each port with its transport, category
  (it-cleartext/it-encrypted/it-management/ot), secure alternative and
  TLS-check hint. `elsereno discover --it-ports` extends discovery with
  the IT management ports that commonly sit one hop from an OT cell
  (RDP 3389, MSSQL 1433, SSH 22, ...); `elsereno plaintext-check --list-ports`
  prints the catalogue. UDP entries (SNMP 161, TriStation 1502,
  PROFINET-CM 34964, BACnet 47808) carry their own transport, so a UDP
  service is no longer mistaken for the TCP port of the same number
  (PITF-105).
- **TriStation (Triconex SIS) probe**, opt-in UDP 1502, in two modes
  selected by exactly one of `--active`/`--passive`. Active sends TCM
  CONNECT, classifies, then DISCONNECT (no command); `--status` reads
  the CP status (key switch, run state, firmware, project name).
  Passive reads a pcap/pcapng with `--file` and classifies TriStation
  datagrams without touching the network. A hit on a safety
  instrumented system scores critical. Wire format and CRC-16/ARC
  validated against a synthetic capture (`examples/captures/`); the
  plugin registers as `tristation` and stays out of the default sweep.
- **PROFINET-CM probe**, opt-in UDP 34964: a DCE/RPC endpoint-mapper
  lookup that matches `profinet-cm-lookup.nse` byte for byte and
  classifies the reply (device type, order ID, HW/SW revision).
  Spec-grounded, not yet capture-validated; registers as `profinet-cm`.
- **Conpot honeypot detection in the S7 probe.** `s7 probe-identity`
  and `probe-posture` now carry a honeypot verdict built from the
  Conpot default signatures (serial numbers, plant identifiers); a
  strong match flags the target as a likely decoy so findings are not
  read as a real PLC.
- **`scan --vantage <label>`** records the observation point on every
  finding and in the NDJSON and STIX output (STIX adds a
  `vantage:<label>` label), so scans from different network segments
  stay distinguishable. CSV keeps its frozen `csv:v1` contract and
  refuses the flag.
- **Standards traceability for ATT&CK for ICS and IEC 62443-3-3.**
  `elsereno standards --standard <key>` filters the catalogue to one
  framework; `internal/standards` now maps protocols to MITRE ATT&CK
  for ICS (matrix v20, current IDs only, PITF-104) and
  IEC 62443-3-3 system requirements alongside the existing
  NIST SP 800-82r4 mapping.
- **Standards traceability for NIST CSF 2.0 and Cyber-Informed
  Engineering.** Two more catalogues in `internal/standards`, selectable
  with `elsereno standards --standard csf2|cie` and carried in every
  output: NIST CSF 2.0 subcategories (PR.AA-03, PR.AA-05, PR.DS-02,
  PR.PS-01, PR.IR-01), the structure SP 800-82r4 IPD is rebuilt on, and
  the DOE/INL Cyber-Informed Engineering principles (1, 2, 3, 4, 5, 7;
  TriStation carries Consequence-Focused Design first). IDs and names are
  pinned by tests against NIST CSWP 29 and INL/RPT-23-74072 v1.0.
  Findings now carry up to 13 references (TriStation), so the CEF `cs3`
  and syslog `standard` fields are longer.
- **`creds-check reuse`** (offensive build): checks whether credentials
  from your own store (a 0600 file, Vault KV v2 or a JSON endpoint) are
  reused on an OT device's HTTP-Basic or SSH service. It only verifies
  authentication (SSH opens no session and runs no command), gates on a
  baseline unauthenticated probe, needs `--confirm-authorized`, and
  audits every attempt as `offensive_creds_reuse` with a salted
  fingerprint of the password, never the password itself.
- **Pacing profiles for `scan` and `discover`.** `--profile`
  aggressive | normal | safe | fragile sets probes in flight, probes
  per host, a pause between probe starts on one host, an overall rate
  cap and retries. `--inter-probe-delay` and `--max-conns-per-host`
  override the per-host part; explicit flags beat the profile, which
  beats the config. `normal` is the default and keeps the previous
  pace. Each run prints the pace it applies on stderr. The per-host
  pace holds across plugins within one scan, and a retry waits the
  host's pause too, not just the retry backoff. The profile values are
  starting points, not values validated against any vendor's device.

- **`scan --probe-timeout D`** bounds each probe attempt, connect and
  reads together (default 0: each plugin's own 2 to 5 s deadlines). An
  attempt cut short leaves no finding and counts as a retryable
  timeout.

### Changed

- **`discover` is gentler on each host (PITF-112).** It dials one port
  of a host at a time (or `--max-conns-per-host`), in port-major order
  so hosts are visited in turn. Before, its 64 workers took jobs
  host-major and could open about 30 connections to one PLC at once.
  A sweep of one host is slower than before.

### Fixed

- **A cancelled scan stopped only when each probe's IO deadline passed
  (PITF-113).** Plugins set a fixed deadline (2 to 5 s) after dialling
  and ignored the context, so Ctrl-C, a dashboard job cancel or a
  verb's `--timeout` waited for it on every probe in flight. Every
  plugin now closes its connection when the context is done
  (`netutil.CloseOnDone`), and the scanner drops what a probe returns
  after the cancel instead of recording it as a finding.
- **Ctrl-C exited 143, as if it were SIGTERM (PITF-114).** A clean
  completion after the first signal always returned 143; it now
  returns 130 for SIGINT and 143 for SIGTERM.
- `discover` dialled a port declared by several plugins (5007: melsoft
  and slmp) once per plugin and printed it twice. It now dials it once
  and lists every plugin in `protocol_hints`.
- `scripts/audit.sh` failed its sync check on any work branch with a
  commit ("Local main diverged"): it compared HEAD as if it were main.
  On a branch it now fails only when the branch is behind origin/main.

### Documentation

- Security docs said things the code does not do (PITF-114):
  `serve` is not TLS 1.3 only (Go's TLS 1.2 minimum) and sends HSTS
  with `max-age=63072000` on every TLS response; the one-shot
  `vault lock` is a no-op (vault key zeroization on a signal: see
  `serve` under Security);
  `audit verify`, `purge` and `compact` are stubs that exit 69; nothing
  reads `ELSERENO_VAULT_PASSPHRASE`; `database.tls_required` applies to
  the `db` commands, the only ones that open Postgres; `SafeCommand`
  returns an `*exec.Cmd`. Also: `doctor` does not check mlock, the
  redaction hook is wired since 17-10, the outbox worker is not wired,
  the default build has 37 plugins (not 28), and the FAQ's
  plugin-writing steps pointed at `internal/plugins/`.
- Install docs point at v2.63.2: cosign and SLSA verification commands and the public signed image `ghcr.io/robinr00t/elsereno`; the RELEASING snapshot command sets `GITHUB_REPOSITORY`.

## [2.63.2] - 2026-10-19

### Fixed

- **The release image could not build, so v2.63.1 published nothing
  (PITF-103).** goreleaser's `dockers_v2` passes buildx a context that
  holds only the binaries it already built, under `$TARGETPLATFORM/`,
  and the release used the from-source `Dockerfile`, whose
  `COPY go.mod` found nothing. The tag v2.63.1 exists but has no
  GitHub Release, image or signature. The release image now uses
  `Dockerfile.goreleaser`, which copies the default-variant binary into
  the same distroless runtime; `Dockerfile` stays the from-source
  build for `docker build .`. Everything listed under 2.63.1 ships in
  2.63.2.

## [2.63.1] - 2026-10-19 (tagged, never released)

### Added

- **The elSereno logo above the root help.** `elsereno`, `elsereno
  --help` and `elsereno help` start with an ASCII skeleton night
  watchman and his lantern (28 lines, 33 columns; package
  `internal/banner`). Only on a terminal and never with `--quiet`, so
  pipes and scripts that read the help get the same text as before.
  In 24-bit colour when `COLORTERM` says so and `NO_COLOR` and
  `TERM=dumb` do not forbid it; plain ASCII otherwise. Subcommand help
  is unchanged.

### Fixed

- **The release workflow published nothing on a tag push (PITF-102).**
  `release.yml` chose its goreleaser flags with
  `ref_type == 'tag' && '' || '--snapshot ...'`, which always picks
  `--snapshot` in Actions expressions because `''` is falsy: the
  v2.63.0 tag built a snapshot and went green without a release, so
  v2.63.0 was built locally and carries no cosign signature or SLSA
  attestation. The condition is negated, and OpenSSF Scorecard no
  longer runs (and fails) on tag pushes.
- **Docs that still described the old state.** The web threat model
  says the per-token cap only slows one runaway token and that a full
  key map fails open; `SECURITY.md` shows a real audit-chain line
  instead of an invented one with an event that is never emitted;
  the scanner package doc no longer claims a circuit breaker that no
  command wires in; `X-Operator` keys the token limit in every auth
  mode, not only in dev mode (MANUAL, `elsereno.yaml(5)`).

### Tests

- **Rate-limiter gaps closed.** New tests fail if a request stops
  refreshing its bucket (the sweep would hand a capped caller a fresh
  burst), if a full IP map also lifts the token limit, or if the
  100 000-key cap or its boundary changes.

## [2.63.0] - 2026-10-18

### Added

- **Passive OSINT recipe.** `docs/EXAMPLES.md` section 16 shows
  `--input internetdb:` (Shodan InternetDB, no API key): the passive
  lookup, then the active scan of what it returns, behind a scope.
  `examples/run-examples.sh osint` reproduces it; it is the only recipe
  that leaves loopback and never runs by default.
- **Practical examples for every feature.** `docs/EXAMPLES.md` has one
  recipe per feature (configuration, vault and credentials, scope,
  scan, triage and scoring, standards, discover, single-service probes,
  offline Modbus, GOOSE and PROFINET analysis, audit, backup, and the
  dashboard, API and schedules), each with the output the binary gave.
  `examples/run-examples.sh` reproduces all of them against the repo's
  simulators on loopback, with a throwaway HOME. The docs test now
  skips shown output lines such as `elsereno serve: listening ...`.
- **Architecture diagram.** `docs/ARCHITECTURE.md` now has a Mermaid
  data-flow diagram (with a plain-text summary) mapped from the code:
  the CLI `scan` path to stdout, the `serve` path through
  `securityHeaders`, the rate limiter, `browserGuard` and the mux with
  OIDC per route, scan jobs into Postgres and SSE, the audit file and
  `/metrics`. Every box names its package. The same page now says that
  `internal/bus` has no code yet, that `serve` stores each finding with
  one `INSERT` (the batched `pgx.CopyFrom` of ADR-008 is not built) and
  that no command writes the audit chain to Postgres.
- **DNP3 gate decisions in the audit chain.** The offensive DNP3 gate
  audited only the opening of a session: a refusal left no trace beyond
  the reply, and a discard only a stderr line. Now each refusal (with
  the IIN2.0 response, or silent where an outstation would not answer)
  and each discard is a `dnp3_gate_decision` row with its reason, link
  addresses and application function, for the first 20 of a
  connection, and a connection that refused or discarded anything ends
  with one `session_summary` row of its totals (forwarded, refused,
  refused silently, discarded, suppressed), also when the proxy stops.
  Rows go through a bounded queue with one writer, so the gate never
  waits on the audit file; what does not fit is counted in the next
  row's `dropped_before`, and the queue is flushed before the file
  closes. When a flag would have allowed a request, the reason names
  it. New migration 00020 extends the `audit_log` event-type CHECK;
  `audit export` rates the rows as notable. The demo shows the recorded
  refusals. Tests cover the ways a request is not forwarded, the
  per-connection limit, the summary (including when Handle ends on a
  cancelled context), the queue bound, and its flush to disk before the
  audit file closes.

- **Echo regression guard for every plugin (PITF-071).**
  `cmd/elsereno/echo_guard_test.go` probes every registered plugin against a
  loopback echo server and a junk-reply server (TCP and UDP on one port, all
  probes in parallel, about 5 s) and fails the build if a reflected probe
  scores a higher capability than junk. Mutation-checked (removing the atg or
  dnp3 fix makes it fail) and stable across repeated runs in both builds and
  under `-race`. Junk rather than silence is the reference, because several
  plugins legitimately score "no reply" lower than "an unrecognised reply".
  Limits: it cannot catch a plugin whose capability ignores the reply
  (modbus), and it skips plugins that error against a plain loopback server.
- **Opt-in active CoDeSys probe (`codesys-active`).** A new opt-in plugin
  (DefaultPort 0 / OptIn, out of the default sweep) that sends the minimal
  host-independent CoDeSys V3 channel-open PDU (`wire.BuildChannelOpen`) and
  confirms a gateway by its Block-Driver-framed reply, closing the gap for
  gateways that send no plaintext banner. Read-only detection: it opens a
  channel to read the reply, issues no service request, and does not change the
  default `codesys` plugin's banner + magic-recognition posture. The
  channel-open frame (block driver + L3 datagram + L4 channel-open meta, all
  addressing zeroed so it is host-independent) is ported byte for byte from the
  Tenable CODESYS gateway V3 PoC and validated against that reference
  (`wire/channel_test.go`, fixed client id); it is not yet exercised against a
  live 1217 gateway, so the reply is classified by the capture-confirmed Block
  Driver magic. Run with `--plugin codesys-active --target host:1217`. Resolves
  the active-probe half of PITF-068. See `docs/protocols/codesys.md`.
- **New plugin: MELSOFT fingerprint (TCP/5007), real-capture validated.** Adds
  `melsoft`, a read-only fingerprint for MELSOFT, the Mitsubishi GX Works
  engineering protocol, on TCP/5007, the system "MELSOFT communication port
  (TCP/IP)" of a QnUCPU built-in Ethernet port (0x57 request / 0xD7 response
  marker; E71 modules use TCP/5002), distinct from the `slmp` plugin's MC 3E
  frames
  (0x50/0xD0). `BuildGetCPUInfo` sends the fixed 41-byte get-CPU-info request;
  the probe classifies the 0xD7 response and folds the 16-byte CPU model name
  into the finding. Validated byte for byte against a real capture
  (hi-KK/ICS-Protocol-identify, a real MELSEC Q-series CPU, model Q03UDECPU),
  cross-checked with the plcscan `melsecq-discover.nse` shipped alongside it.
  CVE enrichment reuses `cve.ForSLMP` (shared MELSEC-model map). Fail-closed
  proxy; fingerprint-only. It complements `slmp`, which sends MC-3E frames on
  5007, where a built-in port answers MELSOFT. Evidence: 5007 is confirmed in
  Mitsubishi's QnUCPU built-in Ethernet manual (SH(NA)-080811ENG, Appendix 2);
  5002 for E71 modules in the LJ71E71 manual; SLMP's port is user-configured.
  See
  `docs/protocols/melsoft.md`.
- **ProConOS fingerprint validated against a real capture:** the `proconos/wire`
  classifier now has a real-capture test (`hi-KK/ICS-Protocol-identify`
  `ProConOs协议识别.pcapng`, TCP/20547, a real ProConOS V4.2.0214 / QuickMix
  runtime). `BuildHello` equals the capture's client request byte for byte
  (`cc01000b4002000047ee`), and `Classify` accepts the real 0xcc response via
  both the signature and the ProConOS banner fallback. No bug; this confirms the
  PITF-069 fix on real bytes and promotes ProConOS from spec/reference
  cross-check to real-capture validated. The capture is cross-checked against the
  DigitalBond Redpoint `proconos-info.nse` shipped in the same repo. (The repo's
  "Mitsubishi Q" capture turned out to be the MELSOFT protocol on TCP/5007, not
  SLMP 3E, so SLMP still has no public byte-capture.) See `docs/parser-validation.md`.
- **CVE enrichment for GE-SRTP and SLMP (NVD-verified):** `internal/cve` gains
  `ForGESRTP` and `ForSLMP`, wired into the `gesrtp` and `slmp` findings the
  same way `ForFINS` is. When the probe reads a device model, a matching family
  now raises `cve_exposure` from a qualitative baseline to a real-CVE score and
  records the ids in the note. GE-SRTP: attribution is keyed on the CPU model
  each advisory names, per CVE: RX3i CPE305/310/330/400 and CRU320 map to
  CVE-2018-8867 (7.5, improper input validation) + CVE-2019-13524 (7.5, remote
  halt-mode DoS); RX3i CPE100/115/302/410 to CVE-2019-13524 only; RSTi-EP
  CPE100 and RXi CPU320 to CVE-2018-8867 only. Family-only hints
  ("PACSystems", "PACSystems_RX3i"), the RX7i, RX3i CPUs neither advisory
  lists (CPU310, CPL410), Series 90 and VersaMax are deliberately not
  attributed. SLMP: an iQ-F/FX5 CPU maps to CVE-2025-7731 (7.5, cleartext SLMP
  credential intercept) + CVE-2024-8403 (7.5, FX5-ENET DoS), an iQ-R ("R" +
  digit) CPU to CVE-2020-5668 (7.5, DoS); classic Q/L/legacy FX get the
  baseline only. Every id was verified one-by-one against the NVD REST API.
  These are two of the six families whose fabricated ids were purged in
  PITF-070; they were the two with real, attributable device CVEs. See
  `docs/parser-validation.md` and PITF-070.
- **M-Bus/TCP parser validated against a real meter frame:** `ParseRSPUD`
  is now cross-checked byte for byte against a real Itron/ACW CYBLE water
  meter RSP_UD telegram (from the rscada/libmbus test corpus): the
  0x68 LL 0x68 long-frame framing, the length + checksum checks, and the
  variable-data header (ID 9011523, manufacturer "ACW", version 20, medium
  Water) all decode correctly. No bug; M-Bus/TCP moves from reference-impl
  cross-check to real-frame validated. See `docs/parser-validation.md`.
- **SV (Sampled Values) parser validated against a real capture:** the
  IEC 61850-9-2 path of `goose.Dissect` is now cross-checked byte for byte
  against a real SV publisher frame (mgadelha/Sampled_Values
  `SV_Normal_Traffic.cap`): the 802.1Q + 0x88BA demux and the savPdu BER
  nesting (savPdu -> seqOfASDU -> ASDU: svID "4001", smpCnt, confRev,
  smpSynch) all decode correctly. No bug; it was previously fixture-only.
  With this, both IEC 61850 substation-bus protocols (GOOSE + SV) are
  real-capture validated. See `docs/parser-validation.md`.
- **Niagara Fox banner classifier validated against a real capture:** the
  Fox probe now has a real-capture test (w3h/icsmaster `fox_info.pcap`): it
  classifies a real Tridium Niagara station's "fox a 0 -1 fox hello" +
  {fox.version=...} server banner as Fox. See `docs/parser-validation.md`.
- **TwinCAT ADS parser validated against a real capture:** the ADS
  ReadDeviceInfo parser (`twincat/wire.ParseDeviceInfo`) is now
  cross-checked byte for byte against a real TwinCAT 2 runtime response
  (w3h/icsmaster `beckoffiplinktc3.pcapng`, "PLC Server" v2.11.2103): the
  AMS/TCP framing, the AMS routing header, and the payload (error code,
  version triple, 16-byte device name) all decode correctly. No bug; this
  also confirms on real bytes that the device name is 16 bytes (the stale
  doc comment fixed earlier said 24). TwinCAT moves from spec cross-check
  to real-capture validated. See `docs/parser-validation.md`.
- **PROFINET DCP parser validated against a real capture:** the DCP decoder
  (`profinet.DecodeDCP` + `ParseIdentifyResponse`) is now cross-checked byte
  for byte against a real DCP Identify response (w3h/icsmaster
  `ChangeIPUsingDCP.pcap`, station "X208-BORD"): the DCP RT header, the TLV
  block walk, and the flattened fields (NameOfStation, VendorID, DeviceID,
  DeviceRole, IP / Subnet / Gateway) all decode correctly. No bug found;
  the parser was previously exercised only by hand-built fixtures. See
  `docs/parser-validation.md`.
- **GOOSE parser validated against a real capture:** the IEC 61850-8-1
  GOOSE dissector (`goose.Dissect`) is now cross-checked byte for byte
  against a real GE F650 relay heartbeat frame (w3h/icsmaster
  `GOOSE.pcap`): EtherType demux, the reserved APPID/Length header and the
  BER-TLV APDU fields (gocbRef / timeAllowedToLive / datSet / goID / stNum
  / sqNum / confRev / numDatSetEntries) all decode correctly. No bug found;
  the parser was previously exercised only by hand-built fixtures. The SV
  (Sampled Values) path remains fixture-only. See
  `docs/parser-validation.md`.
- **Weak-TLS posture check in `plaintext-check` (NIST SP 800-82 r4 Table
  16):** when a service negotiates TLS, the check now also confirms whether
  it still accepts the deprecated TLS 1.0 / 1.1 versions (each with a
  version-pinned handshake, because a modern negotiated version does not
  mean an obsolete one is refused) and whether its certificate has expired.
  Either is reported as `weak_tls` (with `deprecated_tls` / `cert_expired`
  detail) and evidences the Table 16 "substandard" encryption condition.
  Read-only: at most three short handshakes, no payload, peer never
  trusted. `internal/exposure/cleartext.go`,
  `docs/standards/nist-sp800-82r4.md`.
- **IAX2 parser validated against a real capture:** the full-frame header
  parser (`iax2/wire`) and the `NEW` the probe sends are now cross-checked
  byte for byte against a real incoming NEW frame from the Wireshark
  `IAX2_incoming_call` sample (F-bit, 15-bit call-number masks, big-endian
  timestamp, FrameType/Subclass offsets). No bug found: the parser was
  already correct. The single-packet capture carries no reply, so the
  ACCEPT/AUTHREQ/REJECT subclass constants stay spec-grounded. See
  `docs/parser-validation.md`.
- **OPC UA anonymous-access probe (`opcua probe-anon`, default build):**
  active read-only recon that confirms whether an anonymous OPC UA
  session actually opens, not just that a `SecurityMode=None` endpoint is
  advertised. It drives the full handshake (HELLO -> OpenSecureChannel
  None -> GetEndpoints for the anonymous PolicyId -> CreateSession ->
  ActivateSession Anonymous) and reports `SessionOpened` when the final
  ServiceResult is Good. Never reads or writes the address space. The
  session-establishment wire (OPN/CreateSession/ActivateSession encode +
  decode, anonymous PolicyId extraction) was built from scratch and
  validated piece by piece against a real captured `SecurityPolicy#None`
  session (parsers, and the end-to-end client, tested against real
  captured responses). Idea from the `-probe-anon` check in
  chrisdinozzi/opcua-recon. The writeable-tag walk (Browse + Read
  UserAccessLevel) remains a backlog follow-up. See
  `docs/protocols/opcua.md`.
- **MQTT broker exposure probe (`mqtt` plugin, default build):** a
  read-only fingerprint on 1883 (8883 over TLS) for the dominant OT-to-IT
  / Unified-Namespace bus. It sends an anonymous MQTT 3.1.1 CONNECT and,
  only if that is accepted, one wildcard `#` SUBSCRIBE, then briefly reads
  PUBLISH traffic to detect the Sparkplug B namespace (`spBv1.0/...`). It
  never PUBLISHes. Anonymous access, read-everything wildcard, and live
  Sparkplug data each raise the score. CONNECT/CONNACK/SUBSCRIBE/SUBACK
  parsed from scratch in `internal/protocols/mqtt/wire/`. See
  `docs/protocols/mqtt.md`.
- **Modbus/TCP passive monitor (`modbus monitor --file`, default build):**
  the read-only counterpart to the write-gate. It consumes a capture (one
  hex MBAP+PDU per line) and flags the mutations that crossed the link:
  `write_observed` (any state-changing FC, address/value decoded for
  single/multiple writes), `dangerous_diagnostic` (FC 8 restart /
  force-listen-only / clear-counters), and `exception_observed`. Modbus
  authenticates nothing, so every write is a reportable exposure event.
  Mirrors the GOOSE/SV monitor's "watch the line, flag the mutations"
  shape. `--json` for NDJSON. See `docs/protocols/modbus.md`.
- **GOOSE/SV live L2 capture (`goose monitor --iface`, Linux):** the
  passive spoofing monitor now sniffs a live interface, not just an
  offline `--file`. It opens a receive-only `AF_PACKET` raw socket
  (`ETH_P_ALL`, filtered to GOOSE/SV by the dissector; needs
  `CAP_NET_RAW`) and feeds each frame through the same anomaly detector.
  It never transmits. `--count N` bounds the run; otherwise it runs
  until Ctrl-C (context-cancelled). The socket layer is `//go:build
  linux` with a stub elsewhere that errors cleanly pointing back to
  `--file`, mirroring the sandbox platform split. No new dependency
  (uses `golang.org/x/sys/unix`, already vendored). See
  `docs/protocols/goose.md`.
- **IEC 61850 GOOSE/SV passive spoofing monitor (default build):** an
  offline L2 dissector (`goose decode`) + anomaly monitor
  (`goose monitor`) for the substation bus. GOOSE (EtherType 0x88B8)
  and Sampled Values (0x88BA) are parsed from captured Ethernet frames
  (802.1Q handled); the monitor keys per publisher (goID / gocbRef /
  svID) and flags the GOOSE-spoofing tells: stNum jump (the canonical
  high-stNum override that forges a breaker trip), stNum regression
  (replay), the simulation/test bit, ndsCom, confRev change, sqNum
  stall, and SV smpCnt regression. Like `profinet`, it is offline
  (tcpdump/tshark in, no socket); live L2 capture stays vNext. `--json`
  emits NDJSON for a SIEM. See `docs/protocols/goose.md` and
  `scripts/demo-goose-monitor.sh`.
- **OPC UA HTTPS write-gated proxy (`-tags offensive`):** extends the
  write-gate to the OPC UA HTTPS binary binding (Part 6 §7.4), where a
  UA service request rides as a bare UA-Binary HTTP POST body (TypeId
  at offset 0, no `opc.tcp` SecureChannel framing). Operator-usable via
  `write opcuahttps proxy-dry-run` + `proxy listen --plugin opcuahttps`,
  with the same service-TypeID + per-NodeId (numeric + String/GUID/
  ByteString) + per-CallMethod allowlist as the OPC UA TCP gate. Reads
  pass; `WriteRequest 673` / `CallRequest 704` are default-deny;
  refusals are a UA `ServiceFault` (`BadUserAccessDenied`) in an HTTP
  200 body. The token is transport-scoped (protocol `opcuahttps`), so
  an `opcua` TCP token does not authorise HTTPS writes. TLS is a
  deployment concern (terminate in front / plaintext upstream), same as
  the `pbxhttp` gate. New `wire.ServiceTypeIDHTTPS` /
  `WriteRequestAllNodesRichHTTPS` / `CallRequestAllMethodsHTTPS` splice
  a 16-byte prefix so the validated `opc.tcp` parsers are reused
  unchanged. Recording (`--record`) supported. See
  `docs/protocols/opcuahttps.md`.
- **`elsereno audit export` (SIEM):** reads the file-backed audit chain
  and emits each entry as ArcSight CEF (`--format cef`), RFC 5424
  syslog (`--format syslog`), or the raw JSON record (`ndjson`), with
  `--event-type` and `--since` filters. Closes the loop for the DNP3
  `dnp3_iin_alert` detection (and every other audit event): pipe
  `audit export --event-type dnp3_iin_alert --format cef` to a
  collector to land the response-path IIN alerts in a SOC. Read-only,
  no vault needed; it reformats, it does not verify (use `verify-file`).
- **DNP3 write-gated proxy wired + deepened (`-tags offensive`):** the
  DNP3 handler is now operator-usable (`write dnp3 proxy-dry-run` +
  `proxy listen --plugin dnp3`), and gates on four dimensions: the
  application function code (`--dnp3-app-fc`), the Control Relay Output
  Block by `(point-index range, control-code)` (`--dnp3-control`, so a
  LATCH on points 5-8 can pass while TRIP `0x81` / CLOSE `0x41` are
  refused), the g41 Analog Output Block by `(point-index range, value
  window)` (`--dnp3-analog index=10-12;min=0;max=50` clamps a setpoint,
  refusing a value that would drive the actuator past the window), the
  destination link address (broadcast `0xFFFD-0xFFFF` controls always
  refused), and the master↔outstation link-address pin (`--dnp3-link`).
  Reads always pass. Every dimension binds into the confirm-token. Built on the validated public dissector surface
  (IEEE 1815-2012, Wireshark `packet-dnp3.c`, ICSNPP-DNP3), refusal is a
  well-formed `IIN2 FUNC_NOT_SUPP` with correct DNP3 CRCs (poly 0x3D65).
  New `simulators/dnp3` + `scripts/demo-dnp3-proxy.sh`;
  `docs/protocols/dnp3.md` gains an attack-technique playbook.
- **DNP3 response-path IIN monitor (`-tags offensive`):** the proxy now
  reads the outstation->master reply, not just the request. It raises a
  `state_change` alert on the Device Restart / Device Trouble / Config
  Corrupt IIN bits, and one `error_burst` alert when Function-not-
  supported / Object-unknown / Parameter-error responses cross a
  threshold (enumeration / fuzzing). Observation is verbatim-forward-
  first and fails open on a framing desync, so the master's stream is
  never delayed; a run of identical state-changes de-dups to one alert.
  Each alert is logged and recorded in the tamper-evident audit chain
  as a `dnp3_iin_alert` row (new audit event_type, migration 00019, first
  numbered 00005: PITF-084), so
  it reaches the dashboard / SSE feed; an `OnIIN` callback can override.
- **Legacy-ICS write-gated proxies (`-tags offensive`):** FINS
  (`finsudp`, Omron, UDP/9600), SLMP (MELSEC, TCP/5007), GE-SRTP
  (GE/Emerson PACSystems, TCP/18245), CoDeSys v3 (TCP/1217+11740), and
  Red Lion Crimson v3 (TCP/789). Each classifies traffic at wire level
  and admits a mutating command only via an operator allowlist, behind
  the ADR-039 triple-confirm fence, on validated public dissectors (no
  fabricated wire). Refusal is protocol-native where one exists (FINS
  end code `0x2101`, SLMP `0xC059`) and fail-closed connection-drop
  otherwise (GE-SRTP, CoDeSys, Red Lion).
- **Allowlist scoping flags:** `--fins-command MRC:SRC` (+ `--fins-area`),
  `--slmp-command` (+ `--slmp-device`), `--gesrtp-service`,
  `--codesys-command SERVICE:CMD`, `--redlion-type`; each with a
  matching `write <plugin> proxy-dry-run` token-mint verb.
- **UDP proxy transport (`proxy.Options.Network`):** the proxy framework
  now drives datagram protocols (finsudp UDP/9600, iax2 UDP/4569) with
  per-source-address sessions and an idle watchdog.
- **OPC UA HTTPS deep fingerprint:** the `opcuahttps` plugin (TCP/4843)
  now POSTs a real GetEndpointsRequest and parses the
  EndpointDescription list (Part 6 §7.4 binding). A `SecurityMode=None`
  endpoint (anonymous, unencrypted UA access) raises the exposure /
  auth_state factors. Codec in `internal/protocols/opcua/wire`.
- **`elsereno fingerprint probe --plugin <name> --target host:port`:** a
  live single-target fingerprint with one named plugin (closes the gap
  that `scan` is a banner sweep and `fingerprint validate` is offline).
- **BinaryEdge attack-surface input:** `--input binaryedge:<query>`
  (API key via `--api-creds-file`, like Shodan/Censys).
- **End-to-end demos + simulators:** `scripts/demo-{fins,slmp,gesrtp,codesys,redlion,opcua,modbus}-proxy.sh`
  (write-gates) and `scripts/demo-opcua-https-fingerprint.sh`, each
  against a bundled simulator under `simulators/`.
- **Modbus FC 8 Diagnostics sub-function gate (`-tags offensive`):** the
  write-gated proxy now classifies the 16-bit FC 8 sub-function.
  Read/echo/counter sub-functions forward; the mutating ones (0x01
  Restart, 0x03 Change ASCII Delimiter, 0x04 Force Listen Only, 0x0A
  Clear Counters, 0x14 Clear Overrun) and any reserved value are
  default-denied. `--diag-subfunction` (and the allow-file
  `diag_subfunctions:`) opens a specific one, bound into the
  confirm-token. `docs/protocols/modbus.md` gains an attack-technique
  playbook mapping each Modbus abuse to the gate's response.

### Security

- **A full rate-limit map no longer locks operators out (PITF-100).**
  Each map of `serve`'s limiter holds at most 100,000 keys, and a full
  map refused every key it did not hold. The token is counted before
  authentication, so anyone without credentials could fill the token map
  with made-up Bearer values and every new operator got 429. A full map
  now lets a key it does not hold through without that one limit; keys
  already in it keep theirs. The docs (MANUAL, SECURITY,
  `elsereno-security(7)`, `elsereno.yaml(5)`, the security panel) no
  longer say the token cap protects a deployment behind a same-host
  reverse proxy: every client then arrives from exempt loopback, so the
  rate limit belongs in that proxy. New tests cover refill with a fake
  clock, a request without a token, caps of zero or below, and the sweep
  of idle tokens.
- **`serve` refuses requests a web page could send without the operator
  meaning to (PITF-092).** In dev mode (loopback bind, no OIDC, the
  default) the API has no authentication and no CSRF protection, so any
  page open in the operator's browser could POST to `127.0.0.1:8787` and
  queue scans or create and change schedules (a `text/plain` POST reached
  the handlers), and a hostile name resolved to 127.0.0.1 (DNS rebinding)
  could also delete them and read the API. A browser guard in front of
  every route now refuses, on a loopback bind, a `Host` that is not a
  loopback name (421); writes (anything but GET, HEAD and OPTIONS) whose
  `Origin` is another origin or whose `Sec-Fetch-Site` is not
  `same-origin`/`none` (403); and writes whose body or `Content-Type` is
  anything but JSON or NDJSON, which covers everything a page can send
  without a CORS preflight (415); a bodyless write carries no
  `Content-Type`, or a JSON or NDJSON one. The CLI, curl with JSON or NDJSON and the
  dashboard keep working (bodyless POST and DELETE from the CLI too).
  `curl -d` without `-H 'Content-Type: application/json'` now gets 415.
  This is not authentication: any local process can still call the API
  in dev mode, and with OIDC the read-only routes listed in SECURITY stay
  open. The security panel reports it, and `internal/web/middleware`'s
  doc no longer describes middleware that does not exist. The MANUAL's
  Nginx recipe (a loopback `serve` behind a reverse proxy) is gone: the
  guard answers it 421/403, and it exposed dev mode without
  authentication to the network anyway; use `--tls-cert` with OIDC. Dashboard scans
  do not run today (nothing feeds the worker pool), so before this the
  reach was queued jobs and schedule changes, not traffic; the guard has
  to be in place before they do.

- **Eleven newly published vulnerabilities patched: `golang.org/x/net`
  v0.60.0 and toolchain go1.26.9.** The scheduled `supply-chain` runs
  failed from 2026-10-09 (OSV-Scanner), the `audit` runs from
  2026-10-12, and the first `ci` runs on `main`, on 2026-10-14, failed
  in `sec`. GO-2026-6603, -6610, -6611, -6612 and -6617 are in
  `golang.org/x/net` v0.59.0 (fixed in v0.60.0) and reachable from the
  code; they also sit in the HTTP/2 copy bundled in Go 1.26.6's
  `net/http`, so x/net alone would not close them. The `audit`
  workflow, which builds with the `go.mod` toolchain, also reported
  GO-2026-6599, -6600, -6605, -6607, -6608 and -6613 in the Go 1.26.6
  standard library (fixed in 1.26.9; its log listed only ten of the
  eleven, because `audit.sh` cuts the list at 20 lines). `go.mod` now
  requires x/net v0.60.0 and pins `toolchain go1.26.9`, and the
  Dockerfile builds on `golang:1.26.9-alpine3.24`. govulncheck now finds
  0 vulnerabilities affecting the code, in both builds; GO-2026-5932 in
  `golang.org/x/crypto` v0.57.0 has no fix and is not called. The rest
  of Dependabot's grouped update (`RobinR00T/elSereno#38`) is left to
  that PR.

- **DNP3 gate refusal: the right IIN bit and the request's sequence
  (PITF-083).** The refusal the offensive gate sends for a blocked
  request set `IIN2` `0x04`, which is IIN2.2 "parameter error", while
  code, docs and demo called it "function not supported" (IIN2.0,
  `0x01`, as the repo's own `wire.IIN2FuncNotSupp` defines). And it
  always carried application sequence 0: an outstation answers with the
  request's sequence (opendnp3 `OContext::RespondToNonReadRequest`) and
  an opendnp3 master ignores a response whose sequence differs
  ("Response with bad sequence"), so such a master saw the refusal only
  for requests numbered 0 and otherwise timed out. Now IIN2.0 and the
  request's sequence. The refusal also went to requests no outstation
  ever answers; now a refused broadcast or NO-ACK request (Direct
  Operate No Ack, the "No Ack" freezes, Authentication Request No Ack;
  AN2013-004b footnote (a)), an application Confirm or other message
  with UNS set (a confirmation, not a request: the note's Table 2), and
  a fragment without an application header get no reply. A refused Confirm is thus
  dropped silently; whether to forward Confirms is left open. The
  DNP3 simulator's outstation had the same faults (it answered
  everything with sequence 0) and now behaves like the note. Found
  cross-checking the gate against AN2013-004b's IIN table and its
  independent audit; mutation-checked.
- **DNP3 gate: judge the whole request, not its first part (PITF-082).**
  The offensive gate's CROB and analog scope read only the first object
  header of a control, so a Direct Operate carrying an allowed LATCH on
  point 5 and a TRIP on point 7 in a second header passed whole. And it
  judged each link frame on its own, reading the application function at
  the same offset of every transport segment: a continuation segment
  starting with a g12v1 header put its variation octet (0x01) there, was
  taken for a Read and passed, so a Direct Operate split in two reached
  the outstation with only its first segment checked. Both reproduced
  against the gate's own forwarding path; not tested against a real
  outstation. Now `wire.ExtractControlObjects` walks every header (an
  unscoped object type, a malformed header or left-over octets refuse),
  and the gate holds a multi-segment request until its last segment,
  then forwards or refuses it whole; header-only link frames between
  segments still pass, orphan, out-of-sequence or other-address-pair
  continuations and requests above 2048 application octets are
  discarded. Only a Read may span several segments: the gate cannot know
  which segments the outstation's link layer accepts, and if it drops
  one, two requests can join into one the gate never judged (found by
  the audit of the first version of this fix). A control or write too
  long for one frame (about 249 application octets) now has to be sent
  as several requests. The response-path IIN monitor now inspects only
  first segments, so a continuation can no longer raise a false Device
  Restart alert. Limit: a master that wants a link confirmation of each
  segment of a multi-segment Read times out. Also: a g12v1 or g41
  start-stop range ending at index 0xFFFF is parsed instead of failing.
  Mutation-checked: the old gate fails all three new tests, and each
  reassembly rule has a test that fails without it. Found by the
  independent audit of PITF-081.
- **DNP3: both proxies now validate frames before classifying them
  (PITF-081).** Neither the default write-ban nor the offensive gate
  checked a frame from the master side against the DNP Users Group's
  AN2013-004b "Validation of Incoming DNP3 Data", Table 1. Both
  forwarded every PRM=0 frame and the link functions 2 and 9 (the
  offensive gate also 0) with whatever body they carried: a Direct
  Operate TRIP inside a frame with control `0x84` (a secondary function
  that does not exist) skipped the four layers of the offensive gate,
  served by `proxy listen`, even with an empty allowlist, and crossed
  the default write-ban handler. No command serves that handler yet
  (`elsereno proxy` is a stub in the default build), so its half of the
  fix is hardening of library code; the gate's half is live. A conformant outstation
  discards such a frame; whether a given stack acts on it was not tested.
  Now `wire.ReadFrame` + `wire.CheckToOutstation` run first. An invalid
  header (start octets, LENGTH below 5, header CRC) is skipped octet by
  octet until the next valid one, as the note prescribes. An invalid
  PRM/FCV/function combination, data on a frame that must be
  header-only, user data without data, a reserved destination
  (`0xFFF0-0xFFFB`) or source (`0xFFF0-0xFFFF`), anything but user data
  to a broadcast address, or a bad block CRC is discarded without a
  reply (the offensive gate logs the reason, rate-limited). The
  classifier also stops treating every PRM=0 function as a read, and
  `--dnp3-primary` accepts only the user-data functions 3 and 4 (0, 2
  and 9 always pass, and any other is not defined by IEEE 1815-2012; a
  list holding only those used to refuse every user-data frame, Read
  included). Tests per Table 1 row, resync, a fuzz
  target, and a mutation check on both proxies.

  **Behaviour changes, none for a conformant master** (checked against
  the note's Figure 1: ACK `0x80`/`0x90`, NACK, LINK_STATUS `0x8B`,
  NOT SUPPORTED, Reset Link `0xC0`, Test Link `0xD2`/`0xF2`, Confirmed
  Data `0xD3`/`0xF3`, Unconfirmed Data `0xC4` and Request Link Status
  `0xC9` still pass). Now discarded without a reply: Reset of User
  Process (`0xC1`, was refused), Test Link with FCV=0 (`0xC2`, was
  forwarded), Confirmed User Data with FCV=0 (`0xC3`; the gate used to
  pass a Read inside it), Unconfirmed User Data or Request Link Status
  with FCV=1 (`0xD4`, `0xD9`), Reset Link with FCV=1 (`0xD0`), user data
  with no data (was refused), a secondary frame with bit 5 set, frames
  to reserved addresses or non-user-data to broadcast (were forwarded),
  and in the offensive gate a bad block CRC (was refused). Bad start
  octets no longer end the session (resync instead), and a bad header
  CRC, which neither proxy checked, now gets the header skipped too.
  The DNP3 page also stops calling the probe "invisible": 101 Request Link Status frames to 101 link
  addresses is the link-address sweep a DNP3-aware IDS flags (ATT&CK for
  ICS T0840).
- **DNP3 gate: confirm-token now binds the full allowlist + correct
  framing.** The DNP3 session hash previously bound only the link-layer
  primary function codes, so the application-FC allowlist (the thing
  that actually opens a Write / Operate) was not covered by the token;
  it now binds the app-FC, CROB, link-pin and primary dimensions
  (empty ones fold out for backwards-compatible tokens). The forwarder
  also read `Length-5` user-data octets without accounting for the
  per-16-octet block CRCs on the wire, mis-framing any real user-data
  frame; it now reads the full block-CRC-framed body, verifies every
  block CRC, and fails closed on a mismatch.
- **Modbus FC 8 Diagnostics no longer permissive:** the offensive
  write-gate previously forwarded every FC 8 sub-function, so Force
  Listen Only (0x04, silences the slave), Clear Counters (0x0A,
  anti-forensic) and Restart (0x01) bypassed the allowlist. FC 8 is now
  default-deny for mutating/reserved sub-functions; the read/counter set
  still forwards. Operators who relied on an unlisted FC 8 write must add
  `--diag-subfunction`. Backwards-compatible: tokens without a diag
  allowlist keep their existing hash.

- **OPC UA GetEndpoints decoder (DoS):** bounded the `DiagnosticInfo`
  recursion. A hostile response chaining the innerDiagnosticInfo bit on
  every byte could drive unbounded recursion and exhaust the stack when
  fingerprinting an untrusted host. Now capped (fail-closed) with a
  regression test; found by fuzzing.
- **CoDeSys write-gate bypass:** the stream gate could forward a lone
  trailing first-magic byte (`0x55`/`0x75`), so an L7 magic split across
  two TCP segments slipped through unclassified. The gate now holds back
  any suffix that is a magic prefix. Also fixed an O(N²) re-scan of the
  reassembly buffer. Found by fuzzing.

### Fixed

- **`doctor` no longer says scan needs nmap or root.** It warned
  "scan requires nmap >= 7.80" and "use nmap -sT for unprivileged
  scans", but elsereno never runs nmap and its probes use ordinary
  TCP/UDP sockets. Both checks are now `[SKIP]` with a message that
  says so (only `goose monitor --iface` needs CAP_NET_RAW). The MANUAL,
  INSTALL and `elsereno(1)` no longer say doctor validates the config
  or reaches Postgres or the vault: it runs six local checks.
- **Install docs point at releases that exist.** INSTALL used v1.49.0
  file names (no such release) and promised cosign signatures; before
  this release the newest GitHub Release with binaries was v2.37.0, its
  files are named `elsereno_<version>_linux_amd64.deb` and so on, and
  only v1.0.0 and v1.0.1 are signed. INSTALL and the MANUAL now use the
  v2.63.0 assets. The MANUAL's macOS tarball URL had no version in
  the file name and its Fedora example used `x86_64` where the asset
  says `amd64`; there is no Homebrew tap.
- **Doc errata from the audit, medium and low.** `elsereno(1)` lists
  the real `audit` subcommands (it named show, import and rebase,
  which do not exist), the `config` subcommands, `binaryedge:` and
  ten verbs it left out (fingerprint, goose, modbus, opcua,
  plaintext-check, profinet, s7, schedule, standards, tui). The MANUAL
  documents `modbus monitor` (section 7.26, output from the binary),
  says `audit verify`, `compact` and `purge` exit 69 without doing
  anything, adds `audit export` and the missing flags of scan,
  discover, backup, fingerprint, tui and api, and describes tui
  `--rate` as events per second. `examples/elsereno.yaml` no longer
  says it holds only non-default keys. The old manual's diagram (md
  and docx), ROADMAP and the threat model no longer claim batched
  `pgx.CopyFrom` or a Postgres audit writer. Commit counts past
  v2.62.0 are no longer hard-coded.
- **Docs no longer claim vault and creds verbs are audited.**
  `docs/SECURITY.md` listed an audit event for `vault init/unlock/lock`
  and `creds store/rotate/show --reveal/purge`; the event types exist
  but no command emits them, and the table now says so. `creds show`
  said `(audited)` in its help, its hint and its `--reveal` flag, and
  the MANUAL said the reveal wrote an audit entry: all now say it only
  prints a stderr notice and is not in the audit chain yet.
- **The production `serve` example in the MANUAL now passes
  `--config` and says a non-loopback bind needs `auth.oidc`**
  (issuer, audience, jwks_url); without it `serve` exits 64.
- **The architecture diagram no longer puts a circuit breaker in the
  scanner.** `scanner.CircuitBreaker` exists but nothing wires it; the
  box and the package table now say retries.
- **`scan --help` named five of the seven providers.** `binaryedge:`
  and `internetdb:` (with its `file:` and `-` forms) were accepted but
  not listed; `--api-creds-file` now says internetdb needs no key.
- **An empty provider answer was blamed on the scope.** An InternetDB
  IP with no data made `scan` exit 66 with "no targets after scope
  filter", even with no `--scope`. It now says `--input ... gave no
  targets`; the scope message stays for targets a scope dropped.
- **InternetDB examples that could not work.** The MANUAL said
  `internetdb:` took a CIDR (it takes one IP, `file:` or `-`, and a
  CIDR exits 65); INSTALL, the dashboard placeholders and a code
  comment passed one. README and the cheat sheet looked up public
  third-party addresses; they now use the documentation range
  192.0.2.0/24.

- **Docs no longer claim batched `pgx.CopyFrom` or a Postgres audit
  writer.** `.context/_quickref.md`, `.context/conventions.md`,
  `CLAUDE.md`, `docs/FAQ.md` and `internal/bus/doc.go` now say what is
  built: `serve` stores each finding with one `INSERT`
  (`internal/repo/runwriter.go`) and the audit chain lives in
  `~/.elsereno/audit.jsonl`. ADR-008 keeps its decision with a
  "not built" status note.

- **`serve` enforced no rate limit: `web.rate_limit_per_min_ip` and
  `web.rate_limit_per_min_token` were accepted and read by nothing
  (PITF-100).** `NewServer` now wraps the handler tree in a token bucket
  per client IP (100/min by default, loopback exempt, `X-Forwarded-For`
  ignored) and per Bearer token or, in dev mode, `X-Operator` name
  (300/min, loopback included). Over either cap the reply is 429 with
  `Retry-After: 60` and the security headers; a refusal by either bucket
  does not spend the other, and a caller over its IP cap never creates a
  token bucket; IPv6 clients count by /64; token keys are stored as
  SHA-256, each map holds at most 100 000 keys (a full map refuses new
  ones) and idle buckets are swept once a minute; `/healthz` and
  `/readyz` are never limited; 0 turns a cap off. `serve` prints the caps at startup,
  and the security panel gains a "Rate limits" row. Checked against the
  binary: with `rate_limit_per_min_token: 3`, four calls with the same
  `X-Operator` give 200 200 200 429, another operator still gets 200.
  The MANUAL, `elsereno.yaml(5)`, `elsereno-security(7)` and SECURITY say
  so; the MANUAL FAQ also stops saying there is no OIDC (there is since
  v2.59) and no scan rate limit (`scan --rate` exists).

- **The Docker recipes for `serve` could not work.** INSTALL taught
  `docker run -p 8787:8787 ... serve`, but `serve` binds `127.0.0.1`,
  which inside a container is the container's own loopback: the host got
  an empty reply. The MANUAL compose had the same problem, a healthcheck
  calling `curl` (the distroless image has none) and no vault mounted,
  and its Kubernetes manifest also bound loopback. INSTALL and the
  MANUAL now carry a recipe tested with Docker Desktop (bind `0.0.0.0`,
  TLS, `--i-know-what-im-doing`, OIDC, the vault mounted with `--user`
  and `HOME=/data`), say there is no public image (an anonymous pull of
  `ghcr.io/robinr00t/elsereno` answers `denied`) and build it locally,
  and replace the Kubernetes manifest with what a pod needs. The MANUAL
  troubleshooting table quotes the real bind errors.

- **MANUAL verb reference checked against the binary.** The new
  sections for `schedule`, `why`, `fmt`, `standards`, `profinet`,
  `goose` and the other verbs were run one by one: `profinet decode
  --strip-l2` defaults to 0, not 14; `standards` lists 34 plugins, not
  "about 36"; `goose monitor --count` applies only with `--iface`;
  `schedule stats` and `export` date from the v2.3 CLI (v2.2 and v1.97
  are the server endpoints); JSON outputs are shown as the binary
  prints them.

- **Logged secrets were not redacted: the binary logged through the
  standard library, and the redacting logger was library code nobody
  wired (PITF-099).** entrypoint now installs a RedactWriter on the
  standard logger, so every log.Printf line has its keyed secrets
  (api-key, x-key, bearer, password and the rest of the patterns), its
  Bearer tokens and its bare high-entropy tokens (>4.5 bits/byte, UUID
  v1-v5 exempt) masked at the sink before it is written. The security
  panel's "Redaction hook" row moves from info to ok. This is defence in
  depth; code that handles a secret still must not log it in the clear on
  purpose.

- **Four more P0 scope controls the docs described but the code did not
  apply (PITF-098).** `blocked_numbers` entries are now normalised like
  the dialled number (drop +, a leading 00, every non-digit), so
  "+34112", "0034112" and "34112" all block the same range; they only
  matched a digits-only entry before. `binds.allow`, when the operator
  passes --scope to serve, now restricts which address serve may bind
  (exit 77 otherwise); it was parsed and ignored. `dial batch` and
  `dial wardial` now require --dial-allowed for --disposition
  delivery-requested, so a dry run cannot turn into a dispatch record by
  accident; the flag did not exist. And scan, serve and tui --input now
  print how many targets the scope dropped instead of dropping them in
  silence (the scope_applied gap). canary stays parsed and not applied.

- **An input provider could leak its API key on a redirect, and a bad
  CIDR in a scope passed lint then matched nothing (PITF-097).** The
  seven search-input clients (Shodan, Censys, FOFA, ZoomEye, ONYPHE,
  BinaryEdge, InternetDB) send the key in a header or query; Go strips
  only Authorization, Cookie and WWW-Authenticate on a cross-host
  redirect, so a 302 to another host (from the provider or a hijacked
  DNS answer) would carry X-Key or API-KEY to it. They now share a
  client that refuses a redirect that changes host, port or scheme
  (a same-host downgrade to http would send the key in clear). And a scope with
  a CIDR that does not parse (10.0.0.0/33) or a port outside 0..65535
  loaded cleanly and Check dropped the bad range in silence, narrowing
  coverage; Load now rejects it, so lint --scope and every command that
  loads a scope catch it (exit 78).

- **A scope limited only `scan`, `serve` and `dial`, and its
  `protocols` limited nothing (PITF-095).** Every command that connects
  to a target now takes `--scope`: `discover`, `fingerprint probe`,
  `plaintext-check`, `tui --input`, the `opcua` and `s7` probes, and in
  the offensive build `write modbus send`, `exploit run`, `proxy listen`,
  `harvest` and `creds-check http`. Ranges and ports apply to the address
  each one connects to; a command with one `--target` refuses it with
  exit 77 before connecting, and a name is resolved once and the checked
  address is the one connected to (`creds-check http` pins its dialer and
  keeps the name in the Host header). `write modbus send`, `exploit run`
  and `proxy listen` need an IP:port with `--scope` (exit 64), since their
  confirm token covers the target as typed. `protocols.allow/deny` now
  decide which plugins run, matching a plugin's name or its protocol (the
  part before the first "-", so `s7` covers `s7-exposure`): a named
  plugin the scope refuses stops a scan with 77 or fails a dashboard job;
  without names the refused plugins are left out and `scan` says which on
  stderr. A scope file that does not parse stops any of them with 78.
  The independent audit found two probes that followed HTTP redirects
  out of the scope (`harvest http-basic`, which also used any
  `HTTP_PROXY`, and the `opcuahttps` plugin, which `scan` and `serve`
  run on 4843): neither follows a redirect now. It also found `tui
  --input` turning every refusal into 64 (it keeps 77, 78 and 66 now)
  and, in serve (PITF-094), a recovered probe panic that left no trace:
  it is logged, quoted, and the job fails with the count. The
  sample `scope.yaml` listed `"+34112"` in `blocked_numbers`, which
  blocks nothing (PITF-087); it now lists digits only. `binds` and
  `canary` are still parsed and not applied.

- **A config file with a duration or a list did not load (PITF-096).**
  The loader merges the file over the defaults with koanf's strict merge,
  which refuses a key whose type differs, and the defaults kept their Go
  types: `read_timeout: 30s` (a string against `time.Duration`) or any
  list failed with "incorrect types", exit 78, and so did the output of
  `config show`, which the manual tells you to save as your config. The
  defaults now take the types the YAML parser gives, and the decoder
  turns them back. MANUAL §13 showed keys that do not exist (`scan:`,
  `scoring:`, `pool_max`, `logging:`...), and §21 and the FAQ used
  `scan.max_concurrent`; they now show the real keys, from `config show`,
  and say which ones nothing reads yet. From the audit: a negative
  duration is refused (net/http reads a timeout <= 0 as no limit, so
  `read_header_timeout: -1s` left `serve` open to slow clients), a type
  error says how to write durations, the sample the package installs as
  `/etc/elsereno/elsereno.yaml` showed keys that do not exist
  (`web.listen`, `web.tls`, `database.url`, `audit.*`,
  `scanner.base_backoff`) and is now checked by a test, and
  `elsereno.yaml(5)` described effects that no code has (it said
  `exec.allowed_paths` limits which binaries run; nothing reads it).

- **Scans queued from the dashboard, the API or a schedule never ran,
  and nothing kept their findings (PITF-094).** `serve` started the
  worker pool but nothing handed it the queued jobs, so every job stayed
  `queued`; and the runner counted findings and dropped them, so the runs
  and findings panels and `/api/v1/{runs,findings}` stayed empty. Now
  `serve` feeds the pool every second, oldest job first, and the runner
  records each run and finding: on the SSE stream (`run_start`,
  `finding`, `run_end`) always, and in the `runs`, `targets` and
  `findings` tables the dashboard reads when `DATABASE_URL` is set (after
  `db migrate up`). If a finding cannot be stored, the job fails instead
  of reporting findings nobody can read. **This changes what `serve`
  does: a dashboard scan or a schedule now sends real traffic to its
  targets** (limited by `--scope` when given). Two guards come with it:
  jobs that were already queued when `serve` started (all of them until
  now, or what a stopped `serve` left) do not run, and `serve` says how
  many once; and `serve` says on start how many schedules are enabled,
  since the first tick fires every one already due. Review them
  (`GET /api/v1/schedules`) and disable what should not run before
  upgrading. Schedule import ignored `"enabled"`: every imported row was
  created enabled, so a schedule exported disabled fired after an
  import. A created row now keeps its `"enabled"`, a row without it is
  created disabled, and an overwrite applies it. A job does not point to
  its run yet: its detail shows counters, and its findings are in
  `/api/v1/findings` under the run that started with it (TODO-vNext).
  The independent audit found that cancelling a running job only
  changed its row: the probes went on and the run was recorded as
  completed. Each job now runs under a context of its own that a cancel
  in the store stops (read every second), so no new connection is
  opened after a cancel (the probe already in flight ends on its own
  timeout) and the run is closed as cancelled. Also from that audit: a
  clone keeps the source's enabled state (a clone of a disabled schedule
  started enabled and would have fired), dashboard scans honour
  `scanner.max_concurrent_targets` and `scanner.max_concurrent_per_host`
  as `scan` does, a job with no matching plugin opens no run, a panic
  in a probe fails that probe instead of taking `serve` down (the
  scanner runs probes without `recover`), a panic elsewhere in the
  runner closes its run as error, the finding of a probe in flight at
  the cancel is still stored, the cancel watch and closing a run are
  bounded so a database that stops answering cannot hang a worker, the SSE
  `finding` event carries `target` (address:port) and the live feed
  shows it, and an IPv6 zone is dropped before the `INET` insert. And
  three follow-ups to PITF-093: `replaceFile` syncs before the rename,
  `backup restore` prints the permission bits it sets, and the copy
  recipes take the config from any place the loader reads it.

- **Three smaller defects (PITF-093).** `--emit-allow-file` printed
  "(0600)" but `os.WriteFile` kept the mode of an existing file, so
  overwriting a 0644 allow-file left the gate policy world-readable, and
  `backup restore` had the same defect over an existing `vault.v1.bin`.
  Both now write a temp file in the same directory with the right mode
  and rename it over the path. That changes three things: a symlink at
  the path is refused (write to the file it points to), a hard link
  keeps the old contents under its other name, and the directory must be
  writable. The Postgres idempotency cache turned every database failure
  into a silent miss, so a retried request could run twice without a
  trace; it still degrades to a miss, and now logs the failure. And
  `backup` cannot recover a lost vault: it stores only `vault.v1.bin`,
  under a key derived from that same vault, so `backup restore` works only
  where the vault still exists (verified: 64 without a vault, "wrong key"
  with a new vault and the same passphrase). MANUAL §20 and OPERATIONS
  said it restored on a new machine and included `audit.jsonl` and
  `elsereno.yaml`; they, the FAQ, SECURITY and the long manual (whose
  `backup restore` example also lacked the required `--to`) now say what
  it does and describe a recovery that works (copying `vault.v1.bin`,
  which is already encrypted with the passphrase), with copy recipes that
  no longer fail when `audit.jsonl` does not exist. Fixing the format is
  an open decision in TODO-vNext.
  MANUAL §13 listed `./elsereno.yaml` first and `/etc/elsereno` last; the
  loader never reads `/etc` and tries the XDG and home paths before the
  working directory, as the section now says.

- **54 command examples in the docs did not run, and several described
  features that do not exist (PITF-091).** INSTALL, CONTRIBUTING, FAQ,
  MANUAL, OPERATIONS, DEV-SETUP, the long manual and the cheat sheet used
  flags and verbs that do not exist: `scan --input-file --input-type
  --out-ndjson --out-csv --out-html --syslog --cef-file --webhook-url`
  (`scan` has `--input <kind>:<arg>`, `--output` and `--output-format
  ndjson|csv|stix`), `creds store|show|rotate|purge --name` (the name is
  positional), `backup create --output` and `backup inspect|restore
  --input` (`--out`, `--in`), `fingerprint validate --bytes` (`--file`),
  `why --target`, `triage --run`, `discover --concurrency --timeout`
  (`--parallel --dial-timeout`), `audit export --out`, `version --json`,
  `api spec` (`api openapi`), `audit show`, `audit rebase`, `harvest
  --targets --probers` (it is `harvest <proto> --target`, one target, no
  vault write), `write sip dry-run --allow-file` (it takes the lists and
  writes the file with `--emit-allow-file`), `vault init
  --passphrase-file` (`--vault-passphrase-file`), and `init`,
  `completion`, `gen-man`, `audit verify`, `audit compact` and `audit
  purge`, which exit 75 or 69 without doing anything although the verbs
  table marked some "listo". Beyond syntax: the long manual described
  HTML, CEF, syslog and webhook output for findings and a CEF input,
  none of which exists; the FAQ's passphrase-change recipe restored a
  backup into a new vault, which cannot decrypt it; `echo $KEY | creds
  store` fails, because without a TTY `creds store` and `rotate` read
  the vault passphrase and then the value from stdin; `creds show
  --reveal` was described as audited, and it only prints a notice on
  stderr; and the cron backup ran `vault unlock` first, which unlocks
  nothing for the next command. All fixed against the binary. New test
  `TestDocsExamples_UseRealCommandsAndFlags` walks the `elsereno ...`
  commands (also `./bin/elsereno`, `elsereno-offensive`) in the docs'
  code blocks and the cheat sheet and fails on an unknown command,
  subcommand or long flag, or a verb that does nothing yet (stubs and the
  pending audit verbs now carry an annotation); it runs in the default
  and offensive builds. Not checked: commands in inline code outside
  code blocks, short flags, global flags placed before the verb,
  commands that are not the first on their line (the second command of
  a pipe, `VAR=... elsereno`, `ExecStart=`, cron), and CHANGELOG,
  ROADMAP, TODO-vNext and `.context/`. The SIP gate reload recipe now
  regenerates the allow-file instead of editing it by hand and passes
  the token with `--confirm-token-file`. The SECURITY index
  linked two sections by anchors that did not exist; fixed.

- **The `audit` workflow could not install golangci-lint v2.15.0.** It
  fetched `install.sh` from golangci-lint's `master` branch, which upstream
  no longer maintains (the default is `main`). That copy looks up the
  tarball's checksum with an unanchored `grep`, which since v2.12.0 also
  matches the `.sbom.json` line, so it reports "checksum did not verify"
  on a good download (the tarball's hash matched the published one;
  upstream fixed the grep on `main` in #6539). `audit.yml`
  now uses `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`,
  like `scripts/bootstrap.sh`, verified by the Go checksum database, and
  `scripts/audit.sh` checks the pin on that line.

- **golangci-lint is pinned to one version everywhere (v2.15.0).**
  `ci.yml` used `latest` and `audit.yml` pinned v2.11.4, and the two
  versions disagreed three times, each time after a signed push
  (2026-09-28, 09-29 and 10-17). Both now pin v2.15.0, bumped by hand
  together; the `ci` lint job runs on the Go of `go.mod`, like `audit`,
  instead of `stable`; `scripts/audit.sh` fails when the two files
  disagree or the local binary is another version; and
  `scripts/bootstrap.sh` installs that exact version with `go install`
  instead of whatever the package manager has. v2.15.0 with Go 1.26.9
  reports 0 issues on the tree. DEV-SETUP and OPERATIONS give the install
  command (DEV-SETUP and bootstrap also said Go >= 1.25; `go.mod` needs
  1.26).

- **`ci` lint failed after golangci-lint v2.15.0 (released 2026-10-16).** The
  `ci` workflow installs the latest golangci-lint, and v2.15.0's errcheck
  flagged the discarded error of `<-feedDone` in `internal/tui/runner.go`.
  That error already reached the UI and the `--record` file as
  `FeedClosedMsg`, so the channel now only signals the end
  (`chan struct{}`, closed by the feed goroutine). No behaviour change.
  The `audit` workflow pins v2.11.4 and its comment said it matched
  `ci.yml`; it does not, and the comment now says so.

- **Database errors no longer come back as "not found" from the scan and
  schedule stores (PITF-090).** pgx reports a statement that fails while
  running (a CHECK violation, a dropped connection) only through
  `rows.Err()`, after `Next` returns false, and six places in
  `internal/scanorch` read "no row" as "not found": `Get` and `Update` of
  schedules, the If-Match existence check, and `Get`, `Transition` and its
  follow-up check of jobs. So a rejected UPDATE answered a false 404 or
  412 (it is how switching a schedule to cron failed before migration
  00021), a failed job transition on an existing job answered a false
  409 ("job is already in a terminal state" when cancelling a scan), and
  a broken connection looked like a missing record. They now return the
  database error (a 500 from the API). Tests inject a rows error into
  each of the six paths, including a failed UPDATE whose follow-up check
  finds the record, and fail without the fix.

- **`--dry-run` no longer lets a command act (PITF-089).** It is a
  global flag documented as "simulate side effects without performing
  them", but only seven `schedule` verbs (`delete`, `enable`, `disable`,
  `clone`, `import`, `pause-all`, `resume-all`) read it; every other
  command ignored it and acted, so `scan --dry-run` scanned and `db
  migrate up --dry-run` migrated. Commands that implement it are now
  marked (`honoursDryRun`), and the root refuses the flag for every other
  command with exit 64 and "nothing was run", before the command reads
  its input; on the offensive `dry-run` subcommands (which are already
  dry runs) the message says to drop the flag. Tests: the set of commands
  that accept the flag is exactly those seven (and the flag's help names
  them), every other runnable command is refused, no subcommand defines a
  persistent pre-run hook that would hide the guard, `scan --dry-run`
  exits 64 without opening a connection, and `schedule delete --dry-run`
  still prints what it would do. They pass in the default, offensive and
  mini builds. (The mini build's CLI tests did not compile:
  `cmd_serve_bind_test.go` tests `serve`, which mini leaves out, without
  the `!mini` tag. Tagged; CI does not run the mini tests.)

- **The security panel and the dashboard reported controls that are
  not applied (PITF-087).** `/admin/security` showed "Wire-layer
  write-ban: ok" for the default plugins, although no command serves
  the default proxies (`elsereno proxy` is a stub), a scope check of
  "protocol allow/deny" (nothing calls `CheckProtocol`), offensive writes
  gated by "scope" (no write command takes `--scope`), a canary webhook
  that nothing sends, a CSRF key nothing reads (there is no CSRF
  protection, and on loopback without OIDC the API has no authentication
  at all), a redaction hook and a subprocess
  allowlist no code path uses, and a seccomp sandbox marked ok on any
  Linux host, although the default build does not contain it. The
  dashboard said the write-ban "applies to every TCP plugin". The panel
  now shows "Default-build writes: ok" (no default-build command writes),
  "CSRF protection" as "warn" with the dev-mode exposure, the scope
  check, redaction hook, subprocess allowlist and canary as "info" with
  what they are, the offensive row without scope,
  the audit chain without the unimplemented purge and compact, and the
  sandbox by build and OS (in the offensive build: `dial`, `exploit`,
  `harvest` and `write modbus send`, not `proxy listen` or
  `creds-check`); the dashboard says the proxies are not served. The
  threat-model notes, the web notes (dev mode without auth, OIDC Bearer
  JWT, no web token, `/login`, cookie or CSRF middleware), the glossary,
  conventions and `docs/protocols/s7.md` say the same, and so do the user
  docs: MANUAL §15 (auth, and a curl example that used a cookie jar and
  an `X-CSRF-Token` that never existed), its troubleshooting row, the
  glossary and a sample config key `web.csrf_origin` that does not
  exist; SECURITY's cookie and CSRF sections; and the vault KDF, which
  MANUAL and SECURITY gave as scrypt (it is Argon2id, time 3, 64 MiB, 4
  threads, as the panel says). The rate limits several docs describe are
  not implemented either; that sweep is listed in TODO-vNext. Tests fail if any of the old claims comes back or an
  unwired control is reported "ok".

- **Shodan and FOFA API keys no longer appear in error messages
  (PITF-088).** Both providers take their credentials in the query
  string (`key`, and for FOFA also `email`), and `net/http` reports every
  transport failure (DNS, refused, timeout, TLS) as `Get "<full URL>":
  ...` and a malformed request URL as `parse "<full URL>": ...`, so a
  network error during `scan --input shodan:...` or `fofa:...` (or `tui
  --input`) printed the API key on the terminal and in any CI or cron
  log that kept the output. Dashboard scans never reach these providers.
  A new `inputs.RedactQuery` replaces those query values with `REDACTED` in the
  `*url.Error` before it is wrapped, keeping the cause (`errors.Is` with
  `context.DeadlineExceeded` still works). Applied to Shodan search and
  host lookup and to FOFA search. Censys, ZoomEye, ONYPHE and BinaryEdge
  send their credentials in headers and were not affected; InternetDB
  needs none. Tests drive Shodan search, Shodan host and FOFA search
  through a failing transport and a malformed base URL and fail if the
  key or e-mail is in the error; removing any one of the six redaction
  calls makes a test fail.

- **The docs described safety controls the binary does not have
  (PITF-087).** `scan --help`, `docs/MANUAL.md` §12 and
  `docs/SECURITY.md` §9 said a `scope.yaml` in the working directory was
  loaded on its own; nothing loads it, and a scope applies only with
  `--scope`. MANUAL §12 documented a scope format (`allow`/`deny` lists
  with `host` and `range` entries, longest-prefix rules, a `notes` key)
  that `scope.Load` rejects as unknown fields, and a `scan --dry-run` to
  see which targets would pass "without touching them": `--dry-run` is a
  global flag `scan` ignores, so that command scanned for real.
  `docs/manual/elsereno-manual.md` used a `bind:` key that fails to parse
  and said dropped targets were audited as `scope_applied`, an event
  nothing emits. LEGAL.md described an `I AGREE` acknowledgement stored in
  `~/.elsereno/ack.v1` and a banner when no scope is given, and several
  docs a `--dial-allowed` flag; none of them exists. FAQ suggested
  `doctor` (which does not look at the scope) and a `--no-scope` flag
  that does not exist, and FAQ and ROADMAP said offensive writes need a
  scope (no write command takes `--scope`). The help text, the global
  `--dry-run` help, the manuals, the man pages (scope, security,
  elsereno(1)), SECURITY, LEGAL, FAQ, ROADMAP, ARCHITECTURE and the code
  comments now say what is applied (ranges and ports in `scan` and
  dashboard scans, `blocked_numbers` in `dial`), what is parsed but not
  applied (`protocols`, `binds`, `canary`), which commands take no scope
  at all, that a dropped target leaves no trace, which verbs honour
  `--dry-run`, and that no command dials yet. The scope examples wrote
  `blocked_numbers` as `"+34112"`, which blocks nothing because `dial`
  normalises the dialled number and not the entry; they now use digits
  only and say why. The packaged sample config advertised a
  `scope_path` key that `lint --config` rejects and the same AUP prompt;
  it now says to pass `--scope`. What to build is listed in TODO-vNext. New test
  `TestRunScan_ScopeOnlyWithFlag`: a `scope.yaml` in the working
  directory and in `~/.elsereno/` that leaves the target out is ignored
  without `--scope`, and with it the target is dropped before any
  connection.

- **Cron schedules can now be saved with `serve --scan-store=db`
  (PITF-086).** Migration 00008 (v1.73, cron cadence) meant to drop the
  v1.71 `CHECK (interval_seconds BETWEEN 60 AND 604800)` by looking for
  `BETWEEN` in `pg_get_constraintdef`, but PostgreSQL rewrites `BETWEEN`
  as `>= AND <=` when it parses the constraint (`transformAExprBetween`
  in `parse_expr.c`), so the lookup never matched and the old CHECK stayed
  next to the new `scan_schedules_cadence_xor`. A cron schedule stores
  `interval_seconds = 0`, so since v1.73, with the database schedule
  store, creating, cloning or importing a new cron schedule failed with a
  check violation, and switching an interval schedule to cron answered a
  false 404 or 412, or "schedule not found" on that row of an import that
  overwrites (the update path reports a failed `UPDATE` as "not found"). Interval schedules and the in-memory store were not affected.
  New migration 00021 drops the CHECK that bounds `interval_seconds` at
  604800 without mentioning `cron_expr`, and leaves the cadence XOR in
  place. A new integration test (`TestCronScheduleInsert`) checks the
  constraints after `MigrateUp` and saves a cron schedule; it runs in the
  CI `integration` job, not locally (no Postgres server here). Rolling
  back below 00008 now needs the cron schedules deleted first: its Down
  re-adds the interval CHECK, which cron rows fail.

- **`elsereno audit serve` could crash on a close that raced start-up
  (PITF-085).** `Server.Serve` read the listener field on every accept
  without the lock that `Close` takes to clear it, so a `Close` between
  two accepts (at start-up, or right after a connection was accepted: a
  signal, a test cleanup) made `Accept` dereference nil and the daemon
  died with SIGSEGV; the comment on
  `Close` said it was safe to call concurrently with `Serve`. `Serve`
  now takes the listener once under the lock, and `SocketPath` reads it
  under the lock too. Found when the `audit` workflow failed on
  2026-10-16 with a data race and a nil-pointer panic in
  `internal/audit`; a new test reproduces both against the old code.
  `scripts/audit.sh` now prints the failure markers (`--- FAIL`,
  `panic:`, `fatal error:`, `WARNING: DATA RACE`, test build errors) and
  the failing packages instead of the last 30 lines of the test log,
  which had hidden the culprit.

- **The dev container runs Go 1.26, and drift there now fails the
  audit.** `.devcontainer/devcontainer.json` still used
  `mcr.microsoft.com/devcontainers/go:1.23-bookworm` (Go 1.23.11) while
  `go.mod` requires Go 1.26, and the image sets `GOTOOLCHAIN=local`, so
  `go build` inside it failed with "go.mod requires go >= 1.26.0"; its
  `postCreateCommand` failed too (`lefthook@latest` needs Go 1.25), hidden
  by `|| true`, so the git hooks were never installed there. It now uses
  `go:1.26-bookworm` (Go 1.26.9), and `scripts/check-version-sync.sh`
  (run by the `audit` job) compares the dev container's Go with
  `go.mod`, the Dockerfile and the CI minimum matrix entry; with the
  image back on 1.23 the check fails. The script now also reports a
  version it cannot read (exit 2) instead of stopping silently.
  `CONTRIBUTING.md` and `INSTALL.md` asked for Go 1.22+ and 1.25+; both
  now say 1.26+.

- **The CI `integration` job can fail again.** It started every
  simulator but never set `DATABASE_URL`, so the migration test skipped,
  and it ended in `|| echo "no integration suite yet"`, so nothing in it
  could fail: that is why the duplicate migration of PITF-084 went
  unnoticed for three weeks. It now starts only the Postgres service the
  suite uses (`docker compose ... up -d --wait db`), passes
  `DATABASE_URL`, and lets `go test` fail the job. The test Postgres
  healthcheck now probes TCP (the image's initdb server listens on the
  socket only), and `make test-integration-db` runs the same thing
  locally. Locally, without Docker, the suite passes with the database
  test skipped; the migration run itself is first exercised in CI.

- **`elsereno db migrate` panicked since 2026-09-22 (PITF-084).** The
  migration that adds the `dnp3_iin_alert` audit event type was numbered
  `00005`, a version `00005_scan_jobs.sql` already had. goose v3.28.0
  panics ("duplicate version 5 detected") while collecting migrations,
  before it touches the database, so `db migrate up`, `db migrate down` and
  `db status` died and no database could be created or upgraded. It is now
  `00019_audit_dnp3_iin_alert_event_type.sql`, same SQL. Upgrade path: a
  database migrated before 2026-09-22 is at most at version 18 and
  applies whatever it lacks, up to 19; a new one applies 1 to 19; no database can hold the old version 5
  of this file, since goose never got past collection. New tests in
  `internal/db` forbid duplicate versions and have goose collect the
  embedded set (1..N, no gaps) without a database. Not caught before
  because CI runs no Postgres and the integration suite skips without
  `DATABASE_URL`. Not run against a live Postgres (none was running).

- **`make sec` (and so `make ci`) passes locally again.** go.mod pins
  `toolchain go1.26.6`; with an older Go installed, the go command switches
  toolchain at run time and go-licenses, resolving the standard library
  from the installed GOROOT, reported every stdlib package as "does not have
  module info" and failed (google/go-licenses#128). `make sec` now runs it
  with `GOROOT=$(go env GOROOT)`. CI was unaffected (its GOROOT matches).
- **opcua-exposure no longer calls a refusing OPC UA server "not OPC UA".**
  A server that answers the Hello with ERR is a UA-TCP server (only those
  emit ERR, and the `opcua` fingerprint counts it so); the exposure probe
  labelled it not-OPC-UA. It is now `hello-refused` (Medium, posture not
  assessed), and `opcua probe-anon` JSON gains `hello_refused`.
- **AT-modem default proxy is now a read-only allowlist, and answers
  ERROR.** It refused a fixed list of prefixes (ATD, ATA, SMS, CFUN,
  CPWROFF, `+++`), so a dial chained after another command
  (`ATE0D5551234`), a spaced dial (`AT D...`) and every unlisted write
  (`ATZ`, `AT&F`, `AT&W`, `ATS0=1` auto-answer, `AT+CPWD`, `AT+CLCK`)
  reached the modem in the default build, against ADR-040. It now forwards
  one read-only command per line (bare `AT`, `ATI`, `AT&V`, `ATSn?`,
  `AT+X?`, `AT+X=?`, and the identification/status commands) and answers
  anything else `ERROR`; it used to answer nothing at all. Found by review.
- **`opcua probe` text output says when the server refused the Hello.**
- **SLMP probe no longer panics on a reply that declares a length of 0 or
  1.** The declared length counts the 2-byte end code already read; below 2
  the body read sliced `buf[11:9]` and the probe panicked (outside the
  dashboard worker, nothing recovers it: `fingerprint probe` and `scan`
  crashed). Now a negative "invalid SLMP length" finding.
- **GE-SRTP firmware is read from the reply that actually carries it.** The
  Read Long Status reply is an operation response (byte 0 = 0x03), but the
  probe demanded the connection-init reply's 0x01, so `fw=` could never
  appear. It now accepts 0x03 (and still 0x01).
- **codesys-active says when it only saw a banner.** A CoDeSys banner in the
  reply to the channel-open was noted as a channel-open confirmation; only a
  Block Driver frame is noted that way now.
- **Docs: the CWMP probe never sent an Inform.** README, the manuals, the
  cheatsheet and the protocol page said the probe emits a synthetic TR-069
  Inform and recognises "15 ACS vendors" (three different lists). The code
  has always sent a single `GET /` with an empty `SOAPAction`, which is the
  safe choice: an Inform from an unknown device makes many ACSs register it.
  The docs now say so and list the 13 platforms the code recognises plus
  its generic CWMP result.
- **Red Lion probe now asks the panel who it is (PITF-079).** The probe
  waited for a connect banner and then sent three zero bytes; no source
  shows a Crimson panel announcing itself or answering zeros. It now sends
  the manufacturer and model register reads of `cr3-fingerprint.nse`
  (internetofallthethings/cr3-nmap; praetorian-inc/nerva sends the same
  frames) and classifies the CR3 string reply (note carries
  `manufacturer=` and `model=`), keeping the banner substrings as a
  fallback. Checked against those reference implementations; no public
  capture exists. A CR3 string reply counts when it answers the
  manufacturer register or names Red Lion (review the same night: a
  length-prefixed text reply from any other protocol used to qualify); the
  model reply is held to the same rule the manufacturer reply passed.
- **Niagara Fox probe now says hello first (PITF-078).** The probe opened
  TCP/1911 and only listened for a banner, but a Niagara station says
  nothing until the client sends its hello (in the real w3h/icsmaster
  `fox_info.pcap` session the Workbench speaks first); no real station was
  ever confirmed. The test server had been writing the banner on connect,
  which no station does. The probe now sends nmap's `fox-info.nse` hello and
  requires a station message (`fox a 0` plus a `{` dictionary), like the
  NSE; the old match on `fox a ` or `fox.version` anywhere would have
  accepted a reflected hello.
- **BACnet Who-Is: hop count 255, as in real traffic.** The probe's Who-Is
  carried a global-broadcast destination with hop count 0, which a BACnet
  router discards instead of forwarding to the devices behind it (an MS/TP
  segment behind a BACnet/IP router never saw it). Both CISA
  `icsnpp-bacnet` captures use 255; the request is now byte-identical to
  theirs except the BVLC function (unicast, because the probe addresses one
  IP). The protocol page also said the probe sent an original-broadcast;
  it sends an original-unicast.
- **IEC 61850 MMS: the association and the directory request now work
  against a real server (PITF-077).** The AARQ carried no MMS
  Initiate-RequestPDU (its user-information was an EXTERNAL with only a
  direct-reference), so a real server could not establish the MMS
  association; GetServerDirectory was sent as a bare PDU, without the
  session DATA + presentation P-DATA layers every post-association PDU
  carries, and with its vmd-specific scope encoded as a NULL with a content
  octet. Detection itself was unaffected (the COTP handshake already
  identified the server), but the Logical Device list and vendor hint never
  came back from real equipment. The AARQ is now the captured client's byte
  for byte (w3h/icsmaster IEC 61850 captures), the getNameList is
  byte-identical to the captured one when given the same invoke ID and
  class, and replies are unwrapped before parsing. The AARE's result field
  is now read: a rejecting AARE (which also carries the IEC 61850 OID) still
  identifies the stack but is noted as rejected, and no directory request
  follows; it used to be noted "associated".
- **`elsereno scan` now runs the protocol plugins, and every finding names
  its target (PITF-076).** The CLI ran the banner probe alone: no protocol
  plugin (modbus, dnp3, s7…) ever ran from `scan`, although the manual said
  it applied each port's protocol plugins and dashboard scans already did.
  Each target now goes to every non-opt-in plugin whose default port it is
  on (banner to all of them), the same dispatch as dashboard scans; the new
  repeatable `--plugin` flag narrows the set (opt-in plugins run only when
  named; `fingerprint probe` covers non-default ports). Every NDJSON, CSV and
  STIX record carried an empty address and port 0; they now carry the
  target's, written by the probe that knows the target (a first version
  looked the target up by finding ID, and banner's ID did not depend on the
  target, so silent ports swapped addresses; caught by review the same
  night). Banner finding IDs now include the target, STIX observed-data and
  network-traffic ids include the protocol, the first failed write stops the
  scan (EX_IOERR) instead of probing every remaining target, and naming an
  opt-in plugin without a default port (it then probes every listed target)
  prints a warning. `--input list:-` reads stdin, so `discover --format list | scan
  --input list:-` works (it tried to open a file named `-`).
- **Docs: `scan` examples use real flags.** README, MANUAL, the Spanish
  manual, the cheatsheet and the man page showed flags `scan` never had
  (`--protocol`, `--protocols`, `--query`, `--limit`, `--output-file`,
  `--input-file`, `--input-type`, `--out-ndjson`/`--out-csv`/`--out-html`,
  `--syslog`, `--webhook-url`, `--run-tag`) and output formats it does not
  produce (`html`, `cef`, `syslog`); the MANUAL's Shodan credentials example
  used `api_key` where the loader expects `key`; the discover pipelines
  lacked `--format list`. All corrected. The man page generator now runs
  pandoc with `markdown-smart`, which turned flags such as `--tls-cert` into
  an en dash in the generated pages; all pages regenerated.
- **HART-IP session initiate now matches a real client byte for byte.** The
  request asked for a zero inactivity timer, a value no reference client
  sends; it now asks for 30000 ms like the real client in the CISA
  `icsnpp-hart-ip` capture (the device answers with the timer it applies).
  Detection did not depend on it (any HART-IP response counts), so this is
  alignment, not a fix of a confirmed miss. The protocol page also said a
  response needs a non-zero status; the code (rightly) accepts any status,
  and the real device answers status 0.
- **DLMS/COSEM probe: the AARQ now carries its mandatory last field
  (PITF-075).** The InitiateRequest inside our AARQ stopped after the
  conformance block and lacked `client-max-receive-pdu-size`, which the
  Green Book makes mandatory; a strict meter could not decode it. Both a
  real capture (zeus8497/dlms-analysis) and the Gurux DLMS client end it with
  `FF FF`. The AARQ APDU is now byte-identical to Gurux's public-client
  AARQ (31 bytes, 39 with the wrapper).
- **DNP3 default proxy: a reset no longer passes as a read, and a refused
  frame no longer breaks the session (PITF-074).** The link function table
  had Test Link States as 1; in DNP3, 1 is Reset of User Process and Test
  Link is 2 (Wireshark `packet-dnp.c`, nmap `dnp3-info.nse`). The read-only
  proxy therefore forwarded a Reset of User Process to the outstation and
  refused a real Test Link. Separately, it read a refused frame's body
  without its per-block CRCs, so the next frame was parsed from the
  leftover CRC octets and the session died. Both fixed; the offensive build
  already had the right numbering.
- **DNP3 probe now sends a frame a real outstation answers (PITF-073).** The
  probe sent `05 64 05 c4 01 00 02 00 00 00`: a link header with no
  application layer and a zero CRC (the right one is `6c 6f`), to address 1
  only. Every real outstation silently discards a frame with a wrong header
  CRC, so against real equipment the plugin always came back negative; the
  simulator accepted it because it never checked the CRC. It now sends link
  layer Request Link Status frames (the most harmless request in the
  protocol) to destinations 0..100 from address 0, byte-identical to nmap's
  `dnp3-info.nse` (DigitalBond Redpoint), and counts a reply only when its
  link header CRC is valid. `wire.CRC16` reproduces every CRC in the CISA
  `icsnpp-dnp3` capture. The simulator now discards bad-CRC frames and
  answers a Request Link Status with a Link Status, like real equipment.
  Limit: an outstation above address 100, or one that only answers a
  configured master address, stays silent (same reach as nmap).
- **Write-gate docs and `proxy listen` help now match the code.** The proxy
  command serves 18 protocols, but its `--plugin` help listed 14 (dnp3, gesrtp,
  codesys and redlion missing) and its long help described only 8; both now
  list all 18 with their real allowlist flags. The README said 24 protocols
  have write-gates (now 18) and showed S7comm and EtherNet/IP as plain
  pass-through, though both have gated proxies (now bold, with their flags).
  The MANUAL said "7 proxies write-gated" and its Status column was wrong for 13
  of 35 rows (four marked WG without a wired gate, nine wired gates marked RO);
  it is now derived from the proxy dispatch. Found in passing: `offensive/write`
  holds gated-proxy code for seven protocols (atg, dlms, fox, hartip, iec104,
  knxip, mbustcp) that no command wires; left as an open decision in
  `TODO-vNext.md`, which also still listed the CoDeSys magic as an open
  high-priority finding (resolved on 2026-10-04; now marked so).
- **Modbus no longer notes a reflected probe as "read-coils accepted"
  (PITF-071).** A Modbus reply repeats the request's function code, so a
  reflected Read Coils request parsed as a successful FC1 reply. When the reply
  PDU is byte-identical to the request PDU the note now says it is a reflection,
  and the FC43 device-ID probe is skipped. Scoring is unchanged: Modbus factors
  are constant (capability 60 whether or not a Modbus device answers), which is
  also why the echo guard cannot catch it; making the score depend on a
  confirmed reply is left as an open decision.
- **PC Worx probe now sends the real session init and recognises the real
  reply (PITF-072).** The probe sent a made-up 32-byte hello
  (`01 01 00 1C IBETH01\0` + zeros) that matches neither nmap's
  `pcworx-info.nse` nor any capture, and its classifier accepted a reply that
  merely started with those same four bytes ("prefix echo"). Against a real
  PLC it therefore reported nothing (the first reply, `81 01 00 14 ...`, has
  neither that prefix nor a banner), and against an echo service it reported a
  confirmed device. `BuildHello` is now the NSE `init_comms`, byte-identical to
  the client's first packet in a real ILC 151 ETH capture, and `Classify` keys
  on the 0x81 response frame with its big-endian length (all 25 0x81 replies in
  two real captures, ILC 151 ETH and ILC 191 ETH 2TX, carry it); banners stay
  as a fallback and the probe also rejects reflections. Confirmed PC Worx
  devices now actually reach the `cve.ForPCWorx` enrichment.
- **Echo false positives fixed in six more plugins (PITF-071):** the
  echo-vs-silent sweep found the same class in older plugins, and `atg`,
  `dlms`, `dnp3`, `iax2`, `iec104` and `opcua` no longer report a reflecting
  service as a device. Each classifier accepted a signature its own request
  also carries: ATG's I20100 command code, the DLMS TCP-wrapper version
  (whose classify-error branch even counted as DLMS), DNP3's `05 64` start
  bytes, IAX2's control-frame type (our NEW is one), and IEC-104's U-frame
  (our TESTFR act is one). These now reject a reply that is a prefix of the
  probe through a shared `netutil.IsEcho` helper (also adopted by codesys,
  codesys-active and proconos). OPC UA gets a protocol rule instead: HEL is a
  client-only message (a server answers Hello with ACK or ERR), so a HEL coming
  back is a reflection; it used to fall into the default branch and count as
  OPC UA. Each plugin gained an echo test, mutation-checked to fail without the
  fix. `dnp3` and `iec104` had no Probe test at all before this.
- **Docs: plugin lists and counts now match the registry; port claims scoped
  to their evidence.** README said 30 plugins, `docs/MANUAL.md` 28 (its table
  had 29 rows) and the Spanish manual 17; the default build registers 35 (32 in
  the sweep plus 3 opt-in probes). The MANUAL §16 table and the Spanish manual
  list now match `elsereno plugins list` exactly (melsoft, codesys-active,
  mqtt, opcuahttps, s7-exposure and opcua-exposure added to the MANUAL; 18
  missing plugins added to the Spanish list). The MELSOFT/SLMP port statements
  had been written as fact on thin evidence: they now state their source.
  5007 is the QnUCPU built-in port's system "MELSOFT communication port
  (TCP/IP)" (Mitsubishi SH(NA)-080811ENG, Appendix 2, read the same night;
  5008 is the "MELSOFT direct connection port", so the earlier "direct
  connection" label for 5007 was also corrected), E71 modules use 5002 (E71
  manual, Appendix 2), and slmp's 5007 is not an SLMP port; whether the
  MELSOFT port also answers MC 3E is unverified. Not re-verified: the MANUAL's
  Status column
  (RO vs RO + WG) for older plugins, which looks stale for several.
- **`scripts/audit.sh` Code Scanning check accepts the CodeQL advanced setup**
  this repo actually runs (`.github/workflows/codeql.yml`). It only accepted
  GitHub's default setup, which reports `not-configured` by design under
  advanced setup, so it failed falsely; it now passes on default setup or a
  CodeQL analysis in the last 14 days. `docs/OPERATIONS.md` and
  `.github/SETTINGS.md` still described "CodeQL Default"; updated.
- **Echo false positives in `codesys`, `codesys-active` and `proconos`
  (PITF-071):** each probe's classifying signature also appears in its own
  request (the CoDeSys Block Driver magic opens every frame in both directions;
  the ProConOS request starts with the same 0xcc the response signature keys
  on), so a service that merely reflects bytes (echo, tarpit, some honeypots)
  was reported as a confirmed, high-severity device. Reproduced with the real
  binary against a local echo server. The probes now reject a reply that is a
  prefix of what they sent before classifying (also catches an echo cut short
  by a read boundary). The ProConOS plugin test that used the request bytes as
  its "real reply" fixture now uses the real captured reply. A sweep of all 35
  plugins against echo vs silent servers found the same class in seven older
  plugins (atg, dlms, dnp3, iax2, iec104, opcua, pcworx), not yet changed.
- **GE-SRTP CVE attribution narrowed to the CPU models each advisory names:**
  the first version keyed on the family and gave the RX3i-only CVEs to an RX7i
  ("PACSystems RX7i ..." is extracted as "PACSystems") and to RX3i CPUs neither
  advisory lists (CPL410, CPU310). `cve.ForGESRTP` now maps per CPU and per CVE
  (see the Added entry), and family-only hints get the baseline.
- **`melsoft` findings now carry NIST SP 800-82 traceability:** the plugin was
  missing from `internal/standards`, so its findings silently shipped with no
  standards references (the map returns nil for an unmapped protocol by
  design). Added `melsoft` and `codesys-active`, plus a test that fails when a
  registered plugin has no mapping (only `banner` is exempt, with its reason).
- **`codesys-active` findings carry their own protocol name:** they were
  emitted as `codesys`, indistinguishable from the default plugin's; the
  opt-in pattern (`s7-exposure`, `opcua-exposure`) uses the plugin's own name.
- **`melsoft` model read stops at the first NUL,** as the reference
  `melsecq-discover.nse` does, so bytes after a terminator inside the 16-byte
  field no longer leak into the model; a redundant pre-check that left an
  unreachable error branch in the probe was removed.
- **DLMS `cve_exposure` baseline corrected from an unsupported 12 to 6
  (PITF-070):** the comment claimed DLMS/COSEM "has the deepest CVE catalogue
  of the legacy-ICS trio" and carried the highest baseline of any plugin, but a
  2026-10-04 NVD sweep found essentially no device-level CVEs indexed under
  DLMS/COSEM at the protocol level (only a Wireshark dissector bug). Smart-meter
  CVEs exist but are vendor/product-keyed, which this protocol-only fingerprint
  cannot identify, so none is attributable. Baseline lowered to 6 (matching the
  other thin-catalogue metering protocol, M-Bus) with an honest comment. The
  `knxip` and `mbustcp` comments were also tightened to the NVD-verified reality
  (KNX CVEs are vendor-product-specific; the real M-Bus CVEs are wireless-M-Bus
  or vendor-gateway-web, not wired-protocol-attributable); their baselines are
  unchanged.
- **CoDeSys Block Driver recognition magic corrected to the real value
  (PITF-068):** `BlockDriverMagic` was `0xCD 0xCD 0xCD 0xCD`, the MSVC debug
  "uninitialised heap" fill pattern (almost certainly read off an
  uninitialised buffer during reverse-engineering), so `Classify` /
  `IsBlockDriverFrame` matched no real frame. It is now the real
  `0xE8170100` (little-endian on the wire: `00 01 17 e8`), validated against
  three independent sources re-verified for this change: Tenable's CODESYS
  gateway V3 PoC (`pack('<II', 0xe8170100, len)` on send, `magic != 0xe8170100`
  on recv), the Kaspersky ICS-CERT CODESYS Runtime paper, and a real capture
  (`cds3.pcapng`, every frame both directions opens with `00 01 17 e8`). The
  fixture-only tests that fed the fill pattern back to the parser were
  replaced with tests built from the real capture bytes. A complete eliciting
  probe stays deferred: `BuildHello` sends only the 4-byte magic (not a full
  frame, so a real gateway does not reply), and no host-independent probe for
  the canonical 1217 gateway is confirmed; the banner path is the
  default-build signal. See `docs/parser-validation.md` and PITF-068.
- **GE-SRTP fuzz target un-stuck from the pre-PITF-067 contract (CI red):**
  `FuzzClassifyResponse` still asserted that the only `ClassifyResponse`
  success path was a 56-byte buffer with byte 0 = 0x03, but PITF-067
  changed `ClassifyResponse` to accept the real 0x01 init reply. CI's
  30s fuzz re-discovered the mismatch and failed (`go test` without
  `-fuzz` could not, since the crashing seed is not in the local corpus),
  which had left the `ci` workflow red on main. The fuzz target now
  asserts `wire.TypeInitResponse`, matching the code. Found by the
  pre-commit audit.
- **Shodan host test uses real CVE ids** (CVE-2018-7240, CVE-2021-22779)
  instead of `CVE-2020-1111` / `CVE-2019-2222` placeholders, so a repo-wide
  CVE grep returns only real ids (PITF-070 hygiene).
- **TwinCAT ADS doc comment corrected to match the spec:** the
  `twincat/wire` package comment described the ReadDeviceInfo response
  device name as 24 bytes (payload 32). Per the Beckhoff ADS spec and
  pyads the name is 16 bytes (payload 24), which is what the parser and
  its fixtures already use; only the comment was stale. Cross-check
  recorded in `docs/parser-validation.md`.
- **Fabricated / mis-attributed CVE references purged from the
  `cve_exposure` baseline comments (PITF-070):** every CVE id cited in the
  per-protocol scoring comments was verified id-by-id against the NVD REST
  API. Six fabricated ids that do not exist in NVD were removed
  (knxip, slmp, dlms, gesrtp, mbustcp, plus pbxhttp `CVE-2020-25822`), and
  comments citing real-but-mis-attributed ids were rewritten to name the
  correct product or de-specified to a qualitative baseline (iec104,
  bacnet, opcua, sip, fox, iax2, atg, hartip, twincat; s7, dnp3 and cwmp
  were clean at source). No scan-output change: real CVE emission lives in
  `internal/cve` and was already web-verified; these are credibility fixes
  to justification comments. See `.context/pitfalls.md`.
- **CoDeSys block-driver magic confirmed by a real capture (PITF-068):** a
  third independent source (`cds3.pcapng`, re-parsed byte for byte on
  TCP/11740) confirms the real magic `0xE8170100` and the 8-byte
  `magic[4]+size[4]` header. The probe stays deferred: the capture's first
  client PDU embeds endpoint addresses and session fields, so it is not a
  host-independent fingerprint hello. See `docs/parser-validation.md`.
- **CI:** `lint`, `sec` and `context` jobs are green again across the
  legacy-ICS tranche (staticcheck/errorlint/exhaustive/gocyclo/dupl
  cleanups; standalone `gosec` honours `#nosec` not `//nolint:gosec`;
  `STATE.md` trimmed under the 250-line context gate).
- **CI:** `scripts/audit.sh` now skips its local `main = origin/main`
  sync check under `$GITHUB_ACTIONS`. On a pull request HEAD is
  intentionally ahead of `origin/main`, so the check failed on every PR
  with a false positive.
- **Test flake:** de-flaked `TestStream_ClientCancelReleasesSubscription`.
  It raced the SSE `retry:` hint to assert subscription state and, on an
  early assertion failure, left the connection open so
  `httptest.Server.Close` blocked to the 10-minute test timeout. It now
  polls the broadcaster subscriber count and releases the request via
  `t.Cleanup`.
- **Test isolation:** the idempotency handler tests swap a fresh
  process-global cache per test, so the `handlers` package is safe under
  `go test -count>1` (a hard-coded `Idempotency-Key` no longer leaks
  across runs).

### Changed

- **CI job `fuzz smoke (30s)` renamed `fuzz (30s per target)`.** The
  30 seconds are per fuzz target, and `scripts/run-fuzz.sh` runs the 83
  targets one after another, so the job takes about 43 minutes (measured
  on the last two runs); the old name read as the job's length. The
  required checks (`audit`, `ci-passed`) are unchanged. CONTRIBUTING,
  RELEASING, the Makefile and the PR template use the new name.

- **Docs: no command serves the default-build proxy handlers.** In the
  default and mini builds `elsereno proxy` is a stub that exits 75, and
  no production code calls a plugin's `ProxyHandler()`: the write-ban,
  deny-all and fail-closed handlers are library code with tests. The
  protocol pages, their index, the README, the man page (which called
  the default proxy "read-only fail-closed") and ADR-040 described them
  as usable; each now says so, and names `proxy listen --plugin X` of the
  offensive build where a gated proxy exists. Whether to ship a
  default-build proxy command is an open decision (TODO-vNext).

- **Fuzz coverage added for five untrusted-input parsers that had none:**
  PROFINET DCP (`FuzzDecodeDCP`), TwinCAT ADS ReadDeviceInfo
  (`FuzzParseDeviceInfo`), IAX2 full-frame header (`FuzzParseHeader`), MQTT
  packet reader incl. the remaining-length varint and CONNACK/SUBACK/PUBLISH
  parsers (`FuzzReadPacket`), and the ProConOS response classifier
  (`FuzzClassify`). Each asserts the parser never panics on arbitrary
  L2/UDP/TCP input and is seeded with a real frame where one exists. No
  crash found; they now run in the CI fuzz smoke alongside the existing
  targets.
- **Test coverage raised on four plugin packages** that were effectively
  untested: `atg` 2.6% -> 79.5% (banner classifier, scoring, and the
  write-ban proxy that only forwards `I`-family read commands), `fox`
  4.8% -> 97.6%, `bacnet` 0% -> 45.5%, `twincat` 0% -> 56.2% (Metadata,
  scoring, parse-error classification). Tests only; no behaviour change.
- **Dependencies (major):** `actions/checkout` 4 to 7, `actions/setup-go`
  5 to 7, `gitleaks/gitleaks-action` 2 to 3.
- **CI/CD reactivated:** the ci / release / supply-chain / nightly /
  benchmarks workflows are live again (they were `workflow_dispatch`-only
  during the 2026-04 org `allowed_actions` restriction, fixed 2026-08-29).

## [1.89.0 to 2.62.0] - 2026-05 (consolidated)

Tags v1.89 through v2.62 were cut on `main` during 2026-05 and pushed to
the remote on 2026-08-31. Per-cycle detail lives in
`.context/snapshots/v*.md` and `.context/STATE.md`; this entry is a
summary so the changelog is not misleadingly frozen at 1.88.

Highlights by theme:

- **Auth:** OIDC + roles package, per-route OIDC binding, `cmd_serve`
  Verifier wiring (v2.38-v2.40, v2.59).
- **Protocols:** OPC UA HTTPS fingerprint (v2.35), MMS vendor hint + LD
  enumeration (v2.36, v1.51), PROFINET DCP wire codec + CLI decode/encode
  (v2.39, v2.41), legacy-ICS offensive write paths for KNX / M-Bus /
  DLMS-COSEM and the TwinCAT ADS fingerprint (v1.51-v1.57).
- **Scanning / scheduling:** schedule domain build-out (cron to audit
  retention, optimistic locking, clone chains, tags + GIN index, cursor
  pagination) and dashboard scan-orchestration with SSE state/progress
  events (v1.58-v2.34).
- **Offensive / forensics:** wardialing batch orchestrator (v2.37),
  record/replay capture with `proxy replay` verbs (v1.41-v1.48).
- **Observability / packaging:** `/metrics` + pool collector (v2.55,
  v2.60), Linux deb/rpm/apk packaging (v1.49), Windows cross-compile
  target (v2.34).
- **Sandbox:** macOS `sandbox_init(3)` cgo build, profile introspection,
  and the `elsereno sandbox` list / introspect / diff verbs (v1.50,
  v2.61-v2.63).

## [1.88.0], 2026-05-11

### Added

- **Expanded schedule audit event types.** v1.84-v1.87
  covered `force_overwrite` end-to-end; v1.88 extends
  the audit log to capture the full lifecycle of
  operator-driven mutations.
  - New `ScheduleAuditEventDelete`,
    `ScheduleAuditEventSetEnabledTrue`,
    `ScheduleAuditEventSetEnabledFalse` constants.
    `ValidScheduleAuditEventTypes` extended to 4
    entries.
  - `DELETE /api/v1/schedules/{id}` writes a `delete`
    audit event when the audit store is non-nil:
    `payload_before` = full schedule snapshot,
    `payload_after` = JSON `null`.
  - `POST /api/v1/schedules/{id}/enable|disable`
    writes a `set_enabled_true` /
    `set_enabled_false` event with full before/after
    snapshots.
- Migration `00012_scan_schedule_audit_expand.sql`:
  - Relaxes the CHECK constraint to the new
    enumeration.
  - Drops `NOT NULL` on `schedule_id` and switches
    the FK from `ON DELETE CASCADE` to `ON DELETE SET
    NULL` so audit rows for deleted schedules
    survive (with `schedule_id` nulled by the FK).
- 4 new REST tests.

### Changed

- `deleteSchedule(store, audit)` and
  `setScheduleEnabled(store, audit, enabled)` handler
  signatures now accept an optional audit store.
  Callers passing `nil` get v1.87 behaviour (mutation
  succeeds, no audit row written).
- Audit writes on delete + enable/disable are
  best-effort, surfacing `X-Schedule-Audit-Warning`
  response header on persistence failure. Matches
  the v1.84 force-overwrite pattern.

### Operator note

- Run `elsereno db migrate` to apply migration 00012
  before deploying v1.88+ on db-store mode.
- v1.84's `CASCADE` behaviour is reversible via the
  Down migration if needed.

## [1.87.0], 2026-05-11

### Added

- **Background audit pruner.** v1.86 added the manual
  `DELETE /api/v1/schedules/audit` endpoint; v1.87 adds
  the daily background pruner so operators don't need
  to cron the curl themselves.
  - New `scanorch.AuditPruner` struct (Run + Tick +
    OnPrune/OnError callbacks + clamping). Pattern
    mirrors v1.70 `Scheduler`. Sentinels:
    `ErrAuditPrunerNoStore`,
    `ErrAuditPrunerNoRetention`.
  - New `elsereno serve --audit-retention-days N`
    flag. Default 0 = disabled; positive values spawn
    a goroutine that deletes audit events older than N
    days every 24h. ctx-cancellation lifecycle; stderr
    logging on prune events + errors.
  - Eager first tick on start so a serve restart
    doesn't wait a full interval for the first
    cleanup.
  - Clamping floors (retention ≥ 1m, interval ∈ [1m,
    7d]) guard against operator-footgun configurations
    (e.g. `--audit-retention-days=0.001` would
    otherwise wipe new events on the next tick).
- 7 new unit tests covering the sentinels, happy
  path, retention boundary, ctx cancellation, no-op
  paths, and error propagation.

### Notes

- Pure stdlib. No new dependencies, no migration.
- Single-process pruner. Multiple `serve` instances
  against a shared DB would race; the DELETE is
  idempotent so the worst case is duplicate OnPrune
  callbacks. Advisory lock deferred.
- OnPrune is a callback hook by design, operator
  wires their own metrics if needed.

## [1.86.0], 2026-05-11

### Added

- **Audit retention pruning.** The
  `scan_schedule_audit` table (v1.84) was append-only;
  v1.86 adds a way to enforce retention before the
  table grows unbounded.
  - `ScheduleAuditStore.PruneOlderThan(ctx, cutoff)`
    interface method, implemented by both
    `MemoryScheduleAuditStore` (slice rewrite under
    write lock) and `DBScheduleAuditStore` (single
    `DELETE WHERE occurred_at < $1`). Returns the
    deleted-row count.
  - `DELETE /api/v1/schedules/audit?before=<rfc3339>`
    REST endpoint. Required `before` parameter
    (RFC3339 with optional fractional seconds).
    Response: `{ "deleted_count": N, "cutoff": "..." }`.
    400 on missing/malformed cutoff. 503 when audit
    store nil.
- 3 new unit tests + 4 REST tests.

### Notes

- The endpoint is **global** (operates across all
  schedules). Per-schedule retention is deferred to a
  future cycle.
- DELETE is irrevocable. Operators wanting a
  "what-would-be-deleted" preview can `GET
  /api/v1/schedules/{id}/audit` per schedule and
  filter client-side.
- Future cutoffs are accepted by the store, the REST
  layer doesn't warn (operator discretion).
- No automatic background pruner yet, manual `curl`
  (typically driven by cron) is the recommended
  pattern. A future cycle may add an
  `--audit-retention-days` flag.

## [1.85.0], 2026-05-11

### Added

- **Dashboard audit history view.** v1.84 added the
  `/audit` endpoint + persistence; v1.85 surfaces it in
  the dashboard:
  - Per-schedule "History" button in the action column
    (between Enable/Disable and Delete).
  - Hidden `<div id="schedule-audit-view">` below the
    schedules table, revealed when the button is
    clicked.
  - Table with columns When · Who · Event · Changes.
    The Changes cell renders an `<ul class="audit-diff">`
    of "before → after" lines for each changed editable
    field (computeAuditEventDiff reuses the v1.81
    strify semantics).
  - 503 (audit store nil) surfaces "audit log
    unavailable, run with --scan-store=db".
- 8 dashboard markers (panel + buttons + helpers).

### Notes

- Pure dashboard JS+HTML change. No Go modifications,
  no migrations, no protocol surface.
- No pagination / filtering / export. Operators wanting
  bulk export curl the endpoint directly.

## [1.84.0], 2026-05-11

### Added

- **Force-overwrite audit log.** v1.81/v1.83 let an
  operator skip the v1.78 optimistic-locking
  precondition via "Force overwrite". v1.84 adds a
  persistent audit trail so a downstream operator can
  see who overrode whom + what changed:
  - `ScheduleAuditStore` interface +
    `MemoryScheduleAuditStore` +
    `DBScheduleAuditStore` (migration 00011).
  - `ScanSchedule` edits via PUT carrying
    `X-Schedule-Force-Overwrite: true` AND a non-nil
    audit store persist a `force_overwrite` event
    (operator, occurred_at, before/after JSONB
    snapshots).
  - `GET /api/v1/schedules/{id}/audit` returns events
    newest-first. 404 if schedule missing; 503 if
    audit store nil.
  - `ErrScheduleAuditInvalidEventType` sentinel, 
    `force_overwrite` is the only enumerated event in
    v1.84; future cycles may expand.
- Migration `00011_scan_schedule_audit.sql`:
  `scan_schedule_audit` table with CASCADE-on-delete FK
  to `scan_schedules` + (schedule_id, occurred_at DESC)
  index.
- `cmd serve --scan-store=db` provisions the DB-backed
  audit store; `--scan-store=memory` (the default)
  provisions the memory store.
- Dashboard "Force overwrite" button now sends the
  `X-Schedule-Force-Overwrite: true` header; the
  confirm() prompt notes the audit-log persistence.
- 5 new unit tests + 5 REST tests.

### Changed

- `Schedules()` handler factory signature now takes
  `(store, audit)`. Callers passing nil for audit get
  the v1.83 behaviour: force-overwrite PUTs still
  succeed (back-compat path) but no audit row is
  written, and the `/audit` GET returns 503.
- `updateSchedule` handler refactored into
  `parseIfMatchInto` + `writeUpdateScheduleError` +
  `recordForceOverwriteAudit` to satisfy `gocyclo`.
- `internal/audit/events_test.go` regex updated to scope
  its `event_type` CHECK lookup to `audit_log`
  statements only (the new `scan_schedule_audit` table
  has its own enum that doesn't belong in
  `audit.AllEventTypes`).

## [1.83.0], 2026-05-11

### Added

- **Cherry-pick merge view.** v1.81's merge view
  forced an all-or-nothing choice (Take server / Force
  overwrite). v1.83 adds per-field radio buttons so the
  operator can keep some of their edits and accept some
  of the server's changes in one merged submit.
  - Each diff row renders `(•) mine=<x>  ( ) server=<y>`.
    Default = mine.
  - New "Apply selected (per-field)" button walks the
    selections, builds a merged payload, and PUTs
    **with** `If-Match`. A third concurrent edit
    re-opens the merge view.
  - `applyServerField` preserves cadence-XOR
    automatically, picking server's `interval_seconds`
    also clears `cron_expr` (and vice versa).
- v1.81's Take server + Force overwrite buttons
  remain.
- 4 dashboard markers
  (`schedule-apply-selected-button`,
  `function applySelectedMerge`,
  `function applyServerField`, `merge-row-`).

### Notes

- Pure dashboard JS+HTML change. No Go modifications,
  no migrations, no protocol surface.

## [1.82.0], 2026-05-10

### Added

- **AbortController on debounced /preview.** v1.80
  added a 350ms debounce on cadence-field changes, but
  debouncing only delays dispatch, once a `/preview`
  fetch was in flight, a subsequent debounced call
  could race the previous response and briefly flash a
  stale value. v1.82 cancels in-flight requests via
  `AbortController`. Cancelled responses raise
  `AbortError`, which the catch handler silently
  skips. A `typeof AbortController` guard keeps
  pre-2018 browsers running on the v1.80 fallback.
- 3 dashboard markers (`previewAbortController`,
  `AbortController`, `AbortError`).

### Notes

- Pure dashboard JS change. No new Go code, no new
  REST endpoint, no DB migration, no protocol surface.

## [1.81.0], 2026-05-10

### Added

- **412 merge-view UI.** v1.78 surfaced concurrent-edit
  conflicts as a bare 412 + error toast. v1.81 replaces
  that with a structured merge-view panel that:
  - Fetches the freshly-modified server state.
  - Shows a field-level diff (name, template.input,
    template.plugins, interval_seconds, cron_expr,
    timezone): `field: mine=<x> · server=<y>`.
  - Offers two resolution buttons:
    - **Take server (discard my edits)**: re-loads the
      form via `beginEditSchedule` from a clean
      baseline.
    - **Force overwrite (re-submit ignoring If-Match)**
re-issues the PUT without `If-Match` after a
      `confirm()` prompt. Last-write-wins.
- 8 dashboard markers (panel + buttons + helper
  functions: `enterMergeView`, `computeScheduleDiff`,
  `acceptServerSchedule`, `forceOverwriteSchedule`).

### Notes

- Dashboard-only change. Server-side optimistic locking +
  the back-compat "no If-Match → no check" path from
  v1.78 are reused unchanged.

## [1.80.0], 2026-05-10

### Added

- **Live preview on cadence-field change.** v1.77/v1.79
  shipped a "Preview next fire" button; v1.80 makes the
  preview live. Dashboard attaches `input` + `change`
  listeners to `schedule-cadence-mode`,
  `schedule-interval`, `schedule-cron`, and
  `schedule-timezone`. Each change schedules a debounced
  (350ms) `previewNextFire` call via a single shared
  timer (same pattern as v1.63 `scheduleRefresh`).
- The manual "Preview next fire" button is kept as a
  force-refresh shortcut.
- 3 dashboard markers (`previewDebounceTimer`,
  `function schedulePreviewRefresh`,
  `schedule-cadence-mode`).

### Notes

- No Go changes. No new REST endpoints, no DB migration,
  no protocol surface.
- The 350ms debounce was chosen empirically: below 200ms
  feels twitchy (parse errors flash mid-edit); above
  500ms feels sluggish.

## [1.79.0], 2026-05-10

### Added

- **Multi-fire preview.** v1.77's `/preview` returned a
  single fire; non-trivial cron patterns benefit from
  seeing 2-5 fires to visually verify. v1.79 adds:
  - `ScanSchedule.NextFires(now, count) []time.Time`: 
    canonical multi-fire predictor. count clamped to
    `[1, PreviewNextFiresMaxCount = 10]`.
  - `PreviewNextFires(req, now, count)`: free function
    used by the REST endpoint.
  - `POST /api/v1/schedules/preview?count=N`: optional
    query parameter (default 1, capped at 10). Malformed
    → 400.
- Response shape gains `next_fires: [...]` array.
  `next_fire_at` is preserved as `next_fires[0]` for
  back-compat with v1.77/v1.78 callers.
- Dashboard cron-mode "Preview next fire" button now
  requests `count=5` and renders an ordered list
  (`<ol class="next-fires-list">`). Overdue rows get the
  "- overdue" suffix. Interval mode stays at count=1.
- 7 new unit tests + 4 REST tests + 3 dashboard markers.

### Changed

- `NextFire(now)` is now a thin wrapper over
  `NextFires(now, 1)`. Same observable behaviour.
- `PreviewNextFire(req, now)` is now a thin wrapper over
  `PreviewNextFires(req, now, 1)`. Same observable
  behaviour.

## [1.78.0], 2026-05-10

### Added

- **Optimistic locking on schedule edits.** Multi-operator
  deployments could lose edits silently in v1.74-v1.77, 
  two operators editing the same schedule from the
  dashboard would last-write-wins. v1.78 adds:
  - `ScanSchedule.UpdatedAt`: set on Create
    (= CreatedAt), bumped on every Update. NOT bumped by
    MarkFired or SetEnabled.
  - `UpdateScheduleRequest.IfMatch` (*time.Time, JSON-
    skipped), when non-nil, the Update only proceeds
    if the stored UpdatedAt matches.
  - `ErrSchedulePreconditionFailed` sentinel → 412.
  - PUT /api/v1/schedules/{id} reads the `If-Match` HTTP
    header (RFC3339Nano with RFC3339 fallback). Empty
    header skips the precondition (back-compat).
    Mismatch → 412. Malformed → 400.
- Migration 00010: adds `updated_at TIMESTAMPTZ NOT NULL`,
  backfilled from `created_at` on existing rows.
- Dashboard captures `updated_at` on edit-load and sends
  `If-Match` on PUT. 412 surfaces "schedule was modified
  by another operator, refresh and retry" inline.
- 11 new unit tests + 4 REST tests + 2 dashboard markers.

### Changed

- `DBScheduleStore.Update` writes `updated_at` on every
  Update. The conditional `WHERE id = $1 AND updated_at =
  $9` runs only when IfMatch is set; otherwise the
  WHERE matches by id alone.
- 0-row UPDATE-with-IfMatch triggers a follow-up
  `SELECT 1 FROM scan_schedules WHERE id = $1` to
  disambiguate `ErrScheduleNotFound` vs.
  `ErrSchedulePreconditionFailed`.
- `scheduleColumns` 12 → 13 (updated_at slotted between
  created_at and last_fired_at).

## [1.77.0], 2026-05-10

### Added

- **Dashboard next-fire preview.** Operators creating or
  editing a cron schedule had no way to see what their
  cadence would produce before submitting. v1.77 adds:
  - `ScanSchedule.NextFireAt`: computed at read time,
    NOT persisted. Filled by the REST handler before
    serialising; zero (`omitempty`) means the schedule
    won't fire (disabled / invalid cron).
  - `(s ScanSchedule).NextFire(now)`: predicts the next
    fire. Shared between the read paths and preview.
  - `PreviewNextFire(req, now)`: free function that
    validates a `CreateScheduleRequest` and returns the
    predicted next fire without persisting.
  - `POST /api/v1/schedules/preview`: REST endpoint
    exposing `PreviewNextFire` for the dashboard preview
    button.
- Dashboard "Next fire" column on the schedules table.
  Renders the local-clock string + `(overdue)` when the
  predicted time is in the past.
- Dashboard "Preview next fire" button next to submit.
- 11 new unit tests + 5 REST tests + 5 dashboard markers.

### Changed

- `cronIsDue` now delegates to `cronNextFire` (DRY).
  Same observable behaviour; single source of truth for
  the cron next-fire computation.
- `writeScheduleValidationError` extracted in
  `handlers/schedules.go`: shared error mapping for
  Create / Update / Preview.

## [1.76.0], 2026-05-10

### Added

- **Named cron shortcuts.** Vixie-style alias tokens are
  now accepted in `cron_expr`, expanding to the 5-field
  form before evaluation:
  - `@yearly` / `@annually` → `0 0 1 1 *`
  - `@monthly` → `0 0 1 * *`
  - `@weekly` → `0 0 * * 0` (Sunday)
  - `@daily` / `@midnight` → `0 0 * * *`
  - `@hourly` → `0 * * * *`
  Lookup is case-insensitive. Unknown `@`-prefix tokens
  return 400 `ErrCronInvalidField`. `@reboot` is
  intentionally NOT supported (one-shot semantics don't
  fit periodic schedules).
- The original input is preserved on the schedule's
  `cron_expr` field so the dashboard renders
  `cron: @daily` instead of the expanded form.
- Dashboard placeholder updated:
  `0 2 * * *` → `0 2 * * * | @daily`.
- 9 new tests.

### Notes

- No DB migration. The shortcut is stored verbatim in the
  existing `cron_expr` column.
- Timezone (v1.75) applies to shortcut-based cron the
  same way as the 5-field form. `@daily` +
  `America/New_York` fires at NY 00:00.

## [1.75.0], 2026-05-10

### Added

- **Per-schedule timezone for cron expressions.** Cron
  schedules in v1.73/v1.74 evaluated against UTC only;
  v1.75 adds a `timezone` field on ScanSchedule (and
  on Create/Update bodies) so cron evaluates against
  the operator's IANA zone (e.g. `America/New_York`,
  `Europe/Madrid`). Empty timezone falls back to UTC,
  preserving v1.73/v1.74 behaviour.
- New error `ErrScheduleInvalidTimezone` → 400.
  Validation via `time.LoadLocation` at Create + Update
  time.
- Migration 00009 adds `timezone TEXT NOT NULL DEFAULT ''`.
  No SQL CHECK, server tzdata isn't a stable contract,
  so validation is Go-side only.
- Dashboard: tz input visible only in cron mode. Edit
  mode populates it; cancel clears it. The Interval
  column appends ` (zone)` for cron schedules with a
  non-empty zone.
- 8 new tests (4 unit + 2 REST + 3 dashboard markers).

### Changed

- `cronIsDue` (internal helper) is now timezone-aware:
  both anchor (LastFiredAt or CreatedAt) and now are
  converted to `s.Timezone` before computing
  Next/Match. The cron expression is evaluated against
  wall-clock-local fields, so DST transitions move the
  fire time absolute-clock-wise but cron keeps firing
  at the same local hour:minute.
- `validateScheduleFields` signature gains a 5th
  `timezone` parameter; same shared helper between
  Create + Update.
- `DBScheduleStore.scheduleColumns` 11 → 12 (timezone
  slotted between cron_expr and enabled). INSERT +
  UPDATE ... RETURNING bind the new column.

## [1.74.0], 2026-05-09

### Added

- **Schedule edit path.** Schedules were immutable
  in v1.70-v1.73 (delete + recreate to change).
  v1.74 adds:
  - `ScheduleStore.Update(ctx, id, req)` interface
    method.
  - `UpdateScheduleRequest` body shape.
  - `PUT /api/v1/schedules/{id}` endpoint.
  - Dashboard per-row Edit button + form mode
    toggle (Create ↔ Update + Cancel).
- Validation refactor: `validateScheduleFields` +
  `applyCadence` helpers shared between Create and
  Update so cadence-XOR + cron-parse rules are a
  single source of truth.
- ID, CreatedAt, LastFiredAt, Operator, Enabled
  are immutable across Update, only name +
  template + cadence change.

### Tests

`+11 new` (4 memory + 4 DB + 3 REST + 4 dashboard
markers).

### Documentation

- INSTALL.md gains an "Edit (v1.74+)" subsection
  with the curl example.

### Honest scope

- **No "preview next fire"** in edit mode (deferred
  to v1.77).
- **No optimistic locking**. Concurrent edits to
  the same schedule: last-write-wins. Future
  cycle adds `updated_at` + If-Match.
- **No bulk edit**.

### Build

3-variant matrix unchanged.

## [1.73.0], 2026-05-09

### Added

- **Cron expressions** as alternative cadence to
  `IntervalSeconds`. `ScanSchedule.CronExpr` (5-field
  Unix layout, e.g. `"0 9 * * 1-5"`); mutually
  exclusive with `IntervalSeconds`.
- `internal/scanorch/cron.go`: custom 5-field parser.
  Supports `*`, numeric, comma list, ranges, step,
  stepped range. DOM+DOW use Unix-cron OR semantics.
  `Match(t)` + `Next(after)` API. 1-year walk cap →
  `ErrCronNoMatch` for impossible expressions.
- `CreateScheduleRequest` gains `CronExpr` field +
  exactly-one-of validation. New sentinels
  `ErrScheduleCadenceRequired` /
  `ErrScheduleCadenceConflict`.
- `buildScheduleFromRequest` helper shares
  validation between MemoryScheduleStore +
  DBScheduleStore.
- Migration 00008 adds `cron_expr` column +
  replacement CHECK enforcing cadence XOR. Pre-v1.73
  rows satisfy the new constraint without data
  migration.
- Dashboard cadence-mode dropdown toggles between
  interval and cron inputs.

### Tests

`+19 new` (14 cron parser + 5 schedule
integration).

### Database

- **Migration 00008** is required for v1.73+
  db-store deployments. Run `elsereno db migrate`
  to apply.

### Documentation

- INSTALL.md gains a "Cadence modes (v1.73+)"
  subsection.

### Honest scope

- **No named shortcuts** (`@daily` etc.) or named
  months/weekdays (JAN..DEC, SUN..SAT). Operators
  write canonical 5-field expressions.
- **UTC only.** Expressions evaluate against
  `time.Now().UTC()`; per-schedule timezone is a
  v1.75 follow-up.

### Build

3-variant matrix unchanged.

## [1.72.0], 2026-05-08

### Added

- **Dashboard "Scheduled scans" panel.** Operators
  manage scheduled scans without leaving the
  dashboard. Create form + table with Enable/Disable
  toggle + Delete button (with confirm prompt).
  Reuses the v1.68 plugin-list `<datalist>` for
  autocomplete.
- `humanInterval(secs)` renders intervals as
  human-friendly labels: 60→"1m", 3600→"1h",
  86400→"1d".
- 503 from `/api/v1/schedules` surfaces a hint to
  start `serve` with `--scan-store=memory|db`
  instead of an empty table.

### Tests

`+11 new dashboard markers` on
`TestDashboard_ContainsScanPanel`.

### Documentation

- INSTALL.md "Scheduled scans" subsection gains a
  "Dashboard panel (v1.72+)" callout; the
  "curl-only" honest-scope note from v1.70 is
  removed.

### Honest scope

- **No edit form.** Schedules are immutable;
  delete + recreate to change.
- **No bulk delete.** One-at-a-time.
- **No SSE for schedule events.** 30s polling is
  enough, schedule mutations are operator-paced.

### Build

3-variant matrix unchanged.

## [1.71.0], 2026-05-08

### Added

- **DB-backed scheduled scans.** Closes the v1.70
  honest-scope gap: schedules persist across
  `serve` restart in db-store mode.
- Migration 00007 adds the `scan_schedules` table
  with two CHECK constraints (interval bounds +
  non-empty template_input) mirroring the Go-side
  validation.
- `DBScheduleStore` implements `ScheduleStore` via
  the existing Querier. RowsAffected() == 0 →
  ErrScheduleNotFound on Delete / MarkFired /
  SetEnabled.
- `cmd_serve.buildScanAndSchedule` branches on
  `--scan-store`: db → DBScheduleStore;
  memory → MemoryScheduleStore.

### Tests

`+12 new` (DBScheduleStore CRUD + clamp +
interface guard).

### Database

- **Migration 00007** is required for v1.71+
  db-store deployments. Run `elsereno db migrate`
  to apply.

### Documentation

- INSTALL.md "Scheduled scans" subsection gains a
  persistence-mode matrix + migration apply note.

### Honest scope

- **No multi-process advisory locking**. Two
  `serve` processes sharing a DB could race on
  MarkFired between Tick and Submit. Deferred, 
  typical deployment is single-process. The DB
  CHECK constraints prevent corruption either way.

### Build

3-variant matrix unchanged.

## [1.70.0], 2026-05-08

### Added

- **Scheduled scans (interval-based, in-memory).**
  Saved Job templates that fire automatically on a
  fixed interval. Operators get continuous-monitoring
  workflows ("scan my fleet every 6 hours") without
  external cron scripts.
- `internal/scanorch/schedule.go`:
  `ScanSchedule`, `CreateScheduleRequest`,
  `ScheduleStore` interface, `MemoryScheduleStore`
  (in-memory; DB-backed deferred to v1.71).
  `IntervalSeconds` clamped to [60s, 7d].
- `internal/scanorch/scheduler.go`: long-lived
  goroutine that walks the store every tick
  (default 30s) and fires due schedules via
  `ScanStore.Submit`. Marks-fired BEFORE submit so
  a Submit failure doesn't loop.
- REST sub-router under `/api/v1/schedules/`:
  `POST` / `GET` / `GET/{id}` / `DELETE/{id}` +
  `POST/{id}/enable` and `POST/{id}/disable`.
- `cmd_serve` spawns the Scheduler goroutine when
  `--scan-store != off`. `OnFire` /
  `OnFireError` log to stderr.

### Tests

`+19 new` (12 scanorch + 7 handlers).

### Documentation

- INSTALL.md gains a "Scheduled scans (v1.70+)"
  subsection with curl examples + clamping bounds
  + persistence honest-scope note.

### Honest scope

- **In-memory only.** Schedules don't survive
  `serve` restart. v1.71 adds DBStore + migration
  00007.
- **No dashboard UI.** v1.72.
- **Cron expressions not supported.** Interval is
  the only cadence model.

### Build

  default 23.0 → 23.1 MB. First measurable bump in
  several cycles; ScheduleStore + Scheduler + tests
  add ~25 KB.

## [1.69.0], 2026-05-08

### Added

- **Bulk scan-submit endpoint + dashboard panel.**
  Operators submit many jobs in one call instead of
  looping the single-submit endpoint.
- **`POST /api/v1/scans/bulk`** accepts
  `{inputs: [], plugins: [], default_port: int}`.
  Returns `{submitted: []Job, errors: [{index, input,
  error}]}`. HTTP 202 on syntactic success;
  per-input failures don't fail the batch. Capped at
  200 inputs per request.
- Dashboard "Bulk…" toggle reveals a textarea (one
  input per line). Plugin + default-port fields
  shared with the single-submit form. Status line
  shows "queued N, failed M".

### Tests

`+5 new` (bulk handler tests) + 503 route entry +
6 new dashboard markers.

### Documentation

- INSTALL.md gains a "Bulk submit (v1.69+)"
  subsection with curl example + response shape +
  200-input cap.

### Build

3-variant matrix unchanged.

## [1.68.0], 2026-05-08

### Added

- **Plugin-list autocomplete on the scan-submit
  form.** The plugin field is now backed by a
  native `<datalist>` populated from
  `/api/v1/plugins` on page boot. Click the field
  to see the full registered-plugin set with
  descriptions + default ports. Typing a prefix
  narrows.
- `loadPluginDatalist()` JS helper fetches and
  populates once on dashboard load. Best-effort:
  503 / network failure leaves the datalist empty
  and the input falls back to free text.

### Tests

`+4 markers` on `TestDashboard_ContainsScanPanel`.

### Documentation

- INSTALL.md gains an "Autocomplete (v1.68+)"
  subsection under Plugin selection.

### Honest scope

- **Multi-token autocomplete after a comma** is
  NOT supported by `<datalist>`. A tokenizing chip
  widget is deferred. The dropdown still serves as
  the discoverability aid for the first plugin
  name.
- **`make sec` pre-existing failures**: govulncheck
  DB picked up new stdlib entries (GO-2026-4971,
  GO-2026-4918) against go1.26.2 (fixed in
  go1.26.3). Pre-existing code paths only, v1.68
  introduces no new vulnerable callsites. Operators
  should upgrade the Go toolchain in CI/build to
  clear.

### Build

3-variant matrix unchanged.

## [1.67.0], 2026-05-06

### Added

- **DBStore persistence for `findings_by_plugin`.**
  Closes the v1.66 honest-scope gap: the per-plugin
  findings breakdown now persists across serve
  restarts in db-store mode.
- Migration 00006 adds a `findings_by_plugin JSONB
  NOT NULL DEFAULT '{}'::jsonb` column to
  `scan_jobs`.
- `DBStore.runTransition` for StateCompleted /
  StateFailed binds the column. nil/empty maps
  encode to `'{}'` so the NOT NULL constraint is
  never violated.
- `scanJob` decodes the JSONB column into
  `Job.FindingsByPlugin`. Empty `{}` decodes to a
  nil map for clean JSON output.

### Tests

`+4 new` (Transition + Get round-trips on the
`store_pg_test.go` fakeQuerier).

### Database

- **Migration 00006** is required for v1.67+
  db-store deployments. Run `elsereno db migrate`
  to apply.

### Documentation

- INSTALL.md: "Per-plugin breakdown" subsection
  updated to reflect the closed gap.

### Honest scope

- **No backfill** for pre-v1.67 completed jobs.
  Their column defaults to `'{}'` which decodes as
  nil; the dashboard shows them with no tooltip.
  The operator's next scan rebuilds the signal.

### Build

3-variant matrix unchanged.

## [1.66.0], 2026-05-06

### Added

- **Per-plugin findings breakdown.** Each scan Job
  now carries a `findings_by_plugin` map alongside
  `stats`, answering "which protocol produced which
  findings on a multi-plugin scan". The dashboard
  surfaces this as a tooltip on the Findings count
  column.
- `Job.FindingsByPlugin map[string]int` (sibling of
  Stats; Stats stays comparable for existing tests).
- `TransitionFields.FindingsByPlugin` so worker
  terminate can persist the breakdown.
- SSE wire shape: both `scan_state_change` and
  `scan_stats_progress` payloads gain a
  `findings_by_plugin` field.

### Changed

- **Breaking API**: `JobRunner.Run` now returns
  three values (`Stats, map[string]int, error`).
  `ProgressReporter` signature gains a second
  argument (`stats, byPlugin`). In-tree updated;
  external library users must adjust.
- defaultScanRunner refactored: extracted runState
  + dispatchAll helper to keep Run under funlen
  60-line ceiling.

### Tests

`+5 new` (3 worker tests, 2 runner tests).

### Documentation

- INSTALL.md gains "Per-plugin breakdown (v1.66+)"
  subsection explicitly noting the memory-vs-db
  persistence gap (deferred to v1.67).

### Honest scope

- **DBStore persistence deferred to v1.67**. The
  00005_scan_jobs schema has no column for the
  breakdown. Memory-store mode preserves; db-store
  loses on restart. SSE streams capture the
  breakdown live.

### Build

3-variant matrix unchanged.

## [1.65.0], 2026-05-06

### Added

- **Real-time `scan_stats_progress` SSE event** for
  mid-scan progress visibility. The dashboard's
  Targets/Findings cell now ticks live as the
  worker drains scanner.Run output, instead of
  staying at 0 until the job's terminal state.
- **JobRunner gains a ProgressReporter parameter**
  (`Run(ctx, job, report) (Stats, error)`).
  defaultScanRunner calls report() on every drain
  event; nil reporter = no-op so callers that
  don't care still work.
- **Worker.OnProgress hook** forwards reporter
  callbacks to a closure of the operator's choice.
- **stream.ScanProgressThrottle** with per-job
  last-emit timestamp + last-emitted Stats; default
  500ms cadence. Identical-snapshot suppression.
  Per-job state forgotten on terminal transitions
  (BroadcastingStore.AttachProgressThrottle wires
  the Forget hook).
- Dashboard JS scan_stats_progress listener updates
  the affected row's Targets/Findings cell in place
  (single innerHTML swap; no full re-render).

### Changed

- **Breaking API**: JobRunner.Run signature now
  takes a third `report ProgressReporter` parameter.
  In-tree consumers updated. External runners using
  scanorch as a library must add the parameter.

### Tests

`+11 new` (10 in scan_bridge_test.go + 2 in
worker_test.go - 1 obsolete).

### Build

3-variant matrix unchanged. INSTALL.md unchanged
(SSE event is wire-shape addition).

## [1.64.0], 2026-05-06

### Added

- **Multi-plugin per scan Job.** Relaxes the v1.61
  single-plugin contract. A Job's `plugins` field is
  now:
  - **Empty** → run every registered plugin in the
    build.
  - **Single** → unchanged from v1.61 (back-compat).
  - **Multiple** → fan out to each named plugin
    per target.
  Per-target dispatch uses a port-match heuristic:
  each plugin runs only against targets whose Port
  matches the plugin's DefaultPort. DefaultPort=0
  (banner-style probe-anywhere) matches every
  target.
- **`ErrRunnerNoMatchingPlugins`** sentinel for jobs
  whose plugin set produces zero (target, plugin)
  matches.

### Changed

- **Stats semantics under multi-plugin**:
  `targets_scanned` is now the count of (target,
  plugin) probe attempts, not unique targets. A
  target probed by 3 plugins counts as 3.
  `findings_count` is the total findings across all
  (target, plugin) combinations.
- **Dashboard form**: plugin field is now optional +
  accepts comma-separated names. Placeholder:
  `"modbus,s7  (blank = all)"`.
- **Sentinel cleanup**: dropped `ErrRunnerNoPlugin`
  and `ErrRunnerTooManyPlugins`: both are now
  legal Job shapes.

### Documentation

- INSTALL.md "Submitting a job" gains a Plugin
  Selection subsection covering one / multi / all
  with three curl examples + Stats-semantics note.

### Tests

`+11 net new` (dropped 2 obsolete; added 9 + 4).

### Build

3-variant matrix unchanged.

## [1.63.0], 2026-05-06

### Added

- **Real-time `scan_state_change` SSE event** for the
  dashboard. Every scanorch.Job state transition
  (Submit, queued → running, running → completed/
  failed/cancelled) publishes on `/api/v1/stream` with
  the same wire shape as GET /api/v1/scans/{id}. The
  v1.62 dashboard's renderScans() listener now fires
  on each event, dropping the perceived transition
  latency from ~2s (polling) to ~10ms (SSE).
- New event kind `EventScanState = "scan_state_change"`
  in `internal/web/stream/`.
- `stream.PublishScanState(b, j)`: nil-broadcaster
  safe helper.
- `stream.NewBroadcastingStore(inner, b)`: decorator
  that implements scanorch.Store, calls through to
  the wrapped store, and publishes on every successful
  Submit / Transition. Failed mutations short-circuit
  before any Publish.
- `web.Options.Broadcaster` (optional) lets callers
  inject the broadcaster instead of NewServer
  creating its own.

### Changed

- cmd_serve constructs the broadcaster up-front;
  buildScanOrchestrator wraps the chosen Memory or
  DB store with BroadcastingStore. Same wrapper goes
  to BOTH APIV1Deps.ScanStore (REST) AND Worker.Store
  (worker pool), REST submit/cancel AND worker
  queued→running→completed all flow through one
  broadcast surface.
- Dashboard JS gains a `scan_state_change` listener
  invoking renderScans(). The v1.62 two-tier polling
  timer stays as a safety net for SSE reconnect gaps.

### Tests

`+8 tests` (in scan_bridge_test.go).

### Build

3-variant matrix unchanged. INSTALL.md unchanged
(SSE event is a wire-shape addition; no new flags).

## [1.62.0], 2026-05-06

### Added

- **Dashboard scan-jobs panel.** Trigger-from-button
  UI on top of the v1.58/59/60/61 stack. Operators
  submit jobs, watch state transitions live, and
  cancel, without curl.
- New panel between Recent runs and Reload cadence:
  - Submit form (input + plugin + default_port).
  - Jobs table (newest first, top 20): state,
    operator, plugin, input, targets/findings,
    created-at, short job ID, action.
  - Cancel button per active row.
- **Two-tier polling**: 2s while any job is queued
  or running, 10s once everything is terminal. An
  idle dashboard doesn't hammer the API.
- **503 surface**: if serve was started without
  `--scan-store`, the panel renders a hint
  ("start serve with --scan-store=memory or =db")
  instead of a silent empty table.

### Tests

`+2 tests` in a new dashboard_test.go file:
- TestDashboard_ContainsScanPanel pins 10 HTML/JS
  markers so a template regression fails the test.
- TestDashboard_HasCSPNonce_OnScanScript ensures the
  new functions stay inside the nonce-bearing
  <script> block.

### Documentation

- INSTALL.md: "Submitting a job" subsection now
  leads with the dashboard flow + curl as the
  scripted alternative.

### Build

3-variant matrix unchanged. No platform-specific
code paths, UI behaves identically on Linux + macOS.

## [1.61.0], 2026-05-05

### Added

- **Real scan runner + serve --scan-store flag.**
  Connects the v1.58/59/60 orchestration stack to
  the existing scanner + plugin registry. Submitted
  jobs now actually execute when serve is started
  with `--scan-store=memory` or `--scan-store=db`.
- `cmd/elsereno/scan_runner.go` (new):
  defaultScanRunner implements scanorch.JobRunner.
  Single-plugin contract for v1.61: each Job names
  exactly one plugin (multi-plugin parallel
  dispatch deferred). Parses Job.Input via the
  existing parseInput dispatcher (list / nmap /
  stdin / providers), looks up the plugin, dispatches
  via internal/scanner.Run.
- New flags on `elsereno serve`:
  - `--scan-store {off|memory|db}` (default off).
  - `--scan-pool N` (default 2, clamped [1, 64]).
- web.Options gains a ScanStore field threaded
  through to APIV1Deps.

### Changed

- cmd_serve refactored: extracted
  buildScanOrchestrator, buildWebOptions, and
  startAuditTail helpers to keep runServe under the
  gocyclo 15-branch ceiling.

### Tests

`+7 tests` (all in cmd/elsereno/scan_runner_test.go).

### Documentation

- INSTALL.md: new "Scan orchestration (v1.58+)"
  section. Documents both --scan-store modes + curl
  example + explicit Linux/macOS parity note (per
  v1.49 standing directive).

### Build

3-variant matrix unchanged.

## [1.60.0], 2026-05-05

### Added

- **Postgres-backed scan-job Store.** Jobs survive
  `serve` restart in production wiring. The
  scanorch.Store interface stays unchanged; operators
  wire either NewMemoryStore() (dev / testing) or
  NewDBStore(pool) (production) into APIV1Deps.
- `internal/db/migrations/00005_scan_jobs.sql` (new):
  scan_jobs table with state CHECK enum + indices
  on (created_at DESC) and (state).
- `internal/scanorch/store_pg.go` (new):
  - **Querier** interface (narrow pgx surface).
  - **DBStore** implements Store via parameterised
    SQL.
  - **Atomic transition**: UPDATE ... WHERE id=$1
    AND state IN (valid_from_states) RETURNING *.
    Two workers racing for the same queued job:
    at most one wins. The 0-rows disambiguator
    follows up with a SELECT to distinguish
    job-missing (ErrJobNotFound) vs wrong-from-
    state (ErrInvalidTransition).

### Database

- **Migration 00005** adds the scan_jobs table.
  Existing deployments must run `elsereno db migrate`
  on upgrade. Down-migration drops the table cleanly.

### Tests

`+11 tests` (all in scanorch/store_pg_test.go).

### Honest scope

  - Integration test against dev-db pending the
    cmd-side runner cycle (v1.61).
  - List filtering by state / operator / time-range
    extends the contract; not in this chunk.
  - TTL / archival sweep for completed jobs deferred.

### Build

3-variant matrix unchanged. INSTALL.md unchanged
(scan_jobs migration ships with the default db
migrations bundle; no install-flow change).

## [1.59.0], 2026-05-05

### Added

- **Scan-job Worker + JobRunner + Pool + Cancel
  endpoint.** Builds on the v1.58 orchestration shell
  with the execution machinery that drives queued
  jobs through to terminal states.
- `internal/scanorch/worker.go` (new):
  - **JobRunner** interface (`Run(ctx, job) (Stats,
    error)`) + `JobRunnerFunc` adapter, keeps the
    orchestration shell decoupled from
    `internal/scanner` + `internal/inputs` concrete
    types so future runners (sandboxed-subprocess /
    sharded / etc.) swap in cleanly.
  - **Worker** with `Process(ctx, jobID)`: 
    queued → running claim, panic-recovered runner
    dispatch, terminal transition based on outcome
    (cancelled / failed / completed). Partial Stats
    preserved on failure so operators see scan
    progress.
  - **Worker.ProcessAll(ctx)**: drain every queued
    job sequentially.
  - **Worker.Drain(ctx, pollInterval)**: continuous
    polling loop with bounded interval [50ms, 1h].
  - **Pool**: bounded goroutine pool wrapping a
    Worker. Concurrency clamped to [1, 64]. Submit
    fast-path closed-check protects against the
    `Stop`-then-`Submit` race.
- `POST /api/v1/scans/{id}/cancel`: operator-
  initiated cancellation. Returns 200 / 404 / 409
  per outcome (409 for already-terminal jobs).

### Tests

`+18 tests` (14 worker + 3 cancel handler + 1 nil-
store row).

### Honest scope

  - Real runner (parses Job.Input, loads plugins,
    calls scanner.Run) lives in cmd/elsereno; wiring
    pending future cycle.
  - Cancel→runner-stop is soft-signal only; per-job
    ctx hook deferred.
  - Persistent Store still in-memory; v1.60 adds the
    DB-backed Store.

### Build

3-variant matrix unchanged. INSTALL.md unchanged.

## [1.58.0], 2026-05-05

### Added

- **Dashboard scan-orchestration shell.** Closes the
  v1.32+ F carryover, the LAST item from the v1.50
  substantial-items batch. New `internal/scanorch/`
  package implements the scan-job model + state
  machine (queued → running → completed/failed/
  cancelled) + in-memory Store. Three new REST
  endpoints under `/api/v1/scans/`:
    - **POST** /api/v1/scans, submit a scan job
      (JSON body with `input`, `plugins`,
      `default_port`); returns 202 + Job envelope.
    - **GET** /api/v1/scans, list jobs (newest
      first, `limit` query param clamped to
      [1, 100], default 20).
    - **GET** /api/v1/scans/{id}, one job by ID
      (404 on miss).
  Nil ScanStore yields 503 on every endpoint
  (matches existing degraded-deps pattern).
- `APIV1Deps` gains a `ScanStore` field.

### Tests

`+19 tests` (12 scanorch + 7 handlers).

### Notes

This is the orchestration **shell only**: state
machine + persistence interface + REST contract.
Scanner-execution wiring (Worker + JobRunner) and
persistent storage (DB-backed Store) land in
follow-up chunks (v1.59+). The MemoryStore loses
jobs on restart; this is acceptable for the shell-
first iteration.

This closes ALL the v1.50 substantial items
(A=s7 v1.52, B=enip v1.53, C=TwinCAT v1.54,
D1=KNX v1.55, D2=M-Bus v1.56, D3=DLMS v1.57,
F=this).

### Build

3-variant matrix unchanged. INSTALL.md unchanged
(scan orchestration endpoints don't show up at
install-doc level until UI hookup lands).

## [1.57.0], 2026-05-05

### Added

- **DLMS/COSEM offensive write-gated proxy on
  TCP/4059** (`-tags offensive`). Closes the v1.32+
  D3 carryover. Three-tier gate: APDU tag (always-
  safe set covers AARQ/AARE/RLRQ/RLRE/GET +
  responses) + per-COSEM target (ClassID + OBIS +
  MemberID; OBIS bytes = 255 act as wildcards) +
  match strictness (MatchExact / MatchClassOBIS /
  MatchClassOnly).
- `internal/protocols/dlms/wire/apdu.go` (new):
  APDU tag catalogue + ReadFrame stream parser +
  ParseSetRequest / ParseActionRequest extracting
  `CosemTarget{ClassID, OBIS, MemberID}` from the
  normal CHOICE (0x01). FormatOBIS renders 6-byte
  OBIS as canonical "A-B:C.D.E*F".
- `offensive/write/dlms/gatedproxy.go` (new):
  AllowedAPDU + AllowedCosem with `Matches(target)`
  semantics. AllowlistHash separators 0xE3 (APDU
  block) + 0xE4 (cosem block).

### Tests

`+28 tests` (12 wire + 16 gate).

### Build

3-variant matrix unchanged. Default build
behavioural unchanged. INSTALL.md unchanged (CLI
flag plumbing is a future cycle's add).

### Notes

This closes the legacy-ICS D-trio offensive write
paths (v1.55 KNX, v1.56 M-Bus, v1.57 DLMS). All the
v1.32+ A-E carryovers are now done; only F
(dashboard orchestration) remains from the original
v1.50 batch.

## [1.56.0], 2026-05-05

### Added

- **M-Bus offensive write-gated proxy on TCP/10001**
  (`-tags offensive`). Closes the v1.32+ D2
  carryover. Two-tier gate: control field (only
  SND_UD is mutating; SND_NKE/REQ_UD1/REQ_UD2/ACK
  always pass) + per-(CI, Address) tuple inside
  SND_UD with wildcards (CI=0 any CI, Address=0 any
  address). Empty `AllowedSNDUD{}` matches nothing
  (typo guard against {0,0}-as-wildcard).
- `internal/protocols/mbustcp/wire/control.go` (new):
  Control + CI catalogue + ReadFrame stream parser
  for M-Bus over TCP. Handles short / long / ACK
  frames with full bound-checking and checksum
  verification. `Frame.IsSNDUD()` +
  `Frame.IsAlwaysSafeControl()` classifiers.
- `offensive/write/mbustcp/gatedproxy.go` (new):
  WriteGatedHandler + AllowlistHash. Refusal mode
  is silent drop, M-Bus has no permission-denied
  frame, client retransmits and times out cleanly.

### Tests

`+25 tests` (10 wire + 15 gate).

### Build

3-variant matrix unchanged. Default build
behavioural unchanged. INSTALL.md unchanged (CLI
flag plumbing is a future cycle's add).

## [1.55.0], 2026-05-05

### Added

- **KNX offensive write-gated proxy on UDP/3671**
  (`-tags offensive`). Closes the v1.32+ D1
  carryover. Three-tier gate: service-type (always-
  safe set covers discovery + keep-alive + ack +
  diag flow-control), APCI (Read/Response always
  pass inside TUNNELLING; write APCIs require
  allowlist), group-address (per-(GA, mask) ranges,
  operator picks granularity 0xFFFF/0xFF00/0xF800).
  Refusal mode is silent drop, KNXnet/IP has no
  "permission denied" service-type and a fabricated
  DISCONNECT could tear the wrong session.
- `internal/protocols/knxip/wire/services.go` (new):
  cEMI L_Data parser + 15 service-type constants +
  6 APCI constants + 6 cEMI Message Codes. Exposes
  `ParseTunnellingCEMI` (TUNNELLING_REQUEST shape)
  and `ParseCEMILData` (raw L_Data, used for
  ROUTING_INDICATION). `FormatGroupAddress` renders
  the 5/3/8-bit "main/middle/sub" canonical form.
- `offensive/write/knxip/gatedproxy.go` (new):
  AllowedService + AllowedAPCI + AllowedGroup with
  `Matches(dest)` mask semantics. AllowlistHash
  separators 0xE1 (APCI dimension) + 0xE2 (group
  dimension). UDP-aware WriteGatedHandler mirrors
  the iax2 ADR-040 template.

### Fixed

- **KNX service-type values for DESCRIPTION pair.**
  v1.21 chunk 1 had `ServiceTypeDescriptionRequest =
  0x0204` and `ServiceTypeDescriptionResponse = 0x0205`;
  KNX Standard 03.08.02 §4.1 specifies 0x0203 and
  0x0204. Real KNX hardware would have refused the
  request. The bug was masked because the wire test
  fixture used the same wrong values. Plugin
  fingerprint validation against real hardware will
  now pass.

### Tests

`+24 tests` (9 wire + 15 gate).

### Build

3-variant matrix unchanged. Default build sees no
behavioural change (offensive code is build-tag
gated). INSTALL.md unchanged (CLI flag plumbing is a
future cycle's add, same pattern as v1.52/v1.53).

## [1.54.0], 2026-05-05

### Added

- **Beckhoff TwinCAT ADS plugin** (read-only
  fingerprint, TCP/48898). Closes the v1.32+ C
  carryover. Most-requested missing fingerprint since
  v1.25 closed the legacy-ICS trio. TwinCAT runs on
  Beckhoff CXxxxx IPCs, IPCxxxx, embedded controllers,
  EtherCAT couplers and BC bus terminals.
- `internal/protocols/twincat/wire/wire.go` (new):
  AMS/TCP framing (6-byte header) + AMS routing header
  (32-byte) + ReadDeviceInfo (cmd 0x0001) request
  builder + response parser. 4 sentinels.
  `BuildReadDeviceInfo(targetNetID)` constructs the
  38-byte request frame; `ParseDeviceInfo(buf)`
  validates framing and extracts version + 16-byte
  NUL-padded device-name string.
- `internal/protocols/twincat/twincat.go` (new):
  Plugin with operator-overridable `TargetNetID`
  (zero-value = all-zero NetID heuristic for initial
  probes). Probe builds finding note "TwinCAT <name>
  <major>.<minor>.<build>" (e.g. "TwinCAT TCatRouter
  3.1.4024"). Six-factor scoring: protocol_risk 80,
  exposure 70, auth_state 85, capability 30/70,
  impact_class 75, cve_exposure 10. ProxyHandler is
  fail-closed.

### Tests

`+8 tests` (wire frame layout pinned, version round-
trip, NUL-padded name trim, short frame, bad AMS/TCP
prefix, request flag set, ADS error code, length
overflow).

### Build

Plugin count 28 → 29. Build sizes unchanged (default
23.0 MB, offensive 23.7 MB, mini 21.3 MB). INSTALL.md
unchanged (twincat is read-only fingerprint, no flags
or runtime config exposed at install-doc level).

## [1.53.0], 2026-05-05

### Added

- **enip per-(class, instance, attribute) gating** for
  SendRRData / SendUnitData. Closes the v1.32+ B
  carryover. Operators can now restrict CIP MR requests
  to specific (class, instance, attribute) triples; an
  allowlisted SendRRData can no longer be used to
  write to ANY object. Three match strictnesses:
  MatchExact (all three must match), MatchClassInstance
  (Attribute wildcarded), MatchClassOnly (Instance +
  Attribute wildcarded).
- `internal/protocols/enip/wire/epath.go` (new): CIP
  MR EPATH parser. Supports 8/16/32-bit logical-segment
  forms for class/instance/attribute. Refuses unknown
  segment types (port-segment, symbolic, network).
- AllowlistHash gains attrs dimension with separator
  `0xF2`. Empty attrs list yields v1.27 hash for
  backward-compat.

### Changed

- `enip.SessionMutation(target, allowed)` is now
  `enip.SessionMutation(target, allowed, attrs)`.
  `SessionMutationLegacy(target, allowed)` preserved.
- `WriteGatedHandler.shouldForward` refactored:
  `cmdAllowed` + `attributeAllowed` helpers.

### Tests

`+12 tests` (6 wire + 6 gate).

### Build

3-variant matrix unchanged. INSTALL.md unchanged.

## [1.52.0], 2026-05-05

### Added

- **s7 per-(area, db, byte-address) gating for
  FuncWriteVar (0x05)**. Closes the v1.32+ A
  carryover. Operators can now restrict WriteVar to
  specific (area, db, byte-range) tuples; an
  allowlisted WriteVar can no longer be weaponised to
  mutate any address. Wire parser
  (`internal/protocols/s7/wire/items.go`) extracts
  per-item Area / DB / ByteAddr / Length from the
  S7ANY parameter-area items. Gate
  (`offensive/write/s7/`) gains `AllowedWriteItem`
  with byte-range Matches semantics; empty list
  preserves v1.27 FC-only gating.
- **AllowlistHash gains a per-item dimension** with
  hash separator `0xF1`. Empty items list yields the
  same hash as v1.27, pre-v1.52 confirm-tokens keep
  validating. Operators who configure per-item
  allowlists must re-mint.

### Changed

- `s7.SessionMutation(target, allowed)` is now
  `s7.SessionMutation(target, allowed, items)`.
  `SessionMutationLegacy(target, allowed)` preserved
  for any 2-arg caller (none in-tree).

### Tests

`+11 tests` (7 wire + 4 gate).

### Honest scope

Bit-level addressing (DB42:100.3) intentionally NOT
supported. CLI flag plumbing (`proxy listen --write-
item …`) is a future cycle, wire + gate primitives
land in this chunk.

### Build

3-variant matrix unchanged. INSTALL.md unchanged.

## [1.51.0], 2026-05-05

### Added

- **MMS ACSE A-ASSOCIATE-REQUEST for IEC 61850-8-1 IED
  fingerprinting**. Closes the long-standing v1.32+ E
  carryover. Bumps MMS plugin confidence from ~0.8
  (COTP-level disambig only) to ~0.95 (IED handshake
  confirmed).
  - `BuildACSEAssociateRequestMMS()`: hand-coded
    static OSI Session CONNECT + Presentation CP +
    ACSE AARQ blob (~120 bytes) requesting the
    `1.0.9506.2.3` application context. Reverse-
    engineered from libiec61850; verified against
    Conpot.
  - `ParseACSEAssociateResponseMMS(buf)`: byte-
    pattern scan for the OID in the AARE response.
    Layout-agnostic, zero-allocation; robust to vendor
    variation in AARE structure.
  - Plugin.Probe sends the AARQ after a positive
    COTP-CC; on OID match the finding note becomes
    "MMS ACSE associated (IEC 61850-8-1)". Falls back
    to the v1.25 COTP-CC note on any failure so non-
    IEC-61850 MMS-style servers see no behaviour change.

### Tests

`+6 tests` (acse_test.go):
MMSApplicationContextOIDBytes, BuildACSEAssociateRequestMMS,
Parse_Positive, Parse_NoOID, Parse_TooShort,
Parse_OIDAtBoundary, Parse_PartialOID.

### Honest scope

The AARQ is static (not target-customised) and the AARE
parse is OID-pattern scan (not full BER). Lab validation
against real Mark VIe / SEL / GE Multilin / ABB IEDs is
still pending (same gap as the v1.28 ProConOS + GE-SRTP
plugins).

### Build

3-variant matrix unchanged.

INSTALL.md unchanged, fingerprint confidence is a
plugin-internal concern not visible at install-doc
level.

## [1.50.0], 2026-05-05

### Added

- **macOS `sandbox_init(3)` integration** (cgo-gated,
  opt-in). Closes the long-standing carryover from v1.32+.
  Adds an opt-in cgo wrapper at
  `offensive/sandbox/sandbox_darwin_cgo.go` that applies
  per-Profile `.sb` Scheme strings via `sandbox_init(3)`.
  Three profiles:
  - **exploit**: full network, deny process-exec, file
    writes restricted to /tmp + /private/var/folders.
  - **harvest**: network-outbound only, deny process-exec,
    file writes to /tmp only.
  - **dial**: deny network*, allow file-write under
    /dev/tty + /dev/ptmx (UART config), deny process-exec.
- **`make build-offensive-darwin-sandboxed`** target.
  Sets `CGO_ENABLED=1` to light up the sandbox wrapper.
  Emits `bin/elsereno-offensive-sandboxed` at ~23.2 MB.
  NOT in release tarballs; operators who want it run
  the make target locally.

### Changed

- **Default release builds keep `CGO_ENABLED=0`**: 
  static-Linux invariant unchanged, default macOS
  binary still pure-Go with the existing "sandbox:
  unavailable on darwin" degradation.
- Pre-existing `TestLoad_ValidProfileOnNonLinux` skips
  on darwin+cgo via a new `hasMacOSSandboxInit()`
  probe.

### Tests

`+3 darwin-cgo tests`: DarwinProfileSchemesPresent,
DarwinLoadInvalidProfile, DarwinAllProfilesHaveDistinctSchemes.

### Build

| Variant                      | v1.49     | v1.50     |
|------------------------------|-----------|-----------|
| default                      | 23.0 MB   | 23.0 MB   |
| offensive                    | 23.7 MB   | 23.7 MB   |
| mini                         | 21.3 MB   | 21.3 MB   |
| offensive-darwin-sandboxed   | n/a       | 23.2 MB   |

INSTALL.md updated with the 2-mode macOS sandbox table
and the per-profile Scheme rationale (per the v1.49
standing directive, every cycle updates docs when
behaviour changes).

## [1.49.0], 2026-05-05

### Added

- **Linux distribution packaging**: deb / rpm / apk via
  goreleaser nfpm. 18 packages per release (3 variants ×
  3 formats × 2 archs). Binary is statically linked
  (verified `file → "ELF … statically linked, stripped"`,
  `go tool nm` shows no libc symbols) so it runs on any
  Linux distribution with kernel ≥ 2.6.32.
  - `elsereno`: default (read-only) build with
                            systemd units shipped.
  - `elsereno-offensive`: offensive build, coexists with
                            default at /usr/bin/elsereno-offensive.
  - `elsereno-mini`: device deployment, no systemd
                            unit (mini's serve is a stub).
- **Hardened systemd units** for `serve` and `audit serve`
  daemons. NoNewPrivileges, ProtectSystem=strict,
  MemoryDenyWriteExecute, RestrictNamespaces, empty
  CapabilityBoundingSet, SystemCallFilter narrowed to
  @system-service minus mount/swap/reboot/debug/cpu-emul.
  Ship disabled, operator explicitly enables.
- **Pre/post-install scripts** that create the elsereno
  system user/group, apply the tmpfiles drop-in, and
  print an operator quick-start MOTD. Persistent state
  (`/var/lib/elsereno`, `/var/log/elsereno`, `/etc/elsereno`)
  survives `apt remove`; only `apt purge` wipes it.
- **`INSTALL.md`** (new top-level doc, ~250 lines).
  Comprehensive install + upgrade + uninstall doc with
  per-platform feature matrix, Linux vs macOS pros/cons,
  troubleshooting table, build-from-source flow.

### Process

Per operator instruction, every cycle from here forward
will update both macOS + Linux artefacts and modify
documentation (INSTALL.md and any platform-specific
docs) to reflect changes, no more silent platform
drift.

### Tests

No new code tests this cycle (packaging-only). Full
goreleaser snapshot produces all 18 packages; sample
deb verified to contain the binary + systemd units +
config sample + manpage.

### Build

3 binaries × 2 archs × (1 tarball + 1 deb + 1 rpm +
1 apk) = 24 artefacts per arch + checksums.txt + SBOMs
+ cosign sigs in every release.

  default      23.0 MB binary, ~8.5 MB deb (gz)
  offensive    23.7 MB binary, ~8.7 MB deb
  mini         21.3 MB binary, ~7.8 MB deb

## [1.48.0], 2026-05-05

### Added

- **`elsereno proxy replay --stats`**: summary mode:
  per-direction chunk count + total bytes + time range
  of the matching subset. No per-chunk lines. Composes
  with --dir / --since / --until. Mutually exclusive
  with --limit / --tail / --json (each error message
  names the specific pair).

### Changed

- All mutex-flag checks for `proxy replay` consolidated
  into `validateMutexFlags`. Pre-existing
  --limit/--tail check moved there too.

### Tests

`+3 tests`: StatsSummary, StatsEmpty, StatsMutexFlags.

### Build

3-variant matrix unchanged.

## [1.47.0], 2026-05-05

### Added

- **`elsereno proxy replay --tail N`**: symmetric
  counterpart to v1.46's `--limit`. Emits the LAST N
  matching chunks. Ring-buffered so memory caps at N
  entries regardless of capture size, multi-GB session
  tail-N doesn't balloon RAM.

### Changed

- `runProxyReplay` splits into `runProxyReplayStream`
  (default + --limit; emit-as-you-walk) and
  `runProxyReplayTail` (--tail; ring-buffered). New
  `emitChunk` helper unifies per-chunk rendering across
  both paths.
- `--limit` + `--tail` rejected at parse time as mutually
  exclusive (operator-confusion guard).

### Tests

`+3 tests`: TailEmitsLastN, TailLargerThanCapture,
TailWithLimitRejected.

### Build

3-variant matrix unchanged.

## [1.46.0], 2026-05-05

### Added

- **`elsereno proxy replay --limit N`**: caps output at
  N matching chunks. Applied AFTER --dir / --since /
  --until filters so "first 10 c→u writes in window"
  gets exactly 10. Default 0 preserves pre-v1.46
  unbounded streaming. The cap fires inside the file
  walker (errReplayLimitReached sentinel) so multi-GB
  captures don't keep being read.

### Changed

- `runProxyReplay` extracted `chunkPassesFilters` helper
  encapsulating DirHeader skip + dir filter +
  timeWindow.contains. Brings cyclomatic complexity back
  under the linter ceiling as flag composition grows.

### Tests

`+3 tests`: LimitTruncates, LimitZeroIsNoCap,
LimitAfterFilters.

### Build

3-variant matrix unchanged.

## [1.45.0], 2026-05-05

### Added

- **`elsereno proxy replay --json`**: machine-readable
  output for jq / downstream tooling. Each ChunkEvent
  emits as one JSON object per line; header preamble
  suppressed so stdout stays a clean NDJSON stream.
  Composes with --dir / --since / --until filters
  (v1.44+); --json controls presentation only.

### Fixed

- **`proxy replay` skipped a phantom `c→u  0B` line** in
  legacy (non-JSON) output. `replay.Replay` calls the
  callback once per record including the `DirHeader`
  metadata event; the dispatcher used to let it fall
  through to formatChunk where the arrow defaulted to
  "c→u" because the only `Dir==…` check was for
  `DirUpstreamToClient`. The dispatcher now skips
  DirHeader explicitly. SeekHeader already surfaces the
  metadata via the preamble; the chunk stream is now
  chunk-only.

### Tests

`+2 tests` (JSONOutput, JSONOutput_RespectsFilters); 1
existing test (RendersHeaderAndChunks) updated to assert
on the actual chunk arrow rather than the phantom one.

### Build

3-variant matrix unchanged.

## [1.44.0], 2026-05-05

### Added

- **`elsereno proxy replay --since RFC3339 --until RFC3339`**
forensic time-window narrowing for long captures. Both
  bounds optional and inclusive. Either side missing means
  "no bound on that side". Microsecond precision (RFC3339Nano)
  matches the recorder's wire format. Either-or invalid
  format and `since > until` raise EX_USAGE with friendly
  hints. `# window` header line announces the active bounds
  so the operator sees what was applied.

### Tests

`+4 tests`: TimeWindow_ParseValid, TimeWindow_Contains,
TimeWindow_FiltersOutput, BadSinceUsageError.

### Build

3-variant matrix unchanged.

## [1.43.0], 2026-05-05

### Added

- **`tui --rate N`**: slow-motion playback for demos.
  Plumbs the long-existing `feeds.Replay.Rate` /
  `feeds.Stdin.Rate` field through a CLI flag. Useful
  when a long capture should pace itself at N events/sec
  for an audience instead of streaming all events
  instantly. Default 0 preserves pre-v1.43 unbounded
  behaviour. Ignored for `--watch` / `--input` / no-flag
  interactive modes (those are live).

### Tests

`+3 tests`: ReplayPropagatesRate, StdinPropagatesRate,
RateZeroIsUnlimited.

### Build

3-variant matrix unchanged.

## [1.42.0], 2026-05-04

### Added

- **`tui --replay` reads `elsereno-tui-record/v1`**: 
  closes the loop with v1.41-chunk-1's `--record`. The
  replayer's parseRecord dispatcher now handles BOTH the
  legacy `ndjson:v1` (scan-output) schema AND the new
  v1.41 schema. End-to-end workflow:
    1. `tui --replay scan.ndjson --record session.ndjson`
       captures the live session.
    2. `tui --replay session.ndjson` plays it back.
  Per-type dispatch: `finding` → FindingMsg, `audit` →
  AuditMsg, `scan_progress` → ScanProgressMsg, `feed_closed`
  → FeedClosedMsg, unknown → AuditMsg with hint
  (forward-compat).

### Changed

- `internal/tui/feeds/ndjson_stream.go` parseRecord
  restructured into a 2-step decode (schemaPeek →
  schema-specific). parseScanFinding extracted from
  legacy path; parseTUIRecord new. Unknown-schema
  fallback now lists supported schemas in the friendly
  AuditMsg.

### Tests

`+8 tests` (internal/tui/feeds/tuirecord_test.go):
- ParseTUIRecord_FindingType / AuditType /
  ScanProgressType / ScanProgressNilFields /
  FeedClosedType / FeedClosedNilErr / UnknownType /
  MultiSchemaInOneFile.

### Build

3-variant matrix unchanged.

## [1.41.0], 2026-05-04

### Added

- **`elsereno tui --record FILE.ndjson`**: symmetric
  counterpart to v1.29-chunk-3's `--replay`. Tees every
  event the TUI's model receives onto a file as the
  session runs. New `elsereno-tui-record/v1` schema with
  type-tagged events covering finding / audit /
  scan_progress / feed_closed. Useful for screen-recording,
  training, forensics, or attaching exact event streams to
  bug reports. File created 0600. Recording is best-effort:
  encode errors are silenced so the TUI doesn't die for an
  unwritable file.

### Changed

- `tui.Run(ctx, mode, feed, out, in)` is preserved as a
  back-compat shim. The new entry point is
  `tui.RunWithOpts(... opts RunOpts)` with `RunOpts.Record
  io.WriteCloser`. Existing callers (incl. teatest tests)
  keep working.
- The feed goroutine's `FeedClosedMsg` now flows through
  the emit shim (not directly through `prog.Send`) so the
  close event lands in the record file. Without this the
  operator's record would always end one event short.

### Tests

`+8 tests` (internal/tui/recorder_test.go):
- Tee_FindingMsg, Tee_AuditMsg, Tee_ScanProgressMsg,
  Tee_FeedClosedMsg, Tee_UnknownMsgPassthrough, Stats,
  NDJSONLineFormat, Close_idempotent.

### Build

3-variant matrix unchanged. Mini variant unaffected
(`//go:build !mini` keeps the recorder out of the device
build).

## [1.40.0], 2026-05-04

### Added

- **`elsereno plugins ports`**: port → plugins reverse
  index. Default output is plain-text "port  [plugin1
  plugin2 ...]" sorted by port; `--json` emits the map for
  jq pipelines. Same-port collisions (mms + s7 both on
  port 102) list every claimer alphabetically. Useful
  when operators see a port hit in a discovery sweep + want
  to know which `--plugin` value to pass to `scan` /
  `fingerprint validate`. Plugins with DefaultPort=0
  (atmodem, banner) are skipped.

### Tests

`+4 tests` (cmd/elsereno/cmd_plugins_test.go):
- BuildPluginsByPort_ColocatedPort, _SkipsZeroPort,
  PluginsPortsCmd_TextOutput, _JSONOutput.

### Build

3-variant matrix unchanged.

## [1.39.0], 2026-05-04

### Added

- **`elsereno discover --hosts <file>`**: natural
  counterpart to v1.15-chunk-2's `--auto <CIDR>`. Operators
  with curated host inventories (CMDB / asset-management
  export, nmap host-list extract, hand-maintained list)
  no longer need to expand sparse CIDRs. The flag accepts
  one IP per line; `#` for full-line and inline comments;
  blanks skipped; tolerates `host:port` lines (port half
  stripped, IPv6 `::` skip-heuristic preserves their full
  form); --max-hosts caps the walk; line-numbered error
  context on bad IP. Mutex with --auto.

### Tests

`+7 tests` (cmd/elsereno/cmd_discover_test.go):
- HappyPath, HostPortStrip, IPv6Preserved, MaxHostsCap,
  EmptyFile, BadIP, MissingFile.

### Build

3-variant matrix unchanged.

## [1.38.0], 2026-05-04

### Added

- **`elsereno fingerprint capture` sub-verb**: natural
  companion to v1.37's `validate --file`. Opens a localhost
  TCP listener, accepts ONE connection, drains the client's
  bytes via `io.ReadAll`, writes them 0600 to `--output`.
  Operators with lab access run `capture` in one window,
  point their PLC tool at the port, then `validate --file`
  the resulting capture in a follow-up command. Refuses to
  write 0-byte files (defensive against silent-junk
  captures). Uses a context-aware Accept wrapper, 
  `net.Listener.Accept` isn't ctx-aware, we close the
  listener on cancel to force the goroutine to return and
  translate the "closed network connection" error to
  ctx.Err().

### Tests

`+4 tests` (cmd/elsereno/cmd_fingerprint_test.go):
- HappyPath: end-to-end fixed-port + in-process dial +
  byte roundtrip + 0600 perms check
- MissingOutput: required-flag rejection
- TimeoutOnIdleListener: ctx deadline fires + no junk file
- ClientClosesEmpty: empty client write → error

Plus 2 test helpers: `waitForListenPort` (regex-based stdout
poll) and `dialTimeout` (context-aware Dial wrapper).

### Build

3-variant matrix unchanged.

## [1.37.0], 2026-05-04

### Added

- **`elsereno fingerprint validate` CLI verb**: captured-
  bytes harness for any registered plugin's Probe. Closes
  the v1.28 chunks 1+2 carryover that flagged the ProConOS
  + GE-SRTP fingerprints as "confidence ~0.7 pending
  real-PLC validation". Operators with lab access (Berghof
  / Lenze / Phoenix Contact ILC for ProConOS; GE Mark VIe
  / RX3i / PACSystems for GE-SRTP, plus any other plugin)
  can now feed captured response bytes via `--file` or
  `--hex` and inspect the resulting Finding (factors,
  score, severity) in either human-readable text or JSON.
  Useful for: validating a fingerprint against your own
  hardware, regression-pinning a vendor's response, or
  forensics on an unexpected probe result.

  Mechanism: spins up a `lc.Listen(ctx, "tcp", "127.0.0.1:0")`
  responder that drains the probe's request bytes + writes
  the operator-supplied reply once + closes. Drives
  `plugin.Probe` through the listener; emits the result.
  No DB, no scope, no scan-orchestration, just the parser
  path.

### Tests

`+13 tests` (cmd/elsereno/cmd_fingerprint_test.go):
- Hex / file input, whitespace-stripped paste, empty / bad
  hex, missing / unknown / mutex flags, missing file,
  nil-Finding emit, silent-responder default, ctx-cancel
  fallback, table-driven across proconos + gesrtp.

### Build

3-variant matrix unchanged.

## [1.36.0], 2026-05-04

### Added

- **`GET /api/v1/inputs/preview` endpoint**: dashboard
  parity with the `scan` / `tui --input` CLI verbs.
  Accepts `?kind=list:<path>|nmap:<path>|stdin` +
  optional `default_port`. Returns
  `{count, targets[], truncated}` with the targets sample
  capped at 200 entries. Read-only, does NOT run a scan;
  just verifies that the input file parses cleanly. Closes
  the v1.31 carryover ("Dashboard `--input` parity with
  scan + tui").
- **`internal/inputs/preview` package**: dependency-light
  dispatcher backing the new endpoint. Handles list:/
  nmap:/stdin kinds; provider kinds (shodan / censys /
  fofa / zoomeye / onyphe / internetdb) return a typed
  `ErrUnsupportedKind` so callers surface a friendly
  "preview supports list/nmap/stdin only" error.

### Changed

- `internal/web/handlers/api.go` wires
  `GET /api/v1/inputs/preview` into the APIV1 sub-router.
- `internal/web/openapi/spec.go` registers the new path so
  `GET /api/v1/openapi.yaml` documents it. `docs/openapi.yaml`
  regenerated via `elsereno api openapi`.

### Tests

`+14 tests` (8 dispatcher + 6 handler):
- `internal/inputs/preview/preview_test.go`: stdin happy,
  list happy, nmap minimal-XML happy, list missing,
  nmap missing, unsupported-kind table for 6 provider
  prefixes + bogus + empty, stdin nil-guard,
  `ErrUnsupportedKind` error rendering.
- `internal/web/handlers/inputs_test.go`: list happy
  (200 + schema + count + sample), missing-kind 400,
  bad default_port 400, unsupported-kind table-driven 400,
  missing-file 404, 250-target truncation cap at 200.

### Build

3-variant matrix unchanged.

## [1.35.0], 2026-05-04

### Added

- **`elsereno proxy listen --plugin pcworx|mms|enip|s7`**.
  The 4 legacy-ICS plugins gained Recorder fields in earlier
  cycles (pcworx + mms in v1.28 chunk 3 as session-level
  POC; enip + s7 in v1.30 chunk 1 as wire-aware) but had no
  CLI verb. v1.35 wires them as new `--plugin` values, so
  `proxy listen --record FILE --plugin enip ...` (etc.)
  works the same as for the original 7 plugins.
  - `--intent <description>` (repeatable): pcworx + mms
    session-level free-text tags rolled into the session
    mutation hash.
  - `--cip-command <uint16>` (repeatable): enip CIP
    encapsulation command allowlist (e.g. 0x70 SendUnitData).
  - `--s7-fc <uint8>` (repeatable): s7 function-code
    allowlist (e.g. 0x05 WriteVar). Range-checked against
    the 8-bit cap.

### Tests

- `cmd_proxy_attachrecorder_offensive_test.go` (NEW, 13
  cases). Pins every gated-proxy handler type that ships a
  Recorder field is covered by `attachRecorder`. A new
  plugin that ships a Recorder field but doesn't get added
  to the type-switch will fail this test, 
  mechanical enforcement of the "Recorder field implies
  attachRecorder arm" invariant.

### Build

3-variant matrix unchanged.

## [1.34.0], 2026-05-03

### Changed

- **Tree-wide `//nolint:gosec` → `// #nosec G<NNN>`
  migration** (76 markers across 49 files). Completes
  the b611f5c (pre-v1.28) convention enforcement. v1.32
  chunk 1 covered cmd/elsereno/ (10 markers); v1.34 chunk 1
  covers the remainder in internal/**, offensive/**.
  Method: 58 markers with explicit G-codes bulk-swapped via
  regex (preserving rationale text); 18 G115 by content
  bulk-swapped; 1 composite G306+G703 fixed to gosec's
  multi-code syntax. Standalone gosec binary in CI's `sec`
  job only honours same-line `// #nosec` form; this fully
  enforces PITF-030 tree-wide.

### Fixed

- **`offensive/write/enip/write.go`** had a pre-existing
  comment-eats-statement bug at line 148: a `//nolint:gosec`
  directive was on the same physical line as a tabbed
  `buf = append(buf, body...)` statement. Go's `//` line
  comment swallowed the append, silently dropping the
  SendRRData body. Tests passed because they only checked
  for the service byte (which lived in `buf` already from
  `MarshalHeader`). The migration sweep surfaced this when
  the directive swap broke the assembly. Fix: split into
  two lines and restored the `append` call.

### Tests

No new tests this cycle (text-only directive change). All
existing tests pass under `-race`; lint clean; `make sec`
ok.

### Build

Unchanged (text-only changes).

## [1.33.0], 2026-05-03

### Added

- **teatest program-level integration tests for the TUI
  runner.** Closes the v1.30 + v1.31 carryover. New
  `internal/tui/program_test.go` (10 cases) drives the
  bubbletea program through `teatest`, sends keypresses +
  tea.Msg events, asserts on rendered output + final model
  state. Cases pin: quit-on-q / ctrl+c, header+4-pane
  rendering on first paint, FindingMsg → protocol-in-output,
  AuditMsg → line-in-audit-pane, full filter-edit cycle
  (`/scan` + Enter), Tab focus cycle, severity-band rendering
  (score 95 → "critical"), terminal-too-small fallback, and
  a full-session clean-output drain (no panic / runtime /
  goroutine traces leaking).

### Changed

- **Indirect deps** from teatest:
  + `github.com/charmbracelet/x/exp/teatest` (test-only)
  + `github.com/charmbracelet/x/exp/golden`  (indirect,
    teatest's diff renderer)
  + `github.com/aymanbagabas/go-udiff` v0.2 → v0.3 (indirect,
    used by teatest's golden helper)
  + `github.com/charmbracelet/colorprofile` v0.2.3-pre →
    v0.3.2 (teatest required ≥ 0.3; lipgloss already used
    colorprofile, so this is a minor bump on a pre-existing
    linked path).

### Tests

`+10 program-level integration tests` this cycle. All pass
under `-race`. Pre-existing 53 component tests + 30 feed
tests unchanged, no regressions.

### Build

| Variant   | v1.32   | v1.33   | Δ      |
|-----------|---------|---------|--------|
| default   | 22.9 MB | 23.0 MB | +0.1   |
| offensive | 23.6 MB | 23.7 MB | +0.1   |
| mini      | 21.3 MB | 21.3 MB | 0      |

Mini variant unchanged, `internal/tui/` carries `//go:build
!mini`. The +0.1 MB on default + offensive comes from the
`colorprofile` minor bump (transitive teatest requirement);
lipgloss already linked colorprofile, so this is a version
bump on a pre-existing path, not a new linked dependency.

## [1.32.0], 2026-05-03

### Changed

- **gosec marker hygiene** (cmd/elsereno/). Completes the
  b611f5c migration for the cmd/elsereno/ subtree. 10
  `//nolint:gosec` directives swapped to `// #nosec G<NNN>`
  native form. PITF-030 rationale: golangci-lint's bundled
  gosec accepts both forms, but the standalone gosec binary
  in CI's `sec` job only honours the same-line `// #nosec`
  form. Each line preserves its original rationale; only
  the directive shape changes. The composite case
  (cmd_doctor.go) drops the gosec half from a `//nolint:
  gosec,unconvert` line that already had `// #nosec G115`
  same-line, keeping `//nolint:unconvert` standalone.

### Notes

- Wider tree (~65 more markers across
  internal/protocols/**, offensive/write/**, internal/audit/**,
  offensive/sandbox/**) intentionally untouched. Those have
  coexisted with the convention since b611f5c and `make sec`
  has been exit 0 throughout. A v1.33+ sweep can finish the
  parity if/when the operator wants it.

### Tests

No new tests this cycle (text-only change). Existing tests
pass under -race; lint clean; `make sec` ok.

### Build

3-variant matrix unchanged.

## [1.31.0], 2026-05-03

### Added

- **TUI `--input` parity with batch `scan`**. Closes the
  v1.30-chunk-3 carryover. v1.30 wired only `--input
  list:FILE` and explicitly deferred the 7 other kinds; v1.31
  brings nmap:, stdin, shodan:, censys:, fofa:, zoomeye:,
  onyphe:, internetdb: to first-class operands on
  `elsereno tui --input KIND`. The input-parsing dispatcher
  was extracted to a shared helper (`cmd_input_parse.go`)
  that both `scan` and `tui` call, so future input kinds
  land in one place rather than diverging across two
  switches.
- **`--api-creds-file` flag on `elsereno tui`**. Same shape
  as `elsereno scan --api-creds-file`. Required for the 5
  API-keyed providers (shodan, censys, fofa, zoomeye,
  onyphe); ignored for the rest.

### Changed

- `cmd/elsereno/cmd_scan.go`'s `readTargets` is now a 5-line
  shim over the new `parseInput` dispatcher in
  `cmd_input_parse.go`. Behaviour is unchanged; the refactor
  drops 3 imports + 50 lines from cmd_scan.go.
- `cmd/elsereno/cmd_tui.go`'s `newTUICmd` was refactored to
  use a `registerTUIFlags()` helper. The flag-count growth
  pushed `newTUICmd` past the `funlen` ceiling; extracting
  flag registration brings it back under.
- `pickFeedArgs` (private struct on cmd_tui.go) gains
  `apiCredsFile` field.

### Tests

- `cmd/elsereno/cmd_input_parse_test.go`: 7 cases, stdin
  injected reader, list:FILE happy path, list missing file,
  nmap missing file, nmap minimal-XML happy path, unknown
  kind, stdin defaults to os.Stdin guard.

**+7 tests this cycle.** All pass under `-race`; lint clean
across all 3 build variants.

### Build

3-variant matrix unchanged (default 22.9 MB / offensive
23.6 MB / mini 21.3 MB stripped). The change is pure
refactoring + flag addition; no new code paths in offensive,
no new bytes in mini.

## [1.30.0], 2026-05-02

### Added

- **Record-replay wire-up into 9 wire-aware gates**. Closes the
  v1.28 chunk-3 deferral. Extends the optional
  `Recorder *replay.Recorder` field from the two session-level
  POC gates (pcworx, mms) to all 9 wire-aware gates that parse
  the `io.ReadWriter` internally: sip, iax2, pbxhttp, modbus,
  opcua, bacnet, cwmp (the 7 explicitly listed in the v1.28
  commit message) plus enip and s7 (also wire-aware, missed
  by the original count). Wrapping happens AFTER the auth
  check + BEFORE any reader is constructed (`bufio.NewReader`,
  `wire.ReadFrame`, `http.ReadRequest`, etc.), so allowlist
  routing decisions read from the wrapped reader and the
  recording captures every byte the client sent, including
  refused frames + pre-parse junk, useful for forensic
  post-mortems where "what did the attacker actually send?"
  matters more than "what was forwarded".
- **`--record FILE` flag on `proxy listen`**. Operator-facing
  half of the wire-up. Opens `replay.Recorder` BEFORE
  `Authorise()` so a permission failure on the capture file
  fails fast (no audit row for an unstartable session).
  Threads the recorder onto the concrete handler via
  `attachRecorder()` type-switch. File is created 0600 with
  schema `elsereno-replay/v1`. Prints `proxy: recording to
  <path>` on listener bind. Closed on every exit path.
- **`elsereno proxy replay FILE` sub-verb**. Renders an
  `elsereno-replay/v1` capture as human-readable lines:
  `[HH:MM:SS.uuuuuu] c→u  NNB  hex-preview…`. Header preamble
  shows protocol + target + start-time. `--dir
  client|upstream|both` filter (default both; aliases `c`/`u`
  accepted). `--hex-limit N` truncates the per-chunk hex
  preview at N bytes (default 32; 0 = full).
- **TUI scan launcher (`feeds.Interactive`)**. Closes the
  v1.29 chunk-2 deferral (interactive mode previously used
  `feeds.Empty` placeholder). Runs `scanner.Scanner` from
  inside the TUI; emits FindingMsg per finding +
  ScanProgressMsg per advance + AuditMsg per scanner error
  (warn-and-continue, mirroring batch `scan`). Initial 0/N
  progress so the bar renders immediately rather than "idle";
  final `ScanProgressMsg{Total: 0}` on close. New
  `--input list:FILE` + `--default-port` flags on
  `elsereno tui`.
- **TUI audit-pane substring filter**. `/` enters edit mode
  (only when the audit pane is focused), type substring,
  Enter commits to `AuditFilter`, Esc cancels (preserves
  previous filter). Esc outside edit mode clears any active
  filter. Backspace pops one rune from the draft. Match is
  case-insensitive `strings.Contains`. Pane header shows
  live draft while editing + active filter when committed +
  empty-state distinguishes "no events yet" from "no events
  match /<filter>".

### Changed

- `pickFeed` in `cmd/elsereno/cmd_tui.go` now takes a
  `pickFeedArgs` struct rather than 6 positional arguments, 
  the `--input` + `--default-port` additions pushed the count
  past the linter's argument-count ceiling.
- `feeds.Replay`'s NDJSON streaming logic was refactored into
  `streamNDJSON` in `feeds/ndjson_stream.go` (already in v1.29
  chunk 4); v1.30 reuses the helper for `feeds.Stdin` and
  doesn't change the protocol.

### Tests

- `offensive/write/modbus/gatedproxy_test.go`:
  `TestHandle_RecordsBytesWhenRecorderSet` (canonical
  wire-aware shape; the 8 other gates share the wrap point).
- `cmd/elsereno/cmd_proxy_replay_offensive_test.go`: 4
  cases (header roundtrip, --dir parser, arrows, hex truncation).
- `internal/tui/feeds/interactive_test.go`: 5 cases
  (happy path, empty targets, probe error, ctx cancel, name).
- `internal/tui/filter_test.go`: 9 cases (filter logic +
  edit-mode key handling).

**+19 tests this cycle.** All pass under `-race`; lint clean
across all 3 build variants.

### Build

3-variant matrix unchanged from v1.29:
default 22.9 MB / offensive 23.6 MB / mini 21.3 MB
(stripped `-s -w`). Mini variant continues to exclude
`internal/tui/` via `//go:build !mini`, so the new
`Interactive` feed + filter logic doesn't grow the device
build. The `proxy listen --record` and `proxy replay` paths
are `//go:build offensive` and absent from default + mini.

## [1.29.0], 2026-05-01

### Added

- **Interactive terminal UI (`elsereno tui`)**: full
  bubbletea Model/View/Update with 4-pane layout (findings
  table / triage chips / audit feed / scan progress). Four
  modes: interactive (default; chunk 2 ships empty feed, 
  the live-scan path lands in v1.30), `--replay FILE`
  NDJSON capture playback, `--feed -` stdin pipe, `--watch
  URL --bearer TOKEN` remote SSE consumer. Tab cycles focus,
  j/k/g/G navigate findings, q/ctrl+c quits.
- **Mini build variant (`-tags mini`)**. 3-variant goreleaser
  matrix: default + offensive + mini. Mini excludes the
  dashboard (`serve`, `api`) + the TUI verb to keep the
  binary small for device deployments (jump hosts, embedded
  rigs). Stub verbs print descriptive errors + exit
  EX_UNAVAILABLE (69) instead of cobra's "unknown command".
  Stripped binary sizes: default ~23 MB / offensive ~24 MB /
  mini ~21 MB. CI gates `build-mini` to catch tag bitrot.

### Fixed

- `cliError`-wrapped errors are now printed to stderr before
  exit. Cobra's `SilenceErrors: true` was masking them, so
  most call sites of `fail()` exited silently with a typed
  exit code. Conservative fix: print only when
  `cliError.Error()` returns non-empty (preserves
  silent-exit for commands that print before returning).

## [1.28.0], 2026-04-30

### Added

- **`proconos` fingerprint plugin** (TCP/20547, best-effort).
  KW-Software ProConOS runtime kernel that ships under multiple
  PLC brands (Phoenix Contact ILC + Berghof + IPC2u + ABB / B&R
  / Lenze re-skins). 16-byte canonical hello (variant matching
  Wireshark dissector + metasploit auxiliary scanner).
  Permissive banner classifier accepts both the v2 hello echo
  and the older `0xCA 0xFE 0x00 0x00 0xCE 0xFA 0xDE 0xC0`
  alt-prefix form found in Berghof + Lenze captures. **Honest
  scope**: confidence ≈ 0.7 (vs ≈ 0.95 for v1.20-v1.25 plugins);
  needs real-PLC validation. Plugin count: 27 → 28.
- **GE-SRTP service-0x21 (Read PLC Long Status) follow-up**.
  v1.21 chunk 4 shipped the connection-init probe + model-hint
  extractor; v1.28 adds an opt-in second exchange that asks
  the PLC for its long status. Wire layer gains
  `ServiceLongStatus`, `BuildReadLongStatus`, `LongStatusInfo`,
  `ParseLongStatus`. Probe now produces "SRTP model=PACSystems
  fw=V12.45.7" finding notes when both probes succeed; falls
  back to the v1.21 result on follow-up failure (no
  regression). **Honest scope**: needs real Mark VIe / RX3i /
  PACSystems validation.
- **Record-replay wire-up into pcworx + mms gates (POC)**.
  Optional `Recorder *replay.Recorder` field on
  `WriteGatedHandler`. When non-nil, Handle() wraps both
  client + upstream io.ReadWriter pairs through the recorder
  before the io.Copy goroutines start. Bytes flow through
  transparently while being timestamped + direction-tagged
  + persisted to NDJSON. Defaults to nil (no behavioural
  change for existing operators). Wire-aware gates (sip /
  iax2 / pbxhttp / modbus / opcua / bacnet / cwmp) wire-up
  + CLI integration is v1.29+.

### Notes

- 26 new tests across the 3 chunks.
- cve_exposure non-zero plugin count: 24/27 → 25/28 (proconos
  ships with cve_exposure=7).
- Both new fingerprints (proconos + GE-SRTP service-0x21)
  carry explicit "needs validation" callouts in package
  docstrings + plugin Description.

### Deferred to v1.29+

- Wire record-replay into the 7 wire-aware gates (sip / iax2
  / pbxhttp / modbus / opcua / bacnet / cwmp).
- CLI integration: `elsereno proxy listen --record FILE` flag.
- Offensive plugin trios for v1.20+v1.21 fingerprints (FINS /
  SLMP / SRTP / KNX / M-Bus / DLMS write services), blocked
  on real-PLC test vectors.
- MMS ACSE association layer (full ASN.1 BER walk).
- OPC UA HTTPS, Windows support, Multi-user OIDC + roles,
  PROFINET DCP/GOOSE/SV (L2), macOS sandbox via cgo, TUI with
  bubbletea, all multi-day or operator-decision items.

## [1.27.0], 2026-04-30

### Added

- **Seccomp arg-filter wire-up into ProfileHarvest +
  ProfileDial**. Closes the v1.26 chunk-2 follow-up: the arg-
  filter primitives are now actually installed by
  `sandbox.Load()`. `ProfileHarvest` denies `openat` with any
  of {O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND}; `ProfileDial`
  denies `socket(AF_PACKET, …)` and `socket(AF_NETLINK, …)`.
  `ProfileExploit` left unchanged (CVE exploits sometimes
  legitimately need openat with O_CREAT for state files).
- **`pcworx` offensive write-gate** (session-level). Triple-
  confirm fence + audit row + byte relay. Per-frame PCWorx
  command gating waits for a future cycle once real-ILC test
  vectors are available; the chunk ships the protective fence
  + audit lineage now.
- **`mms` offensive write-gate** (session-level). Same shape
  as the pcworx gate. Full ASN.1 BER walk through OSI session
  + ACSE + MMS PDUs is the v1.35 candidate (MMS ACSE association
  layer in TODO-vNext.md).
- **Record & replay primitive** (`offensive/replay`). NDJSON
  proxy-session capture with HeaderEvent + ChunkEvent (RFC3339-
  microsecond timestamps + direction tags + hex payloads).
  `Recorder.Open / Wrap / WrapClient / WrapUpstream / Close` +
  `Replay(ctx, path, cb)` + `SeekHeader(path)`. Files at mode
  0600. Wire-into-each-gated-proxy is a v1.28+ task.

### Changed

- Offensive write-gate count: 7 → **9** (pcworx + mms join the
  v1.4-era set).

### Notes

- 35 new tests across the 4 chunks.
- The pcworx and mms gates ship as **session-level** with an
  explicit honest-scope note in the package docstrings: full
  per-command wire-level gating needs test vectors against real
  hardware.

### Deferred to v1.28+

- Wire record-replay primitive into each gated WriteGatedHandler.
- All v1.25-v1.26 carry-overs remain valid: GE-SRTP service-0x21,
  ProConOS, offensive plugin trios, MMS ACSE association layer,
  OPC UA HTTPS, Windows support, OIDC + roles, PROFINET L2,
  macOS sandbox (cgo), TUI bubbletea (new dep).

## [1.26.0], 2026-04-30

### Added

- **`elsereno audit serve`**: centralised single-writer audit
  daemon listening on a Unix domain socket. Replaces the v1.15-
  chunk-4 flock at SOC scale: instead of N tail-reads per N
  appends, the daemon holds the FileWriter once + writes once.
  `audit.Server` + `audit.Client` types; `Client` implements
  `audit.Writer` so callers can swap a `FileWriter` for a daemon
  client without code changes. Wire protocol: line-delimited
  JSON (debuggable with `nc -U`). Socket file mode 0600 +
  stale-socket recovery on startup.
- **seccomp-bpf arg-level filtering primitives** (Linux), 
  closes the ADR-042 follow-up. `ArgDenyRule` type + Equal-mode
  + MaskAny-mode constructors. `ArgFilterPresets` returns the
  two canonical rules: openat-no-write (deny when flags has
  any of O_WRONLY / O_RDWR / O_CREAT / O_TRUNC / O_APPEND set)
  and socket-deny-AF_PACKET-AF_NETLINK. `CompileFilterWithArgs`
  composes the existing v1.1-chunk-6 syscall denylist with the
  new arg-level rules; arg rules run FIRST so a matching arg-
  deny returns ERRNO|EPERM before the syscall denylist gets to
  ALLOW. Cross-compiles cleanly to linux/amd64 + linux/arm64.

### Notes

- Audit-daemon: Unix-only (server uses `net.Listen "unix"`).
  Windows builds keep the v1.15-chunk-4 flock fallback.
- Seccomp arg-filter: profile integration (which preset is
  enforced for ProfileExploit / ProfileHarvest / ProfileDial)
  is deferred to v1.27. Primitives + presets ship now.
- 19 new tests across the two chunks.

### Deferred to v1.27+

- Wire seccomp arg-filter into specific sandbox profiles.
- All v1.25 carry-overs remain valid: GE-SRTP service-0x21,
  ProConOS, offensive plugin trios for v1.20+v1.21 fingerprints,
  MMS ACSE association layer, offensive pcworx/mms gates.
- macOS sandbox via `sandbox_init(3)`: operator decision (cgo).
- TUI with bubbletea, operator decision (new dep).
- Record & replay of proxy sessions.
- Windows support, OIDC + roles, PROFINET L2, OPC UA HTTPS.

## [1.25.0], 2026-04-30

### Added

- **Two new fingerprint plugins**, default-build plugin count
  25 → 27:
  - **`pcworx`** (TCP/1962), Phoenix Contact PCWorx runtime
    protocol used by ILC-series PLCs (ILC 130 / 150 / 170 / 191
    / 350 / 370 / 390) plus AXC F 1152/2152/3152 distributed-
    control PLCs and RFC 460R/470S Profinet-IO PLCs. 32-byte
    "IBETH01" canonical hello + banner classifier. Fail-closed
    proxy. cve_exposure:8.
  - **`mms`** (TCP/102), IEC 61850 Manufacturing Message
    Specification. Disambiguates from S7 (which shares port
    102) via MMS-specific TSAPs in the COTP Connect-Request:
    MMS uses source/destination TSAP `00 01`; S7 uses `01 00`
    /`01 02`. COTP-CC = MMS positive; COTP-DR = likely S7.
    Fail-closed proxy. cve_exposure:9, impact_class:85
    (grid-scale: protective relays govern transmission +
    distribution circuit-breaker trips).
- **`cve_exposure` rollout to the v1.20+v1.21 fingerprint trios**
  (finsudp=5, slmp=6, gesrtp=5, knxip=6, mbustcp=4, dlms=7).
  Each value cites anchor CVEs in code comments. Closes the
  v1.24 chunk-1 carry-over.

### Stats

- 24 / 27 plugins now publish a non-zero `cve_exposure` score
  (was 16/25 post-v1.24). Remaining 3: atmodem / xot / banner.
- ~46 new tests across the 3 chunks.

### Deferred to v1.26+

- GE-SRTP service-0x21 richer firmware-version probe, needs
  real-PLC test vectors to validate the byte layout.
- ProConOS (TCP/20547), conflicting public wire-layer
  references; needs disambig research.
- Offensive plugin trios for the v1.20+v1.21 fingerprints
  (FINS / SLMP / SRTP / KNX / M-Bus / DLMS write services).
- `elsereno audit serve` daemon (UDS).
- seccomp-bpf arg-filtering.
- macOS sandbox via `sandbox_init(3)`: operator decision
  (cgo break).
- TUI with bubbletea, operator decision (new dep).
- Record & replay of proxy sessions.
- Windows support, multi-user OIDC + roles.
- PROFINET DCP / GOOSE / SV (L2; needs CAP_NET_RAW).
- OPC UA HTTPS.

### Added

- **v1.19 chunk 3, CWMP TransferComplete async firmware
  re-fetch**: closes the long-running v1.16 chunk-1 loose end
  by adding a post-flash supply-chain integrity check.
  TR-069 doesn't carry the SHA-256 in TransferComplete, the
  CPE just reports success/failure, so a firmware swap on
  the source server (e.g. compromised ACS staging host) can
  pass undetected if the operator only relied on the v1.13
  chunk-2 pre-flight `verify-firmware` recipe. v1.19 chunk 3
  closes this by re-fetching + hashing the URL post-flash.
  Opt-in via the new `--verify-firmware-on-complete` flag on
  `proxy listen --plugin cwmp` (off by default, async re-
  fetch isn't free; operators turn it on for high-stakes
  ISP-grade fleets). Wraps the v1.15-chunk-1 default
  TransferComplete observer in a `verifyingTransferComplete-
  Observer` that, on every successful TC carrying a resolved
  Authorisation with a non-empty AllowlistSHA256, spawns a
  goroutine that:
  (a) HTTP-fetches AllowlistURL with a caller-supplied
  timeout (default 5m via new `--verify-firmware-timeout`);
  (b) streams + SHA-256-hashes the body (no full-image
  buffering, firmware can be tens of MiB);
  (c) compares against AllowlistSHA256 (case-insensitive);
  (d) emits a `cwmp_firmware_verify` audit row with status
  `match` / `mismatch` / `unreachable` + url + expected and
  measured SHA-256 + command_key + target.
  Async, the proxy request finishes before the verification;
  network failures produce an `unreachable` audit row, not a
  missed audit. New `audit.EventCWMPFirmwareVerify` const +
  migration `00004_audit_cwmp_firmware_verify_event_type.sql`.
  Reuses the v1.13-chunk-2 `fetchFirmwareSHA256` /
  `firmwareStatusMatch|Mismatch` primitives from
  `cmd_write_gates_offensive.go`. 9 new tests covering the
  status classifier (match / mismatch / unreachable), the
  observer-skip cases (no auth / empty SHA-256 / fault path),
  defensive nil-runtime no-ops, and the chooseTransferComplete-
  Observer opt-in/opt-out switch.
- **v1.19 chunk 2, Reload cadence dashboard panel**: surfaces
  the v1.17-chunk-5 `proxy_allowlist_reload` audit rows as a
  per-day count for the last 7 days. Operators see spikes
  during change-window activity + sustained zeroes when no
  in-process reloads happen. Reuses the
  `/api/v1/audit/cadence?event_type=proxy_allowlist_reload`
  endpoint from chunk 1; renders a text-based bar chart
  (`█` width-30 scaled to the max count) so the dashboard
  doesn't pull in a chart library. Pure dashboard addition;
  no new API surface, no new test (chunk 1's
  `TestAuditCadence_HappyPath` already covers the underlying
  endpoint).
- **v1.19 chunk 1, Audit log API endpoint + dashboard panel**:
  closes a long-running observability gap, operators can
  finally see audit-chain entries on the dashboard without
  shelling into the host and `tail -f
  ~/.elsereno/audit.jsonl`. New
  `GET /api/v1/audit?event_type=&actor=&occurred_after=&limit=`
  returns the newest 50 (clamped [1, 500]) audit entries in
  descending occurred_at order. New
  `GET /api/v1/audit/cadence?event_type=&days=N` returns
  per-day counts for the last N days (clamped [1, 90]), used
  by v1.19 chunk 2's reload-cadence panel + future "events
  over time" charts. New `repo.AuditEntry` /
  `repo.AuditQuery` / `repo.AuditCadence` /
  `repo.ListAuditLog` / `repo.ListAuditCadence`. Tombstoned
  rows (purged via `audit purge` per ADR-013) come back with
  `payload = null` and `tombstoned = true` so the dashboard
  can render them as `[redacted]` while preserving the chain
  entry. New "Audit feed" dashboard panel with event_type
  dropdown + actor text filter + a per-row payload excerpt
  (≤120 chars). 6 new tests in
  `internal/web/handlers/audit_test.go` covering the nil-
  querier 503, happy-path JSON envelope, invalid-int filter
  fallback, and the cadence endpoint variants.
- **v1.18 chunk 2, Dashboard diff between runs**: closes
  another long-standing TODO-vNext item, operators running
  weekly scans can now see what changed between two runs
  without grepping JSON. New
  `GET /api/v1/findings/diff?old=<run_id>&new=<run_id>`
  returns a categorised JSON envelope with three buckets:
  `new` (in new run, no match in old), `resolved` (in old run,
  no match in new), `persisting` (in both). Match key is
  (target_id, protocol), same exposure rediscovered on the
  next scan is "persisting" even though its DB row gets a
  fresh UUID. The Persisting bucket carries the new-run row
  so the operator sees the freshest score / factors.
  New `repo.DiffFindings` library function + new
  `RunID` filter on `repo.FindingsQuery`. Added a "Diff
  between runs" panel to the dashboard with a two-input form
  (old / new run ID) + per-bucket result tables. 9 new tests:
  6 in `internal/repo/findings_diff_test.go` covering the
  pure-bucketise logic (all-new, all-resolved, persisting,
  mixed, protocol-mismatch-doesn't-fold, both-empty); 4 in
  `internal/web/handlers/findings_test.go` covering the HTTP
  handler (nil querier → 503, missing run IDs → 400, same
  ID → 400, happy-path JSON envelope shape).
- **v1.18 chunk 1, Dashboard CSV export from UI**: closes a
  long-standing TODO-vNext item, operators can now export
  the findings table as CSV directly from the dashboard
  instead of cobbling together `curl /api/v1/findings | jq …`
  pipelines. New `?format=csv` query parameter on
  `GET /api/v1/findings` returns `text/csv; charset=utf-8`
  with `Content-Disposition: attachment;
  filename="findings-<RFC3339>.csv"`. Body is RFC-4180 with
  the column order id, run_id, target_id, protocol,
  severity, score, created_at (RFC3339Nano UTC), factors
  (`name=value;…` semicolon-separated, factor names sorted
  alphabetically for stable diffs across exports). The
  dashboard's findings panel gains a "Download CSV (top 500)"
  link that respects the existing limit cap.
  Backwards compat: no format param → JSON envelope (the v1.2
  default), byte-identical to pre-v1.18 behaviour.
  3 new tests in `internal/web/handlers/findings_test.go`
  (CSV format / case-insensitive `format=CSV` / no-format
  default to JSON).
- **v1.17 chunk 5, `proxy_allowlist_reload` audit event**:
  every SIGUSR1 in-process reload (introduced in chunk 4) now
  emits a dedicated audit-chain entry with the swap status
  (`ok` / `failed`), plugin, target, allow-file path, old/new
  hash-prefix correlation handles, token-generation, and (on
  failure) a one-line reason. New `audit.EventProxyAllowlist-
  Reload` const + migration `00003_audit_proxy_allowlist_
  reload_event_type.sql` extending the SQL CHECK enumeration.
  Audit emit is best-effort (a failed audit-chain write doesn't
  block the reload swap), but every SIGUSR1 firing produces
  exactly one row regardless of whether the reload succeeded.
  Operators can now grep `event_type=proxy_allowlist_reload`
  to audit reload-cadence + reject-reasons across long-lived
  proxy sessions. 2 new tests in
  `cmd_proxy_reload_offensive_test.go` (defensive nil-writer
  no-op + hash-prefix stability). The
  `internal/audit/events_test.go` migration-sync test
  automatically picks up the new event type.
- **v1.17 chunk 4, SIGUSR1 in-process allow-file reload**:
  delivers the operator-facing in-process reload that the v1.16-
  chunk-4 token-generation foundation + v1.17 chunks 1-3 cross-
  protocol parity made possible. New `--reload-allow-file` flag
  on `proxy listen` (requires `--allow-file`) wraps the
  concrete write-gated handler in a `reloadableHandler`
  (atomic.Pointer-based). On SIGUSR1 the proxy:
  (a) re-reads the YAML allow-file; (b) reads the new confirm-
  token from a sidecar `<allow-file>.token` (0600 enforced);
  (c) builds + authorises a new handler with the new
  allowlist; (d) atomically swaps it into the wrapper. In-flight
  connections finish with the old allowlist; new connections
  use the new one. On any failure (parse error, sidecar
  permission, authorise mismatch) the old handler is preserved
  unchanged and the operator sees a structured stderr message.
  Operator workflow: edit allow-file (typically bumping
  `token_generation:`) → dry-run with new state to mint fresh
  token → write token to `<allow-file>.token` (chmod 600) →
  `kill -USR1 $pid`. Co-exists with v1.15 chunk-5 SIGHUP
  supervisor-restart pattern: SIGHUP still exits 75; SIGUSR1
  reloads in-place. 11 new tests covering wrapper delegation,
  atomic-swap semantics, sidecar-token mode enforcement,
  validation (`--reload-allow-file` requires `--allow-file`),
  fresh-opts immutability, and pass-through of plain proxy
  listen runs (no behaviour change when --reload-allow-file
  isn't set).
- **v1.17 chunk 3, token-generation cookie cross-protocol
  rollout (Modbus / IAX2 / pbxhttp / OPC UA)**: completes the
  v1.17 token-generation parity work, every offensive write-
  gated proxy now supports the `--token-generation N` cookie.
  Each plugin gains:
  (a) a new `AllowlistHashWithGeneration` /
  `SessionMutationWithGeneration` at the top of its hash
  ladder (separator 0xFC for modbus / iax2 / pbxhttp; 0xFB
  for opcua, below the 0xFC callMethods layer);
  (b) a `TokenGeneration uint32` field on the `WriteGatedHandler`;
  (c) `--token-generation N` flag on the corresponding
  `write <plugin> dry-run` (modbus proxy-dry-run, iax2,
  pbxhttp, opcua);
  (d) shared YAML `token_generation:` field via a single
  loader-side assignment after the plugin switch (replaces
  the per-plugin if-blocks that were pushing `loadAllowFile`
  past gocyclo);
  (e) `proxy listen --token-generation N` already shared from
  chunk 1, no new flag.
  Backwards compat: every plugin's `generation=0` (default)
  hash equals the prior top-of-ladder byte-for-byte. New
  helpers `canonOPCUAAllowlist` (extracted from
  `AllowlistHashWithGeneration` for funlen) and
  `canonAllowFileOPCUACallMethods` /
  `canonAllowFileOPCUANodeIDs` (extracted from
  `buildAllowFileOPCUA` for gocyclo). 20 new tests across 4
  test files (`offensive/write/{modbus,iax2,pbxhttp,opcua}/
  tokengeneration_test.go`), each covering hash-ladder
  degradation, gen distinctness, and the E2E Authorise
  stale-rejected / fresh-accepted / prior-cycle-backwards-
  compat matrix. With this chunk, all 7 offensive write-
  gated proxies (bacnet / cwmp / sip / iax2 / pbxhttp /
  modbus / opcua) carry the same token-generation surface,
  setting the stage for a cross-protocol SIGUSR1 reload
  handler in v1.17 chunk 4.
- **v1.17 chunk 2, SIP token-generation cookie**: extends
  the v1.16-chunk-4 BACnet / v1.17-chunk-1 CWMP token-
  generation pattern to SIP. New `AllowlistHashWithGeneration`
  / `SessionMutationWithGeneration` at the top of the SIP
  hash ladder; separator `0xFC` (below 0xFD fromDomains, 0xFE
  AORs, 0xFF prefixes). New `TokenGeneration uint32` field on
  `sip.WriteGatedHandler`. The shared `--token-generation N`
  CLI flag (registered in the session flags from chunk 1) now
  applies to `proxy listen --plugin sip` invocations too.
  `write sip dry-run --token-generation N` flag added.
  `buildAllowFileSIP` signature gains the trailing
  `tokenGeneration uint32` parameter; YAML round-trip via the
  shared `token_generation:` field. 7 new tests covering the
  hash-ladder degradation (gen=0 matches chunk-5 hash byte-
  for-byte), cryptographic distinctness, determinism, and the
  E2E Authorise stale-rejected / fresh-accepted / chunk-5-
  backwards-compat matrix.
- **v1.17 chunk 1, CWMP token-generation cookie**: extends
  the v1.16-chunk-4 BACnet token-generation pattern to CWMP
  (TR-069). New optional `Generation uint32` arg on
  `AllowlistHashWithGeneration` /
  `SessionMutationWithGeneration` + `TokenGeneration uint32`
  field on `cwmp.WriteGatedHandler`. Folds into the session
  hash via new separator `0xFC` (below 0xFD firmware, 0xFE
  paths). Operators bump the generation when editing the
  allow-file; a stale confirm-token (minted at the prior
  generation) is rejected at `Authorise()` time. Default
  `generation=0` preserves every v1.11 → v1.12 confirm-token.
  CLI: the existing `--token-generation N` flag (v1.16+ for
  bacnet) was promoted from the BACnet-specific flag
  registrar to the shared session-flag registrar so both
  bacnet + cwmp `proxy listen --plugin <name>` invocations
  pick it up; `write cwmp dry-run --token-generation N`
  added. YAML round-trip via the existing
  `token_generation:` field in `proxyAllowFile`. 7 new tests
  (`tokengeneration_test.go`) covering the hash-ladder
  degradation, cryptographic distinctness, determinism, and
  the E2E Authorise stale-rejected / fresh-accepted /
  chunk-10-backwards-compat matrix.
- **v1.16 chunk 4, BACnet token-generation cookie**: lays the
  cryptographic foundation for in-process allow-file reload.
  New optional `Generation uint32` field on `bacnet.Allowlists`
  + `TokenGeneration uint32` field on `bacnet.WriteGatedHandler`
  folds into the session hash via new separator `0xF5`.
  Operators bump the generation when editing the allow-file;
  a stale confirm-token (minted at the prior generation) is
  rejected at `Authorise()` time. New
  `AllowlistHashWithGeneration` /
  `SessionMutationWithGeneration` at the new top of the BACnet
  hash ladder; Generation=0 (default) preserves every v1.4 →
  v1.16-chunk-3 confirm-token. CLI:
  `--token-generation N` on `proxy listen --plugin bacnet` and
  `write bacnet dry-run`. YAML round-trip via
  `token_generation:` field. 7 new tests
  (`tokengeneration_test.go`) covering the hash-ladder
  degradation, cryptographic distinctness across generations,
  determinism, and the E2E Authorise stale-rejected /
  fresh-accepted / chunk-3-backwards-compat matrix.
  Foundational chunk: future chunks add the SIGUSR1-driven
  in-process reload + atomic allowlist swap. Other plugins
  (sip, iax2, pbxhttp, modbus, opcua, cwmp) gain the same
  field in subsequent chunks if operators need cross-protocol
  reload symmetry.
- **v1.16 chunk 3, BACnet per-(operation, type, instance)
  LifeSafetyOperation scoping**: refines the v1.13 chunk-11
  per-operation LSO (svc 27) allowlist with a parallel per-
  target list. When the ACS includes the optional `[3]`
  objectIdentifier (operator-scoped form: "silence
  LifeSafetyPoint #3", not "silence the whole device"), the
  gate now scopes to specific (op, type, instance) tuples;
  device-wide requests (no `[3]`) fall back to the per-
  operation list. The wire parser
  `wire.ParseLifeSafetyOperationWithTarget` returns the new
  `(op, target, hasTarget, ok)` shape (existing
  `ParseLifeSafetyOperation` retained as a thin wrapper). New
  separator `0xF6` extends the BACnet hash ladder; empty
  `LSOTargets` preserves every v1.4 → v1.16-chunk-2 confirm-
  token. CLI: `--lso-target op=N;type=N;instance=N`
  (repeatable). YAML round-trip via `lso_targets:` block. 9
  new tests across `lsotarget_test.go` (hash-ladder
  degradation, wire parser including the `[3]`-bearing form,
  E2E gate matrix). Operationally important for fire-alarm
  panel deployments where "operator may unsilence
  LifeSafetyPoint #3 only" is much tighter than "operator may
  unsilence anything on this device".
- **v1.16 chunk 2, BACnet per-(type, instance) CreateObject
  scoping**: refines the v1.13 chunk-8 per-type CreateObject
  (svc 10) allowlist with a parallel per-(type, instance) list.
  When the ACS uses the `[1]` objectIdentifier CHOICE form (the
  ACS pre-declares which exact instance the device should
  create), the gate matches against the operator's
  `AllowedCreateObjectInstances` list; the v1.13 per-type list
  remains as fallback so operators can mix grains. Per-instance
  match wins; falls back to per-type. New
  `wire.ParseCreateObjectWithInstance` returns
  `(objType, instance, hasInstance, ok)`: wire parser change is
  internal-only (`ParseCreateObject` retained as a thin wrapper
  for backwards compat). New separator `0xF7` extends the
  BACnet hash ladder; empty `CreateObjectInstances` preserves
  every v1.4 → v1.13-chunk-13 confirm-token. CLI:
  `--create-object-instance type=N;instance=M` (repeatable).
  YAML round-trip via `create_object_instances:` block. 9 new
  tests across `createobjectinstance_test.go` (hash-ladder
  degradation, wire parser, E2E gate matrix).
- **v1.16 chunk 1, CWMP TransferComplete authorisation
  cross-reference**: closes the v1.15 chunk-1 observer half by
  correlating the CPE → ACS TransferComplete envelope with the
  prior Download authorisation that started the transfer. The
  gate records (CommandKey, DownloadURL, AllowlistURL,
  AllowlistSHA256, AuthorisedAt) at Download authorisation
  time (FIFO-bounded by `PendingDownloadCap`, default 256) and
  resolves the entry on TransferComplete. The resolved
  cross-reference is exposed via the new
  `TransferCompleteFields.Authorisation *DownloadAuthorisation`
  field; `Outcome()` classifies the envelope into one of
  `succeeded` / `failed` / `orphan_complete` / `orphan_fault`.
  Default CLI observer enriches its stderr log line with
  `outcome=`, `download_url=`, `allowlist_sha256=`, and
  `authorised_at=` fields. Orphan rows surface CPE reports for
  CommandKeys we never authorised (suspicious) for operator
  alerting. Resolution is one-shot, a duplicate or replayed
  TransferComplete sees `Authorisation=nil` on the second hit.
  9 new tests across `transfercomplete_test.go` (E2E
  Download → TransferComplete observer flows) and a new
  `pendingdownload_test.go` (unit tests for cap eviction +
  duplicate-key handling + extractor parser).

## [1.15.0], 2026-04-26

Five-chunk cycle covering loose-end closure on multiple
surfaces: CWMP firmware-pin observability, operator-UX
scanning, threat-intel interop, audit concurrency hardening,
and supervisor-driven reload.

### Added

- **CWMP TransferComplete observer**: `WriteGatedHandler`
  gains an opt-in `OnTransferComplete` callback that fires
  when CPE → ACS TransferComplete envelopes traverse the gate.
  Default CLI observer emits structured stderr log lines
  (`status=ok|fault command_key=… fault_code=…`). Closes
  the v1.12 chunk-10 firmware-pin loop.
- **`elsereno discover --auto <CIDR>`**: TCP-connect sweep
  iterates the CIDR + probes the well-known port of every
  registered plugin, emits responsive (host, port) pairs
  as NDJSON or `host:port` list. Pipe-friendly with
  `scan --input list:-`.
- **STIX 2.1 export**: new `--output-format stix` emits
  findings as a STIX bundle (ipv4/ipv6-addr SCO + network-
  traffic SCO + observed-data SDO per finding). Deterministic
  UUIDv5 IDs for diff-based regression testing. MISP /
  OpenCTI / ThreatBus ingest-ready.
- **SIGHUP reload-style exit**: proxy listen distinguishes
  SIGHUP (exit 75 / EX_TEMPFAIL, supervisor restart signal)
  from SIGINT/SIGTERM (exit 0, clean stop). Operator
  workflow: edit allow-file, mint fresh confirm-token,
  `kill -HUP` → systemd / runit / s6 restarts with new config.

### Changed

- **Audit chain cross-process merge** via `unix.Flock(LOCK_EX)`.
  The `Append`/`appendVerbatim` read-then-write critical
  section is now guarded by an exclusive flock + tail-resume,
  so two ElSereno processes appending to the same
  `~/.elsereno/audit.jsonl` serialise + merge cleanly. Linux
  + macOS only; Windows stub returns nil (Windows support
  is a v1.16+ cross-cutting cycle).

### Tooling / docs

- New `internal/outputs/stix` + `internal/audit/flock_unix.go`
  + `internal/audit/flock_windows.go` packages.
- `cmd_discover.go` adds the new top-level subcommand.
- Proxy listen long-help text gains a "SIGHUP reload via
  supervisor restart" section.
- `docs/protocols/cwmp.md` gains a "TransferComplete observer
  (v1.15+)" section.

### Deferred to v1.16+

- BACnet per-instance Create + per-object LSO refinements.
- 12 legacy ICS protocols (PROFINET, CoDeSys, Omron FINS, …).
- TUI bubbletea, Windows support, OIDC + roles, record-&-
  replay.
- In-process allow-file reload (alternative to the chunk-5
  supervisor-restart pattern).

## [1.14.0], 2026-04-26

Four-chunk cycle covering operator-requested IPv6 cross-
cutting work (request 2026-04-25). Audit + canonicalise IPv6
paths across proxy listen, dry-run, scan input, scope-gate,
and target-dedup layers. Two real bugs fixed; rest is
contract-pinning tests on infrastructure that was already
correct.

### Added

- New `internal/netutil` package with `IsLoopbackHostPort`,
  `CanonicalHostPort`, `ParseAddrPort` helpers, replaces
  fragile substring-based loopback detection with delegation
  to `netip.ParseAddrPort` + `Addr.IsLoopback()`.
- `canonicaliseTarget` helper applied at every CLI parse
  boundary (proxy listen + 6 dry-run commands + BACnet
  runner), IPv6 longform/uppercase variants now collapse
  to the canonical RFC 5952 form before flowing into
  hashes / byte-for-byte compares / YAML emits.
- `scan --input internetdb:` dispatcher case (was missing
  in v1.13 chunk 1, CLI accepted the prefix but
  `readTargets` errored as "unknown input kind").
- `stripIPv6Brackets` helper at the InternetDB CLI boundary, 
  `--input internetdb:[2001:db8::1]` now works, mirroring
  the host:port bracket convention used by `--target`.
- 50+ new tests across the cycle (netutil unit + per-plugin
  hash equivalence + dispatcher regression guard + scope/
  dedupe IPv6 contract).

### Changed

- `cmd_serve.go` `isLoopbackAddr` delegates to
  `netutil.IsLoopbackHostPort`: now correctly recognises
  IPv6 longform `[0:0:0:0:0:0:0:1]:port`, zone-scoped
  `[::1%lo0]:port`, and IPv4 anywhere-in-127/8.

### Backwards compat

- IPv4 forms unchanged (already canonical).
- IPv6 already-canonical forms unchanged.
- Only operators using IPv6 longform / uppercase hex need to
  re-mint confirm-tokens.

### Deferred to v1.15+

- CWMP TransferComplete-side SHA-256 verification.
- 12 legacy ICS protocols (PROFINET, CoDeSys, Omron FINS, …).
- BACnet per-instance Create + per-object LSO refinements.
- Big-picture: TUI, Windows, OIDC + roles, record-&-replay.

## [1.13.0], 2026-04-26

Thirteen-chunk cycle. **Closes every BACnet mutating service**
(svc 7/8/9/10/11/15/16/17/20/27) with wire-level per-target-or-
state allowlists. Plus CWMP polish + operator-UX improvements.

### Added

- **All 9 BACnet mutating services gated at wire-level**:
  - svc 7 AtomicWriteFile, per-File-instance (`--awf-file N`).
  - svc 8 AddListElement + svc 9 RemoveListElement, shared
    per-(object, property) allowlist (`--list-element
    type=N;instance=M;property=P`).
  - svc 10 CreateObject, per-type (`--create-object-type N`).
  - svc 11 DeleteObject, per-(type, instance)
    (`--delete-object type=N;instance=M`).
  - svc 16 WritePropertyMultiple, per-(type, instance,
    property) batch walker (`--object` shared with svc 15).
  - svc 17 DeviceCommunicationControl, per-state enableDisable
    enum (`--dcc-state N`).
  - svc 20 ReinitializeDevice, per-state reinitializedStateOfDevice
    enum (`--reinit-state N`).
  - svc 27 LifeSafetyOperation, per-operation
    BACnetLifeSafetyOperation enum (`--lso-op N`).
- **InternetDB bulk lookup** (`--input internetdb:file:<path>`
  + `internetdb:-` stdin).
- **CWMP firmware pre-flight verifier**
  (`elsereno-offensive write cwmp verify-firmware`).
- **CWMP RPC-name case-warning** in dry-run (TR-069 §A.4
  case-sensitivity guard).
- **CWMP-over-TLS operator recipe** (docs only, nginx /
  HAProxy / Caddy front-proxy patterns).
- **Triage `utility` bucket**: fourth priority bucket
  between `strategic` and `routine` for inventory-style
  findings (banner/atmodem fingerprints).

### Changed

- BACnet `Allowlists` bundle struct (chunk 10) consolidates
  every per-service dimension into a single arg.
- `objectListGatesAllow` split into `propertyTupleGatesAllow`
  + `objectIdentityGatesAllow` (chunk 13) for gocyclo.
- `buildAllowFileBACnet` takes a `buildAllowFileBACnetInputs`
  struct (chunk 13) instead of 9 positional args.
- Hash ladder: 8 separator bytes (0xF8 list-elements →
  0xFF per-property objects) preserve operator confirm-tokens
  across the upgrade.
- `make sec` exit-0 (`b611f5c` swapped 18 `//nolint:gosec` to
  native `// #nosec G<NNN>` markers).

### Tooling / docs

- New `man/src/man1/elsereno.1.md`: first man1 page.
- 5 new per-protocol pages under `docs/protocols/` (sip, iax2,
  pbxhttp, cwmp, opcua).
- TODO.md trimmed 203 → 65 lines.
- TODO-vNext.md restructured with shipped-archive section.

### Deferred to v1.14+

- IPv6 cross-cutting support (operator-requested 2026-04-25).
- CWMP TransferComplete-side SHA-256 verification.
- BACnet per-instance Create + per-object LSO scoping (currently
  type-only / operation-only).
- 12 legacy ICS protocols (PROFINET, CoDeSys, Omron FINS, …).
- SIGHUP reload, `discover --auto <CIDR>`, TUI, Windows, OIDC
  + roles, STIX 2.1 export, record-&-replay.

## [1.12.0], 2026-04-25

### Added

- **Per-object / per-path scoping across all 7 write-gated
  proxies.** Each existing gate gains a finer dimension:
  CWMP `--param-prefix` (chunk 1), OPC UA multi-WriteValue
  (chunk 2), OPC UA String/GUID/ByteString NodeID (chunk 3),
  Modbus structured `--write unit=N;fc=M;start=A;end=B`
  (chunk 4), SIP `--from-domain HOST` (chunk 5), OPC UA
  `--call-method object=…;method=…` (chunk 6), BACnet
  `--object type=N;instance=M;property=P` for WriteProperty
  (chunk 7), CWMP `--firmware url=…;sha256=…` for Download
  (chunk 10).
- **Input pagination** across all 5 paid attack-surface
  providers (chunk 8), `SearchPaged(ctx, query, totalLimit)`
  accumulates up to 1000 hits across pages. Censys uses
  cursor-based pagination via `result.links.next`; the
  others use `?page=N`.
- **Shodan InternetDB** (chunk 9), 6th attack-surface
  provider, no-key, free, single-IP lookup. CLI:
  `--input internetdb:<ip>`. Rate-limited upstream to ~10 rps.

### Changed

- All 7 gates' `AllowlistHash*` functions gain "With<Dimension>"
  companions. Backwards-compat ladder: empty new dimension
  degrades to the prior-version hash; existing operator
  confirm-tokens remain valid.
- 100 new tests cycle-wide. Hash separators reserved per
  dimension (CWMP `0xFD` firmware / `0xFE` param-path; OPC UA
  `0xFC` CallMethod / `0xFD` canonical NodeID / `0xFF`
  numeric NodeID; SIP `0xFD` from-domain / `0xFE` AOR / `0xFF`
  prefix; BACnet `0xFE` delete-objects / `0xFF` per-property
  objects).

### Deferred to v1.13+

- Per-object scoping for the rest of the BACnet mutating
  services (now partially shipped on main: WPM svc 16 +
  DeleteObject svc 11 in v1.13 chunks 3 + 7).
- Bulk InternetDB lookup (now shipped on main: v1.13 chunk 1).
- CWMP TransferComplete-side SHA-256 verification (still
  pending).
- SIGHUP reload of proxy listen allowlist.

## [1.11.0], 2026-04-24

### Added

- **CWMP offensive proxy**: `offensive/write/cwmp`. Completes
  the TR-069 story. v1.4 chunk 5 shipped the fingerprint (17
  plugins, 15 ACS vendors); this ships the matching offensive
  gate. Use case: operator sits between an ACS and a fleet of
  CPEs during change windows and allowlists the SOAP RPCs
  they're authorising.
- **`AllowedRPC{Name string}`** opt-in type. Names are case-
  sensitive per TR-069 §A.4.
- **`AllowlistHash(target, allowed)`** + **`SessionMutation`**
standard ADR-040 shape.
- **`canonicaliseRPC`** helper, strips namespace prefix
  (`cwmp:` / `cwmp-1-0:` / `cwmp-1-2:`) and whitespace; case
  preserved.
- **`alwaysSafeRPCs` set (14 entries)**: `GetParameter{Names,
  Values,Attributes}` + Response variants, `GetRPCMethods`,
  `Inform{,Response}`, `TransferComplete{,Response}`,
  `AutonomousTransferComplete`, `Kicked{,Response}`, `Fault`.
  These always pass.
- **`elsereno write cwmp dry-run --rpc <Name>`** CLI,
  repeatable.
- **`elsereno proxy listen --rpc <Name> --plugin cwmp`** CLI.
- **YAML `rpcs:` field** in `proxyAllowFile`: round-trips
  through emit → load.

### Changed

- Write-capable RPCs (SetParameterValues, Reboot, Download,
  FactoryReset, AddObject, DeleteObject, Upload,
  ScheduleInform, ScheduleDownload, ChangeDUState,
  CancelTransfer, SetParameterAttributes) now require explicit
  allowlist. Empty allowlist → all write-capable RPCs refused;
  always-safe RPCs still pass.
- Refusal emits HTTP 200 OK + CWMP SOAP Fault body with
  FaultCode 9001 "Request denied" (TR-069 Annex A spec-
  conformant) + `X-Elsereno-Gate-Reason` header. ACS code
  parses the rejection as an app-level error rather than a
  transport glitch.
- Non-POST (GET/HEAD/OPTIONS) requests bypass the SOAP parser
  entirely, TR-069 proper is POST-only; non-POST is for ACS
  status / health endpoints.
- 7 offensive write-gated proxies in the default build (was
  6). List: modbus, opcua, sip, iax2, pbxhttp, bacnet, cwmp.

### Deferred to v1.12+

- Per-parameter-path allowlist for `SetParameterValues`.
- Firmware-URL allowlist for `Download` (URL + SHA-256 pin).
- RPC-name case-warning in dry-run (flag unknown names).
- Batch-RPC deferred-response routing.
- CWMP-over-TLS (`:7548`), already works transparently as
  long as the proxy terminates TLS locally, but deserves an
  explicit operator recipe.
- SIGHUP reload (still needs redesign).

## [1.10.0], 2026-04-24

### Added

- **SIP REGISTER AOR allowlist**: anti-registration-hijack
  twin of v1.9 chunk 5's INVITE prefix gate. Where the INVITE
  prefix controls WHERE calls can go (toll-fraud mitigation),
  this gate controls WHO can register a binding (registration-
  hijack mitigation). Closes the second of the two main PBX-
  abuse vectors.
- **`AllowedAOR{AOR string}`** opt-in type on
  `offensive/write/sip.WriteGatedHandler.AllowedAORs`. Exact-
  match (not prefix): stolen creds for `alice@pbx` shouldn't
  also let an attacker register `admin@pbx`.
- **`AllowlistHashWithAORs(target, methods, prefixes, aors)`**
new hash that mixes all three allowlist dimensions.
  Backwards-compat: empty aors → v1.9 hash; empty aors AND
  empty prefixes → v1.4 hash. 0xFE separator for the AORs
  block (distinct from 0xFF prefix separator and ASCII method
  bytes).
- **`SessionMutationWithAORs`** factory; `Authorise()` now
  calls this variant.
- **`canonicaliseAOR`** helper, strips angle brackets, URI
  parameters, `sip:`/`sips:`/`tel:` scheme; lowercases host;
  preserves user-part case per RFC 3261 §19.1.1.
- **`elsereno write sip dry-run --aor <AoR>`** CLI flag,
  repeatable.
- **`elsereno proxy listen --aor <AoR>`** CLI flag,
  repeatable.
- **YAML `aors:` field** in `proxyAllowFile`: round-trips
  through emit → load back to `proxyListenOpts.aors`.

### Changed

- `buildAllowFileSIP` signature extended from 3-arg to 4-arg
  `(target, methods, toPrefixes, aors)`. All 3 existing test
  callers updated.
- `forwardOne` path adds a parallel `REGISTER + AOR list`
  branch to the existing `INVITE + prefix list` branch.
  Failed `registerAORAllowed` emits 403 + `X-Elsereno-Gate-
  Reason: AOR not in session allowlist (REGISTER hijack
  guard)`.

### Deferred to v1.11+

- CWMP offensive proxy (SOAP RPC allowlist).
- BACnet per-object allowlist (ASN.1 BER).
- OPC UA String / Guid / ByteString NodeID encodings.
- OPC UA multi-node per WriteRequest.
- OPC UA CallRequest per-object allowlist.
- Modbus structured `writes:` YAML (unit + FC + addr range).
- SIGHUP reload of proxy listen allowlist.

## [1.9.0], 2026-04-24

Five chunks that close carry-overs, complete the attack-surface
input story, and add a concrete toll-fraud mitigation.

### Added

- **OPC UA NodeID YAML round-trip.** The `--allow-file` emitter
  + loader now persist per-NodeId allowlist entries as
  structured `node_ids:` entries. Closes the v1.6 → v1.8 gap
  where the per-NodeId gate had CLI support but the YAML
  round-trip silently dropped NodeIDs.
- **`elsereno write modbus proxy-dry-run`**: session-level
  dry-run for the Modbus write-gate. Closes the write-surface
  asymmetry (now all 6 gated plugins, sip/iax2/pbxhttp/opcua/
  bacnet/modbus, have proxy-session dry-runs).
- **`elsereno scan --input <provider>:<query>`**: CLI wire-up
  for the 4 attack-surface input clients (shodan, censys, fofa,
  zoomeye). Credentials via `--api-creds-file <path.yaml>` with
  0600 permission enforcement and strict unknown-field
  rejection.
- **`internal/inputs/onyphe`**: 5th provider. ONYPHE (onyphe.io)
  uses OQL query syntax embedded in the URL path + `bearer`
  auth header. Wired into `scan --input onyphe:<q>`.
- **SIP INVITE To-URI prefix allowlist.** New opt-in field
  `WriteGatedHandler.AllowedToURIPrefixes` on the SIP
  write-gate. When non-empty, INVITE passes only when the To:
  header's URI user-part starts with one of the operator-
  supplied prefixes. Canonical use-case: allow INVITE but only
  to whitelisted destinations (e.g. "+34", "+44") while
  rejecting "+900" premium-rate prefixes that are favourite
  toll-fraud vectors. Other methods (REGISTER, MESSAGE, …)
  unaffected.

### Changed

- `proxyAllowFile` YAML schema gains two v1.9 fields:
  `node_ids:` (list of `{namespace, identifier}`) for opcua +
  `to_prefixes:` (string list) for sip. Both `omitempty` so
  v1.4-v1.8 emitted files stay backwards-compatible.
- `buildSIPHandler` + `buildOPCUAHandler` now pass the new
  optional fields (`AllowedToURIPrefixes`, `AllowedNodeIDs`)
  through to the write-gate.
- SIP + OPC UA `AllowlistHash` gain `WithPrefixes` /
  `WithNodeIDs` companions that degrade to the v1.4 / v1.6
  hash when the new dimension is empty, existing operator
  tokens remain valid.

### Deferred to v1.10+

- SIP REGISTER AOR allowlist (sister to chunk 5's INVITE prefix
  list; blocks registration hijack).
- Modbus per-(unit, fc, addr-range) structured YAML (closes
  chunk 2's `--unit`/`--address-*` + `--emit-allow-file`
  incompatibility).
- OPC UA multi-WriteValue allowlist (v1.6 + v1.9 chunk 1 check
  the first WriteValue only).
- OPC UA String/Guid/ByteString NodeID encodings (chunk 1 is
  numeric-only).
- OPC UA CallRequest per-object allowlist.
- BACnet per-object allowlist (ASN.1 BER parsing).
- CWMP offensive proxy (SOAP RPC allowlist, fingerprint shipped
  in v1.4).

## [1.8.0], 2026-04-23

### Added

- **`internal/inputs/fofa`**: FOFA (fofa.info) attack-surface
  input client, operator-requested. Requires both `email` +
  `apiKey` (unlike Shodan's single key). `Search` base64-
  encodes the query per FOFA's `qbase64` convention, requests
  `fields=host,ip,port` for a stable row shape, maps rows to
  `core.Target{Address, Port}`. `ErrNoCredentials` +
  `ErrAPIError` typed sentinels.
- **`internal/inputs/zoomeye`**: ZoomEye (zoomeye.org)
  attack-surface input client, operator-requested. Single API
  key delivered via `API-KEY` HTTP header so credentials
  don't leak through URL logs. 1-based paging. `ErrNoAPIKey`
  sentinel.

### Notes

- Both clients are **library-level only**, matching the
  existing Shodan + Censys precedent. Neither is wired into
  the `scan --input <kind>` dispatch yet, that's a v1.9
  design decision (extend `--input fofa:<query>` vs a new
  `elsereno search` verb vs vault-integration via
  `elsereno creds store <provider>`).

### Deferred to v1.9+

- CLI wire-up for FOFA + ZoomEye (see design options above).
- ONYPHE input client (also in `TODO-vNext.md`).
- Modbus proxy-session dry-run (v1.7 carry-over).
- BACnet per-object allowlist.
- SIP To-URI E.164 prefix allowlist for INVITE.
- REGISTER AOR allowlist.
- CWMP offensive proxy.
- SIGHUP reload of proxy listen allowlist.

## [1.7.0], 2026-04-23

### Added

- **`elsereno write <plugin> dry-run --emit-allow-file PATH`**: 
  writes the canonical YAML allow-file that pairs with v1.6
  `proxy listen --allow-file`. Path `-` writes to stdout; any
  other path is created/truncated with 0600 permissions.
  Round-trip: the file emitted plugs directly into `proxy
  listen --allow-file` without further editing.
- **`elsereno write opcua dry-run`**: OPC UA proxy-session
  token minting. Supports `--service <TypeID>` + optional
  `--node-id ns=N;i=M` (repeatable) for the v1.6 per-NodeId
  gate. PayloadHash is computed via `SessionMutationWithNodeIDs`
  when NodeIDs are present.
- **`elsereno write bacnet dry-run`**: BACnet/IP proxy-session
  token minting. Takes `--service-choice <N>` (0-255) for the
  v1.4 chunk 6 confirmed-service allowlist.
- Shared helpers for operator UX: `parseNodeIDFlag("ns=N;i=M")`,
  `canonUintList`, `canonNodeIDs`, `canonUints`.
- **TODO**: FOFA (fofa.info) + ZoomEye (zoomeye.org) input
  integrations are tracked in `TODO-vNext.md` for a future
  cycle. Operator-requested 2026-04-23.

### Changed

- `proxyAllowFile` struct gained `,omitempty` YAML tags on
  per-plugin fields so dry-run-emitted YAML only contains the
  fields relevant to the selected plugin.
- The write command surface is now symmetric across the five
  proxy-session-capable plugins (sip / iax2 / pbxhttp / opcua
  / bacnet). Modbus proxy-session dry-run is a v1.8 carry-over
  because the existing `write modbus` CLI shape is per-request
  (not per-session).

### Deferred to v1.8+

- Modbus proxy-session dry-run.
- Per-NodeId persistence in the YAML allow-file (v1.7 emitter
  only serialises `services:` for opcua; `node_ids:` wire-up
  pending).
- Runtime reload of the proxy listen allowlist (SIGHUP).
- BACnet per-object allowlist (ASN.1 BER parsing).
- SIP To-URI E.164 prefix allowlist for INVITE.
- REGISTER AOR allowlist.
- CWMP offensive proxy (SOAP RPC allowlist).
- FOFA / ZoomEye input integrations.

## [1.6.0], 2026-04-23

### Added

- **`elsereno proxy listen --allow-file <path.yaml>`**: load
  plugin + target + per-plugin allowlist from a YAML file
  instead of long command-line flag sets. Unknown fields are
  rejected (`yaml.NewDecoder.KnownFields(true)`) so typos like
  `method:` (should be `methods:`) fail noisily. Schema per
  plugin: `methods` (sip), `subclasses` (iax2), `allow`
  (pbxhttp), `functions` (modbus), `services` (opcua),
  `service_choices` (bacnet).
- **OPC UA per-NodeId allowlist** (`offensive/write/opcua`), 
  optional second-stage gate that authorises WriteRequest MSGs
  only when the first WriteValue's NodeId matches an operator-
  supplied list of `{Namespace, Identifier}` pairs. The v1.2
  service-TypeID allowlist still fires first; the NodeID check
  is strictly a *tightening*. Supports TwoByte / FourByte /
  Numeric NodeId encodings; rarer encodings (String / Guid /
  ByteString) cause fail-closed refusal when per-node gating
  is active.
- **`internal/protocols/opcua/wire.WriteRequestFirstNode`**
  parser, walks past the UA RequestHeader + NodesToWrite
  array prefix to extract the first NodeId.
- **`AllowlistHashWithNodeIDs`** and **`SessionMutationWithNodeIDs`**
  on `offensive/write/opcua`: new factories that mix NodeIDs
  into the session PayloadHash.

### Changed

- OPC UA `WriteGatedHandler.Authorise()` now calls
  `SessionMutationWithNodeIDs` instead of the v1.2
  `SessionMutation`. For operators who don't set
  `AllowedNodeIDs`, this is a no-op: the hash degrades to
  the v1.2 `AllowlistHash(target, services)` and existing
  confirm-tokens remain valid.

### Deferred to v1.7+

- OPC UA String / Guid / ByteString NodeId matching.
- OPC UA multi-node-per-WriteRequest allowlist (today only
  the first WriteValue is checked).
- OPC UA CallRequest per-object allowlist.
- BACnet per-object allowlist (ASN.1 BER parsing).
- SIP To-URI E.164 prefix allowlist for INVITE.
- REGISTER AOR allowlist.
- CWMP offensive proxy.
- Runtime reload of the proxy listen allowlist (SIGHUP).
- `elsereno write <plugin> dry-run --emit-allow-file`.

## [1.5.0], 2026-04-23

### Added

- **`elsereno proxy listen`** (offensive build), runs any of
  the six v1.4 write-gated handlers inline against a local
  TCP listener. The operator workflow is finally end-to-end:
  mint a confirm-token with `elsereno write <plugin> dry-run
  --vault-passphrase-file …`, then run `elsereno proxy listen
  --plugin <plugin> --target h:p --listen L:P <allowlist
  flags> --accept-writes --confirm-target h:p --confirm-token
  <hex> --vault-passphrase-file /path` to serve a gated
  session until SIGINT / SIGTERM. Supported plugins:
  - `--plugin sip --method INVITE …`
  - `--plugin iax2 --subclass NEW …`
  - `--plugin pbxhttp --allow POST:/admin/config.php …`
  - `--plugin modbus --function 6 …`
  - `--plugin opcua --service 673 …`
  - `--plugin bacnet --service-choice 15 …`
- **First end-to-end integration test** of the gated proxy
  stack: fake SIP origin + `proxy.Server` + gated handler +
  real client, asserts that allowlisted methods reach the
  origin while refused methods get a canonical 405 without
  ever leaving the proxy.

### Changed

- The `proxy` command (previously a planned-stub returning
  EX_TEMPFAIL 75) now exposes real subcommands in the
  offensive build. Default-build behaviour is unchanged: the
  command still returns the stub's "planned" message.

### Deferred to v1.6+

- OPC UA per-NodeId allowlist.
- BACnet per-object allowlist (ASN.1 BER parsing).
- SIP To-URI E.164 prefix allowlist for INVITE.
- REGISTER AOR allowlist.
- CWMP offensive proxy.
- `--allow-file` for YAML / JSON allowlist files.
- Runtime reload (SIGHUP).

## [1.4.0], 2026-04-23

### Added

- **Offensive SIP write-gate** (`offensive/write/sip`, build-
  tag `offensive`). Replaces the default deny-all SIP proxy
  with a method-allowlist that lets operators use ElSereno as
  a gated SIP relay. Always-safe methods (OPTIONS / ACK / BYE
  / CANCEL / PRACK) always pass; gated methods (INVITE,
  REGISTER, MESSAGE, SUBSCRIBE, NOTIFY, REFER, PUBLISH,
  UPDATE, INFO) require explicit allowlist. Refusal is a
  canonical `SIP/2.0 405 Method Not Allowed` with an Allow:
  header.
- **Offensive pbxhttp write-gate** (`offensive/write/pbxhttp`).
  (method, path) allowlist for HTTP admin UIs. GET/HEAD/OPTIONS
  always pass; CONNECT always refused. Refusal decision tree:
  405 if the method isn't in the allowlist; 403 if the method
  matches but the path doesn't.
- **Offensive iax2 write-gate** (`offensive/write/iax2`). UDP
  per-datagram IAX2 subclass allowlist. Mini-frames (audio)
  and non-IAX media frames always pass. Gated subclasses:
  NEW (call setup), REGREQ (registration), AUTHREP, ACCEPT.
  Refusal is a HANGUP full-frame, the universal IAX call-
  teardown signal.
- **Offensive BACnet write-gate** (`offensive/write/bacnet`).
  UDP per-datagram BACnet confirmed-service allowlist. Closes
  the v1.2 carry-over where BACnet's Handle loop was stuck at
  session-primitives because the generic TCP proxy framework
  didn't apply. Always-passes unconfirmed-requests, acks /
  errors / rejects / aborts, and confirmed-reads; gates
  WriteProperty / WritePropertyMultiple / AtomicWriteFile /
  AddListElement / RemoveListElement / CreateObject /
  DeleteObject / ReinitializeDevice / DeviceCommunicationControl
  / LifeSafetyOperation. Refusal is a BVLC-wrapped Abort-PDU
  with ASHRAE 135 §20.1.9 reason 5 (security-error).
- **CLI dry-run for all three PBX gated proxies.** New
  subcommands `elsereno write sip dry-run`, `write iax2
  dry-run`, `write pbxhttp dry-run`. Each prints the
  SessionMutation PayloadHash + canonicalised allowlist; with
  `--vault-passphrase-file`, also mints the expected confirm-
  token the operator pastes into the eventual `proxy listen`
  verb.
- **`cwmp` plugin**: TR-069 / CWMP ACS fingerprint on port
  7547/tcp. Identifies 15 ACS implementations including
  GenieACS, FreeACS, Axiros (AXACS / AX-MDM), Nokia Altiplano,
  Huawei FusionHome, Broadcom BroadWorks, Cisco Prime, ADB,
  Friendly TR-069 Simulator, interaCMS, Netopia, create-net,
  plus generic open-ACS and TR-069 markers. VendorRisk tiers
  80-90 (exposed ACS is always a finding, the 2016 Deutsche
  Telekom / Mirai port-7547 outage is the cautionary reference).
- **`internal/protocols/bacnet/wire/service.go`**: ASHRAE 135
  APDU classification helpers used by the BACnet write-gate.
  APDUType enum, ConfirmedService enum (Table 20-7),
  IsMutatingConfirmedService predicate, BuildAbortPDU helper.

### Changed

- Plugin count in the default build: **16 → 17** (+cwmp).
- Offensive write-gated proxies: **2 → 5** (+ sip, iax2,
  pbxhttp, bacnet alongside the existing modbus and opcua).
- The v1.2 BACnet carry-over is resolved: BACnet no longer
  ships with only session primitives; it has a full wire-level
  UDP gate.

### Deferred to v1.5

- `proxy listen` CLI verb: promote the existing stub to
  actually run the gated handlers inline against a real
  listener.
- OPC UA per-NodeId allowlist (tighter gate than the service-
  TypeID-level of v1.2).
- BACnet per-object allowlist (ASN.1 BER parsing).
- SIP To-URI E.164 prefix allowlist for INVITE (toll-
  destination blocking).
- REGISTER AOR allowlist.
- CWMP offensive proxy (SOAP RPC allowlist).
- HTTP paths beyond `/` for pbxhttp fingerprint (vendor-
  specific `/admin/config.php`, `/webclient/`, `/ccmadmin/`).
- VoIP-SIP dial backend subprocess.
- `dial batch --backend` CLI wiring.
- Audit daemon for cross-process JSONL.
- seccomp arg-level filtering.

## [1.3.0], 2026-04-22

### Added

- **PBX discovery cycle.** Three new protocol plugins collectively
  identify 15 PBX brands across the canonical PBX attack surfaces,
  bringing the default build to **16 protocol plugins**.
- **`pbxhttp`** plugin, HTTP(S) PBX admin-page fingerprint on
  443 (also 80 / 8080 / 8088 / 5001 / 8443 via Scheme override).
  Single GET to `/` with a browser-like User-Agent; classifies
  response Server / HTML `<title>` / body against a priority-
  ordered 15-vendor matcher (FreePBX, PBXact, 3CX, Yeastar,
  Cisco UCM, Avaya, Mitel, Grandstream, Fanvil, Yealink, Asterisk
  HTTP Manager, Switchvox, Elastix, FreeSWITCH, plus unknown
  PBX-likely heuristic). `protocol_risk` tiers 70-90 by vendor
  class (attack-ripe / enterprise / SOHO / gateway / unknown).
  Self-signed cert tolerance (`InsecureSkipVerify=true` default)
  for fingerprinting use-case; gosec waiver documented in code.
- **`iax2`** plugin, Asterisk's native binary UDP protocol on
  port 4569. Minimal RFC 5456 full-frame parser (12-byte header;
  FrameType + IAXSubclass enums). Probe sends a random-call
  number NEW, classifies reply by subclass: ACCEPT / AUTHREQ /
  REJECT / HANGUP / PING / PONG / REG\* all confirm IAX2 →
  `protocol_risk=90`. ACCEPT triggers a polite HANGUP so the
  remote dialogue table doesn't grow. Mini-frame-length-
  mismatch guard prevents HTTP bytes (0x48 = 'H' has high bit 0
  → looks like a mini-frame) from falsely confirming IAX2.
- **`sip`** plugin, SIP OPTIONS probe on 5060 UDP+TCP with a
  15-vendor matcher: Asterisk, FreePBX, 3CX, Cisco UCM, Cisco
  SIP Gateway, Mitel (+ ShoreTel), Avaya (+ IP Office), Yeastar,
  Grandstream, Fanvil, Yealink, Kamailio, OpenSIPS, FreeSWITCH,
  SER. DenyAll proxy emits a canonical `SIP/2.0 403 Forbidden`
  with `Server: ElSereno proxy (read-only)`.

### Changed

- Plugin count in the default build: **13 → 16**. Plugin list
  now includes `iax2`, `sip`, `pbxhttp` alongside the existing
  atg / atmodem / bacnet / banner / dnp3 / enip / fox / hartip /
  iec104 / modbus / opcua / s7 / xot.

### Deferred to v1.4

- Offensive write-gated proxies for SIP / IAX2 / pbxhttp (the
  default variants deny all; INVITE / HANGUP / admin-API
  allowlist variants are v1.4).
- TR-069/CWMP fingerprint on 7547/tcp.
- VoIP-SIP dial backend subprocess (`elsereno-dial-voip-sip`).
- HTTP paths beyond `/` for pbxhttp (`/admin/config.php`,
  `/webclient/`, `/ccmadmin/`, etc. for vendor-specific recall).

## [1.2.0], 2026-04-22

### Added

- **DB-backed dashboard panels**: new `findings`, `triage`, and
  `runs` panels on the overview page, plus `/api/v1/findings`,
  `/api/v1/runs`, `/api/v1/triage` endpoints. Fetch on page
  load + re-fetch on SSE signals (500 ms debounce). Without
  `DATABASE_URL` the endpoints return 503 and the panels
  render a clear "backend unavailable" message.
- **`internal/audit.DBWriter`** persists the audit chain to
  Postgres, preserving the same chain invariant as FileWriter.
  Reserves BIGSERIAL IDs via `nextval` before INSERT so the
  JCS hash is computed once.
- **`audit.MultiWriter`** + `FileMirror` + `DBMirror`: 
  fan-out from one primary chain owner to N mirrors. Primary
  error halts fan-out; mirror error surfaces without
  reverting the primary insert.
- **`audit.SyncFromFile(ctx, path, target, existingIDs)`**: 
  bootstrap a fresh DB from an existing JSONL chain. Validates
  every prev_hash + entry_hash, skips IDs already in target,
  idempotent + tamper-detecting.
- **OPC UA write gating** (`offensive/write/opcua/`): service-
  layer allowlist on Write (TypeID 673) and Call (704)
  requests. Refusal is a UA ServiceFault with StatusCode
  BadUserAccessDenied (0x80100000), parseable by real UA
  clients.
- **Full wire-level Handle loops** for DNP3, IEC-104, HART-IP,
  ATG Veeder-Root, and Fox. Each gate refuses disallowed
  operations with a protocol-native error frame
  (DNP3 IIN2 FUNC_NOT_SUPP, IEC-104 I-format COT=47,
  HART response code 0x40, Veeder-Root NAK 9999FF1B,
  Fox `fox a 0 -1 fox denied\n`).
- **Dial backend interface** (`offensive/dial/backend/`):
  `Backend{Name, Deliver, Close}` + `Disposition` enum.
  Two backends ship: `Mock` (CI-safe scriptable) and
  `ATModem` (Hayes AT over any io.ReadWriter).
- **`/admin/security` CSP-nonce fix**: inline styles on the
  security self-audit page now honour the per-request CSP
  nonce (same treatment the overview page got in v1.1).
- **`/readyz` real DB ping** when a pool is wired, 503 on DB
  failure, adds `uptime_s` field.
- **Operator manual pack**: `docs/manual/elsereno-manual.md`
  (400+ lines, all 13 protocols, Shodan/Censys/nmap input
  recipes, scoring, offensive verbs, detection signatures,
  troubleshooting) + `docs/manual/cheatsheet.txt` (terminal-
  ready) + `docs/manual/elsereno-manual.docx` (pandoc-rendered
  with TOC). Plus `AUTHORS` + `TODO-vNext.md` (operator-
  requested forward-looking TODO with PBX discovery called
  out).
- **`scripts/dev-db.sh`** helper: up / down / reset / status /
  env verbs; writes `~/.elsereno/dev-db.env` (0600) with the
  DATABASE_URL export line.

### Changed

- **SLSA L3 provenance** now minted via GitHub's native
  `actions/attest-build-provenance@v2` (SLSA v1.0 predicate,
  Sigstore keyless, transparency log). Replaces
  `slsa-framework/slsa-github-generator` reusable workflow
  (exit-27 bug in v2.0.0 + v2.1.0, never fixed upstream).
  Verify with `gh attestation verify <artifact> --repo` or
  `cosign verify-attestation --type slsaprovenance1 …`.
- `handlers.APIV1()` now takes an `APIV1Deps{Broadcaster,
  Querier}` bundle. Missing deps downgrade individual
  endpoints to 503 without breaking the router.
- `.claude/settings.json` permissions allowlist expanded by
  35 patterns (docker compose / buildx, cosign verify-only,
  goreleaser snapshot, git tag -s, curl with safe flags).

### Removed

- **`-tags sqlite` portable variant** retired. Dockerfile.sqlite
  deleted; goreleaser `elsereno-sqlite` build gone;
  Makefile `build-sqlite` + `docker-sqlite` targets gone;
  CI `build-sqlite` job gone; `.golangci.yml` sqlite
  build-tag gone. Postgres is the only supported backend
  from v1.2. Operators running SQLite: see the migration
  path at the top of ADR-012 (now `superseded`).

### Fixed

- HART-IP handler now correctly distinguishes long- vs short-
  frame delimiters via the HIGH bit (0x80) per HART-FSK
  §9.1.2, a low-nibble interpretation in the initial draft
  was wrong.
- ATModem read path no longer loses read-ahead bytes between
  phases (shared bufio.Reader cached on the struct).
- ATModem dialTimeout is now authoritative, `readUntilResult`
  runs the read in a goroutine + selects on ctx.Done so a
  stream without deadlines (net.Pipe) still honours the
  timeout.

## [1.1.0], 2026-04-21

### Added, new features

- **Per-plugin offensive `WriteGatedHandler`** (ADR-040 close).
  `offensive/write/<proto>/gatedproxy.go` for modbus / s7 / enip
  with full wire-level Handle and protocol-native refusal frames
  (IllegalFunction, S7 AckData err-class 0x85, ENIP encapsulation
  status 0x0001). Session primitives (`AllowlistHash` +
  `SessionMutation`) for bacnet / dnp3 / iec104 / hartip / atg /
  fox; full Handle loops for those six ship in v1.2.
- **File-backed audit writer** at `~/.elsereno/audit.jsonl`
  (mode 0600, parent dir 0700). Chain-resumable across process
  restarts; `audit.VerifyFile` walks the chain end-to-end.
  `offensive/confirm/adapter.go` maps `confirm.AuditEvent` to
  `audit.Entry` without a schema migration.
- **Offensive CLI network delivery**: `elsereno write modbus
  send`, `elsereno exploit run`, `elsereno audit verify-file`
  tied together by `cmd/elsereno/offensive_runtime.go` (vault +
  writer + actor helper).
- **Server-Sent Events** at `GET /api/v1/stream`: process-local
  `internal/web/stream.Broadcaster` with channel-per-subscriber
  fan-out, `audit.FileWriter.SetObserver` hook, and
  `stream.TailAudit` cross-process file tailer so offensive
  verbs running in separate processes light up the dashboard.
  The dashboard inline template now carries a live-feed panel
  (EventSource, CSP-nonce whitelisted).
- **GHCR docker image** via goreleaser's `dockers_v2` block, 
  multi-arch (linux/amd64 + linux/arm64) at
  `ghcr.io/robinr00t/elsereno:<tag>` + `:latest`, with
  `sbom: true` (CycloneDX) + `--attest=type=provenance,mode=max`
  attestations and cosign-keyless manifest signatures.
  `docker/setup-buildx-action@v3` + `docker/setup-qemu-action@v3`
  added to `release.yml` so the multi-arch + attestation
  pipeline works end-to-end.
- **Seccomp-bpf sandbox** for offensive subprocesses
  (ADR-042). `offensive/sandbox/bpf_linux.go` compiles
  per-profile denylist BPF programs; `installFilter` installs
  via `seccomp(SECCOMP_SET_MODE_FILTER, TSYNC)` so every
  goroutine-backing thread is covered. Profiles: `exploit`
  (base blocklist), `harvest` (+ file mutators), `dial` (+
  network openers). Wired into `write modbus send`,
  `exploit run`, `harvest *`, and `dial batch`. Integration
  tests fork a child and verify ptrace + socket return EPERM
  on native Linux.
- **OPC UA plugin** on port 4840. `internal/protocols/opcua/
  wire/` parses UA-TCP Part 6 §7.1 Hello/Acknowledge/Error
  frames; the probe classifies ACK / ERR / non-UA bytes.
  Default `ProxyHandler` refuses with a UA-native ERR frame
  (Bad_ResourceLimitsExceeded + "denied"). Write-gating
  (SecureChannel + Session + Write service) deferred to v1.2.
- **Wardialing batch** via `elsereno dial batch --numbers-file
  <path> --scope <scope.yaml>`: reads one number per line,
  classifies each against the ADR-041 dial guard, and appends
  one `offensive_dial` audit entry per decision. The seccomp
  `dial` profile is installed before classification. Default
  disposition is "preview" (audit-only dry-run); actual modem /
  VoIP delivery is a v1.2 carry-over.

### Changed

- `Dockerfile` + `Dockerfile.sqlite` pin Go 1.25.4 to match
  `go.mod`'s `go 1.25.0` requirement (previous 1.23.4 pin no
  longer passed `go mod download`).
- `elsereno dial` is now an umbrella verb with `validate`
  (single-number check, former top-level body) and `batch`
  (wardialing batch) subcommands.
- Dashboard auto-refresh interval extended from 30 s → 120 s
  because the SSE live feed replaces the need for frequent
  full-page reloads.

### Fixed

- CSP nonce is now threaded through request context via
  `internal/web/httpctx`; the dashboard's inline `<script>` and
  `<style>` tags carry matching `nonce` attributes. Inline
  styles were previously blocked by the Content-Security-Policy
  in most browsers (silent degradation to unstyled output).
- Legacy top-level `migrations/` directory removed; the
  `internal/db/migrations/` embed used by goose is the single
  source of truth. The audit-events-vs-SQL sync test walks
  every migration in order.

## [1.0.1], 2026-04-21

### Fixed, release surface polish
- **cosign bundle**: goreleaser's `signs:` block now passes
  `--bundle=${artifact}.bundle` so the release publishes
  `checksums.txt.bundle` alongside the raw `checksums.txt.sig`.
  Consumers can run `cosign verify-blob --bundle checksums.txt.bundle
  …` without fetching the signing cert out-of-band.
- **SLSA provenance**: bumped `slsa-github-generator` from
  `v2.0.0` → `v2.1.0`. The v2.0.0 finaliser emitted exit 27
  (`SUCCESS=false`) even on a successful upload path, which is
  why v1.0.0 shipped without `.intoto.jsonl` assets. v2.1.0
  (2025-02-24) fixes the false-negative.
- **Pandoc pin**: release workflow installs pandoc 3.9.1 from
  the upstream `.deb` (was distro apt-get). Deterministic man-
  page output removes the reason we had to strip the strict
  "verify man pages in sync" step in the workflow.

### Changed, README
- Badge row (semver release, MIT licence, Go 1.25+, CI status,
  supply-chain status, SLSA 3).
- "Quick install (signed release)" section with the curl +
  shasum -c recipe + optional cosign bundle verification.
- Non-interactive vault-unlock snippet using
  `--vault-passphrase-file` pointing at ADR-026.

## [1.0.0], 2026-04-20

### Added, F0 Scaffolding (closed 2026-04-19)
- Hexagonal Go 1.23 skeleton: `internal/core`, `internal/config`,
  `internal/exec` with `SafeCommand` + `CommandSpec`, `internal/audit`
  (placeholder chain), `internal/db` (goose migrations embed),
  `internal/render.SafeBytes`.
- Full `.context/` tree: 36 PITFs, 26 ADRs, templates, canonical
  docs, snapshots scaffolding.
- CI pipeline (lint + build ×3 + race/cover + fuzz smoke + sec +
  context-check), Makefile, Dockerfile + Dockerfile.sqlite,
  docker-compose.dev.yml, `.goreleaser.yml`, scripts, man sources.
- Root docs: `README.md`, `SECURITY.md`, `LEGAL.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `NON-GOALS.md`, `TODO.md`, `CLAUDE.md`.

### Added, F1 Inputs/scanner/scoring/triage/observability (closed 2026-04-19)
- Cobra CLI with `version/doctor/legal/plugins/config/scoring/vault/
  creds/db/audit/serve/scan/explain/why/triage/lint/fmt`.
- Koanf loader with unknown-field rejection (`ErrUnknownConfigField`).
- Zerolog with redaction hook (specific patterns + entropy >4.5 b/B +
  UUID v1-v5 exemption, PITF-004).
- Prometheus with low-cardinality label sanitiser (ASN numeric,
  country ISO 3166-1).
- pgx pool with ADR-021 TLS policy; goose migration runner via
  `pgx/v5/stdlib.OpenDBFromPool`.
- Real JCS audit canonicaliser (RFC 8785 via `gowebpki/jcs`).
- Encrypted vault at `~/.elsereno/vault.v1.bin` (AES-GCM +
  Argon2id + HKDF + memguard). CSRF key derived via HKDF from the
  vault master key.
- Scanner: A+AAAA+IDN resolve, dedupe, concurrent probes with global
  + per-host semaphores, token-bucket rate limiting, exponential
  backoff + jitter retries, circuit breaker, 5-minute temporal
  dedupe.
- Triage grouping (quick-win / strategic / routine).
- Outputs: NDJSON (schema `ndjson:v1`), CSV (`csv:v1`), HTML
  (`html:v1`).
- Shodan + Censys HTTP clients.
- Progress bars honouring `NO_COLOR`.
- Outbox worker with dead-letter after `max_attempts`.
- Retention with keep-if-referenced rule encoded in the Pruner
  interface.
- Web server scaffold (full timeouts, security headers, CSP nonces,
  `/healthz`, `/readyz`, CSRF via HKDF).
- banner plugin (first real Protocol).
- Integration test scaffold at `test/integration/` +
  `simulators/docker-compose.test.yml`.

### Added, F2 Legacy telephony (closed 2026-04-19)
- XOT (RFC 1613) plugin + simulator. TPKT/X.25 wire parser with 3
  fuzz targets (ADR-027).
- AT-modem plugin (Hayes / GSM / EN 81-28) + simulator. Line-
  oriented state machine with 64 KiB ceiling and `+CME/+CMS`
  error-code extraction. Vendor dictionary for Siemens, Nokia,
  Sierra, MultiTech, Cinterion, Telit, u-blox, Quectel, Huawei,
  KONE, Otis, Schindler. Proxy blocks ATD*, ATA, AT+CMGS, AT+CMGW,
  AT+CMSS, AT+CMGD, AT+CFUN, AT+CPWROFF, `+++` (ADR-028).
- Milestone: repo pushable to private GitHub.

### Added, F3 Proxy + Modbus (closed 2026-04-19)
- `internal/proxy`: generic TCP framework with Accept + Dial +
  per-connection idle deadline + symmetric Hook interface
  (PreHook with rewrite + PostHook observer). `LoggingHook` routes
  through `render.SafeBytes` (ADR-029).
- Modbus/TCP plugin (ADR-030): from-scratch MBAP + PDU parser,
  FC classifier (read / write / diagnostic / MEI / unknown),
  exception helper, FC 43/14 Device ID decoder, 3 fuzz targets.
  Probe sends FC 1 Read Coils + opportunistic FC 43/14. Proxy
  enforces the write-ban at the wire layer: every CategoryWrite
  FC, non-14 MEI sub-code, or Unknown FC is replied with
  IllegalFunction without touching upstream.
- `simulators/modbus/` (Go) for deterministic CI + pymodbus pointer
  for operator-driven richer scenarios.
- Chaos helpers under `test/chaos/` (`-tags chaos`):
  RandomDropReader, LatencyReader, FlipBitsWriter, EarlyCloser.
- Integration test exercising the proxy framework end-to-end.

### Added, F4 ICS plugins + dashboard + API (closed 2026-04-19)
- Eight new plugins, all with from-scratch wire parsers + probe +
  fuzz + ADR + protocol doc:
  `s7` (TPKT/COTP, 102), `enip` (EtherNet/IP CIP ListIdentity,
  44818), `bacnet` (BVLC Who-Is, UDP/47808), `dnp3` (IEEE 1815
  link frame, 20000), `iec104` (APCI TESTFR, 2404), `hartip`
  (session initiate, 5094), `fox` (Niagara Fox banner, 1911/4911),
  `atg` (Veeder-Root I20100, 10001). 12 plugins registered in the
  default build.
- `banner.DetectVendor()` with Moxa / Lantronix / Digi / NetBurner
  / KONE / Otis / Schindler / OpenSSH rules.
- Dashboard MVP at `/` (inline HTMX-ready HTML listing plugins);
  read-only API at `/api/v1/{plugins,scoring,health}` with envelope
  `{"schema":"api:v1","data":…}`.
- OpenAPI 3.1 spec at `docs/openapi.yaml`.
- Conpot honeypot added to `simulators/docker-compose.test.yml`
  with port maps for all new protocols.
- ADR-031..038.
- Fuzz-found panic in ENIP ListIdentity parser (truncated body)
  fixed with tighter bounds + corpus regression guard.

### Added, F5 Offensive build (closed 2026-04-19)
- ADR-039 triple-confirm wrapper (build tag + `--accept-writes` +
  `--confirm-target` + HMAC-SHA256 token derived via HKDF from the
  vault master key). Every Authorize call emits an audit event, 
  allowed, denied, or failed, with payload hash but never the
  plaintext payload.
- ADR-040 per-plugin proxy write-gating. Every TCP-based plugin
  now refuses non-read frames at the wire layer in the default
  build with a protocol-native refusal response (S7 AckData
  err-class 0x85, ENIP status 0x0001, DNP3 FC 15 "Not Supported",
  IEC-104 STOPDT_act, HART-IP session-close status 0x04, ATG
  `9999FF1B` Data-Error). Fox is fail-closed; BACnet (UDP) errors
  immediately under the TCP proxy framework.
- ADR-041 dial guard. Unbypassable ≤3-digit hard block, plus
  scope.yaml `blocked_numbers` prefix/exact match. Wardialing
  batch stays vNext.
- ADR-042 Linux seccomp-bpf sandbox scaffold via pure-Go
  `golang.org/x/sys/unix.Prctl` (`PR_SET_NO_NEW_PRIVS`); BPF
  filter sequences land with F6 subprocess integrations.
- `offensive/write/{modbus,s7,enip,bacnet}`: write plugins with
  deterministic SHA-256 payload hashes. Modbus FC 5/6/15/16; S7
  WriteVar / PLC Stop / PLC Restart; ENIP Set Attribute Single /
  Reset; BACnet WriteProperty (UDP BVLC).
- `offensive/dial/Validate`: three-gate validator (normalise →
  hard ≤3-digit → scope blocked-numbers).
- `offensive/harvest`: Prober interface + four implementations:
  telnet (IAC negotiation + login state machine), ftp (RFC 959),
  http-basic (RFC 7617 with challenge-first), snmp (SNMPv2c
  GetRequest for sysDescr.0 with hand-crafted ASN.1 BER).
- `offensive/exploits`: registry-based harness + two public,
  stable DoS modules: **CVE-2015-5374** (Siemens SIPROTEC 4 /
  Compact EN100 UDP DoS) and **CVE-2019-10953** (Schneider /
  Allen-Bradley / Phoenix Contact CIP ListIdentity DoS).
- `internal/canary`: Sender interface + HTTP sender that POSTs
  `canary:v1` JSON envelopes with optional HMAC-SHA256 signature.
- `internal/scope.(*Scope).CheckDial`: scope side of the dial
  guard.
- `internal/exec.CommandSpec.AllowAnyPath` + `BypassAuditor`: 
  `--no-allowlist` escape hatch; refuses to spawn when the
  audit auditor is missing or errors.

### Added, F6 Reporting + release (closed 2026-04-20)
- Five new output sinks: CEF 0.1 (ArcSight; 1..10 severity,
  sorted extensions), RFC 5424 syslog (facility local1 with
  `elsereno@32473` SD-ID), JIRA Cloud REST v3 (ADF description,
  severity→priority mapping), GitHub Issues REST (Bearer PAT +
  2022-11-28 API pin + markdown factor table), and a generic
  HMAC-SHA256-signed webhook.
- HTML report polish: dark-mode palette, per-protocol sections
  with count / max / avg, top-5 factor histogram, severity chips
  with level-specific colours.
- OpenAPI 3.1 autogenerada: `internal/web/openapi.Spec()` is the
  single source of truth; `GET /api/v1/openapi.yaml` serves it
  live; `elsereno api openapi [-o <path>]` refreshes the on-disk
  snapshot.
- Offensive CLI verbs behind `-tags offensive`:
  `elsereno write modbus` (dry-run PDU + payload hash),
  `elsereno exploit list|show|dry-run`,
  `elsereno harvest {telnet,ftp,http-basic,snmp}`,
  `elsereno dial --number <E.164>` with the three-gate
  validator in isolation. Default build unchanged (stub).
- `--vault-passphrase-file <0600 path>` on `vault init`,
  `vault unlock`, `serve`. `os.Lstat` rejects symlinks / pipes /
  devices; mode `perm &^ 0o600 != 0` rejects lax permissions;
  empty-file rejection; CRLF stripping. ADR-026 / PITF-016.
- Operator docs at `docs/protocols/` (12 per-plugin pages +
  README) covering probe bytes, proxy default policy, writes
  behind offensive build, scope + impact, public references.
- Dashboard polish (`/`): dark-mode, plugin grouping (default
  vs offensive), scoring sidebar (ADR-006 weights + severity
  thresholds), auto-refresh pending SSE.
- `RELEASING.md` operator runbook: goreleaser v2 dry-run
  recipe, SBOM via syft (CycloneDX 1.6), cosign keyless
  Sigstore signing + receiver verification, tagging /
  rollback.
- `.goreleaser.yml` migrated `archives.builds` →
  `archives.ids` (goreleaser v2).

### Added, F7 Hardening + 1.0 (closed 2026-04-20)
- Dockers_v2 migration (final goreleaser v2 deprecation cleared)
  + nightly per-target fuzz matrix (30 min per `Fuzz*` target)
  with artefact-uploaded corpora.
- Regression benchmarks: `benchmarks/baseline.txt` checked in;
  benchstat CI comments on every PR with the delta vs base;
  strict mode turns ≥ 10 % regressions into failures.
- OpenTelemetry tracing scaffolding: env-driven exporter
  (`none`/`stdout`/`otlp`), scanner retry/attempt loop emits
  spans with target/port/attempt/plugin attributes.
- 6 STRIDE threat-model docs under `.context/threat-model/`
  (vault-audit, web, scanner-proxy, exec-scope, offensive,
  telemetry-canary) with per-surface residual-risk policy.
- Supply-chain automation at `.github/workflows/supply-chain.
  yml`: OpenSSF Scorecard nightly, SLSA L3 provenance verify
  on tag, dependency-review with licence deny-list (GPL/AGPL/
  LGPL/SSPL/Commons-Clause/Elastic-2.0), osv-scanner,
  licenses-audit artefact.
- `internal/backup`: AES-256-GCM envelope (magic + version +
  salt + nonce + ciphertext) with two-stage HKDF key
  derivation. Salt bound into AEAD AAD so salt-swap attacks
  fail closed. 10 unit tests cover every tamper mode.
- `elsereno backup {create,restore,inspect}` CLI verbs
  honouring `--vault-passphrase-file` for non-interactive
  startup.
- Pentest dashboard panel at `/admin/security`: 11 in-process
  controls with status pills, code-path + ADR references, and
  links to all 6 threat-model docs + every external sec-suite
  job.
- `scripts/release-gate.sh` + `make release-gate`: 11 local
  checks (tests, lint, context, docs, goreleaser snapshot,
  sec-suite, benchmarks baseline) gate the v1.0 tag locally.
- `RELEASING.md` 1.0 section + new `SUPPLY-CHAIN.md` root doc
  with SLSA mapping + dep policy + SBOM diff recipe +
  secrets-rotation table.

### Current phase
**v1.0.0 signed release** is the next milestone (operator
task; `make release-gate` must be green on a clean tree).
See `.context/STATE.md` for authoritative live state,
`.context/snapshots/f7-hardening-1.0.md` for the last
retrospective.
