# What's new

A short, user-facing summary per version. The full record, with every fix and
its pitfall id, is in [CHANGELOG.md](CHANGELOG.md).

## 2.65.0 (2026-12-25)

**New**
- **`triage --list`:** every finding in the order an automated attacker
  would take them, no-auth high findings first.
- **Deny-by-default egress:** `ELSERENO_EGRESS_ALLOW` limits the third-party
  services the binary may reach; unset changes nothing.
- **Failed-auth bursts throttled:** `serve` answers 429 to a source after ten
  401/403 in five minutes and logs an `auth_failure_burst` event.
- **`elsereno zones rate`:** group findings by OT zone and rank, per zone,
  what to fix first by likelihood x consequence against a tolerable risk.
- **Evidence coverage in exports:** each Markdown or SARIF row says how many
  independent sources back it, and the report lists what nobody checked.
- **SSH host-key pinning** for `creds-check reuse`: `--ssh-host-key`.
- **Exploitability evidence instead of assumed difficulty.** A review decision
  carries a basis (`difficulty_assumed`, `difficulty_measured`, `other`) and,
  optionally, a measurement. `GET /api/v1/reviews/exploitability` lists open
  findings by reliability x exposure x importance, what was parked on
  unmeasured difficulty, and hosts where several findings add up.
- **`elsereno mcp serve`:** read-only findings for an AI assistant over MCP.
  The assistant can only propose a status; a person approves or rejects it in
  the dashboard's new review queue.
- **CI gate:** `scan --output-format sarif` and `scan --fail-on <severity>`.
- **Dashboard export and trend:** what is exposed as SARIF or Markdown, new and
  fixed per day, mean time to remediate per severity.
- **`vnc probe`** and an opt-in `vnc` plugin: does a VNC server ask for a
  password.

**Changed**
- Triage now treats a service with no authentication as a quick win
  (`auth_state` 90 or higher). Before, no finding was ever a quick win.
- Dashboard buttons work under the Content Security Policy.
- Toolchain go1.26.12 and `golang.org/x/net` 0.65.0.
- `GET /api/v1/schedules/{id}/runs` returns at most 1000 runs with either scan
  store; with the in-memory store, a huge `limit` could crash the request or
  exhaust memory.
- `serve` over TLS keeps TLS 1.2 as the floor and negotiates post-quantum
  hybrid key exchange (X25519MLKEM768) with modern clients; a test guards it.
- Security documents for reviewers: a living threat model, a cryptographic
  inventory and security metrics in `docs/security/`, and a patch policy in
  `SECURITY.md`.

**What you need to do**
- Verify this release with Cosign v3 and `checksums.txt.bundle`; the bare
  `checksums.txt.sig` is no longer published (v2.6 also needs
  `--new-bundle-format`).
- Run the database migrations (00023 and 00024 are new) before starting
  `serve`.
- Offensive build: pass `--scope` to `creds-check`, `exploit run`,
  `write modbus send` and `proxy listen`; they now refuse to run without it.

## 2.64.0 (2026-11-08)

**New**
- Pacing profiles for `scan` and `discover`: `--profile aggressive | normal |
  safe | fragile` (`normal` keeps the old pace) and `scan --probe-timeout`.
- OT exposure probes: TriStation (Triconex SIS) and PROFINET-CM (opt-in), Conpot
  honeypot detection in the S7 probe, and an IT-port sweep.
- `scan --vantage <label>` records where an observation was made from.
- Standards traceability for ATT&CK for ICS, IEC 62443-3-3, NIST CSF 2.0 and
  DOE/INL Cyber-Informed Engineering.
- `creds-check reuse` (offensive build): are the same credentials accepted
  elsewhere.

**Changed**
- `discover` opens one connection per host at a time. A single-host sweep is
  slower, and a PLC no longer sees about 30 connections at once.
- Ctrl-C now exits 130 (it returned 143, as for SIGTERM).
- Security: stricter audit-chain verification, Postgres TLS needs a verified
  peer, the vault key is wiped on exit, Go 1.26.10.

**What you need to do**
- Scripts that checked for exit code 143 after Ctrl-C should expect 130.

## 2.63.2 (2026-10-19)

**Changed**
- Fixes the release image, so this is the first published build after 2.63.0.
  2.63.1 was tagged but never released; its changes (logo above the root help,
  rate-limiter tests, docs fixes) ship here.

## 2.63.0 (2026-10-18): five months of protocol depth and an audit pass

**New**
- `docs/EXAMPLES.md`: one recipe per feature, each with the output the binary
  gave, reproducible with `examples/run-examples.sh`.
- Many protocol additions: MELSOFT, active CoDeSys, OPC UA anonymous access,
  MQTT exposure, Modbus passive monitor, GOOSE/SV monitoring, weak-TLS check,
  and several parsers validated against real captures.
- `elsereno audit export` for a SIEM; BinaryEdge as an input.

**Changed**
- Security: a full rate-limit map no longer locks operators out, `serve`
  refuses requests a web page could forge, eleven dependency vulnerabilities
  patched.

## 1.89.0 to 2.62.0 (2026-05)

Cut during May 2026 and pushed on 2026-08-31. Highlights: OIDC and roles,
PROFINET DCP codec, OPC UA HTTPS fingerprint, schedules and dashboard scan
orchestration with live progress, `/metrics`, Linux deb/rpm/apk packages, a
Windows target, and the macOS sandbox (`elsereno sandbox`).

## 1.16.0 to 1.88.0 (2026-04-26 to 2026-05-11)

Record and replay of proxy sessions, `plugins ports`, Postgres-backed scan jobs
that survive a restart, legacy-ICS offensive write paths (KNX, M-Bus,
DLMS-COSEM), and schedule auditing.

## 1.0.0 to 1.15.0 (2026-04-20 to 2026-04-26)

First releases: the read-only scanner and its plugins, Shodan, Censys, FOFA and
nmap inputs, scoring, the dashboard, signed releases (GPG-signed tags from 1.8)
and, in 1.15, `discover --auto`, STIX 2.1 export and CWMP firmware-pin
observation.
