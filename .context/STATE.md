---
phase: v2.65.0 released by CI 2026-12-25 (Cosign v3 keyless, SLSA v1, public signed GHCR image; snapshot .context/snapshots/v2.65.0-mcp-review-evidence.md)
status: last tag v2.65.0 (2026-12-25, GPG-signed, commit 869db2e), GitHub Release with 44 assets; cosign verify-blob, gh attestation verify (tar.gz), cosign verify of ghcr.io/robinr00t/elsereno:2.65.0 and anonymous pull all pass; install docs point at it
last-updated: 2026-12-25
token-budget: 320
---

# Current state

**2026-12-25 (v2.65.0 released):** published by the tag workflow and verified; install docs moved to it. First tag with Cosign v3 and digest-pinned images: signature, image (amd64, arm64) and attestation pass. `scripts/release-smoke.sh` asked for the image tag with `v` and stopped there; fixed. README and manual ran the binary from a directory the archive does not have; fixed. The deb, rpm and apk have no attestation (as in v2.64.0), only the signed `checksums.txt`.

**2026-12-25 (branch claude/codeql-alerts-06d5af, unreleased):** code scanning review, 31 alerts. Two real (CodeQL 6 and 8): `MemoryStore` sized the runs list from the raw `limit`; `scanorch.MaxScheduleRuns` now caps both stores and the handler (PITF-124). Workflow tokens read-only by default with per-job writes; base images pinned by digest, `benchstat` by version. The digest pin of the release image is only exercised by the next tag. Open: `backup restore --to .` refuses every member (fails closed); `release.yml` takes the `latest` GoReleaser.

**2026-12-25 (branch ci/cosign-v3, unreleased):** release signing on Cosign v3 (cosign-installer v4.1.4). `signs:` keeps only the bundle; `workflow_dispatch` of `release.yml` signs and verifies the snapshot checksums (PITF-123). The image signature with v3 is only exercised by the next tag: run `scripts/release-smoke.sh` after it.

**2026-12-19 (branch claude/defenders-2026-12-19 from main 4ef45b0, unreleased):** security package. `docs/security/THREAT-MODEL.md`, `CRYPTO-INVENTORY.md`, `METRICS.md`; `serverTLSConfig` (TLS 1.2 floor, X25519MLKEM768 guarded by `internal/web/server_tls_test.go`); `.github/workflows/ai-security-review.yml` advisory (needs the `ANTHROPIC_API_KEY` secret; optional `SECURITY_REVIEW_MODEL` variable); all actions SHA-pinned and CI tools versioned; Dependabot cooldown + Renovate minimumReleaseAge, checked by `scripts/audit.sh` §3 (PITF-121); patch policy in SECURITY.md. Second pass same day: T-OFF-3 closed (`--ssh-host-key`), `--scope` mandatory for offensive large moves (T-OFF-4, PITF-122), evidence coverage + data gaps in exports, `zones rate` (`internal/zones`). Third pass: failed-auth burst guard in `serve` (T-WEB-5, `auth_failure_burst` event), `ELSERENO_EGRESS_ALLOW` deny-by-default egress (`internal/egress`, T-OUT-1), `triage --list` attacker-first. Open: M1 and M7 not measured, the review is advisory until it has a track record.

**2026-12-17 (branch `feat/exploitability-evidence`, not pushed):** exploitability evidence in the review queue (ADR-043). `review.Rationale{Basis, Evidence}` on proposals and decisions; `difficulty_measured` needs evidence and a measured rate under 0.5; a basis only on `accepted`. Migration 00024 (basis, evidence JSONB, two CHECKs; down refuses while either is used), run against Postgres 16.3. `review.Prioritise` (reliability x exposed x importance; unmeasured = 1), `Parked`, `Chains` (same address, noisy-OR combined score); `GET /api/v1/reviews/exploitability`; MCP `propose_finding_status` takes basis/evidence; SARIF `review_basis`/`exploitability_evidence`; dashboard basis selector (no evidence form). Records and ranks only: no command measures exploitability. Open for the owner: make a basis mandatory on `accepted`, staleness of old measurements, weights of the rubric, evidence form in the dashboard. INSTALL.md unchanged (`db migrate` already documented).

**2026-12-08 (main, unreleased, after the MCP commit 226b28a):** six follow-ups closed, uncommitted. profinetcm: a silent port is an error, a non-DCE/RPC reply is low 38 (PITF-117). Triage: `quick_win` needs `auth_state` >= 90 (`triage.NoAuthThreshold`; the old <= 10 never matched a plugin); `explain` uses `triage.BucketFindings`. Dashboard under the nonce CSP: 41 inline handlers and 61 inline styles became `data-on*`/`data-style` with a nonced bridge; `refreshAudit`/`runDiff` exported (PITF-119). FAQ OIDC answer rewritten. `GET /api/v1/findings/export` (SARIF or Markdown, `internal/outputs/markdown`) and `GET /api/v1/trend` (new per day by severity, fixed per day, MTTR per severity, backlog) on `review.Store` (`Exposures`, `Trend`), Posture export links and Trend panel. `ListAuditCadence` 500 on Postgres fixed (PITF-120). Checked in a browser against the real CSP and a local Postgres 16; the integration suite ran locally (twice, idempotent).

**2026-12-08 (main, unreleased, after the VNC work):** MCP + review queue + SARIF, uncommitted. `elsereno mcp serve` (stdio, Go SDK modelcontextprotocol/go-sdk v1.9.0, all 3 variants): 6 read-only tools + `propose_finding_status`; sources NDJSON (`--findings`, read-only) or `DATABASE_URL`. Migration 00023 `finding_review_events` (append-only trigger, CHECK no decision from mcp, one answer per proposal); `internal/review` (PGStore, MemStore, effective status: fixed reverts to open when seen again). `internal/untrusted` read guard (PITF-118). `serve`: `/api/v1/reviews/pending`, `/findings/{id}/reviews`, `POST /findings/{id}/review` (operator, 401 without identity, 409 twice), `/posture`; dashboard panels Posture + Review queue (checked in a browser against the in-memory store). `scan --output-format sarif` (`internal/outputs/sarif`) and `--fail-on` (exit 3, `core.ExitFindingsAtThreshold`). VNC: closed port no longer a finding (PITF-117). Not run here: the Postgres integration test (no local DB; runs in CI). The open items listed here were closed later the same day (see the entry above).

**2026-12-06 (main, unreleased, after e32b54e):** read-only VNC check: opt-in plugin `vnc` (`internal/protocols/vnc`, wire in `vnc/wire`) and verb `vnc probe` read the RFB ProtocolVersion and security types before any credential and flag type 1 None; the client writes only the 12-byte version (tested); never chooses a type or sends a credential. Mapped in all 5 standards catalogues. 38 plugins (32 + 6 opt-in). Spec-grounded (RFC 6143, IANA, nmap vnc.lua), no real capture. Uncommitted apartado F files (offensive/confirm outcome model, harness RunCorrelated) are still in the tree for owner review and are not part of this change.

**2026-11-10 (main, unreleased, after dbecde4):** exploit harness atomic (PITF-116): `exploits.Run` builds once, hashes a private copy, authorises it and returns that copy (was Build, Authorize, Build again); empty or >4096 B payloads (`MaxPayloadBytes`) and a cancelled context stop before the gate; `exploit run` split into `authorizeAndSend`/`sendExploit`, tested against a loopback listener; manual §6.2 + cheatsheet examples fixed (uppercase id, UDP/50000). Open: `modbus.Execute` has the same Build/Authorize/Build shape; `exploit dry-run` prints the hash but no verb mints the exploit token; outcome model (block F) not started.

**2026-11-10 (main, unreleased):** one pacing resolver for every entry point (`scanner.ResolvePace`, PITF-115). `serve` jobs share ONE HostPacer + rate limiter per process (two concurrent jobs used to double the per-host cap on a PLC); `serve` and `tui --input` take `--profile/--inter-probe-delay/--max-conns-per-host`; dashboard jobs now `normal` (2 retries, was 0); negative pace values exit 64 (`scan --retries -1` panicked on v2.64.0). Open: per-job profile in the API (needs scan_jobs migration), cross-process budget, fragile per scope range.

**2026-11-07 (main, unreleased):** `internal/standards` carries 5 catalogues (nist, attack-ics, iec62443, csf2, cie). CSF 2.0: 5 subcategories pinned vs CSWP 29 (r4 IPD is built on CSF 2.0; zero trust folded into PR.AA-03/PR.IR-01). CIE: principles 1-5, 7 of INL/RPT-23-74072 v1.0, tristation gets P1 first; telephony/X.25 no CIE.

**2026-10-27 OT-exposure probes, IT ports, standards and creds-reuse (on main, unreleased).** 37 plugins now (32 default sweep + 5 opt-in). Transport-keyed port catalogue `internal/exposure/ports.go` (categories it-cleartext/it-encrypted/it-management/ot, PITF-105 for UDP-in-a-TCP-table); `discover --it-ports` adds IT mgmt ports one hop from OT, `plaintext-check --list-ports` prints it. New opt-in probes (OptIn+DefaultPort 0): **tristation** (UDP 1502, `tristation --active|--passive`, CONNECT/classify/DISCONNECT + `--status`, passive reads pcap/pcapng via new `internal/pcapfile`; TCM/TS wire + CRC-16/ARC validated vs synthetic capture in `examples/captures/`, critical on a SIS hit) and **profinet-cm** (UDP 34964, DCE/RPC EPM lookup = nmap byte for byte, spec-grounded). S7 probe carries a Conpot honeypot verdict (`internal/honeypot`). `scan --vantage` on NDJSON+STIX (CSV refuses it). `internal/standards` gains ATT&CK-ICS (v20, current IDs, PITF-104) + IEC 62443-3-3; `standards --standard <key>` filters. Offensive `creds-check reuse` (`offensive/creds/`): creds from a 0600 file / Vault KV v2 / JSON endpoint, HTTP-Basic or SSH auth-only (SSH opens no session), baseline-gated, `--confirm-authorized`, each attempt audited `offensive_creds_reuse` (migration 00022) with a salted fingerprint, never the password.

**2026-10-27 (code audit, 4 MEDIA fixes on main, unreleased):** full-codebase audit (protocol parsers clean, 0 exploitable). `audit verify-file --strict` (`VerifyFileKeyedStrict`) closes the unkeyed-tail downgrade and the "tamper-proof" docstring is corrected to the real tamper-evident limit (PITF-108). Postgres TLS gate and `creds-check reuse` now demand a verified peer, not just an encrypted link: `ErrTLSUnverified` rejects `sslmode=require`, and reuse needs `--tls-pin` (leaf pin) or `--insecure-tls` (PITF-107). `serve` zeroizes the vault master key on exit (`defer vault.Lock` + `memguard.Purge` on hard-exit). **Low-severity sweep (same tree, PITF-109/110/111):** creds-file parse errors cite the line number not the content (PITF-109); the CSP nonce fails closed on a `crypto/rand` error; the Modbus write allowlist rejects a zero-FC entry at the match gate and the loader, so a blank/`fc: 0` row is no wildcard (PITF-111); `dial` rejects an unknown `--disposition`; `SafeField` escapes backslashes; the SSE writer strips CR/LF from the kind and frames every payload line as `data:`; and `internal/web` docs stop claiming an unwired cookie/CSRF/login layer (auth is Bearer-only, PITF-110). Each with a test; INSTALL.md unchanged.

**2026-10-21 (PR #41, merged with main on 2026-11-01, unreleased):** go1.26.10 for GO-2026-6809; audit.sh sync check fixed on work branches. Pacing profiles (`--profile` aggressive/normal/safe/fragile, `--inter-probe-delay`, `--max-conns-per-host`) on scan and discover via scanner.HostPacer, shared across a scan's plugin runs; normal = previous pace. discover dialled ~30 ports of one host at once (host-major jobs, 64 workers) and dialled shared ports once per plugin: now per-host cap + port-major + one dial per port (PITF-112). Probes now stop on cancel (CloseOnDone, PITF-113) and SIGINT exits 130 (PITF-114); security docs swept against code (PITF-114). `scan --probe-timeout` bounds each attempt. Open (10-11): fragile per scope range; per-job API profile.

**2026-10-19:** re-audit leftovers closed (3 limiter tests checked by mutation; threat model, SECURITY audit line, scanner doc, X-Operator wording; stale release lines); tagged v2.63.1 for the CI release workflow: PITF-102 held (it ran a real release) but goreleaser failed building the image (`COPY go.mod` in a binaries-only context) and published nothing; the release image now uses Dockerfile.goreleaser (PITF-103); v2.63.2 released by CI: cosign verify-blob, gh attestation verify and cosign verify of ghcr.io/robinr00t/elsereno:2.63.2 all pass, anonymous pull OK; install docs updated. **2026-10-18 (pushed dc8d8e0..39c62ff; v2.63.0 released):** v2.63.0 is a GitHub Release (43 assets, checksums + CycloneDX, no cosign/SLSA): the tag-push workflow built a snapshot because `cond && '' || 'x'` always yields 'x' in Actions expressions, so it was built locally per RELEASING.md and uploaded with `gh release create`; release.yml now negates the condition (PITF-102). Merged after the tag, unreleased: the root help (`elsereno`, `--help`, `help`) starts with the elSereno ASCII logo on a terminal (internal/banner; colour only with COLORTERM truecolor/24bit; never off a terminal or with --quiet). The audit found the limiter's full map refused unknown keys, a lockout without credentials: it now fails open, and the docs stop claiming the token cap protects behind a same-host proxy (PITF-100 addendum). Doc errata fixed: SECURITY.md audit-event list, creds show --reveal not audited, production serve needs auth.oidc, no breaker in the architecture diagram. Medium/low errata (PITF-101): doctor no longer claims nmap/root are needed; install docs used the real v2.37.0 assets, then v2.63.0 once it shipped (no cosign since v1.0.1); man1 and MANUAL §7 match the binary. _quickref, conventions, CLAUDE.md, FAQ and internal/bus/doc.go no longer claim batched pgx.CopyFrom or a Postgres audit writer: findings go one INSERT each (internal/repo/runwriter.go), audit lives in ~/.elsereno/audit.jsonl, ADR-008 carries a "not built" note (37a3b69). serve enforces web.rate_limit_per_min_ip/token (token bucket per IP, loopback exempt, and per Bearer/X-Operator; 429 + Retry-After: 60; startup line; panel row; PITF-100). Docker docs: serve in a container needs --addr 0.0.0.0 + TLS + --i-know-what-im-doing + OIDC + mounted vault (tested with Docker Desktop; no public GHCR image, anonymous pull = denied); compose healthcheck used curl (distroless has none); Kubernetes manifest replaced by requirements (Secret ownership vs 0600 passphrase), systemd recipe untested = TODO-vNext. MANUAL verbs section (schedule, why, fmt, standards, profinet, goose, other verbs) checked against the binary, 10 fixes. TODO.md / TODO-vNext / _quickref moved from the v1.x framing to the then-current tag (35 plugins).

**2026-09-28/30 OT-exposure probes** (from chrisdinozzi/opcua-recon; read-only). Signed on main: Modbus monitor, MQTT/Sparkplug, OPC UA anon-access (`opcua probe-anon`) + writeable walk (`opcua probe-write`, spec-grounded), S7 protection/identity/posture (`s7 probe`,
`probe-protection`, `probe-identity`) + `--json` on all probes. S7 validated
BYTE FOR BYTE vs real pcap s7comm_reading_plc_status. Opt-in scored-Finding
plugins, read-only + signed: `s7-exposure` (ProbePosture) + `opcua-exposure`
(anon + writeable walk). Opt-in enforced by `core.PluginMetadata.OptIn`
(resolvePlugins skips OptIn, plus DefaultPort 0): neither the CLI sweep nor a
scanorch run-everything job runs them. PITF-031/063: audit pins golangci
v2.11.4 and ci latest until 17-10 (v2.15.0 broke ci); since then both pin v2.15.0 and audit.sh fails if they or the local binary differ.

**2026-10-02/03 capture validation + proprietary-probe audit**: FOUR fixture/model
bugs, all fixed: Modbus FC43/14 (PITF-064); Omron FINS SystemVersion (PITF-065);
GE-SRTP init (sent 0x02/exp 0x03 = operation; real = 56 zeros -> 0x01, PITF-067);
ProConOS (sent 01060010 PROCONOS; real query cc01000b... -> 0xcc sig, PITF-069).
CoDeSys magic corrected 4-10: recognition is now the real 0xE8170100 (00 01 17 e8), validated vs cds3.pcapng + Tenable PoC; Classify/IsBlockDriverFrame fixed and the fixture-only tests replaced with real-capture bytes. Active eliciting probe now SHIPPED OPT-IN as codesys-active (wire.BuildChannelOpen: channel-open validated byte-for-byte vs Tenable PoC, not live-gateway-validated; DefaultPort 0/OptIn so the default sweep stays read-only) (PITF-068). [7-10 audit: echo false positive fixed in codesys/codesys-active/proconos (PITF-071); sweep found 7 older plugins with the same class, fixed overnight: atg dlms dnp3 iax2 iec104 via shared netutil.IsEcho, opcua via HEL-is-client-only rule, pcworx root cause was a wrong request (PITF-072); request sweep vs captures: dnp3 sent a zero-CRC header real outstations discard, now Request Link Status 0..100 = nmap dnp3-info.nse (PITF-073); dnp3 default proxy forwarded link FC 1 (Reset of User Process) as Test Link and desynced after a refused data frame, fixed (PITF-074); dlms AARQ lacked the mandatory client-max-receive-pdu-size, now = Gurux public-client AARQ (PITF-075); CLI scan ran banner ONLY and wrote address "" port 0: now per-port plugin dispatch like dashboard + --plugin, list:- = stdin, docs' phantom flags removed (PITF-076; dashboard scans still discard findings = open decision); mms AARQ had no MMS Initiate-Request + GetServerDirectory unwrapped (no session/P-DATA) with a bad NULL: AARQ + getNameList now = w3h captures, Wrap/UnwrapPData (PITF-077); bacnet Who-Is hop count 0 -> 255 like CISA captures; docs-vs-code sweep of all plugins: ~60 doc contradictions fixed + 5 code bugs (slmp panic, gesrtp fw, codesys-active banner, opcua-exposure ERR, atmodem ERROR) (PITF-080); notes never reach any output = open decision; fox probe sent NOTHING (stations wait for the client hello): now nmap fox-info hello + "fox a 0"+"{" classifier (PITF-078); redlion waited for a banner then sent 3 zero bytes (invented): now cr3-fingerprint.nse manufacturer+model reads, CR3 string parse (PITF-079, reference-checked, no capture); permanent guard cmd/elsereno/echo_guard_test.go (every plugin, echo vs junk); modbus echo noted 'read-coils accepted' (note fixed; its scoring is constant 60, making it depend on confirmation = open decision for Daniel); melsoft+codesys-active added to internal/standards + guard test; codesys-active findings now protocol=codesys-active; 14-10: both dnp3 proxies (the default one is library code no command serves: `proxy` is a stub) forwarded any PRM=0 frame and link FC 2/9 (gate also 0) with their body (an app request inside crossed the write-ban and skipped the gate), now AN2013-004b Table 1 checks first (PITF-081); dnp3 gate judged only the first object header and each transport segment alone (TRIP in a 2nd header or 2nd segment passed), now whole request, multi-segment only for Reads (PITF-082); gate refusal set IIN2 0x04 (= parameter error) and SEQ 0, now IIN2.0 0x01 + request SEQ, and no reply to broadcast/No-Ack/Confirm (PITF-083; open: forward Confirms?); db migrations had two version-5 files since 22-9 (dnp3_iin_alert + scan_jobs) so goose panicked on `db migrate up/down` and `db status`; dnp3 one renumbered 00019 + uniqueness test (PITF-084); dnp3 gate refusals/discards now audited as dnp3_gate_decision (first 20/session + summary, migration 00020); audit serve Serve/Close race (nil deref, CI audit 16-10) fixed (PITF-085); 00008 never dropped the v1.71 interval CHECK (Postgres stores BETWEEN as >= AND <=) so cron schedules failed with serve --scan-store=db since v1.73, migration 00021 drops it (PITF-086); docs claimed safety controls that do not exist (scope auto-load, a scope format KnownFields rejects, scan --dry-run that scans, scope_applied audit, I AGREE ack, --dial-allowed, "+34112" blocked_numbers that block nothing), now say what is applied, builds = open decisions in TODO-vNext (PITF-087); Shodan/FOFA API key (and FOFA email) printed in every transport error via the *url.Error URL, now redacted by inputs.RedactQuery (PITF-088); /admin/security and the dashboard claimed an active write-ban, protocol scope, canary, CSRF, redaction hook, subprocess allowlist and default-build sandbox, now say what runs (PITF-087); global --dry-run was ignored by every command but seven schedule verbs (scan --dry-run scanned), now refused elsewhere with exit 64 (PITF-089); scanorch stores read a failed statement (rows.Err) as not found, false 404/412/409, fixed with rowsMiss (PITF-090); 17-10 ci lint red only from golangci-lint v2.15.0 (ci used latest, audit pinned v2.11.4), TUI feedDone now a done signal, both workflows now pin v2.15.0 (audit installs it with go install: master's install.sh greps the checksum unanchored); 54 docs command examples used flags/verbs that do not exist (and creds-by-pipe, reveal audit, harvest, cron backup were described wrong), fixed + TestDocsExamples guard (PITF-091); serve's dev-mode API took cross-site POSTs (text/plain) and DNS rebinding, now a browser guard refuses them (PITF-092); --emit-allow-file and backup restore kept an existing 0644 mode (now replaceFile, symlink refused), idempotency DB errors were silent, and backup cannot restore a lost vault (only vault.v1.bin, keyed to that vault), docs fixed + decision in TODO (PITF-093); dashboard/API/schedule scans never ran (nothing fed the worker pool) and findings were dropped: serve now feeds the pool (jobs queued before it started do not run), records runs/targets/findings in Postgres + SSE, says how many schedules are enabled, and schedule import keeps "enabled" (default disabled); audit: cancel of a running job did not stop it (now a per-job context the store cancel stops), clones keep enabled, serve honours scanner caps (PITF-094); a config file with any duration or list failed to load (strict merge against Go-typed defaults, so config show output did too), fixed with yamlNative, MANUAL §13 rebuilt from config show (PITF-096); only scan, serve and dial took --scope and protocols limited nothing: now every network command takes --scope (cmd/elsereno/scope_gate.go: ranges/ports on the target, CheckPlugin on the plugin, 77 out of scope, names resolved once, write-class verbs need an IP literal) (PITF-095); write-gate docs/help fixed: 18 wired in proxy listen, 7 orphan gated pkgs atg dlms fox hartip iec104 knxip mbustcp = open decision (TODO-vNext).] IAX2 full-frame header + NEW validated vs a real capture (Wireshark IAX2_incoming_call), no bug. TwinCAT ADS ReadDeviceInfo + XOT/X.25 cross-checked vs spec (TwinCAT: fixed a stale doc comment, name is 16B not 24B); CWMP/AT-modem/Red Lion classified -> parser validation sweep complete (parsers only: the 7-10 REQUEST sweep then found 8 probes sending wrong/no requests, PITF-072..079). NIST Table 16: weak-TLS posture added to plaintext-check (confirms deprecated TLS 1.0/1.1 acceptance + expired cert; aae1560). Coverage raised: atg 2.6->79.5%, fox 4.8->97.6%, bacnet/twincat plugin 0->45/56% (100c7cf). GOOSE (IEC 61850-8-1) validated vs a real GE F650 capture (w3h/icsmaster GOOSE.pcap) byte-for-byte, no bug; was fixture-only and not in the matrix. SV (IEC 61850-9-2) also validated vs a real capture (mgadelha/Sampled_Values SV_Normal_Traffic.cap, svID 4001), no bug: GOOSE+SV both real-capture now. PROFINET DCP Identify response validated vs a real capture (w3h/icsmaster ChangeIPUsingDCP.pcap, station X208-BORD), no bug; also was fixture-only and not in the matrix. TwinCAT ADS ReadDeviceInfo validated vs a real TC2 capture (w3h/icsmaster beckoffiplinktc3.pcapng, "PLC Server" v2.11.2103): confirms 16-byte name on real bytes, promoted from spec cross-check to real-capture. Fox classifier validated vs a real Niagara hello (fox_info.pcap); the probe itself sent nothing until 7-10 (PITF-078). M-Bus/TCP RSP_UD validated vs a real Itron/ACW meter frame (rscada/libmbus corpus), promoted from reference cross-check. [Hunted captures online and used 7, all no-bug: GOOSE, SV, PROFINET DCP, TwinCAT ADS, fox, M-Bus, ProConOS (hi-KK/ICS-Protocol-identify, 4-10: BuildHello == capture request, Classify accepts real 0xcc response, matches Redpoint proconos-info.nse). The "Mitsubishi Q" capture in that repo is MELSOFT (TCP/5007, subheader 0x57/0xD7), not SLMP-3E. Still no public capture: SLMP-3E, KNXnet/IP, CoDeSys probe-frame.] NEW melsoft plugin (4-10) built on that MELSOFT capture: fingerprint-only, 0xD7 marker + CPU model at offset 41, real-capture validated vs Q03UDECPU, cve via ForSLMP, fail-closed proxy; registered on 5007 alongside slmp (5007 = QnUCPU built-in port's system 'MELSOFT communication port (TCP/IP)', PRIMARY-verified 7-10 in SH(NA)-080811ENG App.2, 5008 = 'MELSOFT direct connection port'; E71 modules use 5002 per E71 manual App.2; slmp's 5007 is not an SLMP port; unverified whether the MELSOFT port also answers MC 3E, pymelsec defaults to it).

**2026-10-03 CVE enrichment** (increments 1-4) + repo em-dash cleanup (4b09ca6,
740 files, 0 dashes): `internal/cve` maps a family to curated REAL web-verified
CVEs. S7 MLFB; ENIP 1756-EN2x -> CVE-2025-7353; PC WORX ProConOS; FINS Omron by
model (NJ/NX -> CVE-2022-31206 9.8; CJ/CS/CP -> CVE-2019-18269/45790). Fixed wrong CVEs in enip/pcworx/finsudp comments. Baseline-comment audit (PITF-070): SIX fabricated ids purged (knxip/slmp/dlms/gesrtp/mbustcp + pbxhttp CVE-2020-25822, NVD totalResults=0); the 13 suspected comments verified id-by-id vs NVD REST API; mis-attributions de-specified (iec104/bacnet/opcua/sip/fox/iax2/atg/hartip/twincat), only s7/dnp3/cwmp clean at source. [4-10 cve_exposure hardening: gesrtp+slmp re-populated with NVD-verified device CVEs (ForGESRTP: by CPU model per advisory, RX3i CPE305/310/330/400+CRU320 -> 8867+13524, CPE100/115/302/410 -> 13524, RSTi-EP CPE100/CPU320 -> 8867, family-only hints/RX7i/CPL410/CPU310 -> none (fixed 7-10 audit: v1 gave RX3i CVEs to RX7i); ForSLMP: iQ-F -> CVE-2025-7731/2024-8403, iQ-R -> CVE-2020-5668); dlms baseline 12->6 (NVD indexes no device CVEs under DLMS/COSEM; "deepest catalogue" claim was false); knxip/mbustcp comments tightened to NVD reality, no safe curated match.]

**2026-10-01/02 standards traceability** (SP 800-82 r4 IPD): all output
surfaces except CSV (stable csv:v1 contract), keyed by protocol
(`internal/standards`), core.Finding untouched. ndjson + `standards` catalog
(3b74a67) + HTML (72334aa) + GitHub/Jira (106c96d) SIGNED; CEF/syslog
(`standards.Summarise`) + STIX external_references + webhook unsigned.

**2026-09-23/28 vNext items** (landed on main, signed, CI green):
- **CI:** `ci-passed` aggregator collapses the 10 ci.yml checks into one
  required check (branch protection -> `[ci-passed, audit]`, robust to
  job renames). PITF-061/062/063 capture the audit lessons.
- **OPC UA HTTPS write-gate** (`-tags offensive`): the §7.4 binary
  binding (bare UA-Binary POST body). Reuses the opc.tcp parsers via a
  16-byte splice (`wire.ServiceTypeIDHTTPS`). `write opcuahttps` +
  `proxy --plugin opcuahttps`; transport-scoped token. PITF-060.
- **IEC 61850 GOOSE/SV passive monitor** (default build): `goose decode`
  + `goose monitor` (offline `--file` AND live `--iface`, Linux
  AF_PACKET) flags stNum jump/regression, test bit, ndsCom, confRev, SV
  smpCnt. `internal/protocols/goose`.

**2026-08-31 maintenance session** (no version bump; `main` CI-green):
- **CI/CD reactivated.** ci / release / supply-chain / nightly /
  benchmarks are no longer `workflow_dispatch`-only. The 2026-04 disable
  was the org `allowed_actions=local_only` policy (fixed 2026-08-29), not
  Actions billing. All workflows green on `main`.
- **v2.38 → v2.62 tags pushed** (25 signed tags; remote was stuck at
  v2.37). Binary releases still follow the local-goreleaser flow.
- **Reliability fixes (signed):** `audit.sh` skips its CI local-sync
  check; `TestStream_ClientCancelReleasesSubscription` de-flaked;
  idempotency tests isolate the process-global cache. See pitfalls.md.

**Phase**: **v2.63 cycle closed**, tagged v2.63.0 on 2026-10-18 (1 chunk +
close). `elsereno sandbox diff PROFILE_A PROFILE_B`
subverb, line-level symmetric difference of two profile
.sb Schemes (the vNext follow-up flagged in the v2.62
snapshot). Text-unified (`+`/`-` prefixes) or `--json`
(`a`/`b`/`only_in_a`/`only_in_b`/`common`, all sorted).
Needs darwin+cgo schemes; other offensive builds error
with "schemes unavailable". +4 tests on both build paths.
INSTALL.md matrix row updated.
Snapshot: `.context/snapshots/v2.63.0-sandbox-diff-verb.md`.

**v2.62 cycle (closed)**: `elsereno sandbox` CLI verb (list
+ introspect) surfaces the v2.61 `SchemeFor()` accessor.
Platform split: darwin+cgo emits real .sb Schemes; other
offensive builds emit sentinel `{"scheme": ""}` rows for
stable JSON shape. +7 tests on both build paths.
Snapshot: `.context/snapshots/v2.62.0-sandbox-cli-verb.md`.

**v2.61 cycle (closed)**: sandbox profile introspection; `Profiles()` +
`SchemeFor()` (darwin+cgo) accessors; hardened sandbox_init errbuf path.

**v2.60 cycle (closed)**: /metrics endpoint + pool collector wiring
(buildMetricsHandler registers the v2.55 PoolCollector). +2 tests.

**v2.57-v2.38 cycles (closed)**: OIDC Verifier + PoolStat wiring,
OpenAPI examples, PROFINET DCP codec + CLI, per-route OIDC, OIDC +
roles auth package.

**v2.37 cycle (closed)**: Wardialing batch orchestrator
(range + workers + rate-limit + checkpoint).

**v2.35 + v2.36 cycles (closed)**: v2.35 OPC UA HTTPS
fingerprint plugin. v2.36 MMS vendor hint + LD
enumeration.

**v2.34 cycle (closed)**: Windows cross-compile target.

**v2.13-v2.25 cycles (closed)**: sparkline + clones +
ETag plumbing + bulk tag-rename + NOT operator +
Idempotency-Key + multi-select chips + ?atomic=tx +
real PG WithTx + sparkline tooltips + recursive
clone-chain + localStorage ETag cache +
idempotency-on-clone-bulk.

**v2.6-v2.12 cycles (closed)**:
v2.6 dashboard tag UI. v2.7 ETag. v2.8 CLI mutating
verbs. v2.9 multi-tag AND/OR. v2.10 source_schedule_id
provenance (00017). v2.11 time-bucketed stats. v2.12
atomic import preflight.

**v1.89-v2.5 cycles (closed; per-cycle snapshots)**:
v1.89 deleted badge + per-schedule retention (00013).
v1.90 advisory-locked pruner. v1.91 pruner counters.
v1.92 schedule run history (00014). v1.93 clone. v1.94
pruner tick histogram. v1.95 bulk pause/resume. v1.96
OpenAPI coverage. v1.97 export. v1.98 OpenAPI strict
schemas. v1.99 import. v2.0 cursor pagination
(BREAKING). v2.1 cloned_from audit event (00015).
v2.2 run-stats aggregate. v2.3 schedule CLI verbs.
v2.4 tags + GIN index (00016). v2.5 tag-counts.

**v1.73 → v1.89 cycles** (closed; per-cycle snapshots in
`.context/snapshots/v1.<N>.0-*.md`): schedule domain
build-out from cron expressions through audit retention.
Highlights: v1.73 cron parser + 00008 XOR check, v1.74
edit, v1.75 timezone (00009), v1.76 @daily shortcuts, v1.77
next-fire preview, v1.78 optimistic locking (00010), v1.79
multi-fire preview, v1.80 debounced preview, v1.81 412
merge-view, v1.82 AbortController, v1.83 cherry-pick merge,
v1.84 force-overwrite audit (00011), v1.85 audit-history
UI, v1.86 PruneOlderThan, v1.87 background pruner, v1.88
expanded audit event types (00012), v1.89 deleted badge +
per-schedule retention (00013) + `scripts/audit.sh` +
`.github/workflows/audit.yml`.

**v1.72 cycle (closed, snapshot available)**:
Dashboard "Scheduled scans" panel. 1 chunk + close:
`c3a70b1`, `990dcd3`. Snapshot:
`.context/snapshots/v1.72.0-schedule-ui.md`.

**v1.69 cycle (closed, snapshot available)**:
Bulk scan-submit endpoint + dashboard textarea panel.
1 chunk + close: `2d5906c`, `3d762a2`. Snapshot:
`.context/snapshots/v1.69.0-bulk-submit.md`.

**v1.68 cycle (closed, snapshot available)**:
Plugin-list autocomplete UI (native <datalist>).
1 chunk + close: `da38143`, `92a601d`. Snapshot:
`.context/snapshots/v1.68.0-plugin-autocomplete.md`.

**v1.67 cycle (closed, snapshot available)**:
DBStore persistence for findings_by_plugin
(migration 00006). 1 chunk + close: `bd804e7`,
`0d06755`. Snapshot:
`.context/snapshots/v1.67.0-findings-by-plugin-db.md`.

**v1.65 + v1.66 cycles (closed, snapshots available)**:
scan_stats_progress SSE (v1.65) + per-plugin findings
breakdown (v1.66). Snapshots in `.context/snapshots/`.

**v1.58 → v1.65 cycles** (closed; per-cycle snapshots
in `.context/snapshots/`):
dashboard scan-orchestration feature line, 
v1.58 shell + v1.59 worker + v1.60 DB store +
v1.61 runner + v1.62 panel + v1.63 state-SSE +
v1.64 multi-plugin + v1.65 progress-SSE.

**v1.50 → v1.58 cycles** (closed; per-cycle snapshots in
`.context/snapshots/`): macOS sandbox_init(3) (v1.50),
MMS/IEC 61850 IED ID (v1.51), s7 + enip per-object gating
(v1.52/v1.53), TwinCAT ADS fingerprint (v1.54), KNX + M-Bus
+ DLMS write-gated proxies (v1.55-v1.57), dashboard scan-
orchestration shell (v1.58). v1.59+ is forward progress on
dashboard orchestration.

**v1.41 → v1.49 cycles (closed; per-cycle snapshots in
`.context/snapshots/`):**
record/replay forensics + Linux packaging, tui --record
(v1.41), replay round-trip (v1.42), tui --rate (v1.43),
proxy replay --since/--until (v1.44), --json (v1.45),
--limit (v1.46), --tail (v1.47), --stats (v1.48). Linux
deb/rpm/apk via nfpm + hardened systemd units (v1.49).

**v1.32 → v1.40 cycles (closed; per-cycle snapshots in
`.context/snapshots/`):**
hygiene + tooling cycles, gosec marker migration (v1.32
+ v1.34), teatest TUI integration (v1.33), proxy listen
for 4 legacy-ICS protocols + recording (v1.35), dashboard
--input preview endpoint (v1.36), fingerprint
validate/capture verbs (v1.37 + v1.38), discover --hosts
(v1.39), plugins ports reverse-index (v1.40).

**v1.28 → v1.31** (closed): ProConOS, TUI verb + mini, record-replay (9 gates, proxy listen/replay), TUI --input.

**v1.0 → v1.88 published** on github.com/RobinR00T/elSereno/releases
(`v1.88.0`, 2026-05-11, 35 assets via goreleaser).

GitHub Actions: all workflows live since 2026-08-31 (ci, audit, codeql,
supply-chain, nightly, benchmarks, release, auto-approve-dependabot).
`release.yml` runs a real goreleaser release on tag push and a
`--snapshot` on dispatch; nightly runs 30-min deep fuzz. Local
goreleaser + syft + `gh release upload` remains an option since v1.8.

**Counts now** (authoritative: `elsereno plugins list`): **38 plugins**
(32 default sweep + 6 opt-in: s7-exposure, opcua-exposure, codesys-active,
tristation, profinet-cm, vnc). 24 offensive write-gated proxies (`-tags offensive`),
18 wired in `proxy listen`, each with `write <p> [proxy-]dry-run` token minting +
a `scripts/demo-*-proxy.sh`. Deep write-gates: Modbus FC 8 Diagnostics sub-function
(reads forward, mutating default-deny unless `--diag-subfunction`, PITF-058); DNP3
app-FC + CROB + g41 + broadcast deny + link pin + IIN monitor -> audit
(dnp3_iin_alert 00019, PITF-059/084). OPC UA HTTPS deep fingerprint `opcuahttps`
(4843). 7 attack-surface input providers: shodan, censys, fofa, zoomeye, onyphe,
binaryedge, internetdb.
**Still deferred (18-10)**: cve_exposure for knxip / mbustcp / dlms
(finsudp, slmp, gesrtp have NVD-verified CVEs since 3/4-10; mms ships);
PROFINET-RT live L2 capture; DNP3 SAv5 gating (GOOSE/SV live done 28-9).

**Live services**: dashboard 127.0.0.1:8787; dev-db (pg 16) 127.0.0.1:5433 via `scripts/dev-db.sh`.
