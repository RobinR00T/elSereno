# Installing ElSereno

ElSereno ships as a **single static binary** (Go pure-stdlib, `CGO_ENABLED=0`). It runs on **any Linux ≥ kernel 2.6.32** and **macOS ≥ 11 (Big Sur)**, both `amd64` and `arm64`. No runtime dependencies, no shared libraries to install.

This document covers every supported install method, the per-platform feature matrix, and which path to pick.

---

## TL;DR, pick your path

| Use case | Best path | OS |
|---|---|---|
| **SOC server / always-on dashboard** | `apt install ./elsereno_<v>_amd64.deb` (or `.rpm`) | Linux |
| **Operator workstation, occasional scans** | Tarball into `~/bin/` | macOS or Linux |
| **Pen-test laptop with offensive verbs** | `elsereno-offensive` package or tarball | macOS or Linux |
| **Embedded / jump host / restricted device** | `elsereno-mini` package | Linux (typical) |
| **Air-gapped lab / kiosk** | Tarball + `cosign verify-blob` | either |
| **CI / build pipeline** | OCI image built from the checkout (none is published) | container |
| **K8s / Nomad / fleet rollout** | OCI image (distroless) + manifests | container |

---

## Build variants

ElSereno ships **three variants** in every release. Operators install the one that matches their threat model:

| Variant | Build tag | Binary name | Includes | Excludes | Size (stripped) |
|---|---|---|---|---|---|
| **default** | (none) | `elsereno` | All read-only verbs (scan, discover, explain, triage, audit, standards, `mcp serve`, …) + dashboard (`serve`) + TUI (`tui`) + 38 fingerprint plugins (32 in the default sweep + 6 opt-in deep probes) | offensive verbs (write/exploit/harvest/dial) | **28.4 MB** |
| **offensive** | `offensive` | `elsereno-offensive` | Everything in default + writes/exploits/harvest/dial + `creds-check reuse`, behind triple-confirm fences | nothing | **30.0 MB** |
| **mini** | `mini` | `elsereno-mini` | Everything in default minus the dashboard + OpenAPI machinery + TUI | `serve`, `api`, `tui` (stub error → use default) | **25.5 MB** |

Sizes: linux/amd64 snapshot binaries, measured 2026-12-08 (the MCP SDK added 2.3 MB to the default build: 26.0 -> 28.4 MB).

### Which variant?

- **Default** is what you want unless you have a specific reason. Read-only auditing of ICS/OT exposure. The dashboard + TUI ship here.
- **Offensive** for authorised pen-test work. The triple-confirm fences (`--accept-writes` + `--confirm-target` + `--confirm-token` + a vault-derived audit key) prevent accidental writes; the binary still requires explicit operator opt-in for every mutation.
- **Mini** for embedded / jump-host / restricted-device deployments where the dashboard isn't needed and a smaller binary is preferred. Excluded code = excluded attack surface.

You can install **default + offensive together** on the same host (binaries have different names). Mini is mutually exclusive with the others (you'd just install one).

---

## Linux

### deb / rpm / apk packages (recommended for Linux servers)

Three packages per format, for `amd64` and `arm64`. The newest GitHub
Release with binaries is **v2.65.0** (2026-12-25, signed, like v2.64.0 and v2.63.2; v2.63.0 shipped unsigned and v2.63.1 has no release; before them, v2.37.0, as
tags v2.38 to v2.62 carry no release assets), so the examples use it; check the
[releases page](https://github.com/RobinR00T/elSereno/releases) for a
newer one. File names follow `<package>_<version>_linux_<arch>.<ext>`:

```sh
# Debian / Ubuntu
sudo apt install ./elsereno_2.65.0_linux_amd64.deb
# or:
sudo dpkg -i elsereno_2.65.0_linux_amd64.deb && sudo apt-get install -f

# RHEL / CentOS / Fedora / Rocky / Alma
sudo dnf install ./elsereno_2.65.0_linux_amd64.rpm
# or with rpm directly:
sudo rpm -i elsereno_2.65.0_linux_amd64.rpm

# Alpine
sudo apk add --allow-untrusted ./elsereno_2.65.0_linux_amd64.apk
```

**Available package names**: `elsereno` (default), `elsereno-offensive`, `elsereno-mini`. They can coexist.

What the deb/rpm install:

| Path | Owner | Mode | Purpose |
|---|---|---|---|
| `/usr/bin/elsereno` (or `-offensive` / `-mini`) | root | 0755 | binary |
| `/etc/elsereno/elsereno.yaml` | elsereno:elsereno | 0640 | config (sample, marked `noreplace`) |
| `/etc/elsereno/` | elsereno:elsereno | 0750 | config dir |
| `/usr/lib/systemd/system/elsereno-serve.service` | root | 0644 | dashboard daemon unit |
| `/usr/lib/systemd/system/elsereno-audit.service` | root | 0644 | audit fan-in daemon unit |
| `/usr/lib/tmpfiles.d/elsereno.conf` | root | 0644 | runtime + state dirs |
| `/usr/share/doc/elsereno/` | root | 0755 | LICENSE / SECURITY / sample config |
| `/usr/share/man/man1/elsereno.1` | root | 0644 | manpage |
| `/var/lib/elsereno/` | elsereno:elsereno | 0750 | persistent state (audit chain, vault) |
| `/var/log/elsereno/` | elsereno:elsereno | 0750 | logs |

The `elsereno` system user + group are created on `preinstall`. Persistent state survives uninstall (`apt remove`); only `apt purge` should ever wipe `/var/lib/elsereno`.

### systemd units

Two units ship and are **disabled by default**:

```sh
# Dashboard + /api/v1
sudo systemctl enable --now elsereno-serve.service

# SOC fan-in audit daemon (Unix-domain socket; optional)
sudo systemctl enable --now elsereno-audit.service
```

Hardening baked in: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `MemoryDenyWriteExecute`, empty `CapabilityBoundingSet`, `SystemCallFilter=@system-service ~@mount @swap @reboot @debug @cpu-emulation`, `SystemCallArchitectures=native`. The daemon doesn't need any capabilities, it uses Go's `net` package for IO.

### Tarball install (any Linux, no root)

```sh
curl -LO https://github.com/RobinR00T/elSereno/releases/download/v2.65.0/elsereno_2.65.0_linux_amd64.tar.gz
tar -xzf elsereno_2.65.0_linux_amd64.tar.gz
sudo mv elsereno /usr/local/bin/
elsereno doctor
```

For air-gapped / paranoid. v2.65.0 (like v2.63.2 and v2.64.0) ships `checksums.txt` signed with
cosign keyless (`checksums.txt.bundle`), a CycloneDX SBOM per archive and
SLSA v1 provenance of the `.tar.gz` archives (v2.65.0 checked 2026-12-25: `cosign verify-blob`, `gh attestation verify` and the image signature all pass). The deb, rpm and apk packages have no attestation of their own: check them against the signed `checksums.txt`. Earlier v2.x releases, v2.63.0
included, carry no signature (only v1.0.0 and v1.0.1 do). The tag is
also GPG-signed (`git tag -v v2.65.0`). Releases after v2.64.0 are signed
with Cosign v3: verify them with Cosign v3 (Cosign v2.6 also needs
`--new-bundle-format`) and expect no `checksums.txt.sig`. Cosign v3
verifies v2.64.0 too (file and image, checked 2026-12-25).

```sh
# Verify checksum
sha256sum --ignore-missing -c checksums.txt
# Verify cosign signature (sigstore keyless; v2.63.2+ and v1.0.x)
cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity-regexp 'https://github.com/RobinR00T/elSereno/.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
# Verify SLSA build provenance (v2.63.2+)
gh attestation verify elsereno_2.65.0_linux_amd64.tar.gz --repo RobinR00T/elSereno
# Verify SBOM (CycloneDX)
syft scan elsereno -o cyclonedx-json | diff - elsereno_2.65.0_linux_amd64.tar.gz.cyclonedx.json
```

### OCI image

Since v2.63.2 the release workflow publishes a multi-arch image
(linux/amd64, linux/arm64), public and signed with cosign keyless; tags
are the version without `v` and `latest` (checked 2026-10-19 with an
anonymous pull; no older version has an image):

```sh
docker pull ghcr.io/robinr00t/elsereno:2.65.0
cosign verify ghcr.io/robinr00t/elsereno:2.65.0 \
  --certificate-identity-regexp 'https://github.com/RobinR00T/elSereno/.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
docker run --rm ghcr.io/robinr00t/elsereno:2.65.0 version
```

Or build it from the checkout:

```sh
docker build -t elsereno .
docker run --rm elsereno version
```

The image is **distroless** (`gcr.io/distroless/static-debian12:nonroot`):
no shell, no package manager, no SUID binaries. It runs as `nonroot`
(uid 65532), exposes 8787 and its default command is `serve`.

**Running `serve` in a container.** `serve` binds `127.0.0.1:8787` by
default, and inside a container that is the container's own loopback:
`docker run -p 8787:8787 elsereno serve` publishes a port nothing listens
on (the host gets an empty reply, curl exit 52). To reach it from outside
the container, `serve` must bind `0.0.0.0`, and a non-loopback bind
refuses to start without TLS, `--i-know-what-im-doing` and OIDC (exit 64,
"requires --tls-cert, --tls-key and --i-know-what-im-doing", then
"requires OIDC auth"). It also needs an initialised vault and a
passphrase file, because a detached container has no terminal to prompt
on. Tested recipe, with the vault, passphrase file (0600), TLS pair and
an `elsereno.yaml` carrying `auth.oidc.issuer`, `audience` and
`jwks_url` on the host:

```sh
docker run -d --name elsereno-serve \
  --user "$(id -u):$(id -g)" -e HOME=/data \
  -v ~/.elsereno:/data/.elsereno \
  -v /etc/elsereno/tls:/tls:ro \
  -v /etc/elsereno/conf:/cfg:ro \
  -p 127.0.0.1:8787:8787 \
  elsereno --config /cfg/elsereno.yaml serve \
    --addr 0.0.0.0:8787 \
    --tls-cert /tls/cert.pem --tls-key /tls/key.pem \
    --i-know-what-im-doing \
    --vault-passphrase-file /data/.elsereno/vault.pass
```

`--user` and `HOME=/data` let the container read a vault owned by your
user (the image's `nonroot` cannot read a 0600 file you own on Linux);
`serve` also follows `audit.jsonl` there, if it exists, for the
dashboard's live feed. The logs then say `listening on
0.0.0.0:8787` and `OIDC enforcement ENABLED`; `/healthz` answers 200 and
`/api/v1/scans` without a Bearer token 401. Two side effects of the
published port: with Docker Desktop, and on Linux for clients on the
same host, they reach `serve` from the Docker gateway address, not
loopback, so they all share the per-IP rate limit (100/min; an open
dashboard polls every few seconds, so raise `rate_limit_per_min_ip` for
several users); and
the `-p 127.0.0.1:` prefix keeps the port on the host's loopback, drop
it only if other hosts must reach the API.

For a single operator without OIDC, skip the container for `serve`: run
the binary on the host (loopback, dev mode), or on a remote host and
reach it with an SSH tunnel (`ssh -L 8787:127.0.0.1:8787 host`).

---

## macOS

### Tarball install (no Homebrew yet)

```sh
# Apple Silicon
curl -LO https://github.com/RobinR00T/elSereno/releases/download/v2.65.0/elsereno_2.65.0_darwin_arm64.tar.gz
tar -xzf elsereno_2.65.0_darwin_arm64.tar.gz
sudo mv elsereno /usr/local/bin/
xattr -d com.apple.quarantine /usr/local/bin/elsereno  # if downloaded via browser
elsereno doctor

# Intel
curl -LO https://github.com/RobinR00T/elSereno/releases/download/v2.65.0/elsereno_2.65.0_darwin_amd64.tar.gz
…
```

The binary is **not notarised** because the project doesn't ship through the Mac App Store. If you downloaded via a browser, Gatekeeper will refuse to run it the first time. Strip the quarantine xattr (above) or use Homebrew once a tap exists (planned for v1.5x).

### launchd (manual; no native package yet)

For "always running" on macOS, write your own launchd plist:

```xml
<!-- /Library/LaunchDaemons/dev.elsereno.serve.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>           <string>dev.elsereno.serve</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/elsereno</string>
        <string>serve</string>
        <string>--config</string>
        <string>/etc/elsereno/elsereno.yaml</string>
    </array>
    <key>RunAtLoad</key>       <true/>
    <key>KeepAlive</key>       <true/>
    <key>UserName</key>        <string>elsereno</string>
    <key>StandardOutPath</key> <string>/var/log/elsereno/serve.out</string>
    <key>StandardErrorPath</key><string>/var/log/elsereno/serve.err</string>
</dict>
</plist>
```

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.elsereno.serve.plist
```

### Sandbox

Two build modes available since **v1.50**:

| Mode | Sandbox | How to build | Trade-off |
|------|---------|--------------|-----------|
| **Default macOS** (release tarball) | `sandbox: unavailable on darwin` warning; offensive verbs run with OS-level mitigations only (TCC, hardened runtime, SIP) | `make build-offensive`-`CGO_ENABLED=0`, fully static | No kernel sandbox; relies on macOS OS-level controls |
| **Sandboxed macOS** (opt-in build) | `sandbox_init(3)` enforced per-profile (.sb Scheme) for harvest/dial/exploit subprocesses | `make build-offensive-darwin-sandboxed`-`CGO_ENABLED=1` | Binary links against `libSystem.B.dylib` (SDK-version specific); not in release tarballs |

The opt-in mode applies a `.sb` Scheme profile per subprocess type:

  - **exploit**: full network access (the exploit IS the test) but `(deny process-exec)` so a successful RCE on the target can't pivot back to the operator's host. File writes restricted to `/tmp` + `/private/var/folders`.
  - **harvest**: `(allow network-outbound (remote tcp))` for the harvest endpoint, but `(deny process-exec)` and file writes restricted to `/tmp` only.
  - **dial**: `(deny network*)` (the subprocess only talks via inherited TTY/serial FDs). `(allow file-write* (subpath "/dev/tty"))` for legitimate UART config.

If you need fully-static + sandboxed on macOS at the same time: not possible (Apple's sandbox API is C-only). For full sandbox enforcement on a static binary, use the **Linux build**: seccomp-bpf has been wired up for harvest + dial profiles since v1.27 and works without cgo.

### OCI image

Tested on Docker Desktop (2026-10-18):

```sh
docker build -t elsereno .
docker run --rm elsereno doctor
```

---

## Per-platform feature matrix

| Feature | Linux | macOS | OCI image | Notes |
|---|---|---|---|---|
| All scan/discover/audit verbs | ✅ | ✅ | ✅ | core functionality |
| Dashboard + TUI | ✅ | ✅ | ✅ (default tag) | TUI excluded from mini |
| `mcp serve` (MCP server for an AI assistant, stdio) | ✅ | ✅ | ✅ | v-next (08-12-2026); all three variants; read-only tools, proposals need `DATABASE_URL`; the review queue lives in the dashboard, so not in mini |
| Offensive proxy listen + write/exploit | ✅ | ✅ | offensive tag image | triple-confirm fences |
| seccomp-bpf sandbox for harvest / dial | ✅ | ❌ | ✅ | macOS uses sandbox_init via opt-in cgo build (v1.50+) |
| macOS `sandbox_init(3)` (cgo-gated) | n/a | ✅ via `build-offensive-darwin-sandboxed` | n/a | v1.50+; NOT in release tarballs |
| `elsereno sandbox` (list + introspect + diff) | ✅ (list only) | ✅ (full introspection + diff on cgo build) | ✅ (list only) | v2.62+ (`diff` v2.63+); read-only dry-run verbs, safe pre-flight before forking offensive subprocesses. `diff` needs darwin+cgo schemes |
| systemd integration | ✅ deb/rpm | ❌ | ❌ | use launchd manually on macOS |
| deb / rpm / apk packages | ✅ v1.49+ | ❌ | n/a | |
| Static binary (no libc) | ✅ | ✅ | ✅ | `CGO_ENABLED=0`; verifiable with `file` |
| Cosign signature on artefacts | ✅ | ✅ | ✅ | v2.63.2+ (`checksums.txt.bundle` and the GHCR image) and v1.0.x; v2.x before v2.63.2 ship `checksums.txt` alone |
| CycloneDX SBOM | ✅ | ✅ | ✅ | per-archive (`<archive>.cyclonedx.json`); the image carries an SPDX SBOM attestation (buildx) |
| SLSA v1.0 build provenance | ✅ | ✅ | ✅ | GitHub Attestations API |

### Linux advantages

- **Native packaging** (deb/rpm/apk via nfpm). One command to install. systemd units + log rotation + tmpfiles drop-in handled.
- **Full sandbox** via seccomp-bpf for the offensive verbs (harvest + dial).
- **No quarantine xattr** dance.
- **Smaller community/CI matrix to test against**: the project's CI gates Linux first.

### macOS advantages

- **Operator UX**: most pen-testers and SOC analysts run macOS daily; install + run without a VM.
- **TCC + hardened runtime** as a parallel mitigation layer (no equivalent on Linux).
- **No need for systemd**: launchd ships in the OS.
- **Apple Silicon perf** for crypto-heavy workloads (the audit chain hashing benefits).

---

## Verifying the install

After install, regardless of method:

```sh
elsereno doctor          # six local checks: Go runtime, platform, raw-socket privilege, nmap, IPv6, disk
elsereno legal           # required acknowledgement on first use
elsereno version         # three lines: elsereno <version>, commit, build date
elsereno config lint     # validates the config (doctor does not read it)
```

`elsereno doctor` exits 69 only when a check reports `[FAIL]`; `[WARN]` and `[SKIP]` keep exit 0. It reads no config and does not reach Postgres or the vault. Neither root nor nmap is needed to scan.

---

## Upgrading

### Distro packages

```sh
sudo apt update && sudo apt install elsereno     # apt picks up the new version
sudo systemctl restart elsereno-serve            # if the daemon was running
```

The `noreplace` flag on `/etc/elsereno/elsereno.yaml` means upgrades don't clobber operator edits, apt prompts on conflict, dnf saves to `.rpmnew`.

### Tarball

```sh
sudo cp /usr/local/bin/elsereno /usr/local/bin/elsereno.bak  # rollback insurance
sudo cp ./elsereno /usr/local/bin/elsereno
elsereno version
```

### OCI image

Pull `ghcr.io/robinr00t/elsereno:<version>` (v2.63.2+, see the OCI section above) and pin it by digest, or build it, tag it with the commit you built (`docker build -t elsereno:$(git rev-parse --short HEAD) .`) and pin that tag in your manifest.

---

## Uninstalling

### Distro packages

```sh
sudo systemctl stop elsereno-serve elsereno-audit          # automatic on remove
sudo apt remove elsereno         # keeps /etc, /var/lib, /var/log
sudo apt purge elsereno          # also removes config + state (DANGER)
```

State directories are intentionally preserved on `remove` so an operator who reinstalls keeps their audit chain + vault. Use `purge` only when fully decommissioning.

### Tarball

```sh
sudo rm /usr/local/bin/elsereno
sudo rm -rf /etc/elsereno /var/lib/elsereno /var/log/elsereno   # if applicable
```

### OCI image

`docker rmi elsereno` (or the tag you built). Volumes (state) survive image removal.

---

## Build from source

ElSereno needs Go 1.26+ and `make`. No cgo, no C toolchain, no Postgres dev headers.

```sh
git clone https://github.com/RobinR00T/elSereno
cd elSereno
make build              # default variant only
make build-offensive    # adds offensive
make build-mini         # adds mini
make ci                 # full lint + test + race + cover + fuzz + sec
```

Binaries land in `bin/`. To produce the deb/rpm/apk locally:

```sh
goreleaser release --snapshot --clean --skip=publish,docker
ls dist/*.deb dist/*.rpm dist/*.apk
```

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `command not found: elsereno` | not on `$PATH` | move binary to `/usr/local/bin/` or `~/bin/` (latter must be in PATH) |
| Gatekeeper blocks first run on macOS | quarantine xattr | `xattr -d com.apple.quarantine /path/to/elsereno` |
| `elsereno serve` exits with `vault locked` | vault not unlocked | `elsereno vault init && elsereno vault unlock`; for unattended: stage 0600 passphrase file + set `ELSERENO_VAULT_PASSPHRASE_FILE` |
| systemd unit refuses to start with `code=exited, status=64/USAGE` | invalid config | `elsereno --config /etc/elsereno/elsereno.yaml config lint` to find the offending field; check `journalctl -u elsereno-serve` |
| `permission denied` on `/run/elsereno/audit.sock` | socket dir not yet created | `systemctl restart systemd-tmpfiles-setup` or reboot; the unit's `RuntimeDirectory=` covers this on start |
| Mini binary missing `tui` | by design | `tui` not available in mini; install the default package alongside (`elsereno tui`) or switch variants |
| OCI image `permission denied` writing audit | distroless `nonroot` user | mount a writable volume at `/var/lib/elsereno` owned by uid 65532 |

---

## Scan orchestration (v1.58+)

The `serve` verb can host a dashboard-driven scan-orchestration
endpoint family at `/api/v1/scans/`. Two flags control it:

| Flag | Default | Meaning |
|------|---------|---------|
| `--scan-store` | `off` | Backend: `off` (endpoints return 503), `memory` (in-process, jobs lost on restart), `db` (postgres-persistent, requires `DATABASE_URL`). |
| `--scan-pool` | `2` | Worker pool concurrency, clamped to `[1, 64]`. |

### Memory mode (development / on-demand operator runs)

```sh
elsereno serve --scan-store memory --scan-pool 4
```

No DB required. Submitted jobs run via the in-process worker
pool. Restarting `serve` loses queued jobs.

### DB mode (production)

```sh
DATABASE_URL=postgres://elsereno:****@127.0.0.1:5432/elsereno \
  elsereno db migrate          # ensure 00005_scan_jobs migration is applied
elsereno serve --scan-store db --scan-pool 4
```

Jobs survive restart. Two `serve` instances pointing at the
same DB safely race on the same job queue: the atomic
`UPDATE ... WHERE state IN (queued)` guarantees at most one
worker claims each job (no advisory locks needed).

### Submitting a job

**Dashboard (v1.62+)**: open http://127.0.0.1:8787/ and use
the "Scan jobs" panel. The submit form takes an input string,
plugin list, and default port; v1.63+ pushes state transitions
via SSE so the table updates in real time. The polling timer
stays as a safety net (2s while a job is queued/running, 10s
once everything is terminal). Each non-terminal row has a
Cancel button.

**Plugin selection (v1.64+)**:

- **One plugin**: name it: `modbus`
- **Multiple plugins**: comma-separate: `modbus,s7,enip`
  Each target gets every named plugin whose `DefaultPort`
  matches the target's port.
- **All plugins**: leave the field blank. The runner uses
  every registered plugin in the build (default-build
  registry; offensive plugins gated by `-tags offensive`).

**Autocomplete (v1.68+)**: the dashboard's plugin-name field is
backed by a native `<datalist>` populated from
`GET /api/v1/plugins` on page load. Click into the field and
the browser shows the full registered-plugin set with their
default ports + descriptions. Typing a prefix narrows the
suggestions. The dropdown is a discoverability aid for the
first plugin name; multi-token autocomplete after a comma is
not supported by `<datalist>` (a smarter tokenizing widget is
deferred).

**Scheduled scans (v1.70+)**: save a Job template that fires
automatically on a fixed interval (v1.70) or cron expression
(v1.73+). Useful for "scan my fleet every 6 hours" or "every
weekday at 09:00" continuous-monitoring workflows.

**Dashboard panel (v1.72+)**: open the dashboard and use the
"Scheduled scans" section. Create form takes name + input +
plugin(s) + interval (60s..7d). The table lists every saved
schedule with Edit / Enable/Disable / Delete buttons. The
intervals column renders human-friendly labels (`60` → `1m`,
`21600` → `6h`, `86400` → `1d`).

**Edit (v1.74+)**: each row's Edit button populates the create
form with the schedule's current values + flips the submit
button to "Update". Cancel button (visible only in edit mode)
resets back to create. ID, CreatedAt, LastFiredAt, Operator,
and Enabled survive the edit untouched, only the editable
fields (name, template, cadence) change. Curl path:

```sh
curl -X PUT http://127.0.0.1:8787/api/v1/schedules/{id} \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"name":"renamed","template":{"input":"list:fleet.txt","plugins":["modbus"]},"cron_expr":"0 9 * * 1-5"}'
```

Validation matches Create: name + template.input non-empty;
exactly one cadence (interval_seconds or cron_expr); cron
must parse if specified.

**curl path still works** (operator scripts / CI):

```sh
# Create:
curl -X POST http://127.0.0.1:8787/api/v1/schedules \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"name":"every-6h","template":{"input":"list:fleet.txt","plugins":["modbus"]},"interval_seconds":21600}'

# List + view:
curl http://127.0.0.1:8787/api/v1/schedules
curl http://127.0.0.1:8787/api/v1/schedules/{id}

# Toggle without delete (preserves history):
curl -X POST http://127.0.0.1:8787/api/v1/schedules/{id}/disable
curl -X POST http://127.0.0.1:8787/api/v1/schedules/{id}/enable

# Remove permanently:
curl -X DELETE http://127.0.0.1:8787/api/v1/schedules/{id}
```

`interval_seconds` is clamped to `[60, 604800]` (1 minute to
7 days). The Scheduler ticks every 30s (default; clamped
[10s, 5min]); a schedule whose `(LastFiredAt + IntervalSeconds)`
has passed fires on the next tick. Never-fired schedules fire
immediately.

**Cadence modes (v1.73+)**: a schedule chooses between
**interval** (every N seconds) or **cron** (5-field
expression). Exactly one is set per schedule:

| Mode      | Field             | Example                   |
|-----------|-------------------|---------------------------|
| interval  | `interval_seconds` | `21600` (every 6 h)      |
| cron      | `cron_expr`        | `0 2 * * *` (daily 02:00) |

The cron parser supports the standard 5-field syntax:

  - `*` (any), `N` (single), `N,M,...` (comma list),
    `N-M` (range), `*/S` (step), `N-M/S` (stepped range).
  - Day-of-month + day-of-week use Unix-cron OR semantics
    when both are restricted.
  - **Named shortcuts (v1.76+)**: `@yearly` / `@annually`
    (= `0 0 1 1 *`), `@monthly` (= `0 0 1 * *`),
    `@weekly` (= `0 0 * * 0`),
    `@daily` / `@midnight` (= `0 0 * * *`),
    `@hourly` (= `0 * * * *`). Lookup is case-insensitive.
    The schedule stores the operator's input verbatim so
    the dashboard renders `cron: @daily`, not the expanded
    form.
  - **Not supported**: `@reboot` (one-shot semantics don't
    fit periodic schedules), named months/weekdays
    (JAN..DEC, SUN..SAT), last-of-month / weekday-of-month.

```sh
# Cron-based schedule:
curl -X POST http://127.0.0.1:8787/api/v1/schedules \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"name":"weekday-am","template":{"input":"list:fleet.txt","plugins":["modbus"]},"cron_expr":"0 9 * * 1-5"}'
```

The dashboard form has a cadence-mode dropdown that toggles
between an "interval (s)" number input and a "cron" text input.
Submitting both → 400; submitting neither → 400.

**Timezone (v1.75+)**: cron schedules accept an optional
`timezone` field (IANA name) so the cron expression
evaluates against the operator's wall-clock instead of UTC:

```sh
# "Every weekday at 09:00 New York time":
curl -X POST http://127.0.0.1:8787/api/v1/schedules \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"name":"ny-9am","template":{"input":"list:fleet.txt","plugins":["modbus"]},"cron_expr":"0 9 * * 1-5","timezone":"America/New_York"}'
```

Validation uses `time.LoadLocation` (Go stdlib). The accepted
zone names match the host tzdata bundle, typo or
unknown-zone → 400 `schedules: scanorch: schedule timezone
invalid`. Empty / omitted timezone falls back to UTC
(back-compat with v1.73/v1.74 cron schedules).

DST is honored: a cron at `30 2 * * *` keeps firing at
local 02:30 across the spring-forward transition (skipping
to next valid local time the day of the gap). The dashboard
shows the timezone in the Interval column for cron
schedules: `cron: 0 9 * * 1-5 (America/New_York)`.

**Next-fire preview (v1.77+)**: the schedules table renders
a "Next fire" column with the predicted next firing time.
Schedules whose predicted next fire is already in the past
(overdue) are tagged so operators see at a glance which
ones will trigger on the next tick. The Create/Edit form
also has a "Preview next fire" button, clicking it sends
the current form values to `/api/v1/schedules/preview` and
shows the predicted next fire below the submit row,
including the timezone label for cron schedules:

```sh
# curl path:
curl -X POST http://127.0.0.1:8787/api/v1/schedules/preview \
  -H "Content-Type: application/json" \
  -d '{"name":"x","template":{"input":"stdin"},"cron_expr":"0 9 * * 1-5","timezone":"America/New_York"}'
# → {"data":{"next_fire_at":"...","timezone":"America/New_York"}}
```

The preview endpoint validates the same way as Create
(name + template.input non-empty; exactly one cadence;
cron parses if specified; timezone resolves via
`time.LoadLocation`). 400 surfaces the same sentinels as
Create. The preview is store-independent, no schedule is
created, no DB write happens.

**Multi-fire preview (v1.79+)**: pass `?count=N` (default 1,
capped at 10) to receive the next N firings as a
`next_fires` array. `next_fire_at` is preserved as
`next_fires[0]` for back-compat with v1.77/v1.78 callers.
The dashboard's "Preview next fire" button in cron mode
now requests `count=5` and renders an ordered list so
operators can sanity-check non-trivial patterns at a glance.

**Live preview (v1.80+)**: changes to any cadence field in
the dashboard form (mode dropdown / interval / cron /
timezone) trigger an auto-preview after a 350ms debounce, 
operators see the predicted fire(s) update as they type.
The manual "Preview next fire" button remains as a
force-refresh.

```sh
# Next 5 fires for a weekday-09:00-NY schedule:
curl -X POST "http://127.0.0.1:8787/api/v1/schedules/preview?count=5" \
  -H "Content-Type: application/json" \
  -d '{"name":"x","template":{"input":"stdin"},"cron_expr":"0 9 * * 1-5","timezone":"America/New_York"}'
# → {"data":{"next_fire_at":"...", "next_fires":["...","...","...","...","..."], "timezone":"America/New_York"}}
```

**Optimistic locking (v1.78+)**: the dashboard's edit form
uses an `If-Match` header to prevent concurrent edits from
overwriting each other silently. Each schedule carries an
`updated_at` timestamp (RFC3339Nano) that bumps on every
edit. When the dashboard sends a PUT, it includes the
schedule's `updated_at` from when the form was loaded:

```sh
# curl path:
curl -X PUT http://127.0.0.1:8787/api/v1/schedules/{id} \
  -H "Content-Type: application/json" \
  -H "If-Match: 2026-05-10T19:00:00Z" \
  -H "X-Operator: alice" \
  -d '{"name":"renamed","template":{"input":"list:fleet.txt","plugins":["modbus"]},"cron_expr":"0 9 * * 1-5"}'
```

If another operator updated the schedule between read and
write, the server returns **412 Precondition Failed** and
the schedule is unchanged. v1.78 dashboards surfaced this
as a bare error toast; **v1.81+** dashboards open a
**merge-view panel**: a field-level diff between the
operator's pending edits and the freshly-fetched server
state.

**v1.83+** extends each diff row with a pair of radio
buttons (`(•) mine=<x>  ( ) server=<y>`, default mine)
and a new "Apply selected (per-field)" button so the
operator can cherry-pick which side wins for each
conflicting field. Cadence-XOR is preserved
automatically: picking server's `interval_seconds`
clears `cron_expr` (and vice versa). The merged PUT is
still sent **with** `If-Match`: a third concurrent
edit re-opens the merge view.

Three resolution buttons (v1.83 layout):

  - **Apply selected (per-field)**: merged submit
    with `If-Match`.
  - **Take server (discard my edits)**: re-loads the
    form with server's values for a clean re-edit.
  - **Force overwrite (re-submit ignoring If-Match)**: 
    last-write-wins, after a confirmation prompt. v1.84+
    additionally sends `X-Schedule-Force-Overwrite: true`
    which causes the server to persist an audit row.

Operator-driven `curl` scripts can still detect 412 and
retry-with-fresh-read manually.

**Force-overwrite audit log (v1.84+)**: when a PUT
overrides the optimistic-locking precondition, the server
persists a before/after snapshot of the schedule so a
downstream operator can audit who overrode whom and what
changed:

```sh
# View the audit history for a schedule:
curl http://127.0.0.1:8787/api/v1/schedules/{id}/audit
# → 200 [{id, schedule_id, event_type, operator,
#         occurred_at, payload_before, payload_after}, ...]
#   newest first.
# → 404 if the schedule doesn't exist.
# → 503 if the audit store is nil (memory deployments
#   running without scan-store=db).

# Trigger an audited force-overwrite via curl:
curl -X PUT http://127.0.0.1:8787/api/v1/schedules/{id} \
  -H "Content-Type: application/json" \
  -H "X-Operator: bob" \
  -H "X-Schedule-Force-Overwrite: true" \
  -d '{"name":"renamed","template":{"input":"list:fleet.txt","plugins":["modbus"]},"interval_seconds":3600}'
```

When `--scan-store=db`, the audit log persists to the
`scan_schedule_audit` table (migrations 00011 + 00012) and
survives serve restart. When `--scan-store=memory`, the
audit log lives only for the process lifetime. The audit
row is best-effort: a persistence failure does not reverse
the update, instead the response carries an
`X-Schedule-Audit-Warning` header so the operator can
investigate.

**v1.84** logged only `force_overwrite` and used CASCADE
on `schedule_id` (deleting a schedule wiped its audit
history). **v1.88+** widens the `event_type` enumeration
to:

  - `force_overwrite`: v1.78 If-Match precondition bypass.
  - `delete`-`DELETE /api/v1/schedules/{id}`.
  - `set_enabled_true`-`POST /…/enable`.
  - `set_enabled_false`-`POST /…/disable`.

…and switches the FK to `ON DELETE SET NULL` so the audit
trail for a deleted schedule survives with
`schedule_id = NULL`.

**v1.85+** surfaces the audit log in the dashboard: each
schedule row has a "History" button that opens a panel
listing the recorded events with the operator, timestamp,
event type, and a per-field before→after diff. The button
is always present; if the audit store is unavailable
(memory deployments), the panel shows
"audit log unavailable, run with --scan-store=db".

**Audit retention (v1.86+)**: the audit table is
append-only, so high-frequency force-overwrite use can
fill it. Operators prune manually via:

```sh
# Delete every audit event older than 90 days:
cutoff=$(date -u -v-90d '+%Y-%m-%dT%H:%M:%SZ')   # macOS
# cutoff=$(date -u -d '90 days ago' '+%Y-%m-%dT%H:%M:%SZ')  # Linux
curl -X DELETE "http://127.0.0.1:8787/api/v1/schedules/audit?before=$cutoff"
# → {"data":{"deleted_count":42,"cutoff":"2026-02-10T00:00:00Z"}}
```

The endpoint is **global** (no per-schedule filter) and
requires the `before=` RFC3339 timestamp. The DELETE is
irrevocable, operators wanting a preview can `GET
/api/v1/schedules/{id}/audit` per schedule and filter
client-side first.

**Automatic pruning (v1.87+)**: pass
`--audit-retention-days N` to `elsereno serve` and the
process spawns a daily goroutine that calls the same
prune path with `cutoff = now − N days`. The default
(`0`) leaves the goroutine off; positive `N` enables it
with these clamps:

  - retention floor: 1 minute (a misconfigured
    `--audit-retention-days=0.001` is silently rounded
    up to 1 minute rather than wiping new events on the
    next tick).
  - tick interval: 24h (clamped to `[1m, 7d]` if a
    future flag exposes it).

The pruner runs an **eager first tick** at startup so a
serve restart doesn't wait a full interval. OnPrune /
OnError log to stderr, operators wanting Prometheus
metrics wrap the binary's stderr or wire their own
hooks. Multiple `serve` processes against a shared DB
race idempotently (the DELETE is safe to run
concurrently); advisory locking is deferred to a future
cycle.

Run `elsereno db migrate` to apply migrations 00011 +
00012 before upgrading to v1.88+ in db-store mode (00011
is required for v1.84+; 00012 adds the v1.88 event-type
expansion and FK SET NULL).

`If-Match` is **optional**: pre-v1.78 callers (and any
script that doesn't care about racy edits) can omit the
header and the precondition is skipped. Migration 00010
backfills `updated_at = created_at` on existing rows so
upgrades are non-disruptive.

**Persistence (v1.71+)**: the schedule store is automatically
chosen to match `--scan-store`:

| `--scan-store` | Schedule store     | Survives restart? |
|----------------|--------------------|-------------------|
| `memory`       | MemoryScheduleStore | No  |
| `db`           | DBScheduleStore (migration 00007) | Yes |
| `off`          | n/a, `/schedules` returns 503 | n/a |

Run `elsereno db migrate` to apply migration 00007 before
deploying v1.71+ in db-store mode.

Schedules are tied to the scan-orch wiring: the Scheduler
goroutine only spins up when `--scan-store != off`. Operators
running `--scan-store=off` see 503 from `/api/v1/schedules/`.

**Bulk submit (v1.69+)**: the "Bulk…" button on the dashboard
reveals a textarea, paste one input string per line and click
"Bulk submit". Plugin(s) + default port from the form above
apply to every line. Capped at 200 inputs per request to
protect the worker pool from a single-request DoS.

```sh
# curl shape:
curl -X POST http://127.0.0.1:8787/api/v1/scans/bulk \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"inputs":["list:t1.txt","list:t2.txt","internetdb:file:ips.txt"],
       "plugins":["modbus","s7"]}'
```

Response shape:

```json
{
  "schema": "api:v1",
  "data": {
    "submitted": [<Job>, <Job>, <Job>],
    "errors": []
  }
}
```

Per-input failures (typically empty inputs) populate `errors`
with `{index, input, error}` entries; the rest still land in
`submitted`. The HTTP status is 202 Accepted as long as the
request was syntactically valid, individual input failures
don't fail the batch.

**curl** (operator scripts / CI):

```sh
# Single plugin (back-compat with v1.61):
curl -X POST http://127.0.0.1:8787/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"input":"list:targets.txt","plugins":["modbus"],"default_port":502}'

# Multi-plugin (v1.64+):
curl -X POST http://127.0.0.1:8787/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"input":"list:targets.txt","plugins":["modbus","s7","enip"]}'

# All plugins (omit or empty):
curl -X POST http://127.0.0.1:8787/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-Operator: alice" \
  -d '{"input":"list:targets.txt"}'
```

Response: HTTP 202 + Job envelope with `state: "queued"`. The
SSE stream at `/api/v1/stream` emits `scan_state_change` events
on every transition; the dashboard listens directly. CLI
clients can poll `GET /api/v1/scans/{id}` instead.
`POST /api/v1/scans/{id}/cancel` aborts queued / running jobs.

**Stats semantics (v1.64+)**: under multi-plugin dispatch,
`targets_scanned` is the count of (target, plugin) probe
attempts, not unique targets. A target probed by 3 plugins
counts as 3. `findings_count` is the total findings produced
across all (target, plugin) combinations.

**Per-plugin breakdown (v1.66+)**: each Job carries a
`findings_by_plugin` map alongside `stats`, e.g.:

```json
{ "stats": { "targets_seen": 50, "findings_count": 12 },
  "findings_by_plugin": { "modbus": 7, "s7": 3, "enip": 2 } }
```

The dashboard surfaces this as a tooltip on the Findings count
column. Both `--scan-store=memory` and `--scan-store=db` modes
preserve the breakdown across restarts (v1.67+ adds migration
00006 for the JSONB column on `scan_jobs`). Run
`elsereno db migrate` to apply it; existing pre-v1.67 rows get
the column default `'{}'::jsonb` and decode to a nil map (no
breakdown shown for legacy completed jobs).

### Same on Linux + macOS

The orchestration endpoints behave identically across both
platforms, no platform-specific code paths. The only
difference: macOS runs of `elsereno serve --scan-store db`
require a Postgres reachable from your macOS host (typically
via the bundled `scripts/dev-db.sh` Docker container).

---

## Reference

- **Per-cycle changes**: [`CHANGELOG.md`](CHANGELOG.md)
- **Security model**: [`SECURITY.md`](SECURITY.md)
- **Threat model + non-goals**: [`NON-GOALS.md`](NON-GOALS.md)
- **Operator manual**: `man elsereno` (after install) or `man/man1/elsereno.1` in the source tree
- **Per-protocol notes**: `.context/protocols/<name>.md` in the source tree
