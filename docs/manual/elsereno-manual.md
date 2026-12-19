# ElSereno, Manual de casos de uso

*Para operadores de seguridad OT/ICS que hacen descubrimiento,
fingerprint y test autorizado de protocolos industriales legacy.*

**Versión del manual**: v1.15.0 · 2026-04-26
**Compatible con binario**: v1.15.0+ (loose-end closure: CWMP
TransferComplete observer, `elsereno discover --auto <CIDR>`,
STIX 2.1 export sink, audit cross-process flock, SIGHUP
reload-style exit).

> **Nota (18/12/2026):** este manual de casos de uso describe la v1.15.0. La
> última release publicada es la **v2.64.0** (2026-11-08); lo que cambió desde
> entonces está resumido en [`WHATSNEW.md`](../../WHATSNEW.md) y la referencia
> de comandos al día es [`docs/MANUAL.md`](../MANUAL.md). La instalación de la
> §1.1 ya usa la v2.64.0.

---

## Novedades v1.15.0

Loose-end closure cycle:

- **CWMP TransferComplete observer**: cuando el CPE reporta
  `TransferComplete` post-firmware-push, el gate emite una
  línea de log estructurada (status=ok|fault, command_key,
  fault_code…). Cierra el loop de v1.12 chunk-10 firmware-pin.
- **`elsereno discover --auto <CIDR>`**: TCP-connect sweep
  punto-a-shoot. Itera el CIDR, prueba el puerto well-known
  de cada plugin registrado, emite responsive (host, port)
  como NDJSON o `host:port` list. Pipe-friendly:
  `elsereno discover --auto 192.168.1.0/24 --format list |
  elsereno scan --input list:-`.
- **STIX 2.1 export sink**: `--output-format stix` emite
  findings como bundle STIX (ipv4/ipv6-addr SCO + network-
  traffic SCO + observed-data SDO). Listo para MISP /
  OpenCTI / ThreatBus.
- **Audit cross-process merge via flock**: dos procesos
  ElSereno appendeando a `~/.elsereno/audit.jsonl` ya no
  rompen la chain. Linux + macOS via `unix.Flock(LOCK_EX)`.
- **SIGHUP reload-style exit**: `proxy listen` distingue
  SIGHUP (exit 75 / EX_TEMPFAIL, supervisor restart signal)
  de SIGINT/SIGTERM (exit 0, clean stop). Workflow:
  edit allow-file, mint fresh confirm-token, `kill -HUP $pid`
  → systemd / runit / s6 reinicia con config nueva.

Snapshot completo:
[`.context/snapshots/v1.15.0-cwmp-discover-stix-flock-sighup.md`](
../../.context/snapshots/v1.15.0-cwmp-discover-stix-flock-sighup.md).

---

## Novedades v1.14.0 (IPv6 cross-cutting)

Cycle de 4 chunks operator-requested 2026-04-25.

- **Chunk 1**: Nuevo paquete `internal/netutil` con
  helpers IsLoopbackHostPort / CanonicalHostPort /
  ParseAddrPort. Reemplaza la fragile substring-based
  loopback check de `cmd_serve.go` (no detectaba `[0:0:0:0:
  0:0:0:1]`, `[::1%lo0]`, ni 127.0.0.5/8).
- **Chunk 2**: Canonicalización de target / listen /
  confirm-target. Operador que escribe
  `[0:0:0:0:0:0:0:1]:7547` en dry-run y `[::1]:7547` en
  proxy listen ahora ve ambas formas convergir al mismo
  string canónico (RFC 5952). Hash matches → confirm-token
  works.
- **Chunk 3**: `scan --input internetdb:` dispatcher fix
  (regression de v1.13 chunk 1) + bracket-stripping para
  IPv6 literals (`[2001:db8::1]` ahora funciona).
- **Chunk 4**: IPv6 coverage tests para scope + dedupe
  paths. Audit-only: la infraestructura `netip.Addr` +
  `Unmap()` ya estaba correcta; los tests pinnan el
  contrato.

Backwards compat: IPv4 sin cambios; IPv6 already-canonical
sin cambios. Solo operadores con tokens minted desde IPv6
longform / uppercase necesitan re-mint.

Snapshot completo:
[`.context/snapshots/v1.14.0-ipv6-cross-cutting.md`](
../../.context/snapshots/v1.14.0-ipv6-cross-cutting.md).

---

## Novedades v1.13.0

Trece chunks han aterrizado. **Cierre completo de la dimensión
BACnet**: los 9 servicios destructivos (svc 7/8/9/10/11/15/16/
17/20/27) tienen ahora wire-level per-target-or-state allowlists.

### Servicios BACnet completados

| svc | Servicio                       | Granularidad                  | Flag CLI                                |
|-----|--------------------------------|-------------------------------|-----------------------------------------|
| 7   | AtomicWriteFile                | per-File-instance             | `--awf-file N`                          |
| 8   | AddListElement                 | per-(type, instance, prop)    | `--list-element type=N;instance=M;property=P` |
| 9   | RemoveListElement              | per-(type, instance, prop) †  | `--list-element …` (compartido)         |
| 10  | CreateObject                   | per-type (instance ignorado)  | `--create-object-type N`                |
| 11  | DeleteObject                   | per-(type, instance)          | `--delete-object type=N;instance=M`     |
| 15  | WriteProperty (v1.12)          | per-(type, instance, prop)    | `--object type=N;instance=M;property=P` |
| 16  | WritePropertyMultiple          | per-tuple, batch walker       | `--object …` (compartido con svc 15)    |
| 17  | DeviceCommunicationControl     | per-state (enableDisable)     | `--dcc-state N`                         |
| 20  | ReinitializeDevice             | per-state (state-of-device)   | `--reinit-state N`                      |
| 27  | LifeSafetyOperation            | per-operation                 | `--lso-op N`                            |

† svc 8 + 9 comparten la misma allowlist `--list-element`.

### Otras mejoras v1.13

- **CWMP firmware pre-flight verifier**:
  `elsereno-offensive write cwmp verify-firmware
  --firmware url=…;sha256=…`. HEAD → GET, calcula SHA-256
  sobre el body, compara con el pin. Output OK / MISMATCH /
  UNREACHABLE.
- **CWMP RPC case-warning** en dry-run (TR-069 §A.4).
- **CWMP-over-TLS operator recipe** (nginx / HAProxy / Caddy
  front-proxy).
- **InternetDB bulk lookup**: `--input internetdb:file:<path>`
  o `internetdb:-` (stdin).
- **Triage `utility` bucket**: 4ª prioridad entre `strategic`
  y `routine`.

Snapshot completo:
[`.context/snapshots/v1.13.0-bacnet-completion-and-cwmp-polish.md`](
../../.context/snapshots/v1.13.0-bacnet-completion-and-cwmp-polish.md).

---

## Novedades v1.11 / v1.12

**v1.11.0** (2026-04-24), CWMP/TR-069 offensive proxy.
Allowlist por SOAP RPC para tráfico ACS-CPE. RPCs read-only +
protocol-flow (GetParameter*, Inform, TransferComplete, …)
pasan siempre; los write-capable (SetParameterValues, Reboot,
Download, FactoryReset, …) requieren `--rpc <Name>` explícito.
Refusal: SOAP Fault 9001 "Request denied" + cabecera
`X-Elsereno-Gate-Reason`. Ver §6.5 (CWMP).

**v1.12.0** (2026-04-25), gates tightening + paginación de
inputs. Cada gate ya escopa por identidad fina:

- **CWMP**: `--param-prefix InternetGatewayDevice.WANDevice.`
  para tightening de Set* RPCs; `--firmware url=…;sha256=…`
  para limitar Download a imágenes concretas.
- **OPC UA**: walk de cada WriteValue (no solo el primero);
  `--node-id ns=N;{i,s,g,b}=…` admite los cuatro encodings
  (numeric / String / GUID / ByteString); `--call-method
  object=…;method=…` para CallRequest.
- **Modbus**: `--write unit=N;fc=M;start=A;end=B` estructurado;
  round-trip lossless con `--emit-allow-file`.
- **SIP**: `--from-domain HOST` (identity-spoof guard).
- **BACnet**: `--object type=N;instance=M;property=P` para
  WriteProperty (svc 15) con BER walker.
- **Inputs**: paginación automática hasta 1000 hits across
  shodan/censys/fofa/zoomeye/onyphe (cierra el "page 1 only"
  carry-over). Nuevo provider `internetdb:<ip>` sin API key
  (rate-limit upstream ~10 rps).

Ladders de hash backwards-compat: si no usas los flags nuevos,
los confirm-tokens v1.4-v1.11 siguen valiendo.

Snapshot completo:
[`.context/snapshots/v1.12.0-gates-tightening-and-inputs.md`](
../../.context/snapshots/v1.12.0-gates-tightening-and-inputs.md).

---

## 0. Aviso legal + uso autorizado

ElSereno es una herramienta **dual-use**. La capacidad "offensive"
existe exclusivamente para operaciones con **contrato escrito,
scope aprobado por el propietario del sistema y ventana de
mantenimiento declarada**. Sin esas tres cosas, **NO la uses**:

- Un `write modbus send` fuera de scope puede **parar una
  planta real**.
- Un `dial` mal numerado puede llamar a servicios de emergencia
  (el guard ≤3 dígitos lo bloquea, pero +34 91 911 … no).
- Un `exploit run` sobre un PLC en producción puede dejarlo
  **colgado** hasta ciclo de alimentación.

El binario default es **totalmente read-only** y seguro. El
binario offensive requiere (a) build tag, (b) `--accept-writes`,
(c) `--confirm-target`, (d) `--confirm-token` (HMAC derivado del
vault). Cada acción se auditéa en cadena hash.

---

## 1. Instalación + primer arranque

### 1.1 Instalación desde release firmada (v2.64.0)

```sh
VERSION=2.64.0
OS=darwin          # o linux
ARCH=arm64         # o amd64
BASE="https://github.com/RobinR00T/elSereno/releases/download/v${VERSION}"

# Descargar el tarball + checksums + SBOM
curl -fLo "elsereno_${VERSION}.tar.gz" \
  "${BASE}/elsereno_${VERSION}_${OS}_${ARCH}.tar.gz"
curl -fLo checksums.txt "${BASE}/checksums.txt"
curl -fLo "elsereno_${VERSION}.tar.gz.cyclonedx.json" \
  "${BASE}/elsereno_${VERSION}_${OS}_${ARCH}.tar.gz.cyclonedx.json"

# Integridad SHA-256
shasum -a 256 -c checksums.txt --ignore-missing

# Desempaquetar
tar xzf "elsereno_${VERSION}.tar.gz"

# Dos binarios dentro del tar:
#   elsereno, build por defecto (read-only, safe)
#   elsereno-offensive, build -tags offensive (write/exploit/…)
./elsereno_${VERSION}_${OS}_${ARCH}/elsereno version
./elsereno_${VERSION}_${OS}_${ARCH}/elsereno plugins list | wc -l   # 37
```

### 1.2 Verificar el tag GPG firmado

El tag `v2.64.0` está firmado con la clave del maintainer
(GPG key `ACE3B86BACACE7D6`: Daniel Solís Agea). Es el
método de verificación canónico desde v1.8.0 (cosign keyless /
SLSA requieren CI facturada y no aplican al free-tier flow).

```sh
# Importar la clave pública
curl -fL https://github.com/RobinR00T.gpg | gpg --import

# O pedirla al keyserver (si está publicada):
gpg --keyserver keys.openpgp.org --recv-keys ACE3B86BACACE7D6

# Clonar + verificar
git clone https://github.com/RobinR00T/elSereno.git
cd elSereno
git tag -v v2.64.0
# → "Good signature from Daniel Solís Agea <daniel.solis@zynap.com>"
```

### 1.3 Build desde fuentes (reproducible)

```sh
git clone https://github.com/RobinR00T/elSereno.git
cd elSereno
git checkout v1.15.0

# Build default
make build          # → bin/elsereno

# Build offensive
make build-offensive  # → bin/elsereno-offensive

# O todo vía goreleaser (mismo flujo que la release oficial):
goreleaser release --clean --skip=publish,sign,docker,validate
shasum -a 256 dist/elsereno_*.tar.gz
# → debe coincidir con checksums.txt de la release publicada
```

### 1.4 Docker (v1.1.0 fue la última con imagen pública)

El docker image en `ghcr.io/robinr00t/elsereno:*` quedó en
releases con GitHub Actions activo (hasta v1.1.0). Desde
v1.8.0 (incluye v1.15.0) no hay imagen pública porque
GHCR/buildx requieren GHA facturada y el proyecto opera en
free-tier. Para build local:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t local/elsereno:v1.15.0 .
docker run --rm local/elsereno:v1.15.0 version
```

### 1.5 Primer arranque, vault + dashboard

```sh
# Inicializa el vault cifrado (Argon2id + AES-GCM)
elsereno vault init
# Pide passphrase dos veces

# Desbloquea interactivamente
elsereno vault unlock

# Arranca el dashboard HTTP en loopback (requiere vault desbloqueado)
elsereno serve --addr 127.0.0.1:8787

# En otra terminal
open http://127.0.0.1:8787
```

Para arranque no-interactivo (CI, agente, docker):

```sh
umask 077
printf '%s' "$MY_PASSPHRASE" > ~/.elsereno/dev.pp
chmod 0600 ~/.elsereno/dev.pp
elsereno vault init   --vault-passphrase-file ~/.elsereno/dev.pp
elsereno serve        --vault-passphrase-file ~/.elsereno/dev.pp
```

### 1.6 Dashboard con Postgres (opcional, v1.2+)

Sin `$DATABASE_URL`, los paneles de findings/triage/runs
responden 503 y la UI muestra "backend unavailable". Los paneles
overview / plugins / live-feed / security siguen funcionando
100% sin BD, la BD es sólo para historia persistida.

#### 1.6.1 Con el script helper (`scripts/dev-db.sh`)

ElSereno ships un script que arranca la dev-db + espera health
+ aplica migrations + deja el `DATABASE_URL` en un fichero 0600:

```sh
# Arranca Postgres 16 en loopback 5433 + aplica migrations
scripts/dev-db.sh up

# Otros verbs
scripts/dev-db.sh status   # ps + pg_isready
scripts/dev-db.sh env      # imprime la línea export DATABASE_URL=...
scripts/dev-db.sh down     # para el contenedor (volumen preservado)
scripts/dev-db.sh reset    # borra el volumen + re-up + migrate
```

El script escribe `~/.elsereno/dev-db.env` con:
```
DATABASE_URL=postgres://elsereno@127.0.0.1:5433/elsereno?sslmode=disable
```

Para cargarlo en tu shell + arrancar serve:

```sh
export $(grep -v '^#' ~/.elsereno/dev-db.env | xargs)
elsereno serve --vault-passphrase-file ~/.elsereno/dev.pp
```

#### 1.6.2 Manual (sin script)

Si prefieres no usar el script:

```sh
docker compose -f docker-compose.dev.yml up -d db
export DATABASE_URL="postgres://elsereno@127.0.0.1:5433/elsereno?sslmode=disable"
elsereno db migrate up
elsereno serve
```

#### 1.6.3 Matriz "¿necesito BD?"

| Feature | Requiere `$DATABASE_URL`? |
|---------|--------------------------|
| `scan` → NDJSON/CSV/HTML | No |
| `serve` + dashboard overview | No |
| `serve` + live SSE (`/api/v1/stream`) | No |
| `serve` + `/admin/security` | No |
| Audit chain (`~/.elsereno/audit.jsonl`) | No (FileWriter) |
| `vault *` | No |
| Offensive verbs (write / exploit / harvest / dial) | No |
| **Paneles dashboard de findings/triage/runs** | **Sí** |
| **`/api/v1/findings` / `/runs` / `/triage`** | **Sí** |
| **`/readyz` reporte "db": "ok"** | **Sí** (sin DB reporta "skipped") |

---

## 2. Descubrimiento (defensive, build default)

### 2.0 Inventario rápido con `discover --auto <CIDR>` (v1.15+)

Antes de tener una lista de targets pre-armada, `discover
--auto` hace un TCP-connect sweep contra un CIDR y emite los
`(host, port)` que respondieron, cruzando el well-known port
de cada plugin registrado. Es pipe-friendly con `scan
--input list:-`:

```sh
# Inventario sobre 192.168.1.0/24 → directamente al scanner
elsereno discover --auto 192.168.1.0/24 --format list \
  | elsereno scan --input list:-

# Output de discover en NDJSON (default)
elsereno discover --auto 10.0.0.0/24 \
  --parallel 64 --dial-timeout 1s > inventory.ndjson
```

Útil para el flujo "punto y dispara" cuando no tienes Shodan /
Censys ni nmap-scriptless. La sweep es **defensive**: solo
TCP-connect, no envía bytes adicionales, la fingerprint
detallada (banner, parser por protocolo) queda en `scan`.

### 2.1 Flujo E2E: Shodan → scope → scan → findings → report

**Caso de uso**: cliente te entrega un dominio `ejemplo.com`;
quieres saber qué servicios ICS tienen expuestos y priorizarlos.

#### 2.1.1 Inputs desde Shodan

Shodan (requiere API key con plan paid para `search`):

```sh
# Export CSV con los 500 primeros resultados de tu query guardada
shodan search --limit 500 --fields ip_str,port,product \
  'org:"ejemplo corp" port:502' > shodan-modbus.csv

# Feed directo al scanner por stdin
# (o sin el CLI de Shodan: la entrada shodan: de elsereno pagina sola)
elsereno scan --input shodan:'org:"ejemplo corp"' \
  --api-creds-file ~/.elsereno/api-creds.yaml
```

#### 2.1.2 Inputs desde Censys

```sh
elsereno scan \
  --input censys:'services.service_name: MODBUS AND org: "ejemplo corp"' \
  --api-creds-file ~/.elsereno/api-creds.yaml
```

No hay entrada desde un fichero JSON exportado por el CLI de Censys:
la entrada `censys:` consulta la API directamente.

#### 2.1.3 Inputs desde FOFA / ZoomEye / ONYPHE (v1.8 + v1.9)

Tres proveedores alternativos a Shodan/Censys, todos wired al
CLI desde v1.9 con `--input <provider>:<query>` +
`--api-creds-file <path>`:

```sh
# ejemplo FOFA (fofa.info), fuerte cobertura APAC
elsereno scan \
  --input fofa:'protocol="iax2" && country="ES"' \
  --api-creds-file ~/.elsereno/api-creds.yaml \
  --output-format ndjson --output findings.ndjson

# ejemplo ZoomEye (zoomeye.org), API-KEY header auth
elsereno scan \
  --input zoomeye:'app:"Asterisk"' \
  --api-creds-file ~/.elsereno/api-creds.yaml

# ejemplo ONYPHE (onyphe.io), OQL query syntax, v1.9+
elsereno scan \
  --input onyphe:'category:datascan product:freepbx' \
  --api-creds-file ~/.elsereno/api-creds.yaml
```

El fichero `~/.elsereno/api-creds.yaml` (obligatorio 0600):

```yaml
shodan:
  key: <shodan-api-key>
censys:
  id: <censys-api-id>
  secret: <censys-api-secret>
fofa:
  email: <fofa-email>
  key: <fofa-api-key>
zoomeye:
  key: <zoomeye-api-key>
onyphe:
  key: <onyphe-api-key>
```

El loader enforce 0600 al leer (cualquier fichero con bits de
grupo / mundo se rechaza con `chmod 600 <path>` de sugerencia)
y `KnownFields(true)` rechaza typos en las claves al parse.

Shodan y FOFA reciben la clave (FOFA también el email) como
parámetros de la URL. Desde el 16-10-2026 un error de red los
muestra como `key=REDACTED` / `email=REDACTED`; antes salían
enteros en el mensaje. Censys, ZoomEye, ONYPHE y BinaryEdge usan
cabeceras; InternetDB no lleva clave.

Para uso programático (librería Go, sin CLI):

```go
import "local/elsereno/internal/inputs/fofa"

c, _ := fofa.New("tu-email@dominio.com", "<api-key>", 1) // 1 rps
targets, err := c.Search(ctx, `protocol="iax2"`, 100)
// targets[] es []core.Target → pipeable al scanner via stdin
```

#### 2.1.4 Inputs desde nmap XML

```sh
nmap -sS -p 102,502,1911,2404,4840,5094,10001,20000,44818,47808 \
     -oX nmap-ics.xml ejemplo.com

elsereno scan --input nmap:nmap-ics.xml \
              --max-concurrent 50 --rate 200 --output findings.ndjson
```

#### 2.1.5 Inputs desde stdin / lista plana

```sh
# Un "host:port" por línea
printf '10.0.0.5:502\n10.0.0.6:102\n10.0.0.7:44818\n' | \
  elsereno scan --input stdin

# O una lista en fichero
elsereno scan --input list:targets.txt
```

#### 2.1.6 Aplicar scope (filtro previo a toda conexión, solo con `--scope`)

```yaml
# scope.yaml, pásalo SIEMPRE con --scope antes de scans grandes
version: 1
ranges:
  - cidr: 10.0.0.0/16
  - cidr: 203.0.113.0/24
ports:
  allow: [102, 502, 1911, 2404, 4840, 5094, 10001, 20000, 44818, 47808]
  deny: []
dial:
  blocked_numbers:
    - "555"          # prefijos prohibidos
    - "01189998819991197253"
```

`protocols` limita qué plugins corren (por nombre o por protocolo:
`s7` cubre `s7` y `s7-exposure`). `binds.allow` limita el bind de `serve`
con `--scope`; `canary` se acepta pero no se aplica. Cualquier otra clave
es un error de parseo. Detalle en `docs/MANUAL.md` §12.

Uso:

```sh
elsereno scan --scope scope.yaml --input list:targets.txt
elsereno fingerprint probe --plugin modbus --target 10.0.0.5:502 --scope scope.yaml
elsereno dial validate --number "+34 91 123 4567" --scope scope.yaml
```

Todo comando que se conecta a un target acepta `--scope` (desde el
17-10-2026; antes solo `scan`, `serve` y `dial`). Sin `--scope` no se
aplica ningún scope: un `scope.yaml` en el directorio de trabajo no se
lee. Un target fuera del scope **no se
prueba**, pero tampoco deja rastro: no hay aviso por target ni evento en
la auditoría. Si no queda ninguno, `scan` sale con `no targets after
scope filter`.

#### 2.1.7 Outputs + reporting

`scan` tiene tres formatos de salida (`--output-format`), al fichero
de `--output` o a stdout:

```sh
# NDJSON (máquina, por defecto)
elsereno scan --input list:t.txt --output findings.ndjson

# CSV (SOC analyst)
elsereno scan --input list:t.txt --output-format csv --output findings.csv

# STIX 2.1 (v1.15+), feed MISP / OpenCTI / ThreatBus
elsereno scan --input list:t.txt --output-format stix > findings.stix.json

# SARIF 2.1.0 (desde el 08-12-2026), y exit 3 si hay algo high o más
elsereno scan --input list:t.txt --output-format sarif --output scan.sarif --fail-on high
```

`--fail-on` no corta el scan ni la salida: decide el exit (3) al final.
Un asistente de IA puede leer esos findings con `elsereno mcp serve
--findings findings.ndjson` (MANUAL §7.29): solo lectura, y lo único
que escribe es una propuesta de estado que una persona aprueba o
rechaza en el panel Review queue del dashboard.

No hay salida de findings a HTML, CEF, syslog, webhook, Jira ni GitHub
issues: esos escritores existen en `internal/outputs/` pero ningún
comando los importa (`audit export` emite CEF y syslog para los eventos
de auditoría con su propio formateador). Para un SIEM, reenvía el NDJSON con tu
forwarder (ver `docs/INTEGRATIONS.md`).

El bundle STIX 2.1 emite por finding:
- Un `ipv4-addr` o `ipv6-addr` SCO (con UUIDv5 determinístico)
- Un `network-traffic` SCO referenciando puerto + transporte
- Un `observed-data` SDO atando todo con `first_observed` /
  `last_observed` + count

Bundle envuelto con `"type": "bundle", "id": "bundle--<uuid>"`.
Los IDs de los SCO/SDO internos son **determinísticos**
(UUIDv5 sobre namespace + canonical key), diff entre runs
solo cambia las timestamps del bundle wrapper, lo cual hace
fácil regression-test sobre la salida.

### 2.2 Dashboard SSE en vivo (v1.1+)

Mientras corre un scan grande, conecta un operador en el
navegador a `http://127.0.0.1:8787` para ver los findings
llegar en tiempo real via `/api/v1/stream` (EventSource).

El feed live tambén recibe:
- `run_start` / `run_end`: lifecycle de runs
- `finding`: cada hallazgo scored
- `audit`: entradas de la cadena hash (cross-proceso via tail)

---

## 3. Fingerprint por protocolo

**38 plugins en el build por defecto**: 32 en el barrido normal más
6 sondas opt-in que solo corren con `--plugin` (`s7-exposure`,
`opcua-exposure`, `codesys-active`, `tristation`, `profinet-cm`, `vnc`). La lista autoritativa es
`elsereno plugins list`. Cada uno tiene una descripción + puerto
well-known:

| Plugin    | Puerto       | Lo que hace |
|-----------|--------------|-------------|
| modbus    | 502/tcp      | Read Coils (FC 1) + Read Device Identification (FC 43/14) |
| s7        | 102/tcp      | TPKT + COTP Connection Request (TSAP 0x0100/0x0102) |
| enip      | 44818/tcp    | ListIdentity (comando de encapsulación 0x63, sin CIP) |
| bacnet    | 47808/udp    | Who-Is (original-unicast, DNET global, hop count 255) |
| dnp3      | 20000/tcp    | Request Link Status a las direcciones 0..100 (solo capa de enlace, CRC válido) |
| iec104    | 2404/tcp     | TESTFR act (APCI U-format); no envía STARTDT |
| hartip    | 5094/tcp     | Session-Initiate |
| fox       | 1911/tcp     | Hello "fox a 1 -1 fox hello" (el de nmap) → respuesta "fox a 0 …{" |
| atg       | 10001/tcp    | `<SOH>I20100<LF>` (Veeder-Root in-tank inventory) |
| opcua     | 4840/tcp     | HEL Hello → clasifica ACK/ERR/non-UA |
| xot       | 1998/tcp     | X.25 CALL REQUEST (RFC 1613) |
| atmodem   | 9999/tcp     | AT → ATI + AT+CGMI, diccionario de fabricantes |
| **sip**   | 5060/udp     | OPTIONS (solo UDP) → 15 marcas PBX (Asterisk/FreePBX/3CX/…) |
| **iax2**  | 4569/udp     | RFC 5456 NEW → subclase ACCEPT/AUTHREQ/REJECT |
| **pbxhttp** | 443/tcp (solo HTTPS) | GET / a la admin web, 14 marcas |
| **cwmp**  | 7547/tcp     | TR-069 ACS: GET / (sin Inform) → 13 plataformas ACS + CWMP genérico |
| banner    | cualquiera   | lee el banner TCP (sin puerto propio: `scan` lo lanza en todos) |
| mqtt      | 1883/tcp (8883 TLS) | CONNECT anónimo + wildcard + Sparkplug B |
| opcuahttps | 4843/tcp    | OPC UA HTTPS (Part 6): GetEndpoints + postura de seguridad |
| finsudp   | 9600/udp     | Omron FINS Controller Data Read (modelo CJ/CS/CP/NJ/NX) |
| slmp      | 5007/tcp     | MELSEC SLMP (MC 3E) Read CPU Model Name |
| melsoft   | 5007/tcp     | Mitsubishi MELSOFT (GX Works) get-CPU-info, modelo de CPU |
| gesrtp    | 18245/tcp    | GE-SRTP connection init + pista de modelo |
| knxip     | 3671/udp     | KNXnet/IP DESCRIPTION_REQUEST |
| mbustcp   | 10001/tcp    | M-Bus sobre TCP, REQ_UD2 / RSP_UD |
| dlms      | 4059/tcp     | DLMS/COSEM AARQ (wrapper TCP) |
| mms       | 102/tcp      | IEC 61850 MMS (ACSE associate) |
| pcworx    | 1962/tcp     | Phoenix Contact PC Worx init de sesión (respuesta 0x81) |
| proconos  | 20547/tcp    | KW-Software ProConOS enumeración (firma 0xcc) |
| codesys   | 1217/tcp     | CoDeSys V3 magic Block Driver + banner |
| redlion   | 789/tcp      | Red Lion CR3: lectura de los registros de fabricante y modelo |
| twincat   | 48898/tcp    | Beckhoff TwinCAT ADS ReadDeviceInfo |
| s7-exposure | opt-in, sin puerto (usar contra 102) | S7 nivel de protección + identidad (SZL) |
| opcua-exposure | opt-in, sin puerto (usar contra 4840) | OPC UA sesión anónima + walk de tags escribibles |
| codesys-active | opt-in, sin puerto (usar contra 1217) | CoDeSys V3 channel-open; confirma por la trama Block Driver (un banner CoDeSys cuenta, con nota) |
| vnc | opt-in, sin puerto (usar contra 5900) | VNC / RFB: tipos de seguridad antes de credencial; None = sin contraseña |

Los cuatro plugins en negrita se añadieron en v1.3 (PBX
discovery) y v1.4 (CWMP / TR-069).

### 3.1 Modbus

```sh
# Fingerprint + scoring
elsereno scan --input stdin <<< "10.0.0.5:502"

# Postura de scoring (pesos por defecto) para un target
elsereno why 10.0.0.5:502

# Explicar cómo se calcula el score
elsereno explain
```

### 3.2 Siemens S7 (102)

```sh
elsereno scan --plugin s7 --input stdin <<< "10.0.0.6:102"

# El plugin s7 solo envía el COTP Connection Request (TSAP 0x0100 /
# 0x0102) y puntúa el COTP Connection Confirm; no envía Setup Comm ni
# lee firmware, y su cve_exposure es fijo (14). Identidad, firmware y
# nivel de protección: `elsereno s7 probe` o el plugin opt-in
# s7-exposure (SZL 0x0011 + 0x001C para identidad y firmware, más el
# SZL de nivel de protección).
```

### 3.3 EtherNet/IP

```sh
elsereno scan --plugin enip --input stdin <<< "10.0.0.7:44818"

# ListIdentity saca VendorID, DeviceType, SerialNumber, ProductName.
# protocol_risk es fijo (85). Si el ProductName es un módulo Ethernet
# ControlLogix de Rockwell (1756-EN2T / -EN2TR / -EN2TP / -EN2F /
# -EN3TR), cve_exposure sube por CVE-2025-7353 (RCE 9.8, nivel
# catálogo). El 1756-ENBT no entra en la lista afectada y se queda en
# el baseline. El id de la CVE no sale en el finding (core.Finding no
# tiene campo para notas; decisión abierta en TODO-vNext).
```

### 3.4 BACnet/IP (UDP)

```sh
elsereno scan --plugin bacnet --input stdin <<< "10.0.0.8:47808"

# Who-Is unicast (original-unicast al target, DNET global, hop count
# 255). La respuesta I-Am confirma BACnet.
```

### 3.5 DNP3

```sh
elsereno scan --plugin dnp3 --input stdin <<< "10.0.0.9:20000"

# El probe envía Request Link Status (solo capa de enlace) a las
# direcciones 0..100, como el dnp3-info.nse de nmap; cuenta como DNP3
# una cabecera de enlace con CRC válido (PITF-073).
```

### 3.6 IEC 60870-5-104

```sh
elsereno scan --plugin iec104 --input stdin <<< "10.0.0.10:2404"

# TESTFR act (68 04 43 00 00 00). Confirma IEC 104 una respuesta
# U-format o S-format. No envía STARTDT, así que no dice si el
# servidor aceptaría comandos.
```

### 3.7 HART-IP

```sh
elsereno scan --plugin hartip --input stdin <<< "10.0.0.11:5094"

# Session Initiate. Respuesta revela si el gateway HART-IP está
# activo. El fingerprint no va más allá, las commands HART
# viven dentro de TokenPassPDU y necesitan sesión autenticada.
```

### 3.8 Niagara Fox (BMS)

```sh
elsereno scan --plugin fox --input stdin <<< "10.0.0.12:1911"

# La estación no habla hasta que el cliente saluda: el probe envía el
# hello de nmap (fox-info.nse) y la estación contesta
# "fox a 0 -1 fox hello\n{fox.version=…" (PITF-078).
```

### 3.9 ATG Veeder-Root (surtidores)

```sh
elsereno scan --plugin atg --input stdin <<< "10.0.0.13:10001"

# <SOH>I20100<LF> pide "In-tank inventory". Cuenta como ATG una
# respuesta que contenga I20100, IN-TANK o VEEDER (y no sea un eco).
# Con los factores actuales un ATG expuesto puntúa 71 (High), no
# Critical; un puerto sin respuesta ATG queda en 65 (High).
```

### 3.10 OPC UA (v1.1+)

```sh
elsereno scan --plugin opcua --input stdin <<< "10.0.0.14:4840"

# HEL con endpoint URL sintético. El server responde con:
#  - ACK → UA confirmado
#  - ERR → también UA confirmado (server rechazó el endpoint)
#  - bytes non-UA → posible HTTPS u otro servicio en 4840
```

### 3.11 XOT (X.25 sobre TCP, RFC 1613)

```sh
elsereno scan --plugin xot --input stdin <<< "10.0.0.15:1998"

# CALL REQUEST. Respuesta CALL ACCEPTED (PTI 0x0F) → XOT vivo; un
# cierre sin respuesta también deja un finding (bajo). No hay REPL:
# el método existe pero devuelve un error.
```

### 3.12 AT modems (serial + TCP reverse-proxy)

```sh
# Probe TCP (muchos modem-banks exponen AT por telnet)
elsereno fingerprint probe --plugin atmodem --target 10.0.0.16:23

# Serial local: no va por scan (los targets son host:port); el
# acceso a un puerto serie es el backend de marcado del build
# ofensivo (offensive/dial).
```

### 3.13 Banner genérico

```sh
# Catch-all: lee lo que el puerto envíe al conectar. El diccionario de
# fabricantes (vendors.go) aún NO se aplica en el probe, y el texto del
# banner no sale en el finding (decisión abierta en TODO-vNext).
elsereno scan --plugin banner --input stdin <<< "10.0.0.20:2323"
```

### 3.14 SIP / PBX discovery (v1.3+)

```sh
# OPTIONS probe a 5060, solo por UDP (no hay sondeo TCP)
elsereno scan --plugin sip --input stdin <<< "pbx.ejemplo.com:5060"

# Identifica 15 marcas desde las cabeceras Server / User-Agent:
#   Asterisk / FreePBX / 3CX / Cisco UCM / Cisco SIP Gateway /
#   Mitel (+ ShoreTel) / Avaya (+ IP Office) / Yeastar /
#   Grandstream / Fanvil / Yealink / Kamailio / OpenSIPS /
#   FreeSWITCH / SER.
# Scoring tiers: 90 attack-ripe (Asterisk/FreePBX/3CX);
# 85 enterprise (Cisco UCM / Avaya / Mitel); 80 SOHO (Yeastar /
# Grandstream / Fanvil / Yealink); 75 proxy/gateway;
# 70 SIP-unknown-vendor.
#
# `auth_state` baja a 50 si el servidor responde 401 Unauthorized
# con Digest challenge.
```

### 3.15 IAX2, Asterisk binary protocol (v1.3+)

```sh
# NEW frame → clasifica la respuesta por subclase
elsereno scan --plugin iax2 --input stdin <<< "pbx.ejemplo.com:4569"

# Subclases que confirman IAX2 (protocol_risk=90, Asterisk-
# specific PBX disclosure):
#   ACCEPT, el remote aceptó nuestra call (se envía HANGUP
#             inmediatamente para no dejar dialog colgado)
#   AUTHREQ, pide auth (auth_state baja a 50)
#   REJECT, aceptó la llegada pero rehúsa
#   HANGUP, cerró al vuelo
#   PING / PONG / REG*: todos confirman IAX2
#
# Mini-frames (audio) y frames no-IAX se descartan; bytes HTTP
# que coincidan con mini-frame-encoding se filtran por length
# sanity guard (real mini-frames son exactamente 4 bytes).
```

### 3.16 PBX HTTP admin-UI (v1.3+)

```sh
# Probe a la admin web (HTTPS por defecto, self-signed tolerado)
elsereno scan --plugin pbxhttp --input stdin <<< "pbx.ejemplo.com:443"

# Solo HTTPS y solo GET /: en un puerto de admin en HTTP plano
# (80 / 8080 / 8088) no hay finding, y `scan` solo lo lanza en el 443;
# otro puerto HTTPS (5001 / 8443) va por
#   elsereno fingerprint probe --plugin pbxhttp --target pbx.ejemplo.com:8443
#
# Reconoce 14 plataformas PBX vía cabeceras y body: FreePBX, PBXact (Sangoma), 3CX, Yeastar (+ NeoGate +
# Linkus), Cisco UCM, Avaya (IP Office / Aura / Communication
# Manager), Mitel (+ ShoreTel + MiCollab), Grandstream (+ UCM6
# + GXP + GXW), Fanvil, Yealink (+ SIP-T), Asterisk HTTP
# Manager, Switchvox (Digium), Elastix, FreeSWITCH.
#
# Heurística "PBX-likely": cuando ningún brand matchea pero el
# body menciona pbx / phone system / sip server / voip admin /
# extension → protocol_risk sube a 70 para que el finding no
# pase desapercibido.
#
# Default: InsecureSkipVerify=true, PBX default installs
# shippean certificados self-signed siempre; la alternativa
# sería no poder fingerprintear el 80 % de los PBXes en
# producción. El probe NO transmite credenciales, solo lee la
# página de login.
```

### 3.17 CWMP / TR-069 (v1.4+)

```sh
# Fingerprint de ACS en 7547/tcp: un GET / con SOAPAction vacío. NO
# envía un Inform: un Inform registraría un dispositivo falso en el ACS.
elsereno scan --plugin cwmp --input stdin <<< "acs.ejemplo.com:7547"

# Reconoce 13 plataformas ACS (Auto-Configuration Servers) por
# cabeceras y cuerpo: GenieACS / FreeACS / Axiros / Nokia Altiplano /
# Huawei FusionHome / Broadcom BroadWorks-ACS / Cisco Prime / ADB /
# interaCMS / Netopia (Motorola, ARRIS) / create-net / el simulador
# Friendly TR-069 / un marcador OpenACS, más un CWMP genérico.
#
# TR-069 es el protocolo estándar de gestión remota de CPE
# (Customer Premises Equipment, routers, ONTs, STBs...).
# Un ACS público es una superficie enorme: una RCE en el ACS
# da control remoto sobre MILES de dispositivos end-user. De
# ahí el protocol_risk alto por defecto.
```

---

## 4. Scoring + triage

```sh
# Explica los 6 factores (ADR-006) y sus pesos
elsereno explain

# Mostrar el YAML embebido (pesos + umbrales)
elsereno scoring show

# Triage: agrupa findings por quick-win / strategic / utility / routine
elsereno triage --from-file findings.ndjson
```

Los pesos por defecto:
- `protocol_risk` 25 %
- `exposure` 20 %
- `auth_state` 20 %
- `capability` 15 %
- `impact_class` 10 %
- `cve_exposure` 10 %

Severity thresholds: critical ≥ 80, high ≥ 60, medium ≥ 40, low ≥ 20.

---

## 5. API HTTP

Endpoints de lectura (default build):

```sh
# Lista de plugins registrados
curl http://127.0.0.1:8787/api/v1/plugins | jq

# Pesos de scoring en memoria
curl http://127.0.0.1:8787/api/v1/scoring | jq

# Salud / readiness
curl http://127.0.0.1:8787/api/v1/health
curl http://127.0.0.1:8787/readyz   # 503 si la DB está caída

# OpenAPI spec (código como fuente de verdad)
curl http://127.0.0.1:8787/api/v1/openapi.yaml > openapi.yaml

# SSE live feed (v1.1+)
curl -N http://127.0.0.1:8787/api/v1/stream

# Paneles DB (v1.2+; requiere DATABASE_URL)
curl 'http://127.0.0.1:8787/api/v1/findings?severity=high&limit=50' | jq
curl 'http://127.0.0.1:8787/api/v1/runs?limit=20' | jq
curl http://127.0.0.1:8787/api/v1/triage | jq

# Revisión y postura (desde el 08-12-2026; requiere DATABASE_URL)
curl http://127.0.0.1:8787/api/v1/reviews/pending | jq
curl http://127.0.0.1:8787/api/v1/posture | jq
curl -X POST http://127.0.0.1:8787/api/v1/findings/<uuid>/review \
    -H 'X-Operator: alice' -H 'Content-Type: application/json' \
    -d '{"status":"fixed","reason":"parche aplicado","proposal_id":1}'
```

Las propuestas las escribe un asistente por `elsereno mcp serve`; la
decisión es del operador (rol operator con OIDC; 401 sin identidad) y
queda en una tabla de solo inserción (migración 00023). Desde el
17-12-2026 la decisión puede llevar `basis` y `evidence`, y `GET
/api/v1/reviews/exploitability` ordena lo abierto por fiabilidad,
equipos expuestos e importancia (`docs/MANUAL.md`, *Explotabilidad
medida*).

Panel admin + self-audit:

```
http://127.0.0.1:8787/admin/security
```

Muestra el estado de los controles de seguridad (vault,
audit chain, CSRF, redaction, subprocess allowlist, scope,
escrituras del build por defecto, sandbox seccomp, canary
webhook, backup cifrado). Desde el 16-10-2026 dice qué está
activo y qué no: el scope solo con `--scope`; el write-ban de
los proxies por defecto, sin comando que lo sirva; el canary, la
clave CSRF, el redaction hook y la allowlist de subprocesos, como
código sin conectar (contra peticiones de otras webs está la guarda del
navegador, PITF-092); y el sandbox, solo en el build offensive.

---

## 6. Casos ofensivos (build `-tags offensive`)

**Requisitos**:
1. Binario construido con `-tags offensive` (release: `elsereno-offensive`).
2. Vault desbloqueado (para derivar tokens).
3. Triple confirmación: `--accept-writes`, `--confirm-target`, `--confirm-token`.
4. (Si dial) números > 3 dígitos. Hoy `dial` no marca: `validate` valida un número, `batch` y `wardial` validan, clasifican y auditan listas; registrar intención de entrega exige `--dial-allowed`.

### 6.1 Modbus write, dos modos

Modbus es el único plugin ofensivo con dos modos de operación
porque su CLI original (v1.2) era per-request, no per-session:

#### 6.1.1 Per-request (v1.2, todavía suportado)

```sh
# Paso 1: dry-run (calcula token esperado)
elsereno-offensive write modbus dry-run \
  --target 10.0.0.5:502 --unit 1 --address 100 --value 1234

# Output:
#   Category:     write
#   Protocol:     modbus
#   Operation:    write_single_register
#   PayloadHash:  a1b2c3…
#   Token:        9f8e7d… (HMAC sobre mutation con vault key)

# Paso 2: envío real con los tres flags
elsereno-offensive write modbus send \
  --target 10.0.0.5:502 --scope ./scope.yaml --unit 1 --address 100 --value 1234 \
  --accept-writes \
  --confirm-target 10.0.0.5:502 \
  --confirm-token 9f8e7d… \
  --vault-passphrase-file ~/.elsereno/dev.pp

# La fila de audit queda en ~/.elsereno/audit.jsonl
elsereno audit verify-file
```

#### 6.1.2 Proxy-session (v1.9+, simétrico con sip/iax2/pbxhttp/opcua/bacnet)

```sh
# Dry-run: genera el confirm-token para una sesión de proxy
# listen con allowlist de function-codes
elsereno-offensive write modbus proxy-dry-run \
  --target 10.0.0.5:502 \
  --function 6 --function 16 \
  --vault-passphrase-file ~/.elsereno/dev.pp \
  --emit-allow-file /etc/elsereno/modbus-gate.yaml

# Lanzar el proxy con el YAML
elsereno-offensive proxy listen \
  --allow-file /etc/elsereno/modbus-gate.yaml --scope ./scope.yaml \
  --listen 127.0.0.1:15020 \
  --accept-writes --confirm-target 10.0.0.5:502 \
  --confirm-token <hex> --vault-passphrase-file ~/.elsereno/dev.pp
```

Para tightening por unit + address-range, v1.12 chunk 4 añadió
la forma estructurada `--write unit=N;fc=M;start=A;end=B`
con round-trip lossless al `--emit-allow-file`. Los flags
legacy `--unit`/`--address-from`/`--address-to` siguen
soportados y se materializan internamente como entradas
`writes:` estructuradas; ya no hay emit-guard que los rechace
contra `--emit-allow-file`.

### 6.2 Exploit CVE (catálogo reducido)

```sh
# Ver CVEs disponibles (el id va en mayúsculas, tal como lo lista)
elsereno-offensive exploit list

# CVE-2015-5374  (Siemens SIPROTEC 4 / Compact EN100, DoS por UDP/50000)
# CVE-2019-10953 (CIP ListIdentity con Length 0xFFFF, DoS por TCP/44818)

elsereno-offensive exploit show CVE-2015-5374
elsereno-offensive exploit dry-run --cve CVE-2015-5374 --target 10.0.0.6:50000

elsereno-offensive exploit run \
  --cve CVE-2015-5374 --target 10.0.0.6:50000 --scope ./scope.yaml --proto udp \
  --accept-writes --confirm-target 10.0.0.6:50000 --confirm-token … \
  --vault-passphrase-file ~/.elsereno/dev.pp
```

`exploit show` imprime los bytes (18 para CVE-2015-5374) y `dry-run`
el `PayloadHash`, el SHA-256 de esos bytes
(`9b59ba690a7dd3fc…` para CVE-2015-5374; no depende del target, el
token sí). `exploit run` construye el payload **una sola vez**: el
hash que comprueba el token y que queda en la fila de auditoría es el
de los mismos bytes que salen por el socket, y el módulo no conserva
referencia a ellos. Antes de abrir conexión, `run` rechaza un payload
vacío o de más de 4096 bytes (`exploits.MaxPayloadBytes`), un token
que no corresponde a ese CVE, target y payload, un fallo al escribir
la auditoría y una cancelación (Ctrl-C) anterior a la entrega. Si la
cancelación llega mientras se audita la autorización, la fila
`offensive_allowed` queda escrita y no se envía nada.

### 6.3 Harvest (descubrir credenciales débiles)

Probers: Telnet, FTP, HTTP-Basic, SNMPv1/v2c (community strings).

Un protocolo y un objetivo por ejecución; prueba la lista de
credenciales por defecto y escribe `HIT` o `NO-HIT`. No guarda nada en
el vault: si hay acierto, imprime el `creds store` que lo guardaría.

```sh
elsereno-offensive harvest snmp --target 10.0.0.9:161
elsereno-offensive harvest http-basic --target 10.0.0.5:80

# Guardar a mano una credencial encontrada (pide passphrase y valor):
elsereno-offensive creds store snmp-10.0.0.9:161
elsereno-offensive creds list
elsereno-offensive creds show snmp-10.0.0.9:161 --reveal   # el reveal aún no va a la cadena de auditoría
```

### 6.4 Dial individual (un número)

```sh
# Validación sin dialar (gate: ≤3 dígitos + scope.blocked_numbers)
elsereno-offensive dial validate --number "+34 91 123 4567"

# Batch wardial (v1.1 chunk 8), clasifica + audita cada número
cat > nums.txt << 'EOF'
# target list
+34 91 123 4567
+34 91 987 6543
# números peligrosos, el guard los refusa
112
555 1234
EOF

elsereno-offensive dial batch \
  --numbers-file nums.txt --scope scope.yaml --disposition preview

# Output:
#   wardial batch, 4 numbers classified:
#     allow:   2
#     short:   1 (≤3-digit hard block)
#     blocked: 1 (scope.blocked_numbers)
#   audit chain appended to: ~/.elsereno/audit.jsonl
```

### 6.5 Proxy write-gated (v1.5+, CLI `proxy listen`)

Desde v1.5.0 todos los write-gates son ejecutables inline con
un único verbo. Soporta **6 plugins**: modbus, opcua, sip,
iax2, pbxhttp, bacnet.

#### 6.5.1 Generar allow-file YAML + confirm-token (v1.7+ emit)

El patrón canónico es `write <plugin> dry-run --emit-allow-file`:
genera el YAML Y el confirm-token en una sola llamada.

```sh
# SIP, permitir sólo INVITE + REGISTER
elsereno-offensive write sip dry-run \
  --target 10.0.0.20:5060 \
  --method INVITE --method REGISTER \
  --vault-passphrase-file ~/.elsereno/vault.pp \
  --emit-allow-file /etc/elsereno/sip-gate.yaml

# Output:
#   Protocol:     sip
#   Target:       10.0.0.20:5060
#   Allowed:      INVITE, REGISTER
#   Always-safe:  OPTIONS, ACK, BYE, CANCEL, PRACK
#   PayloadHash:  0faed99d…
#   ConfirmToken: <hex-de-32-bytes>   ← para el --confirm-token del proxy
#
#   allow-file written to: /etc/elsereno/sip-gate.yaml (0600)
#   next: elsereno proxy listen --allow-file /etc/elsereno/sip-gate.yaml --scope <scope.yaml> --accept-writes ...
```

Dry-runs disponibles:
- `write sip dry-run --target H:P --method <M>…`
- `write iax2 dry-run --target H:P --subclass <S>…`
  (subclases gated: NEW / REGREQ / AUTHREP / ACCEPT)
- `write pbxhttp dry-run --target H:P --allow METHOD:/path`
- `write opcua dry-run --target H:P --service <N> [--node-id ns=N;i=M]`
  (con `--node-id` activa el gate per-NodeId de v1.6)
- `write bacnet dry-run --target H:P --service-choice <N>`
- `write modbus dry-run …` (única que sigue el patrón viejo,
  per-request; proxy-session dry-run es v1.9 carry-over)

#### 6.5.2 Lanzar el proxy con el YAML

```sh
elsereno-offensive proxy listen \
  --allow-file /etc/elsereno/sip-gate.yaml --scope ./scope.yaml \
  --listen 127.0.0.1:5060 \
  --accept-writes \
  --confirm-target 10.0.0.20:5060 \
  --confirm-token <el-hex-del-dry-run> \
  --vault-passphrase-file ~/.elsereno/vault.pp
```

El cliente SIP (softphone, AMI, etc.) se conecta a
`127.0.0.1:5060`. El proxy:
- Siempre permite OPTIONS / ACK / BYE / CANCEL / PRACK.
- Permite INVITE + REGISTER (vienen en el allowlist).
- Rechaza cualquier otro con `SIP/2.0 405 Method Not Allowed`
  y cabecera `Allow:` listando los permitidos.
- La respuesta del upstream vuelve al cliente transparente.

#### 6.5.3 Refusal codes por protocolo

Cada gate emite un rechazo en el wire del protocolo original
(no TCP RST, para que el cliente lo parsee limpiamente):

| Plugin  | Código / estructura de rechazo |
|---------|-------------------------------|
| modbus  | Exception 0x01 ILLEGAL_FUNCTION |
| opcua   | UA ServiceFault con StatusCode `BadUserAccessDenied` (0x80100000) |
| sip     | `SIP/2.0 405 Method Not Allowed` + `Allow:` header |
| iax2    | IAX2 HANGUP frame al client's SrcCallNum |
| pbxhttp | HTTP 405 (método) o HTTP 403 (path mismatch) |
| bacnet  | BACnet Abort-PDU con reason `security-error` |

#### 6.5.4 Flags alternativos sin YAML (comandos largos)

Si prefieres no usar `--allow-file`, todos los flags están en
la CLI directa:

```sh
# equivalente al ejemplo SIP de arriba
elsereno-offensive proxy listen \
  --plugin sip \
  --target 10.0.0.20:5060 --scope ./scope.yaml \
  --method INVITE --method REGISTER \
  --listen 127.0.0.1:5060 \
  --accept-writes --confirm-target 10.0.0.20:5060 \
  --confirm-token <hex> --vault-passphrase-file ~/.elsereno/vault.pp
```

#### 6.5.5 SIP INVITE destination prefix allowlist (v1.9+)

La gate SIP método-nivel de v1.4 dejaba pasar cualquier INVITE
mientras el método estuviera permitido. v1.9 añade una
segunda capa opcional: allowlist de prefijos en el URI de
destino. Caso de uso típico: operator que corre ElSereno como
trunk SIP entre un PBX tenant y un upstream carrier y quiere
permitir solo llamadas a ciertos prefijos E.164 (bloqueando
+900 premium-rate, +883 satellite, etc.).

```sh
# dry-run: permite INVITE + REGISTER, pero sólo a +34 / +44
elsereno-offensive write sip dry-run \
  --target 10.0.0.20:5060 \
  --method INVITE --method REGISTER \
  --to-prefix "+34" --to-prefix "+44" \
  --vault-passphrase-file ~/.elsereno/dev.pp \
  --emit-allow-file /etc/elsereno/sip-gate.yaml

# Output:
#   Protocol:     sip
#   Target:       10.0.0.20:5060
#   Allowed:      INVITE, REGISTER
#   Always-safe:  OPTIONS, ACK, BYE, CANCEL, PRACK
#   ToPrefixes:   +34, +44
#   PayloadHash:  ...
#   ConfirmToken: <hex>
```

YAML emitido con `to_prefixes:` estructural (round-tripeable):

```yaml
plugin: sip
target: 10.0.0.20:5060
methods:
  - INVITE
  - REGISTER
to_prefixes:
  - "+34"
  - "+44"
```

Comportamiento del gate:

| Request                              | Gate verdict |
|--------------------------------------|-------------|
| `INVITE sip:+34600123@pbx`           | PASA (prefix match) |
| `INVITE sip:+44207555@pbx`           | PASA (prefix match) |
| `INVITE sip:+900555@pbx`             | REFUSED → 403 Forbidden + `X-Elsereno-Gate-Reason: INVITE destination not in To-URI prefix allowlist` |
| `INVITE sip:201@pbx` (extensión)     | REFUSED (no matchea +34 ni +44) |
| `REGISTER sip:pbx SIP/2.0`           | PASA (la allowlist de prefixes solo gatea INVITE) |
| `OPTIONS sip:pbx SIP/2.0`            | PASA (always-safe) |

Nota: la lista de prefijos solo aplica a INVITE. REGISTER,
MESSAGE, SUBSCRIBE, etc. NO se ven afectados, esos métodos
siguen con el gate método-nivel únicamente.

#### 6.5.6 SIP REGISTER AOR allowlist (v1.10+, anti-registration-hijack)

El gemelo del INVITE prefix gate: mientras ese controla **dónde**
pueden ir las llamadas, el AOR allowlist controla **quién** puede
registrar un binding para recibirlas. Sin él, si un atacante
consigue las creds SIP de `alice@pbx` (phishing, WiFi sniff,
endpoint comprometido) puede registrar a `admin@pbx` apuntando a
su IP y secuestrar las llamadas entrantes al AoR legítimo.

```sh
# dry-run: permite REGISTER pero sólo para dos AoRs concretos
elsereno-offensive write sip dry-run \
  --target 10.0.0.20:5060 \
  --method REGISTER \
  --aor "sip:alice@pbx.ejemplo.com" \
  --aor "sip:bob@pbx.ejemplo.com" \
  --vault-passphrase-file ~/.elsereno/dev.pp \
  --emit-allow-file /etc/elsereno/sip-register-gate.yaml

# Output:
#   Protocol:     sip
#   Target:       10.0.0.20:5060
#   Allowed:      REGISTER
#   Always-safe:  OPTIONS, ACK, BYE, CANCEL, PRACK
#   ToPrefixes:   (none, INVITE destination not constrained)
#   AORs:         sip:alice@pbx.ejemplo.com, sip:bob@pbx.ejemplo.com
#   PayloadHash:  ...
#   ConfirmToken: <hex>
```

YAML emitido con `aors:` estructural (round-tripeable):

```yaml
plugin: sip
target: 10.0.0.20:5060
methods:
  - REGISTER
aors:
  - sip:alice@pbx.ejemplo.com
  - sip:bob@pbx.ejemplo.com
```

Comportamiento del gate:

| Request                                     | Gate verdict |
|---------------------------------------------|-------------|
| `REGISTER` con `To: <sip:alice@pbx…>`       | PASA (exact AOR match) |
| `REGISTER` con `To: <sips:Alice@PBX.…>`     | PASA (canonicalise: scheme strip + host lowercase) |
| `REGISTER` con `To: <sip:admin@pbx…>`       | REFUSED → 403 + `X-Elsereno-Gate-Reason: AOR not in session allowlist (REGISTER hijack guard)` |
| `REGISTER` con `To:` vacío o malformado     | REFUSED (fail-closed) |
| `INVITE sip:+34600@carrier`                 | PASA (AOR list solo gatea REGISTER) |
| `OPTIONS sip:pbx SIP/2.0`                   | PASA (always-safe) |

Match es **exacto** (no prefix) a propósito: un attacker que pase
`alice.evil@pbx…` por tu allowlist NO debería pasar también
`alice@pbx…`. La canonicalisación:

- Strip `<...>` angle brackets
- Strip `;tag=...` URI parameters
- Strip `sip:` / `sips:` / `tel:` scheme
- Lowercase el host (el user-part preservado case-sensitive per
  RFC 3261 §19.1.1)

Se puede combinar con `--to-prefix` en el mismo dry-run, ambas
gates coexisten:

```sh
elsereno-offensive write sip dry-run \
  --target pbx.ejemplo.com:5060 \
  --method INVITE --method REGISTER \
  --to-prefix "+34" --to-prefix "+44" \
  --aor "sip:alice@pbx.ejemplo.com" \
  --vault-passphrase-file ~/.elsereno/dev.pp \
  --emit-allow-file /etc/elsereno/sip-full-gate.yaml
# INVITE gatea por prefix; REGISTER gatea por AOR; el YAML lleva
# ambos bloques.
```

#### 6.5.7 OPC UA per-NodeId (v1.6+)

El gate de OPC UA puede filtrar WriteRequests no sólo por
TypeID sino también por NodeId del primer WriteValue:

```sh
# dry-run: permite WriteRequest (673) sólo contra ns=2;i=42
elsereno-offensive write opcua dry-run \
  --target plc.ejemplo.com:4840 \
  --service 673 \
  --node-id "ns=2;i=42" \
  --vault-passphrase-file ~/.elsereno/vault.pp \
  --emit-allow-file /etc/elsereno/opcua-gate.yaml

# Comportamiento del gate:
#   WriteRequest contra ns=2;i=42        → PASA
#   WriteRequest contra ns=2;i=99        → REFUSED (ServiceFault)
#   WriteRequest con NodeId encoding raro (String/Guid/ByteString)
#   cuando AllowedNodeIDs está activo    → REFUSED (fail-closed)
#   ReadRequest contra cualquier NodeId  → PASA siempre (reads no gatean)
```

Esto es lo que cierra el caso de uso "permitir al HMI escribir
sólo a la variable de setpoint durante una ventana de cambio,
pero no a la señal de presión".

#### 6.5.8 CWMP / TR-069 RPC allowlist (v1.11+)

La gate ofensiva para ACS ↔ CPE sobre TR-069. Completa el caso
de uso que v1.4 dejó abierto (fingerprint disponible, sin
gate): operador sentado entre un ACS y su parque de CPEs
permite sólo las SOAP RPCs explícitamente allowlisted.

Las RPCs read-only + protocol-flow (GetParameterNames,
GetParameterValues, GetParameterAttributes, GetRPCMethods,
Inform/InformResponse, TransferComplete, Kicked, Fault)
**pasan siempre**: bloquearlas rompería el ciclo de registro
del CPE.

Las RPCs write-capable (SetParameterValues,
SetParameterAttributes, AddObject, DeleteObject, Reboot,
FactoryReset, Download, Upload, ScheduleInform,
ScheduleDownload, ChangeDUState, CancelTransfer) requieren
allowlist explícita.

```sh
# dry-run: permite sólo SetParameterValues + Reboot
elsereno-offensive write cwmp dry-run \
  --target acs.ejemplo.com:7547 \
  --rpc SetParameterValues --rpc Reboot \
  --vault-passphrase-file ~/.elsereno/vault.pp \
  --emit-allow-file /etc/elsereno/cwmp-gate.yaml

# Output:
#   Protocol:     cwmp
#   Target:       acs.ejemplo.com:7547
#   RPCs:         Reboot, SetParameterValues
#   Always-safe:  GetParameter{Names,Values,Attributes},
#                 GetRPCMethods, Inform{,Response},
#                 TransferComplete, Kicked, Fault (+ non-POST)
#   PayloadHash:  …
#   ConfirmToken: <hex>
```

YAML emitido:

```yaml
plugin: cwmp
target: acs.ejemplo.com:7547
rpcs:
  - Reboot
  - SetParameterValues
```

Comportamiento del gate:

| Request                                                  | Gate verdict |
|----------------------------------------------------------|-------------|
| `POST /` body = `<cwmp:GetParameterValues>…`             | PASA (always-safe) |
| `POST /` body = `<cwmp:SetParameterValues>…`             | PASA (en allowlist) |
| `POST /` body = `<cwmp:Reboot>…`                         | PASA (en allowlist) |
| `POST /` body = `<cwmp:FactoryReset/>`                   | REFUSED → SOAP Fault 9001 "Request denied" + `X-Elsereno-Gate-Reason` header |
| `POST /` body = `<cwmp:Download>…`                       | REFUSED (no en allowlist) |
| `POST /` con SOAPAction pero body vacío (keep-alive)     | PASA (no hay RPC que gatear) |
| `GET /acs/status`                                        | PASA (non-POST; passthrough) |
| `POST /` con `<soapenv:Body><cwmp:Reboot>` (namespace variant) | REFUSED (el parser reconoce soap:/soap-env:/soapenv:) |

Nombres de RPC son **case-sensitive** per TR-069 §A.4:
`SetParameterValues` ≠ `setparametervalues`. El canonicaliser
acepta prefix `cwmp:` o `cwmp-1-2:` copy-pasted de wire
captures, pero case se preserva.

La refusal se emite como HTTP 200 OK + SOAP Fault body con
FaultCode 9001, TR-069 trata errores a nivel RPC como SOAP
Faults, no HTTP errors. Esto permite que el ACS cliente
parsee la negativa limpiamente y la muestre en su GUI como "CPE
returned fault 9001 Request denied" en lugar de un error de
transporte ambiguo.

#### 6.5.9 SIGHUP reload-style exit (v1.15+, supervisor pattern)

`proxy listen` distingue tres señales:

| Señal     | Exit | Semántica |
|-----------|------|-----------|
| SIGINT    | 130  | Clean stop. El supervisor NO reinicia (exit ≠ 0 si se usa systemd `Restart=on-failure`, pero limpio para `Restart=always`). |
| SIGTERM   | 143  | Clean stop, idéntico a SIGINT. |
| **SIGHUP**| **75**| **EX_TEMPFAIL**: el supervisor reinicia. Workflow de reload sin perder allowlist-vivo: |

Workflow operator (systemd / runit / s6):

```sh
# 1. Decide las listas nuevas (el allow-file no se edita a mano: el
#    paso 2 lo regenera desde los flags y lo sobrescribe)

# 2. Re-mint del confirm-token: dry-run no lee el allow-file; se le
#    pasan las listas y escribe el fichero con --emit-allow-file
elsereno-offensive write sip dry-run \
  --target sip.internal:5060 --method INVITE,REGISTER \
  --from-domain internal.pbx --to-prefix +34 \
  --emit-allow-file /tmp/sip-gate.yaml \
  --vault-passphrase-file ~/.elsereno/dev.pp
# → Confirm-token: <NUEVO-hex>
sudo install -m 0600 /tmp/sip-gate.yaml /etc/elsereno/sip-gate.yaml

# 3. Guarda el token en un fichero 0600 que la unit lee con
#    --confirm-token-file (no --confirm-token: se ve en ps)
printf '%s\n' '<NUEVO-hex>' | sudo install -m 0600 /dev/stdin /etc/elsereno/sip-gate.token

# 4. Trigger reload
sudo systemctl kill -s SIGHUP elsereno-sip-gate.service
# → exit 75; systemd ve EX_TEMPFAIL; reinicia con la nueva config
```

Configuración recomendada de unit systemd:

```ini
[Service]
Restart=always
RestartPreventExitStatus=0   # exit 0 (SIGINT/SIGTERM) NO reinicia
# exit 75 (SIGHUP / EX_TEMPFAIL) sí reinicia → reload
```

Se eligió el patrón "supervisor restart" en lugar de in-process
reload porque el confirm-token actual está derivado del hash
del allowlist; cambiar el allowlist en caliente invalidaría el
token vivo y forzaría una repentina re-autorización. La variante
in-process (token-generation cookie scheme) es backlog v1.16+.

#### 6.5.10 CWMP TransferComplete observer (v1.15+)

Cierra el loop de v1.12 chunk-10 firmware-pin: cuando autorizas
una RPC `Download` con `--firmware url=...;sha256=...`, el ACS
le pide al CPE que se descargue + flashee la imagen. El CPE
luego reporta el outcome con `TransferComplete`. v1.15 añade un
observer pasivo en el gate que parsea ese envelope CPE → ACS y
emite una línea structured log a stderr:

```
2026-04-26T22:00:00Z level=info msg=cwmp_transfer_complete
  target=acs.example:7547 status=ok command_key=fw-update-1
  fault_code=0 fault_string=
  start=2026-04-26T21:55:00Z complete=2026-04-26T22:00:00Z
```

Cuando el CPE reporta fault (`status=fault`, `fault_code=9010`
"DownloadFailure" / `9011` "MD5Hash mismatch" / `9012`
"DownloadTimeout"), el observer lo señala. Útil para:

- Correlar la autorización Download con su resultado real
  (la chain de audit ya lleva el token de Download autorizado;
  el observer cierra con el outcome).
- Detectar inestabilidad del parque CPE (muchos fault_code=9012
  = upstream bandwidth saturada).
- Tarjetar firmware-corrupción on-wire (fault_code=9011 +
  CommandKey conocido).

**Implementación**: el observer es opt-in via
`WriteGatedHandler.OnTransferComplete` callback. La CLI default
(`elsereno-offensive proxy listen --plugin cwmp`) registra el
observer que escribe a stderr. Para uso programático (operator
ACS-side wrapping):

```go
import "local/elsereno/offensive/write/cwmp"

handler.OnTransferComplete = func(ctx context.Context, fields cwmp.TransferCompleteFields) {
    if !fields.IsSuccess() {
        // emit alert / SIEM / pager
    }
    // ... custom audit decoration ...
}
```

La SHA-256 mismatch audit (correlar el TransferComplete con la
entrada audit del Download autorizado y emitir un evento
explícito si la firmware reportada NO matchea la pin) es
backlog v1.16+, la primera mitad (parser + observer) ya
está cableada.

### 6.6 Sandbox seccomp-bpf (Linux)

Todos los verbs ofensivos instalan un filtro BPF por-perfil
antes del I/O network:

- `exploit`: bloquea execve/execveat/fork/clone3/ptrace/bpf/
  init_module/unshare/mount/setns/reboot + kexec + pivot_root.
- `harvest`: exploit base + bloqueo de file mutators
  (unlink, truncate, rename, chmod, mknod, …).
- `dial`: exploit base + bloqueo de network openers
  (socket, connect, bind, listen, sendto, …).

En macOS el sandbox degrada a `Kind: unavailable` + audit
`offensive_sandbox: available=false`.

---

## 7. Detection (caso defensivo, cómo lo detecta el blue team)

El red team corre ElSereno contra tu red; qué deja en logs:

### 7.1 Firma a nivel Modbus (FC + unit + address pattern)
```
src=10.0.0.100 dst=plc.internal:502
pattern: TCP SYN + TCP PSH with Modbus MBAP header (txID incrementing)
     + FC 0x01/0x03 (read coils/regs) on unit 1, address 0
response: normal device identification (FC 0x2B / subcode 14)
```
Alerta en Suricata:
```
alert tcp $EXTERNAL_NET any -> $HOME_NET 502 ( \
  msg:"ICS Modbus read from external"; \
  flow:to_server,established; \
  content:"|00 2B 0E|"; offset:7; depth:3; \
  sid:1000001; rev:1;)
```

### 7.2 Firma a nivel OPC UA HEL
```
src=attacker dst=plc:4840
pattern: TCP PSH with bytes "HEL" at offset 0, endpoint URL
         contains "opc.tcp://" + target's own IP
```
Zeek script:
```
event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count,
                 ack: count, len: count, payload: string) {
    if ( |payload| >= 3 && payload[0:3] == "HEL" && c$id$resp_p == 4840/tcp )
        NOTICE([$note=OPCUA::ProbeSeen, $conn=c]);
}
```

### 7.3 Firma a nivel Veeder-Root
```
pattern: ASCII "<SOH>I20100" o variantes "I20200", "I20300", "V20100"
response: envuelve líneas con tankID, inventory, alarm codes
```

### 7.4 Signaling de writes hostiles

- Modbus FC 5/6/15/16/22/23 desde fuentes externas al cuadro de
  HMIs → **alerta crítica**.
- S7 ROSCTR 0x01 con function_code 0x04 (PLC control → STOP) → alerta.
- DNP3 app FC 0x05/0x06 (DirectOperate) desde subnet no-master → alerta.
- IEC-104 I-frame con ASDU type 45-51 → alerta.

### 7.5 Dashboard como receptor de detection

No existe: ElSereno no ingiere eventos CEF ni syslog de otras
herramientas (ninguna entrada de `scan` los acepta). La integración va
en el otro sentido: ElSereno produce NDJSON y eventos de auditoría
(`audit export --format cef|syslog`) que tu SIEM recoge.

---

## 8. Backup + restauración

Backup cifrado del vault (solo `vault.v1.bin`; ni config ni audit):

```sh
# Cifrado AES-GCM con una clave derivada de la master del vault
elsereno backup create --out backup-2026-04-22.elsb

# Restore: solo donde el vault original existe (no recupera un vault
# perdido; para eso copia vault.v1.bin, MANUAL §20, PITF-093)
install -d -m 0700 /tmp/restored   # --to tiene que existir
elsereno backup restore --in backup-2026-04-22.elsb --to /tmp/restored
```

Audit chain:
```sh
elsereno audit verify-file       # valida ~/.elsereno/audit.jsonl
elsereno audit export > audit-export.ndjson   # firmar aparte, p. ej. gpg --detach-sign
```

**Audit cross-process flock (v1.15+)**: dos procesos ElSereno
escribiendo simultáneamente a `~/.elsereno/audit.jsonl` (típico
si corres `serve` + `proxy listen` en la misma workstation)
ya no rompen la chain. El writer adquiere `flock(LOCK_EX)`
antes de cada `Append` / `appendVerbatim` y resume el tail
desde el latest hash bajo el lock. Linux + macOS via
`golang.org/x/sys/unix.Flock`. Windows: `flock_windows.go` es
stub (Windows support es backlog v1.16+).

---

## 9. Arquitectura (bird's-eye)

```
        ┌──────────────┐       ┌──────────────┐
        │  Input       │       │  Output      │
        │ shodan/censys│       │ ndjson/csv   │
        │  nmapxml/txt │       │ html/cef     │
        └──────┬───────┘       │ syslog/webhk │
               │               │ jira/ghissue │
               ▼               └──────┬───────┘
        ┌──────────────┐              ▲
        │   Scanner    │              │
        │  concurrency │              │
        │  rate + retry│              │
        └──────┬───────┘              │
               │                      │
               ▼                      │
        ┌──────────────┐  ┌──────────────┐
        │  Protocol    │  │  Scoring     │
        │  Plugin *13  │─▶│  factors×6   │
        └──────┬───────┘  └──────┬───────┘
               │                 │
               ▼                 ▼
        ┌──────────────┐  ┌──────────────┐
        │  Findings    │  │  Audit chain │
        │ INSERT x fila│  │ audit.jsonl  │
        └──────┬───────┘  └──────┬───────┘
               │                 │
               └────────┬────────┘
                        ▼
                 ┌──────────────┐
                 │  Dashboard   │
                 │  SSE stream  │
                 │ /api/v1/*    │
                 └──────────────┘
```

---

## 10. Troubleshooting frecuente

### 10.1 `vault: bad passphrase`
Reintentarlo; no hay recuperación (por diseño ADR-018). Para
instalación en máquina nueva: copia `vault.v1.bin` de la máquina vieja
(o de su copia) y ábrelo con la misma passphrase (MANUAL §20). Sin esa
copia solo queda `vault init` de cero y volver a guardar cada
credencial: `backup restore` no recupera un vault perdido (PITF-093).

### 10.2 `serve: CSRF key: HKDF failed`
El vault no está desbloqueado. `elsereno vault unlock` antes.

### 10.3 Dashboard sin estilos
Indica que tu navegador está bloqueando el inline `<style>` por
CSP. Desde v1.1 chunk 4a (y v1.2 en `/admin/security`) el nonce
está cableado. Si ves esto, tu binario es viejo, actualiza.

### 10.4 `/readyz` devuelve 503
Postgres caído. `docker compose ps db` para ver el estado, o
desconfigura `DATABASE_URL` si quieres correr sin DB.

### 10.5 `audit: ErrChainBroken`
Alguien (o algo) tocó el fichero `~/.elsereno/audit.jsonl`. Esto
es grave: la cadena hash ya no valida. Procedimiento:
1. `cp ~/.elsereno/audit.jsonl audit-corrupt.jsonl.bak`
2. Investigar quién modificó (mtime, zfs snapshots, etc.)
3. Si el operador quiere seguir: hoy no hay comando que reinicie la
   cadena (`audit compact`, que insertaría un rebase marker, sale con
   69: el escritor está pendiente). Archiva el fichero corrupto y
   empieza uno nuevo; deja constancia fuera de la cadena.

---

## 11. Enlaces

- Repo: https://github.com/RobinR00T/elSereno
- Releases: https://github.com/RobinR00T/elSereno/releases
- SECURITY.md: políticas de vulnerability disclosure
- LEGAL.md: condiciones de uso + dual-use warning
- NON-GOALS.md: qué NO hace ElSereno (para evitar malentendidos)
- ADRs: .context/decisions/ en el repo (042 = seccomp, 040 = write-gate, 039 = triple-confirm)

---
