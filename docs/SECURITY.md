# ElSereno, security model

Resumen del modelo de seguridad para el operador de SOC,
auditor de compliance, o threat-modeller que necesita
entender qué garantiza el binario y dónde están sus límites.

> Este documento describe el modelo **vigente** (v1.88).
> Para decisiones de diseño detalladas, ver
> `.context/decisions/*.md` (ADRs); para anti-patrones
> identificados, `.context/pitfalls.md`.

---

## Índice

1. [Boundary del proceso](#1-boundary)
2. [Vault: claves + credenciales](#2-vault)
3. [Audit chain (tamper-evidence)](#3-audit-chain)
4. [TLS + bind policy](#4-tls--bind-policy)
5. [Subprocess (PITF-022): execve via SafeCommand](#5-subprocess)
6. [Secret-transport policy (PITF-032)](#6-secret-transport-policy)
7. [Reproducible builds + supply-chain](#7-supply-chain)
8. [Write-gates (offensive build)](#8-write-gates-offensive-build)
9. [Scope enforcement](#9-scope-enforcement)
10. [Network reach + sandbox](#10-sandbox)
11. [Hardening checklist (prod)](#11-hardening-checklist)
12. [Reporting vulnerabilities](#12-reporting)

---

## 1. Boundary

Un proceso `elsereno` actúa sobre tres capas:

```
                ┌────────────────────────────────┐
                │      OPERATOR (interactive)    │
                │  vault passphrase (TTY/file)   │
                └────────────┬───────────────────┘
                             │
                             ▼
                ┌────────────────────────────────┐
                │      ELSERENO PROCESS          │
                │  ┌──────────┐  ┌──────────┐    │
                │  │ vault    │  │ audit    │    │
                │  │ memguard │  │ chain    │    │
                │  │ AES-GCM  │  │ HMAC     │    │
                │  └──────────┘  └──────────┘    │
                └────────────┬───────────────────┘
                             │
                             ▼
                ┌────────────────────────────────┐
                │   NETWORK (targets + DB)       │
                │   TCP probes + optional pg     │
                └────────────────────────────────┘
```

Garantías de boundary:

- **El operador es el único trust anchor**. La passphrase
  del vault no se persiste en disco salvo en un archivo
  0600 explícito (`--vault-passphrase-file`). No hay
  recuperación si se pierde.
- **Vault unlock-once**: dentro de un proceso que abre el
  vault (`serve`, el runtime offensive), la master key vive
  en memguard (mlocked) y se destruye con `Vault.Lock` o al
  salir el proceso. `serve` llama a `Vault.Lock` al apagarse
  con la primera señal (SIGINT/SIGTERM), y una segunda señal
  ejecuta `memguard.Purge` antes de la salida forzada
  (`cmd/elsereno/main.go`).
  Cada invocación del binario necesita su propio unlock: en
  la CLI de un solo uso, `vault unlock` solo comprueba la
  passphrase y `vault lock` no tiene nada que borrar.
- **No hay backdoor admin**: no existe un modo "skip
  vault" o "skip audit". Vault locked → operations que
  requieren key fallan con error explícito.

---

## 2. Vault

### Diseño criptográfico

| Componente            | Algoritmo                                            |
|-----------------------|------------------------------------------------------|
| KDF passphrase → master key | Argon2id (time=3, memory=64 MiB, threads=4)      |
| Encryption envelope   | AES-256-GCM con random nonce per write              |
| Master key storage    | en memoria con `memguard` (mlocked; se destruye con `Vault.Lock` o al salir) |
| Backup encryption     | AES-256-GCM con HKDF-derived key (`info=backup/v1`) |
| CSRF key derivation   | HKDF master key (`info=csrf/v1`); sin uso (la defensa es el browser guard, PITF-092) |
| Audit HMAC key        | HKDF master key (`info=audit/v1`)                   |

### Archivo `vault.v1.bin`

- Path por defecto: `~/.elsereno/vault.v1.bin`.
- Mode: `0600`.
- Formato: JSON con `magic` (`elsereno.vault.v1`), `version` 1,
  `created`, `envelope` (salt de Argon2id, nonce y un centinela
  cifrado con AES-GCM que verifica la passphrase) y `entries`: cada
  credencial con su propio nonce y su ciphertext AES-GCM
  (`fileFormat`, `internal/creds/storage.go`).

Cambiar la passphrase **requiere desbloquear con la antigua**.
No hay rotation walk-through automatizado: se crea un vault nuevo
con la passphrase nueva y se vuelve a guardar cada credencial (receta
en la FAQ). Un `backup create` no sirve de puente: se descifra con el
vault viejo. **Item vNext.**

### Operaciones expuestas

Ningún verbo de `vault` ni de `creds` escribe todavía en la cadena de
auditoría. Los tipos de evento (`vault_init`, `vault_unlock`,
`vault_lock`, `creds_store`, `creds_rotate`, `creds_show_reveal`,
`creds_purge`) existen en `internal/audit/events.go`, pero ningún
comando los emite. `creds show --reveal` solo deja un aviso en stderr
(`audit: creds_show_reveal name=... at=... (value not logged)`), sin el valor.

| Verb              | Requiere unlocked? | Auditado?                                  |
|-------------------|--------------------|--------------------------------------------|
| `vault init`     | no (crea)          | no                                         |
| `vault unlock`   | no                 | no                                         |
| `vault lock`     | no (no-op en la CLI de un solo uso) | no                        |
| `vault status`   | no                 | no (solo lectura)                          |
| `creds store`    | sí                 | no                                         |
| `creds rotate`   | sí                 | no                                         |
| `creds show --reveal` | sí            | no: solo aviso en stderr, sin el valor     |
| `creds list` / `show` (no reveal) | sí | no (solo metadata)                      |
| `creds purge`    | sí                 | no                                         |

---

## 3. Audit chain

`audit.jsonl` (default `~/.elsereno/audit.jsonl`) es un
log append-only con **hash chain HMAC** que provee
**tamper-evidence**:

```
entry N (una línea JSON; ejemplo real, build offensive):
{"ID":1,"OccurredAt":"2026-10-19T09:02:46.188975Z","Actor":"alice",
 "EventType":"offensive_sandbox","Payload":{"profile":"strict"},
 "PrevHash":"<EntryHash de la entry N-1, base64>",
 "EntryHash":"<SHA-256, o HMAC-SHA256 con clave, sobre la forma
              canónica JCS de id, occurred_at, actor, event_type,
              payload y prev_hash; base64>"}
```

### Garantías

- **Detección de inserción**: editar / añadir entries con
  HMAC fake requiere conocer la master key → `verify-file`
  detecta. Vale para las entries con clave (las del runtime
  offensive, con el vault abierto); las de `harvest`, `dial batch`, `dial wardial` y
  `audit serve` llevan SHA-256 sin clave, y quien puede escribir
  el fichero puede reescribir la chain desde ese punto
  recalculando los hashes. Esa cola sin clave es tamper-EVIDENTE,
  no tamper-proof (PITF-108). Donde el vault esté abierto en cada
  append y toda la chain vaya con clave, `verify-file --strict`
  rechaza cualquier entry sin clave y da garantía tamper-proof
  sobre la chain entera.
- **Detección de borrado**: la chain se rompe → `verify-file`
  lo detecta (`ErrChainBroken`). `audit verify`, contra la
  base de datos, es un stub que sale con 69.
- **Detección de reordering**: cada entry hashea el
  `prev_hash` del anterior → reordenar rompe la chain.

### Lo que **NO** garantiza

- **Disponibilidad** del archivo (rm sería detectado por
  `verify-file`, no impedido).
- **Read-once semantics**: un atacante con read access ve
  todo el histórico.
- **Forward-secrecy**: capturar la master key permite
  fabricar entries falsificadas hacia adelante (pero no
  retroactivas sin recomputar toda la chain).

### Tombstone purge vs compact (diseño, no construido)

`audit purge` y `audit compact` comprueban sus flags y salen
con 69: el writer que haría esto no existe todavía. El diseño:

- `purge --before T`: borra el `Payload` de entries antiguas
  pero **mantiene los hashes** → chain intacta.
- `compact --before T`: hard-delete + inserta un
  `chain_rebase` marker con el nuevo anchor. Útil para
  reducir tamaño; rompe verification de períodos previos
  al rebase (intentional).

### Daemon UDS (v1.26+)

Si varios procesos comparten el mismo audit log,
arranca:

```bash
elsereno audit serve --socket /var/run/elsereno-audit.sock
```

Cada proceso `elsereno serve` etc. envía sus eventos por
UDS al daemon, que serializa la chain. Evita races
multi-writer.

---

## 4. TLS + bind policy

### Por defecto: loopback only

`elsereno serve` bindea `127.0.0.1:8787` sin TLS y sin
asks. Single-operator, máquina personal.

### Non-loopback: triple-check

Bindear a una IP no-loopback (`10.0.0.5`, `0.0.0.0`, etc.)
**exige** tres confirmaciones:

```bash
elsereno serve \
    --addr 10.0.0.5:8787 \
    --tls-cert /etc/elsereno/server.crt \
    --tls-key  /etc/elsereno/server.key \
    --i-know-what-im-doing
```

Sin las tres flags, serve aborta con un mensaje explícito.

### TLS

- TLS 1.2 o superior: `serve` fija `MinVersion` TLS 1.2
  (`serverTLSConfig` en `internal/web/server.go`; no es "solo 1.3").
- Intercambio de claves: los grupos por defecto de Go, con el
  híbrido post-cuántico X25519MLKEM768 primero. `serve` no fija
  `CurvePreferences` a propósito, porque una lista sin
  X25519MLKEM768 lo quitaría; lo vigila
  `internal/web/server_tls_test.go`
  (ver `docs/security/CRYPTO-INVENTORY.md`).
- Soporta keys RSA / ECDSA / Ed25519.
- HTTP/2 sobre h2 (ALPN).
- HSTS (`max-age=63072000; includeSubDomains`) en toda
  respuesta servida por TLS, sea o no loopback.

### Autenticación

- Sin `auth.oidc` (modo dev): la API no autentica; el operador va
  en la cabecera opcional y falsificable `X-Operator`. `serve` solo
  lo admite en un bind loopback.
- Con `auth.oidc` (issuer, audience, JWKS URL): las rutas con rol piden
  un Bearer JWT validado contra el JWKS. Obligatorio fuera de loopback.
  Aun así `/`, `/admin/security`, `/metrics`, `/healthz`, `/readyz` y los
  `GET` de solo lectura de `/api/v1` (`plugins`, `scoring`, `health`,
  `health/pool`, `openapi.yaml`) se sirven sin token.
- No hay cookies, ni fichero de token web, ni rotación de token:
  `web.token_ttl_days` se acepta y nada lo usa, y `token rotate` es
  un stub.

### Ráfagas de autenticación fallida (desde el 19-12-2026)

Los frameworks de pentest multiagente que ya usan atacantes reales
prueban credenciales expuestas y por defecto a velocidad de máquina, con
reintentos con patrón y password spraying. El límite por IP (100/min)
no los ve si van despacio, así que `serve` cuenta aparte las respuestas
`401` y `403` por origen (`internal/web/middleware/authfail.go`):

- Diez en cinco minutos desde la misma IP (o /64) y esa IP recibe `429`
  con `Retry-After: 300` el resto de la ventana, antes de llegar a la
  autenticación: ya no obtiene respuestas de las que aprender, ni con un
  token bueno.
- La ráfaga sale una vez por ventana como evento de seguridad propio en
  stderr (JSON de `telemetry.Logger`): `event=auth_failure_burst`, `at`
  en UTC, `source`, `count`, `window`, `held`. El origen es la IP, nunca
  el token, y pasa por `SafeField`.
- Loopback se cuenta y se avisa (`held: false`) pero no se frena, igual
  que en el límite por IP: detrás de un proxy en la misma máquina todos
  son loopback, y el freno va en el proxy.
- Solo cuentan las respuestas de la autenticación y de los handlers; un
  `403` del guardián de origen no.
- `mcp serve` no escucha en red (stdio), así que no aplica.

### Salida a terceros

Todos los destinos que no son targets están en el MANUAL §18 ("Salida a
terceros"). `ELSERENO_EGRESS_ALLOW` los deniega por defecto
(`internal/egress`): definida, aunque vacía, solo pasan los hosts de la
lista y loopback. Cubre las entradas OSINT, los sinks (webhook, Jira,
GitHub), el canary, el JWKS de OIDC, `tui --watch` y el colector OTLP;
no cubre Postgres (`DATABASE_URL`, con su política TLS) ni el tráfico a
targets, que manda `--scope`.

### Credenciales señuelo

No aplican: elSereno no guarda credenciales de servicios que un atacante
vaya a cosechar y usar contra la red. Lo que guarda (claves de APIs OSINT,
contraseñas que el operador prueba con `creds-check`) vive cifrado en el
vault, y quien lo abre con la passphrase ve también las reales, así que
un señuelo dentro no avisaría de nada. El aviso que sí existe es el
canary (`internal/canary`): manda un webhook firmado cuando algo intenta
salir del scope.

### CSRF y DNS rebinding

`serve` rechaza lo que una página del navegador podría mandarle sin que
lo quieras (desde el 17-10-2026, PITF-092): con bind en loopback, un
`Host` que no sea un nombre de loopback (421, DNS rebinding); las
escrituras (todo salvo GET, HEAD y OPTIONS) desde otro origen según
`Origin` o `Sec-Fetch-Site` (403); y las escrituras cuyo cuerpo o
`Content-Type` no sea JSON o NDJSON (415): una escritura sin cuerpo no
lleva `Content-Type`, o lleva uno de esos dos. El CLI y curl con JSON o
NDJSON no mandan `Origin` y pasan.

- No hay token CSRF: la clave que se deriva por HKDF de la master del
  vault (`info=csrf/v1`) sigue sin usarse.
- No es autenticación: en modo dev cualquier proceso local puede llamar
  a la API.
- Hasta el 17-10-2026 no había nada de esto, y una página abierta en el
  navegador del operador podía encolar scans y crear o cambiar horarios
  con un POST `text/plain` (con DNS rebinding, también borrarlos y leer
  la API). Hasta el 16-10 esta sección describía cookies y un token
  CSRF que nunca existieron (PITF-087).

---

## 5. Subprocess

Hoy ningún comando lanza subprocesos (el panel lo muestra
como código sin conectar). El que lo haga tiene que usar
**`internal/exec.SafeCommand`**:

```go
cmd, err := exec.SafeCommand(ctx, exec.CommandSpec{
    Name:       "ssh",                          // binario
    Flags:      []string{"-o", "BatchMode=yes"},
    Positional: []string{user_host, "uptime"},
})
```

`SafeCommand` inyecta el separador `--` **automáticamente**
entre flags y positional. Esto previene la clase de bugs
"primer positional empieza por `-` y se interpreta como
flag", el equivalente a SQL injection para shell.

`SafeCommand` devuelve un `*exec.Cmd` de `os/exec` con un
argv array, nunca `sh -c`: no hay shell que interprete
metacaracteres. Además solo acepta binarios de la lista de
rutas permitidas.

---

## 6. Secret-transport policy

ElSereno asume que un atacante con acceso al host puede
leer:

- `/proc/<pid>/environ` (env vars del proceso).
- `ps -e` output (argv).
- Logs del shell (`~/.zsh_history`, `~/.bash_history`).

Por tanto:

| ❌ Evita | ✅ Usa |
|---|---|
| `ELSERENO_VAULT_PASSPHRASE=...` env (long-lived; el binario no la lee) | `--vault-passphrase-file ~/.elsereno/dev.pp` (0600) |
| `./elsereno creds store --plaintext '<api-key>'` | `./elsereno creds store <name>` (pide passphrase y valor sin eco; por stdin, dos líneas: passphrase y valor) |
| `curl -d "key=$API_KEY" ...` | `curl --header "@/path/to/0600.header" ...` |
| `goreleaser ... GITHUB_TOKEN=$(...)` repetido | `set` shell + leer de file |

Excepciones documentadas (cuando la env var es la forma
canónica):

- CI / cron environments donde no hay TTY ni archivo
  persistente → env acceptable con rationale en docs.
- `OTEL_EXPORTER_OTLP_ENDPOINT` (no es secret).
- `GITHUB_TOKEN` para CI runs de goreleaser (Actions inyecta
  por job).

### PITF-032 enforce (no construido)

El binario no lee `ELSERENO_VAULT_PASSPHRASE` ni avisa
si está puesta: el aviso al arrancar `serve` es diseño. La
passphrase entra por `--vault-passphrase-file` (0600) o por
el prompt sin eco.

---

## 7. Supply-chain

### Tags GPG signed

Todas las release tags están firmadas con
`ACE3B86BACACE7D6` (mantenedor). Verificación:

```bash
git tag -v v1.88.0
# Salida esperada:
#   gpg: Good signature from "Daniel Solís Agea <daniel.solis@zynap.com>"
```

### Reproducible builds

`make build` produce binarios deterministas:

- `-trimpath` (sin paths absolutos).
- `-ldflags="-s -w"` (sin debug info, sin DWARF).
- `-buildvcs=false` (sin commit hash incrustado salvo
  `version.Build`).
- `CGO_ENABLED=0` (pure stdlib, no glibc linking).

Dos máquinas con el mismo source tree producen el mismo
checksum del binario.

### SBOMs

Cada release incluye un SBOM CycloneDX JSON por binario:

```bash
# Vendrá en el release de GitHub:
elsereno_1.88.0_linux_amd64.tar.gz.cyclonedx.json
```

Incluye lista de módulos Go + versiones + licencias.

### Cosign keyless (opcional)

CI con GitHub Actions firmado con cosign keyless (OIDC →
Fulcio). Verificable con:

```bash
cosign verify-blob \
    --bundle checksums.txt.bundle \
    --certificate-identity-regexp 'https://github.com/RobinR00T/elSereno/.*' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    checksums.txt
```

Las releases posteriores a v2.64.0 se firman con Cosign v3: usa Cosign
v3 para verificarlas (la v2.6 necesita además `--new-bundle-format`).
Ya no llevan `checksums.txt.sig`, solo el bundle.

Cuando se ejecuta goreleaser localmente (`--skip=sign`),
el bundle no se genera. Los tags GPG-signed siguen siendo
el ground truth.

### SLSA Level 3

GitHub Actions emite attestations SLSA v1.0 via
`actions/attest-build-provenance`:

```bash
gh attestation verify dist/elsereno_1.88.0_linux_amd64.tar.gz \
    --repo RobinR00T/elSereno
```

---

## 8. Write-gates (offensive build)

El binario `elsereno-offensive` añade superficies
**activas** (writes, exploits, harvest, dial/SMS) sobre el
binario default. **Cada acción requiere triple-confirm**:

1. `--accept-writes` (flag explícito).
2. `--confirm-target <ip>:<port>` (echo del target).
3. `--confirm-token <STRING>` (token mostrado al inicio
   para confirmar que la sesión es la correcta).
4. Vault unlocked (audit HMAC se firma con la master).

### Scope por protocolo

Cada protocol gate scopea writes:

- **Modbus**: per-(unit, FC, address-range) → solo los writes que
  casan son forwardeados, resto rechazados. FC 8 (Diagnostics) por
  sub-función: lecturas/contadores pasan; mutantes (Force Listen Only
  0x04, Clear Counters 0x0A, Restart 0x01, ...) default-deny salvo
  `--diag-subfunction` explícito atado al token.
- **OPC UA**: per-NodeId + per-CallMethod argument types.
- **BACnet**: per-object + per-WriteProperty per-instance.
- **CWMP**: per-parameter-path + per-firmware-URL.
- **SIP / IAX2 / PBX HTTP**: per-From-domain + per-RPC.
- **FINS**: per-(MRC, SRC) command + optional per-memory-area.
- **SLMP**: per-command-code + optional per-device-code.
- **GE-SRTP**: per-service-request code (56-byte mailbox).
- **CoDeSys**: per-(L7 service, cmd), fail-closed magic scan.
- **Red Lion CR3**: per-Type opcode (length-prefixed frames).
- **DNP3**: per app-FC + per-CROB `(point-index, control-code)`
  (TRIP/CLOSE default-deny), broadcast-control (0xFFFD-0xFFFF) deny,
  master↔outstation link-address pinning. Reads siempre pasan. Antes
  de las cuatro capas, el gate y el handler write-ban del build por
  defecto (que hoy no sirve ningún comando) aplican las filas sin estado de
  la Tabla 1 de la nota AN2013-004b del DNP Users Group: descartan sin
  responder una trama con CRC de bloque erróneo, combinación de control
  inválida, datos en una trama que no los admite o direcciones
  reservadas, y saltan una cabecera inválida hasta la siguiente válida.
  Hasta el 14-10-2026 una trama con PRM=0 cruzaba con su cuerpo
  (PITF-081). El gate juzga la petición entera: todas las cabeceras de
  objeto y todos los segmentos de transporte, y solo una lectura puede
  ocupar varios segmentos (PITF-082).
- Rechazo: FINS/SLMP responden con error nativo del protocolo;
  GE-SRTP/CoDeSys/Red Lion cierran la conexión (fail-closed);
  OPC UA devuelve un ServiceFault nativo; DNP3 devuelve una respuesta
  bien formada con IIN2.0 FUNC_NOT_SUPP (byte IIN2 0x01), el número de
  secuencia de la petición y CRCs correctos, y solo donde un equipo
  respondería: un broadcast, una petición NO-ACK o un Confirm
  rechazados no reciben nada (hasta el 14-10-2026 ponía 0x04, que es
  IIN2.2 "parameter error", siempre secuencia 0, y contestaba a todo;
  PITF-083).

### Audit obligatorio

Cada escritura ofensiva produce:

- `offensive_write` event con todos los parámetros + hash
  del payload.
- (El catálogo tiene un tipo `scope_applied`, pero ninguna escritura
  ni ningún scan lo emite hoy.)
- En el proxy DNP3, un `dnp3_gate_decision` por cada rechazo o descarte
  con su motivo (los 20 primeros de cada conexión) y, si hubo alguno, un
  resumen con los totales al cerrarla, también al parar el proxy. Se
  escriben por una cola acotada: el gate no espera al fichero, y lo que
  no cabe se cuenta en `dropped_before` (desde el 14-10-2026; antes un
  rechazo no dejaba rastro).

`elsereno audit verify-file` debe completar exit-0 después.
Si reportas a un blue-team el archivo `audit.jsonl` es la
evidencia oficial.

### Dial / SMS

Sólo en offensive build. Hoy ningún comando marca ni envía SMS:
`dial validate` valida un número, y `dial batch` y `dial wardial`
validan, clasifican y auditan listas (el backend AT de `offensive/dial/backend` es código
de librería que ningún comando usa). `--disposition delivery-requested`
exige `--dial-allowed` en `dial batch` y `wardial`. Números ≤3 dígitos
están **bloqueados duro** en el binario (evita 911, 112, etc.).

---

## 9. Scope enforcement

`scope.yaml` solo se aplica si se pasa con `--scope`, y desde el
17-10-2026 lo acepta todo comando que se conecta a un target (antes solo
`scan`, `serve` y `dial`, PITF-095): `scan`, `serve` (scans del
dashboard, la API y los schedules), `discover`, `fingerprint probe`,
`plaintext-check`, `tui --input`, `opcua probe-anon` y `probe-write`,
`s7 probe`, `probe-protection` y `probe-identity` y, en el build
offensive, `write modbus send`, `exploit run`, `proxy listen`, `harvest`,
`creds-check http` y `creds-check reuse`, además de `dial` (solo `blocked_numbers`). No hay
carga automática: un `scope.yaml` en el directorio de trabajo no se lee.
Un fichero que no parsea para el comando con 78.

Con scope cargado, antes de conectar:

1. Si el puerto está en `ports.deny`, o `ports.allow` no está vacío y
   no lo incluye, se descarta.
2. Si `ranges` tiene entradas y la dirección no cae en ninguna, se
   descarta. Sin entradas en `ranges`, cualquier dirección pasa.
3. Si el plugin no pasa `protocols` (por nombre o por protocolo, lo de
   antes del primer `-`: `s7` cubre `s7` y `s7-exposure`), no corre.
   Uno pedido por nombre (`--plugin`, o en un job del dashboard) para
   el scan con 77 o hace fallar el job; sin nombres, se queda fuera y
   `scan` lo dice por stderr.
4. Un comando con un solo `--target` lo rechaza con 77 sin conectar. Si
   le das un nombre, lo resuelve una vez y se conecta a la IP que ha
   comprobado. `write modbus send`, `exploit run` y `proxy listen`
   exigen una IP con `--scope` (64 si no): su token de confirmación
   cubre el target tal como se escribe.
5. Sin scope cargado, todo pasa (intencional para uso ad-hoc), salvo
   los movimientos grandes del build offensive: `creds-check http`,
   `creds-check reuse`, `exploit run`, `write modbus send` y
   `proxy listen` se niegan a correr sin `--scope` (64) antes de leer
   el vault, las credenciales o el token. Un uso de credencial, un
   exploit o una escritura nunca va contra un target no declarado; la
   confirmación humana (`--confirm-authorized`, o `--accept-writes` con
   el token) sigue encima. `harvest` es una lectura y lo deja opcional.

ElSereno no tiene motor de pivote autónomo: ningún comando elige por su
cuenta un host, un segmento, una credencial o un exploit nuevo. Cada
acción ofensiva la nombra el operador, va contra un solo target, se
comprueba contra el scope en código (no en un prompt), no sigue
redirecciones, resuelve un nombre una sola vez y fija la IP comprobada.
Las herramientas de `mcp serve` son de solo lectura. Los tests
`TestScope_LargeMovesNeedScope` y `TestScope_NetworkCommandsRefuseOutOfScope`
comprueban que sin scope o fuera de él no se abre ninguna conexión.

Un target descartado no se prueba ni produce finding. `scan`, `serve` y
`tui --input` dicen por stderr cuántos descartó el scope, pero no hay
aviso por target ni evento en la auditoría (el tipo `scope_applied`
existe y nadie lo emite todavía). `binds.allow` limita el bind de
`serve` con `--scope`; `canary` se parsea y no se aplica. Detalle en
`docs/MANUAL.md` §12.

Para uso en pen-test autorizado: **scope obligatorio**, pasado
siempre con `--scope` a cada comando: no se hereda de una ejecución a
otra.

---

## 10. Sandbox

### Linux: seccomp filter (v1.26+, planeado completo)

Build offensive permite un perfil seccomp BPF que niega:

- `ptrace`, `process_vm_*` (anti-debug).
- `clone3` con flags raros.
- syscalls de raw socket / packet sockets (salvo en flujos
  raw-packet explícitos para PROFINET L2, vNext).

### macOS: sandbox_init(3) (v1.50+)

Build `elsereno-offensive-darwin-sandboxed` (CGO):

- `make build-offensive-darwin-sandboxed`.
- Aplica un perfil sandbox_init con `(allow file-read-* …)
  (deny file-write*)` sobre paths fuera de cwd.
- Default release queda pure-Go.

### Capabilities en Linux

```bash
# Recomendado para serve no-root:
sudo setcap cap_net_bind_service=+ep /usr/local/bin/elsereno
# Permite bind <1024 sin uid=0.
```

Para discover con raw socket (raw-packet scan, vNext)
necesitaría `CAP_NET_RAW`. Default no requiere ningún
cap.

---

## 11. Hardening checklist

Para deployments productivos:

### Sistema operativo

- [ ] Usuario dedicado `elsereno:elsereno` con
      `/usr/sbin/nologin` shell.
- [ ] `/etc/elsereno/`, `/var/lib/elsereno/`,
      `/var/log/elsereno/` con perms `0750`.
- [ ] `vault.v1.bin` mode `0600` owner `elsereno`.
- [ ] `vault.pp` mode `0600` owner `elsereno` (si lo usas).
- [ ] systemd unit con hardening (ver
      [MANUAL.md §18](MANUAL.md#18-deployment)).
- [ ] AppArmor / SELinux profile aplicado (no obligatorio,
      pero recomendado).

### Red

- [ ] `serve` bindea localhost (uso local) **o** TLS directo con
      `--tls-cert` y OIDC. No detrás de un proxy inverso: expondría el
      modo dev sin autenticación, y la guarda lo rechaza (PITF-092).
- [ ] Firewall reglas restringen acceso al puerto del
      dashboard a IPs de SOC.
- [ ] Postgres en private network o socket UDS.
- [ ] Postgres TLS habilitado (`sslmode=require` o
      `verify-full`) cuando no es loopback. `database.tls_required`
      lo impone en los comandos `db` (`internal/db.New`), los únicos
      que abren Postgres hoy.

### Aplicación

- [ ] `audit-retention-days` configurado (default off
      hace crecer la tabla).
- [ ] `scan-pool` ajustado al tamaño de tu fleet.
- [ ] Vault passphrase guardada en password manager + 2FA.
- [ ] Backup automático diario con retención 30 días
      mínimo.
- [ ] Restore drill cada trimestre.

### Auditoría

- [ ] `audit verify-file` corre nightly desde cron.
- [ ] Alert si exit-code ≠ 0.
- [ ] Audit log mirroreado a SIEM via
      [INTEGRATIONS.md](INTEGRATIONS.md).

### Operacional

- [ ] `legal` displayer / disclaimer revisado por
      legal/compliance.
- [ ] `scope.yaml` per-engagement con ticket SOC + ventana
      de tiempo + autorizador explícitos.
- [ ] Offensive build NO instalado en hosts de scan
      diario; sólo en jump-hosts dedicados a pen-test.
- [ ] Operators con MFA + audit log de quien hace qué.

---

## 12. Reporting

### Privately-disclosed vulnerabilities

Email: ver `SECURITY.md` en root del repo (si existe).
Alternativa: GitHub Security Advisory (private) en
`https://github.com/RobinR00T/elSereno/security/advisories/new`.

Por favor:

- **NO** abras un issue público.
- Incluye un PoC reproducible.
- Concede ~90 días para fix antes de disclosure pública.

### Lo que califica como vulnerabilidad

- Auth bypass / privilege escalation.
- Vault key extraction sin passphrase.
- Audit chain forgery.
- Memory leaks de credenciales.
- Path traversal / arbitrary file write.
- TOCTOU en operaciones de archivo.
- Issues de PITF-032 (secret leak).

### Lo que NO

- Default-deny no aplicable a target fuera de scope (es
  intencional sin scope).
- Operador con root del host puede leer
  `vault.v1.bin` + observar la passphrase via debugging
  (modelo asume operator-as-trust-anchor).
- Race conditions en `make test-race` que sólo afectan a
  tests (PRs welcome).

---

## Más documentación

- [`MANUAL.md`](MANUAL.md), referencia general del binario.
- [`INSTALL.md`](../INSTALL.md), instalación detallada.
- [`INTEGRATIONS.md`](INTEGRATIONS.md), recetas SIEM/observ.
- `.context/decisions/*.md`: ADRs (Architecture Decision
  Records).
- `.context/pitfalls.md`: catálogo de anti-patrones.
- `.context/threat-model/`: threat-model documents.
