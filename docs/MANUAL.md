# ElSereno, manual para dummies

Manual end-to-end con cada comando, ejemplos reales, variables
de entorno y workflows operativos. Pensado para alguien que
abre por primera vez el binario y quiere saber **qué hace, en
qué orden, con qué argumentos**.

> Si sólo quieres instalar el binario y empezar: salta a
> [§2 Instalación para dummies](#2-instalación-para-dummies).
> Si quieres desarrollar (clonar repo, compilar, levantar DB):
> ve a [`DEV-SETUP.md`](DEV-SETUP.md) y luego vuelve aquí.

---

## Índice

1. [¿Qué es ElSereno?](#1-qué-es-elsereno)
2. [Instalación para dummies](#2-instalación-para-dummies)
   1. [macOS](#21-macos)
   2. [Linux (Debian / Ubuntu / Fedora / Arch / Alpine)](#22-linux)
   3. [Docker / Kubernetes](#23-docker--kubernetes)
   4. [Verificación post-instalación](#24-verificación-post-instalación)
3. [Primer arranque (5 minutos)](#3-primer-arranque-5-minutos)
4. [Variables de entorno](#4-variables-de-entorno)
5. [Archivos y rutas](#5-archivos-y-rutas)
6. [Build variants](#6-build-variants-default--offensive--mini)
7. [CLI: referencia completa](#7-cli-referencia-completa)
   1. [scan, escanear targets](#71-scan)
   2. [discover, descubrir hosts vivos](#72-discover)
   3. [serve, dashboard + API](#73-serve)
   4. [vault, secretos cifrados](#74-vault)
   5. [creds, credenciales gestionadas](#75-creds)
   6. [db, operaciones de base de datos](#76-db)
   7. [audit, log de auditoría](#77-audit)
   8. [backup, copias cifradas](#78-backup)
   9. [config, configuración](#79-config)
   10. [plugins, plugins de protocolo](#710-plugins)
   11. [fingerprint, debug de plugins](#711-fingerprint)
   12. [triage, clasificar findings](#712-triage)
   13. [explain, explicar score](#713-explain)
   14. [scoring, ver pesos](#714-scoring)
   15. [doctor, preflight](#715-doctor)
   16. [tui, terminal UI](#716-tui)
   17. [api, meta de la HTTP API](#717-api)
   18. [schedule, scans programados](#718-schedule)
   19. [why, postura de scoring](#719-why)
   20. [fmt, formato canónico YAML](#720-fmt)
   21. [standards, trazabilidad al estándar](#721-standards)
   22. [profinet, códec PROFINET DCP](#722-profinet)
   23. [goose, disector GOOSE/SV](#723-goose)
   24. [legal · version · diff · proxy · repl · init · token](#724-otros-verbos)
   25. [Probes de exposición profunda](#725-probes-de-exposición-profunda-read-only-y-trazabilidad)
   26. [modbus monitor, escrituras en una captura](#726-modbus-monitor)
   27. [tristation, SIS Triconex (pasivo y activo)](#727-tristation)
   28. [vnc, ¿pide contraseña el VNC?](#728-vnc)
   29. [mcp serve, findings para un asistente de IA](#729-mcp-serve)
   30. [zones, riesgo por zona OT](#730-zones)
8. [El dashboard web](#8-el-dashboard-web)
9. [Workflows típicos](#9-workflows-típicos)
10. [Troubleshooting](#10-troubleshooting)
11. [Glosario](#11-glosario)
12. [`scope.yaml`: limitar qué se puede tocar](#12-scopeyaml-reference)
13. [`elsereno.yaml`: configuración](#13-elserenoyaml-reference)
14. [Schema de finding (NDJSON v1)](#14-schema-de-finding-ndjson-v1)
15. [HTTP API reference (/api/v1/*)](#15-http-api-reference)
16. [Plugins por protocolo](#16-plugins-por-protocolo)
17. [Offensive build, triple-confirm + writes](#17-offensive-build)
18. [Deployment (systemd + Docker + K8s)](#18-deployment)
19. [Shell completion + man pages](#19-shell-completion--man-pages)
20. [Backup & disaster recovery](#20-backup--disaster-recovery)
21. [Performance tuning + capacity](#21-performance-tuning)
22. [FAQ rápida](#22-faq-rápida)

---

## 1. ¿Qué es ElSereno?

ElSereno es una herramienta CLI para **auditoría de exposición
de sistemas ICS/OT y redes legacy**. Recibe una lista de
hosts/puertos (o los descubre a partir de un CIDR), corre
"probes" específicos por protocolo (Modbus, OPC UA, BACnet,
S7, DNP3, CWMP, etc.) y emite **findings** (hallazgos)
puntuados con un score de severidad.

Dos modos de uso:

- **CLI por lotes**: `elsereno scan ...` produce NDJSON que
  se canaliza a `triage` / `explain` / SIEM externo.
- **Dashboard web**: `elsereno serve` levanta una UI en
  `http://127.0.0.1:8787` con scans interactivos, scheduling
  recurrente, audit log, merge-view para edición concurrente.

> **Importante (legal)**. ElSereno es para trabajos
> **autorizados**. No lo corras contra sistemas que no te
> pertenezcan o sobre los que no tengas permiso explícito.
> Ver `LEGAL.md` y `./elsereno legal`.

---

## 2. Instalación para dummies

Tres caminos posibles: paquete del sistema (recomendado para
operadores), tarball (laptops / kiosks), contenedor OCI (CI /
K8s). El binario **es estático sin dependencias**: no instala
nada en `/usr/lib`.

La última release de GitHub es **v2.64.0** (08-11-2026), publicada por
el workflow de CI: `checksums.txt` firmado con cosign keyless, SBOM
CycloneDX, procedencia SLSA v1 e imagen en GHCR; el tag va firmado con
GPG. v2.63.0 salió sin firma y v2.63.1 no tiene release. `releases/latest`
instala esa versión, sin lo que hay en `main` después. Para lo último,
compila desde el checkout (`INSTALL.md`, sección *Build from source*).

### 2.1 macOS

Apple Silicon (M1/M2/M3/M4) y Intel ambos soportados.

```bash
# No hay tap de Homebrew publicado (comprobado el 18-10-2026): tarball.
# Los nombres llevan la versión, así que se pregunta cuál es la última:
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
VER=$(curl -s https://api.github.com/repos/RobinR00T/elSereno/releases/latest \
        | grep tag_name | cut -d '"' -f 4 | sed 's/^v//')
curl -L "https://github.com/RobinR00T/elSereno/releases/download/v${VER}/elsereno_${VER}_darwin_${ARCH}.tar.gz" \
    | tar -xz -C /tmp
sudo mv /tmp/elsereno /usr/local/bin/
sudo chown root:wheel /usr/local/bin/elsereno
sudo chmod 0755 /usr/local/bin/elsereno
elsereno version
```

macOS quarantine: si Gatekeeper bloquea el binario:

```bash
xattr -d com.apple.quarantine /usr/local/bin/elsereno
```

### 2.2 Linux

#### Debian / Ubuntu

```bash
ARCH=$(dpkg --print-architecture)              # amd64 o arm64
VER=$(curl -s https://api.github.com/repos/RobinR00T/elSereno/releases/latest \
        | grep tag_name | cut -d '"' -f 4 | sed 's/^v//')
curl -L "https://github.com/RobinR00T/elSereno/releases/download/v${VER}/elsereno_${VER}_linux_${ARCH}.deb" \
    -o /tmp/elsereno.deb
sudo dpkg -i /tmp/elsereno.deb
elsereno version
```

#### Fedora / RHEL / Rocky / Alma

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')   # el .rpm se llama _linux_amd64 / _linux_arm64
VER=$(curl -s https://api.github.com/repos/RobinR00T/elSereno/releases/latest \
        | grep tag_name | cut -d '"' -f 4 | sed 's/^v//')
sudo dnf install -y "https://github.com/RobinR00T/elSereno/releases/download/v${VER}/elsereno_${VER}_linux_${ARCH}.rpm"
elsereno version
```

#### Alpine

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
VER=$(wget -qO- https://api.github.com/repos/RobinR00T/elSereno/releases/latest \
        | grep tag_name | cut -d '"' -f 4 | sed 's/^v//')
wget -q "https://github.com/RobinR00T/elSereno/releases/download/v${VER}/elsereno_${VER}_linux_${ARCH}.apk" \
    -O /tmp/elsereno.apk
sudo apk add --allow-untrusted /tmp/elsereno.apk
elsereno version
```

#### Arch

```bash
yay -S elsereno      # si está en AUR
# o instala via .tar.gz manual:
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
VER=$(curl -s https://api.github.com/repos/RobinR00T/elSereno/releases/latest \
        | grep tag_name | cut -d '"' -f 4 | sed 's/^v//')
curl -L "https://github.com/RobinR00T/elSereno/releases/download/v${VER}/elsereno_${VER}_linux_${ARCH}.tar.gz" \
    | sudo tar -xz -C /usr/local/bin/
elsereno version
```

#### Tarball genérico (cualquier Linux)

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
VER=$(curl -s https://api.github.com/repos/RobinR00T/elSereno/releases/latest \
        | grep tag_name | cut -d '"' -f 4 | sed 's/^v//')
curl -L "https://github.com/RobinR00T/elSereno/releases/download/v${VER}/elsereno_${VER}_linux_${ARCH}.tar.gz" \
    | tar -xz -C /tmp
sudo install -m 0755 /tmp/elsereno /usr/local/bin/elsereno
elsereno version
```

### 2.3 Docker / Kubernetes

Desde v2.63.2 hay imagen pública y firmada (amd64 y arm64):
`docker pull ghcr.io/robinr00t/elsereno:2.64.0` (las tags son la versión
sin `v` y `latest`; comprobado el 19-10-2026 con un pull anónimo, y se
verifica con `cosign verify`, ver `INSTALL.md`). Versiones anteriores no
tienen imagen. También se construye desde el repo; es distroless, corre como `nonroot` (uid 65532) y su comando por
defecto es `serve`:

```bash
docker build -t elsereno .
docker run --rm elsereno version
```

**`serve` dentro de un contenedor.** `serve` se ata a `127.0.0.1:8787`
por defecto y, dentro del contenedor, ese es el loopback del propio
contenedor: `docker run -p 8787:8787 elsereno serve` publica un puerto
en el que no escucha nadie (el host recibe una respuesta vacía, curl
sale con 52). Para llegar desde fuera hay que atarlo a `0.0.0.0`, y un
bind que no es loopback no arranca sin TLS, `--i-know-what-im-doing` y
OIDC (sale con 64: primero `requires --tls-cert, --tls-key and
--i-know-what-im-doing`, después `requires OIDC auth`). Además necesita
el vault inicializado y un fichero de passphrase, porque un contenedor
en segundo plano no tiene terminal donde pedirla. Receta probada, con
el vault, la passphrase (0600), el par TLS y un `elsereno.yaml` con
`auth.oidc.issuer`, `audience` y `jwks_url` en el host:

```bash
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

`--user` y `HOME=/data` dejan que el contenedor lea un vault que es
tuyo (en Linux, `nonroot` no puede leer un 0600 de tu usuario); `serve`
sigue además `audit.jsonl` ahí, si existe, para el feed en vivo del
dashboard. Los logs dicen `listening on
0.0.0.0:8787` y `OIDC enforcement ENABLED`; `/healthz` responde 200 y
`/api/v1/scans` sin Bearer, 401. Con el puerto publicado, en Docker
Desktop, y en Linux para los clientes de la misma máquina, se llega
desde la pasarela de Docker y no desde loopback, así que todos comparten
el límite por IP (100/min; con `rate_limit_per_min_ip: 3`, cinco
peticiones desde el host dan `200 200 200 429 429`). Un dashboard
abierto consulta la API cada pocos segundos: con varios usuarios, sube
`rate_limit_per_min_ip`. El prefijo
`-p 127.0.0.1:` deja el puerto en el loopback del host; quítalo solo si
otras máquinas tienen que llegar a la API. Para que los scans
sobrevivan a un reinicio, añade `-e DATABASE_URL=...` y
`--scan-store=db` (eso no está probado en contenedor; la receta de
arriba, sin Postgres, sí).

Para un solo operador sin OIDC, no metas `serve` en un contenedor:
córrelo en el host (loopback, modo dev) o en una máquina remota con un
túnel SSH (`ssh -L 8787:127.0.0.1:8787 host`).

### 2.4 Verificación post-instalación

Cuatro comandos para confirmar que la instalación es correcta:

```bash
# 1) Binario alcanzable:
which elsereno                  # /usr/local/bin/elsereno (o similar)

# 2) Versión y commit:
elsereno version                # tres líneas: elsereno X.Y.Z / commit <sha> / built <fecha>

# 3) Disclaimer legal, debe mostrarse al menos una vez:
elsereno legal

# 4) Preflight: seis comprobaciones locales (runtime, plataforma,
#    privilegio de raw sockets, nmap, IPv6, disco):
elsereno doctor
```

`doctor` no lee la config ni toca el vault ni la base de datos (ver
§7.15). Un build local sin ldflags dice `elsereno dev`, `commit none`,
`built unknown`.

**El logo.** `elsereno` a secas, `elsereno --help` y `elsereno help`
imprimen encima de la ayuda el logo de elSereno (un sereno esquelético
con su farol, 28 líneas de ASCII). Solo en una terminal: si la salida va
a una tubería o a un fichero, o con `--quiet`, la ayuda sale igual que
antes, sin logo. Sale en color (marfil, azul y ámbar) cuando la terminal
declara color de 24 bits (`COLORTERM=truecolor` o `24bit`) y no hay
`NO_COLOR` ni `TERM=dumb`; si no, en ASCII plano. La ayuda de los
subcomandos (`elsereno scan --help`) no lo lleva.

---

## 3. Primer arranque (5 minutos)

Del binario recién instalado a un dashboard funcionando.

```bash
# 1) Disclaimer legal (sólo la primera vez, lo marca en el log):
elsereno legal

# 2) Crear el vault cifrado donde se guardan credenciales y la
#    master key para CSRF / backup encryption:
elsereno vault init
#    Te pedirá una passphrase. ÚSALA FUERTE. Si la olvidas,
#    perderás acceso al vault, no hay recuperación.

# 3) Desbloquear el vault (necesario antes de cada serve):
elsereno vault unlock

# 4) (Opcional, recomendado) Inicializar config canónico:
elsereno config show > ~/.elsereno/elsereno.yaml
# Edita el archivo a tu gusto; las claves están documentadas en
# .context/conventions.md.

# 5) (Opcional) Para persistencia entre reinicios, apunta a
#    una Postgres y migra:
export DATABASE_URL='postgres://elsereno:****@db-host:5432/elsereno?sslmode=require'
elsereno db migrate up

# 6) Levantar el dashboard:
elsereno serve --scan-store=db    # con DB persistente
# o
elsereno serve --scan-store=memory # sin DB (datos volátiles)
```

Dashboard en `http://127.0.0.1:8787`. Login no se requiere por
defecto (loopback bind); si lo expones fuera de loopback,
serve **exige** TLS + `--i-know-what-im-doing`.

---

## 4. Variables de entorno

| Variable                          | Por defecto                              | Uso                                                    |
|-----------------------------------|------------------------------------------|--------------------------------------------------------|
| `DATABASE_URL`                    | (vacío → 503)                            | URL Postgres para `--scan-store=db` y `db migrate`.    |
| `ELSERENO_CONFIG`                 | `~/.elsereno/elsereno.yaml`              | Path al config; lo sobreescribe `--config`.            |
| `ELSERENO_WEB_BIND`               | `127.0.0.1:8787`                         | Bind por defecto de `serve`.                           |
| `ELSERENO_WEB_TOKEN_TTL_DAYS`     | `30`                                     | TTL de tokens web.                                     |
| `ELSERENO_LOG_LEVEL`              | `info`                                   | `debug` / `info` / `warn` / `error`.                   |
| `ELSERENO_EGRESS_ALLOW`           | (sin definir: sin límite)                | Salida a terceros denegada por defecto. Definida, aunque vacía, solo deja salir a los hosts de la lista (separados por comas; `.dominio` cubre subdominios; loopback siempre). Ver §18. |
| `ELSERENO_VAULT_PASSPHRASE`       | (vacío)                                  | **No usar en prod**: pasa el passphrase al vault via env. Equivalente a `--vault-passphrase-file` pero más inseguro (PITF-032). |
| `OTEL_EXPORTER_OTLP_ENDPOINT`     | (vacío)                                  | Endpoint OpenTelemetry para traces / metrics.          |
| `SHODAN_API_KEY`                  | (vacío)                                  | Clave API Shodan; prefiere `elsereno creds store`.     |
| `CENSYS_API_ID` / `CENSYS_API_SECRET` | (vacío)                              | Credenciales Censys; prefiere creds.                   |
| `FOFA_EMAIL` / `FOFA_KEY`         | (vacío)                                  | Credenciales FOFA; prefiere creds.                     |
| `ZOOMEYE_API_KEY`                 | (vacío)                                  | ZoomEye; prefiere creds.                               |
| `ONYPHE_API_KEY`                  | (vacío)                                  | ONYPHE; prefiere creds.                                |
| `PGPASSFILE`                      | (vacío)                                  | Path al `.pgpass` (mode 0600); alternativa al env.     |
| `PGSERVICEFILE`                   | (vacío)                                  | Path al `pg_service.conf`.                             |

**Regla de oro** (PITF-032): secretos persistentes van en
archivos `0600`, **no** en env vars o argv. `ELSERENO_VAULT_PASSPHRASE`
sólo está admitido para CI / cron con rationale documentado.

---

## 5. Archivos y rutas

```
~/.elsereno/
├── elsereno.yaml       # config (opcional, ELSERENO_CONFIG lo sobreescribe)
├── vault.v1.bin        # vault encriptado (AES-256-GCM, key from passphrase)
├── audit.jsonl         # audit log file-backed (chain con HMAC)
├── dev.pp              # (sólo dev) passphrase del vault, 0600
├── dev-db.env          # (sólo dev) DATABASE_URL para dev-db.sh
└── gh-token            # (legacy, borrable) bootstrap PAT, ver hygiene
```

- `vault.v1.bin`: cifrado con la passphrase. Pérdida =
  pérdida total de credenciales gestionadas.
- `audit.jsonl`: append-only con hash chain (no editar a
  mano).
- `dev.pp`: sólo en máquina de desarrollo, mode 0600. Nunca
  copiar a producción.

---

## 6. Build variants (default / offensive / mini)

| Variant       | Binary name           | Incluye                                                 | Excluye                          | Tamaño   |
|---------------|-----------------------|---------------------------------------------------------|----------------------------------|----------|
| **default**   | `elsereno`            | scan, discover, dashboard, TUI, 38 plugins read-only    | writes / dial / harvest          | ~23.2 MB |
| **offensive** | `elsereno-offensive`  | todo lo anterior + 18 proxies write-gated + dial + SMS  | nada                             | ~23.9 MB |
| **mini**      | `elsereno-mini`       | todo default menos `serve` / `api` / `tui`              | dashboard + OpenAPI + TUI        | ~21.5 MB |

- **default** es lo que necesitas el 90 % del tiempo.
- **offensive** sólo si vas a hacer pen-test autorizado con
  escrituras a ICS. Triple-confirm fences obligatorios.
- **mini** para hosts embedded / jump-hosts donde el
  dashboard sobra y quieres menos superficie.

Default + offensive pueden coexistir en el mismo host
(binarios distintos). Mini es excluyente.

---

## 7. CLI: referencia completa

Convenciones para los ejemplos:

- `TARGET_FILE` = archivo de texto con un host:port por línea.
- `OUTPUT.ndjson` = donde dejas el output NDJSON.
- Flags globales: `--config`, `--dry-run`, `--format`, `--verbose`,
  `--quiet`. Ojo: `--dry-run` solo lo implementan `schedule delete`,
  `enable`, `disable`, `clone`, `import`, `pause-all` y `resume-all`; los
  demás se niegan a arrancar con él (salida 64, "nothing was run"). Hasta
  el 16-10-2026 lo ignoraban y actuaban de verdad (`scan` escaneaba).

### 7.1 `scan`

Escanea targets aplicando los plugins de protocolo
correspondientes a cada puerto: cada plugin sondea los targets cuyo
puerto es su puerto por defecto (`dnp3` el 20000, `modbus` el 502…),
y `banner`, que no tiene puerto, sondea todos. Los plugins opt-in
(`s7-exposure`, `opcua-exposure`, `codesys-active`) solo corren si se
nombran en `--plugin`, y como no tienen puerto por defecto van, igual
que `banner`, contra TODOS los targets de la lista, sea cual sea su
puerto (`scan` lo avisa por stderr): lista solo los hosts de su
protocolo, o usa `fingerprint probe`. Es el mismo reparto que usan los
scans del dashboard. Cada finding sale con la dirección y el puerto del target.
Para sondear un plugin en un puerto que no es el suyo, `fingerprint
probe` (§ más abajo).

Hasta el 7-10-2026 la CLI solo lanzaba `banner`, aunque esta sección
ya prometía el reparto por protocolo, y la salida dejaba `address`
vacío y `port` a 0.

**Flags importantes:**

| Flag                       | Por defecto    | Uso                                                                   |
|----------------------------|----------------|-----------------------------------------------------------------------|
| `--input KIND`             | (requerido)    | `list:FILE`, `nmap:FILE`, `stdin`, `shodan:Q`, `censys:Q`, `fofa:Q`, `zoomeye:Q`, `onyphe:Q`, `binaryedge:Q`, `internetdb:IP` (o `internetdb:file:F`, `internetdb:-`; sin CIDR) |
| `--plugin NAME[,NAME]`     | (todos)        | solo esos plugins (repetible); cada uno limitado a su puerto, salvo los opt-in sin puerto (abajo) |
| `--output-format`          | `ndjson`       | `ndjson`, `csv`, `stix` o `sarif` (SARIF 2.1.0, abajo)                |
| `--fail-on SEV`            | (nunca)        | sale con **3** si el scan terminó y algún finding tiene esa severidad o más (`info`, `low`, `medium`, `high`, `critical`) |
| `--output FILE`            | `-` (stdout)   | path al fichero de salida                                             |
| `--default-port N`         | (sin)          | si las líneas no traen `:port`, se aplica este                        |
| `--max-concurrent N`       | (config)       | targets paralelos                                                     |
| `--api-creds-file YAML`    | (sin)          | 0600 YAML con creds shodan/censys/fofa/zoomeye/onyphe/binaryedge      |
| `--scope FILE.yaml`        | (sin)          | scope.yaml; descarta los targets fuera de sus rangos o puertos, y no lanza los plugins fuera de `protocols` (§12) |
| `--no-progress`            | `false`        | desactiva barra de progreso (CI-friendly)                             |
| `--rate N`                 | `0` (sin tope) | probes por segundo como mucho (gana al perfil)                        |
| `--retries N`              | `2`            | reintentos cuando un probe vence por timeout; sin el flag, los del perfil |
| `--probe-timeout D`        | `0` (del plugin) | tope de cada intento de sonda, connect y lecturas juntos           |
| `--profile NAME`           | `normal`       | perfil de ritmo: `aggressive`, `normal`, `safe`, `fragile` (abajo)    |
| `--inter-probe-delay D`    | (del perfil)   | pausa mínima entre el inicio de dos sondas al mismo host; `0s` la quita |
| `--max-conns-per-host N`   | (del perfil)   | sondas a la vez contra un host; gana a `scanner.max_concurrent_per_host` |

**Perfiles de ritmo** (desde el 21-10-2026). Un flag explícito gana
siempre al perfil, y el perfil gana a la config (`scanner.*`). `scan`
imprime por stderr el ritmo que aplica al arrancar:

| Perfil       | En vuelo | Por host | Pausa por host | Tope global | Reintentos | Para qué                         |
|--------------|----------|----------|----------------|-------------|------------|----------------------------------|
| `aggressive` | 256      | 4        | no             | no          | 2          | laboratorio o redes IT           |
| `normal`     | config (100) | config (1) | no       | no          | 2          | el ritmo de siempre (defecto)    |
| `safe`       | 16       | 1        | 1 s            | 10 sondas/s | 1          | OT en producción                 |
| `fragile`    | 4        | 1        | 10 s           | 2 sondas/s  | 0          | equipos que se cuelgan con sondas |

Las cifras son puntos de partida prudentes elegidos para esta
herramienta, **no valores validados contra el equipo de ningún
fabricante**: ante un equipo que se sabe delicado, mide primero y
ajusta con los flags sueltos. La pausa por host vale entre plugins: los
plugins corren uno tras otro y comparten el mismo ritmo, así que el
segundo plugin no llega al host justo cuando el primero acaba.

**Dónde se aplica** (desde el 10-11-2026). `scan`, `discover`, `serve`
(los scans del dashboard, de la API y de los horarios) y `tui --input`
resuelven el ritmo con el mismo código, así que el mismo perfil y los
mismos flags dan los mismos topes. En `serve`, el tope por host, la
pausa y el tope global de sondas por segundo son **uno para todo el
proceso**: dos jobs que corren a la vez (`--scan-pool 2`) contra el
mismo PLC se reparten su hueco en vez de sumar dos. El tope en vuelo
sigue siendo por plugin de cada job, como en `scan`, y dos procesos
`serve` no comparten presupuesto. `fingerprint probe` manda una sola
sonda a un solo destino y no toma perfil. Un valor negativo en
`--rate`, `--retries`, `--max-concurrent`, `--max-conns-per-host` o
`--inter-probe-delay` sale con exit 64 (antes, `--retries -1` acababa
en un pánico y un `--rate` negativo quitaba el tope).

`--probe-timeout D` corta cada intento de sonda a los `D`, connect y
lecturas juntos (sin el flag manda el plazo de cada plugin, de 2 a 5 s).
Un intento cortado no deja finding (lo que vio está a medias), cuenta
como timeout y se reintenta según `--retries`. Contra un servicio que
acepta y no habla:

```text
$ elsereno scan --input list:t.txt --plugin banner --no-progress --retries 0 --probe-timeout 300ms --output /dev/null
elsereno scan: pacing normal: 100 in flight, 1 per host, no pause between probes to a host, no overall rate cap, 0 retries
elsereno scan: each probe attempt ends after 300ms
warn: scanner: target 127.0.0.1:18502: probe ran past 300ms: elsereno: operation timed out
scan complete: 0 findings (from 1 targets, 1 probes across 1 plugins)
```

Sin el flag, el mismo scan tarda 5,6 s y deja un finding de banner
vacío. Desde el 21-10-2026 una sonda en vuelo también se para al
momento con Ctrl-C (antes esperaba a su plazo).

**Ejemplos:**

```bash
# Escanear un archivo de targets, NDJSON a stdout:
elsereno scan --input list:targets.txt > findings.ndjson

# Sólo IPs sin puerto + plugin "modbus" forzando puerto 502:
echo "10.0.0.1" > targets.txt
elsereno scan --input list:targets.txt --default-port 502 > findings.ndjson

# Pipe nmap → elsereno:
nmap -sV 10.0.0.0/24 -oX nmap.xml
elsereno scan --input nmap:nmap.xml > findings.ndjson

# Usar Shodan como fuente de targets (necesita api-creds-file):
cat > /tmp/api-creds.yaml <<EOF
shodan:
  key: "${SHODAN_API_KEY}"
EOF
chmod 0600 /tmp/api-creds.yaml
elsereno scan --input shodan:'port:502 country:ES' --api-creds-file /tmp/api-creds.yaml \
    > findings.ndjson

# CSV en lugar de NDJSON:
elsereno scan --input list:targets.txt --output-format csv --output findings.csv

# CI: SARIF para el panel de code scanning y exit 3 si hay algo high o más:
elsereno scan --input list:targets.txt --output-format sarif --output scan.sarif --fail-on high

# Solo DNP3 y Modbus (cada uno en su puerto):
elsereno scan --input list:targets.txt --plugin dnp3,modbus

# Stdin (encadenable):
echo -e "10.0.0.1:502\n10.0.0.2:44818" | elsereno scan --input stdin > findings.ndjson

# Planta en producción: perfil safe, y aún más lento contra un host:
elsereno scan --input list:planta.txt --profile safe --inter-probe-delay 3s > findings.ndjson
# stderr: elsereno scan: pacing safe: 16 in flight, 1 per host, 3s between probes to a host, 10 probes/s overall, 1 retry
```

**SARIF y puerta de CI** (desde el 08-12-2026). `--output-format sarif`
escribe un único log SARIF 2.1.0 al terminar: una regla por protocolo
(`elsereno/<protocolo>`) y un resultado por finding. El nivel sale de la
severidad (critical y high: `error`; medium: `warning`; low e info:
`note`), `properties.security-severity` es el score entre 10 y la
ubicación es el endpoint, `tcp://<dirección>:<puerto>`, porque un
finding de red no tiene fichero. `partialFingerprints` es igual para el
mismo protocolo en el mismo endpoint, así que un consumidor distingue lo
nuevo de lo ya conocido. No lleva nada que escriba el equipo. No está
validado contra la subida de GitHub code scanning.

`--fail-on <severidad>` no cambia lo que se escribe: el scan termina,
el fichero sale completo y luego el exit es **3** si algún finding
llega a ese umbral (0 si no). El 3 queda fuera de sysexits para que CI
distinga "encontró algo" de "no pudo correr" (1, 64-78). Contra un
servidor RFB de prueba en loopback que ofrece None:

```text
$ elsereno scan --plugin vnc --input list:targets.txt --default-port 15910 --no-progress --output-format sarif --fail-on high --output scan.sarif
scan complete: 1 findings (from 1 targets, 1 probes across 1 plugins)
elsereno: --fail-on high: 1 findings at or above it
$ echo $?
3
```

Con `--fail-on critical` el mismo scan sale con 0. El resultado del
log:

```json
{
 "ruleId": "elsereno/vnc",
 "level": "error",
 "message": {"text": "vnc exposed on tcp://127.0.0.1:15910: severity high, score 75/100"},
 "uri": "tcp://127.0.0.1:15910",
 "security-severity": "7.5"
}
```

### 7.2 `discover`

Sweep de un CIDR (o lista de hosts) para detectar puertos
de cualquier plugin registrado. Es un **TCP-connect sweep**,
no fingerprint, el output suele encadenarse a `scan`.

**Flags importantes:**

| Flag           | Por defecto | Uso                                                       |
|----------------|-------------|-----------------------------------------------------------|
| `--auto CIDR`  | (sin)       | sweep automático sobre el CIDR                            |
| `--hosts FILE` | (sin)       | sweep contra una lista de IPs (un IP por línea, `#` comments) |
| `--max-hosts N` | `256`      | tope de hosts recorridos (CIDR o fichero; cuenta antes del scope) |
| `--parallel N` | `64`        | TCP-connects simultáneos                                  |
| `--dial-timeout D` | `1s`    | timeout de cada connect (host, puerto)                    |
| `--scope FILE.yaml` | (sin)  | rechaza los targets fuera de sus rangos y puertos         |
| `--profile NAME` | `normal`  | perfil de ritmo (los de `scan`, §7.1); su tope en vuelo solo baja `--parallel` si no lo pasas |
| `--inter-probe-delay D` | (del perfil) | pausa mínima entre dos connects al mismo host     |
| `--max-conns-per-host N` | (del perfil) | connects a la vez contra un host (por defecto `scanner.max_concurrent_per_host`, 1) |

`--auto` y `--hosts` son mutuamente exclusivos.

Un host recibe como mucho un connect a la vez (con el perfil `normal`
y la config por defecto), y el barrido va puerto a puerto recorriendo
los hosts, así que los 64 connects se reparten entre 64 hosts. **Hasta
el 21-10-2026 los puertos de un mismo host se abrían todos a la vez**
(unos 30 connects simultáneos contra un PLC): contra un solo host, el
barrido es ahora más lento y más suave. Un puerto que declaran varios
plugins (5007, 102) se conecta una sola vez y su línea lleva todos los
plugins; antes salía una vez por plugin. `discover` imprime por stderr
el ritmo que aplica y, con pausa, la duración mínima.

**Ejemplos:**

```bash
# Discover una /24 y luego scan sobre lo vivo:
elsereno discover --auto 10.0.0.0/24 --format list \
    | elsereno scan --input list:- > findings.ndjson

# Un equipo que se sabe frágil: un connect cada 10 s (stderr real):
elsereno discover --auto 10.0.0.7/32 --profile fragile --format list
# elsereno discover: 4 parallel, 1 per host, 10s between connects to a host, 2 connects/s overall
# elsereno discover: 28 ports per host, so at least 4m30s

# Discover sobre lista curada de hosts:
cat > hosts.txt <<EOF
10.0.0.1
10.0.0.2
# 10.0.0.3, host fuera de mantenimiento
10.0.0.5
EOF
elsereno discover --hosts hosts.txt > responsive.ndjson
```

### 7.3 `serve`

Levanta el dashboard HTTP + `/api/v1`. Necesita un vault
inicializado y desbloqueado (CSRF key se deriva del master).

**Flags importantes:**

| Flag                          | Por defecto       | Uso                                                                   |
|-------------------------------|-------------------|-----------------------------------------------------------------------|
| `--addr HOST:PORT`            | `127.0.0.1:8787`  | bind. Loopback default; non-loopback exige TLS + `--i-know-what-im-doing`. |
| `--tls-cert FILE`             | (sin)             | certificado PEM para non-loopback                                     |
| `--tls-key FILE`              | (sin)             | clave privada PEM                                                     |
| `--i-know-what-im-doing`      | `false`           | confirmación obligatoria para non-loopback                           |
| `--vault-passphrase-file FILE`| (sin → interactivo) | path a passphrase 0600 (ADR-026, PITF-016)                          |
| `--scan-store off\|memory\|db` | `off`             | backend del scan-orch. `off` → /api/v1/scans devuelve 503.            |
| `--scan-pool N`               | `2`               | concurrencia del worker pool, clamped [1,64]                         |
| `--audit-retention-days N`    | `0` (off)         | v1.87+: spawnea pruner diario que borra audit events > N días        |
| `--profile NAME`              | `normal`          | ritmo de los scan jobs, los perfiles de `scan` (§7.1)                 |
| `--inter-probe-delay D`       | (del perfil)      | pausa mínima entre dos sondas al mismo host, entre todos los jobs     |
| `--max-conns-per-host N`      | (del perfil)      | sondas a la vez contra un host, sumando todos los jobs del proceso    |

Al arrancar con `--scan-store memory` o `db`, `serve` dice por stderr
el ritmo de los jobs, por ejemplo con `--profile safe`:

```text
elsereno serve: scan jobs: pacing safe: 16 in flight, 1 per host, 1s between probes to a host, 10 probes/s overall, 1 retry (per-host slots, pause and rate shared by every job of this process)
```

Hasta el 10-11-2026 cada plugin de cada job tenía su propio tope por
host, sin perfil y sin reintentos: con `--scan-pool 2`, dos jobs contra
el mismo equipo le abrían dos conexiones a la vez. Ahora el ritmo por
defecto es `normal`, igual que en `scan` (2 reintentos por timeout).

**Ejemplos:**

```bash
# Dev rápido (loopback, memory store, vault interactivo):
elsereno vault unlock
elsereno serve --scan-store=memory

# Dev con persistencia (loopback + Postgres):
export DATABASE_URL='postgres://elsereno@127.0.0.1:5433/elsereno?sslmode=disable'
elsereno serve --scan-store=db --vault-passphrase-file ~/.elsereno/dev.pp

# Producción (TLS + non-loopback + OIDC + retención 90d). Fuera de
# loopback, serve exige auth.oidc completo (issuer, audience, jwks_url)
# en el elsereno.yaml; sin él sale con exit 64 (§2.3):
elsereno serve \
    --config /etc/elsereno/elsereno.yaml \
    --addr 10.0.0.5:8787 \
    --tls-cert /etc/elsereno/server.crt \
    --tls-key /etc/elsereno/server.key \
    --i-know-what-im-doing \
    --scan-store=db \
    --scan-pool 8 \
    --audit-retention-days 90 \
    --vault-passphrase-file /etc/elsereno/vault.pp
```

Salida: una vez arrancado verás `elsereno serve: listening on 127.0.0.1:8787`
(en producción, la dirección de `--addr` y `elsereno serve: OIDC
enforcement ENABLED (issuer=... aud=...)`).

**Qué hace con los scans.** Desde el 17-10-2026 los jobs que se encolan
desde el dashboard, la API o un schedule se ejecutan en el pool de
workers (`--scan-pool`): **mandan tráfico real a sus targets**, con el
mismo reparto por puerto que `scan` (§7.1). Antes se quedaban en
`queued` para siempre (PITF-094). Con `--scope`, los targets fuera de
scope se descartan antes de sondear y los plugins fuera de `protocols`
no corren (§12); sin él no hay límite.

- Los findings van siempre al stream SSE (`/api/v1/stream`: `run_start`,
  `finding`, `run_end`) y, si hay `DATABASE_URL`, a las tablas `runs`,
  `targets` y `findings` que leen el dashboard y
  `/api/v1/{runs,findings}` (necesitan `elsereno db migrate up`). Si un
  finding no se puede guardar, el job falla en vez de dar por buenos
  resultados que nadie podrá leer.
- Los jobs que ya estaban en cola al arrancar `serve` no se ejecutan: es
  el atasco de cuando nada los ejecutaba, o lo que dejó un `serve`
  parado. `serve` avisa una vez de cuántos son; cancélalos
  (`POST /api/v1/scans/{id}/cancel`) o vuelve a lanzarlos.
- Al arrancar, `serve` dice cuántos schedules activos hay. Cada uno lanza
  un scan real cuando le toca, y el primer tick dispara todos los que ya
  tocaban: revísalos (`GET /api/v1/schedules`) antes de actualizar.
- El detalle de un job (`GET /api/v1/scans/{id}`) da contadores, no sus
  findings, y el job todavía no apunta a su run: los findings están en
  `/api/v1/findings`, y el run en `/api/v1/runs`, con la hora de inicio
  del job (TODO-vNext).
- Un job en curso se cancela con `POST /api/v1/scans/{id}/cancel` o el
  botón Cancel: en un segundo como mucho deja de abrir conexiones, la
  sonda que ya estaba en marcha acaba sola (hasta su timeout) y su
  finding se guarda, y el run queda `cancelled`. Un cancel que llega
  justo cuando el scan termina deja el job `cancelled` y el run
  `completed`. Hasta el 17-10-2026 el cancel solo cambiaba el
  estado y el scan seguía.
- Respeta los límites de la config, `scanner.max_concurrent_targets` y
  `scanner.max_concurrent_per_host` (§13), y los perfiles de ritmo
  (`--profile`, `--inter-probe-delay`, `--max-conns-per-host`), como
  `scan`. El tope por host, la pausa y el tope global de sondas por
  segundo los comparten todos los jobs del proceso (desde el
  10-11-2026; antes cada plugin de cada job tenía el suyo).
- Clonar un schedule conserva su estado: el clon de uno desactivado nace
  desactivado (hasta el 17-10-2026 todo clon nacía activo).
- Si `serve` se para con un job en `running`, el job se queda así: nada
  lo recupera al arrancar (TODO-vNext). Un solo `serve` por base de
  datos: con dos, el Scheduler puede disparar dos veces el mismo
  schedule.

Ctrl+C envía SIGINT → exit 130; SIGTERM → exit 143.

### 7.4 `vault`

Gestión del vault cifrado.

**Sub-comandos:**

| Sub-comando  | Qué hace                                                              |
|--------------|-----------------------------------------------------------------------|
| `init`       | Crea el vault. Pide passphrase. **Falla** si ya existe (no se sobreescribe, PITF-021). |
| `unlock`     | Desbloquea el vault en la memguard del proceso CLI. Útil para precargar antes de `serve`. |
| `lock`       | Zeroiza la copia en memoria. Útil tras usar `creds show --reveal`.    |
| `status`     | Reporta si existe + dónde vive.                                       |

**Flags importantes (en `init` / `unlock`):**

| Flag                              | Uso                                                       |
|-----------------------------------|-----------------------------------------------------------|
| `--vault-passphrase-file FILE`    | passphrase desde fichero 0600 (no interactivo)            |

**Ejemplos:**

```bash
# Primera vez:
elsereno vault init
# Te pide passphrase 2 veces. Crea ~/.elsereno/vault.v1.bin.

# Equivalente no interactivo (dev / CI):
umask 077
openssl rand -base64 16 > ~/.elsereno/dev.pp
elsereno vault init --vault-passphrase-file ~/.elsereno/dev.pp

# Verificar:
elsereno vault status     # → "vault: initialised (/path/to/vault.v1.bin)"

# Olvidaste la passphrase? Sólo opción: borrar el vault + re-init
# (perderás credenciales gestionadas):
rm ~/.elsereno/vault.v1.bin
elsereno vault init
```

### 7.5 `creds`

Credenciales (api keys, etc.) gestionadas dentro del vault.
Sustituye a las env vars de `SHODAN_API_KEY` etc.

| Sub-comando | Uso                                                              |
|-------------|------------------------------------------------------------------|
| `store`     | Guarda una credencial nueva. Lee plaintext de stdin (no argv, PITF-032). |
| `rotate`    | Sobrescribe una existente.                                       |
| `show`      | Imprime metadata (nombre, fecha). Con `--reveal` imprime también el plaintext; solo avisa por stderr, no va a la cadena de auditoría. |
| `list`      | Lista nombres de creds guardadas.                                |
| `purge`     | Borra una cred.                                                  |

**Ejemplos:**

```bash
# Guardar la api key de Shodan (pide passphrase y valor sin eco):
elsereno creds store shodan_api_key
# Por tubería, creds store y rotate leen DOS líneas de stdin: la
# passphrase del vault y después el valor (sin TTY no preguntan).

# Listar lo guardado:
elsereno creds list

# Ver plaintext (todavía no queda en la cadena de auditoría; solo
# avisa por stderr):
elsereno creds show shodan_api_key --reveal

# Rotar (reemplazar; pide passphrase y valor nuevo):
elsereno creds rotate shodan_api_key

# Borrar:
elsereno creds purge shodan_api_key
```

### 7.6 `db`

Operaciones contra Postgres (sólo aplicable si usas
`--scan-store=db`).

| Sub-comando        | Uso                                                  |
|--------------------|------------------------------------------------------|
| `migrate up`       | Aplica todas las migraciones pendientes.             |
| `migrate down`     | Revierte la última migración (úsalo con cuidado).    |
| `status`           | Reporta `applied vs pending`.                        |
| `verify`           | Confirma que el schema es alcanzable y conocido.     |

**Ejemplos:**

```bash
# Exportar la URL:
export DATABASE_URL='postgres://elsereno:****@host:5432/elsereno?sslmode=require'

# Ver pendientes:
elsereno db status

# Aplicar todo:
elsereno db migrate up

# Rollback de la última (cuidado):
elsereno db migrate down

# Validar:
elsereno db verify
```

### 7.7 `audit`

El audit log es **append-only con hash-chain HMAC**.
Garantiza tamper-evidence; cualquier edición externa rompe
la chain y `verify` lo detecta.

| Sub-comando     | Uso                                                                   |
|-----------------|-----------------------------------------------------------------------|
| `verify-file`   | Recorre la cadena del fichero (`--path`, por defecto `~/.elsereno/audit.jsonl`); `--vault-passphrase-file` para las entradas con HMAC; `--strict` exige que toda entrada sea keyed (rechaza una cola unkeyed degradada, PITF-108). |
| `export`        | Saca eventos para un SIEM: `--format ndjson\|cef\|syslog`, `--since 24h`, `--event-type`, `--path`. |
| `serve`         | Daemon UDS centralizado (v1.26+, para múltiples processes); `--output` (ruta absoluta del JSONL, obligatoria). |
| `verify`        | Sin implementar: valida flags y sale con 69.                          |
| `compact`       | Sin implementar: valida flags y sale con 69.                          |
| `purge`         | Sin implementar: valida flags (`--before`, `--i-understand-this-is-forensic-data`) y sale con 69. |

`audit verify`, `audit compact` y `audit purge` están declarados pero
no hacen nada todavía: tras validar sus flags salen con 69 (el escritor
de la cadena en la base de datos está pendiente). La verificación que
funciona hoy es la del fichero, `audit verify-file`.

**Ejemplos:**

```bash
# Verificar full chain del archivo:
elsereno audit verify-file

# Verificación estricta tamper-proof (toda entrada keyed; PITF-108):
elsereno audit verify-file --strict --vault-passphrase-file ~/.elsereno/pass.600

# Levantar daemon UDS:
elsereno audit serve --socket /var/run/elsereno-audit.sock
```

### 7.8 `backup`

Backups cifrados AES-256-GCM con clave derivada del vault.
**Requiere vault desbloqueado** (la master key cifra el
backup envelope).

| Sub-comando | Uso                                                            |
|-------------|----------------------------------------------------------------|
| `create`    | Crea un fichero cifrado con `vault.v1.bin` (solo eso); `--out` (obligatorio, 0600). |
| `inspect`   | Describe el envelope SIN descifrar: magic, versión, sal, nonce, tamaño y modo. |
| `restore`   | Descifra a un directorio que ya existe; solo donde el vault original existe. |

`create` y `restore` aceptan `--vault-passphrase-file` (fichero 0600) en
vez de preguntar la passphrase.

Ojo: la clave del backup se deriva del propio vault, así que no sirve
para recuperarse de perderlo (§20, PITF-093).

**Ejemplos:**

```bash
# Crear backup (pide la passphrase):
elsereno backup create --out /backups/elsereno-2026-05-11.tar.gz.enc

# Inspeccionar sin descifrar:
elsereno backup inspect --in /backups/elsereno-2026-05-11.tar.gz.enc

# Restaurar (requiere mismo vault master; --to tiene que existir):
install -d -m 0700 /tmp/restored
elsereno backup restore --in /backups/elsereno-2026-05-11.tar.gz.enc --to /tmp/restored
```

### 7.9 `config`

| Sub-comando | Uso                                              |
|-------------|--------------------------------------------------|
| `show`      | Imprime la config efectiva (defaults + overrides); `--unsafe` está reservado (hoy no hay campos ocultos). |
| `lint`      | Valida `elsereno.yaml` + scope opcional.         |

**Ejemplos:**

```bash
# Ver config efectiva:
elsereno config show

# Volcar a archivo + editar:
elsereno config show > ~/.elsereno/elsereno.yaml
$EDITOR ~/.elsereno/elsereno.yaml

# Validar:
elsereno config lint
# o con flag global:
elsereno --config /path/to/other.yaml config lint
```

### 7.10 `plugins`

Inspeccionar los plugins de protocolo compilados en este
binario.

| Sub-comando | Uso                                                                    |
|-------------|------------------------------------------------------------------------|
| `list`      | Lista todos los plugins (nombre, puertos default, write-gated?).        |
| `ports`     | Mapa inverso: puerto → plugins. Útil para "qué probe va al 502?"; `--json` lo da en JSON. |

**Ejemplos:**

```bash
# Todos los plugins:
elsereno plugins list

# Map de puertos:
elsereno plugins ports

# Filtrar (tu mismo, no es flag nativo):
elsereno plugins list | grep modbus
```

### 7.11 `fingerprint`

Debug de plugins: capturar bytes reales + validar contra
ellos.

| Sub-comando | Uso                                                                |
|-------------|--------------------------------------------------------------------|
| `capture`   | Escucha en `--listen` y guarda los bytes del cliente en `--output` (0600); `--timeout` (1m). |
| `validate`  | Corre `Probe()` de un plugin contra bytes capturados (offline, `--file` o `--hex`); muestra match score; `--json`, `--timeout` (5s). |
| `probe`     | Fingerprint EN VIVO de un solo target con un plugin: abre una conexión real a `--target host:port` y muestra el Finding; `--scope`, `--json`, `--timeout` (8s). |

**Ejemplos:**

```bash
# Capturar bytes que un cliente envía al puerto 502:
elsereno fingerprint capture --listen 127.0.0.1:5020 --output /tmp/modbus.bin
# (en otra terminal: nmap o cliente real → 127.0.0.1:5020)

# Validar (offline) contra un plugin:
elsereno fingerprint validate --plugin modbus --file /tmp/modbus.bin
# Salida: capability score + reasoning

# Probe en vivo de un solo target con un plugin concreto:
elsereno fingerprint probe --plugin opcuahttps --target 10.0.0.5:4843 --json
# (contrasta con `scan`, que reparte cada target entre los plugins de su
# puerto, y con `validate`, offline)
```

### 7.12 `triage`

Agrupa findings en buckets: quick-win / strategic / utility /
routine. Útil para priorizar. Gana el primero que encaja:

| Bucket      | Regla |
|-------------|-------|
| `quick_win` | critical o high, y `auth_state` ≥ 90 (el servicio no pide autenticación) |
| `strategic` | critical e `impact_class` ≥ 60 |
| `utility`   | info o low, y `banner`/`atmodem` o `impact_class` < 20 |
| `routine`   | el resto |

`auth_state` es un factor de riesgo como los demás: alto es peor. Hasta
el 08-12-2026 la regla pedía `auth_state` ≤ 10, una escala al revés que
ningún plugin usa, y `quick_win` no salía nunca; un critical sin
autenticación caía en `strategic`. `scan`, `triage`, `explain`, la API
y el dashboard usan la misma función (`triage.BucketFindings`).

**Flag importante:**

| Flag             | Uso                                            |
|------------------|------------------------------------------------|
| `--from-file F`  | leer findings desde F (default: stdin)         |
| `--list`         | además, un finding por línea en el orden en que los tomaría un atacante automatizado: `quick_win` primero, luego strategic, utility y routine; dentro de cada cubo, el score más alto primero |

**Ejemplos:**

```bash
# Pipe completo:
elsereno scan --input list:targets.txt | elsereno triage

# Desde archivo:
elsereno triage --from-file findings.ndjson

# Lista, lo que un atacante automatizado tomaría primero arriba:
elsereno triage --from-file findings.ndjson --list
```

Con los simuladores del laboratorio (`examples/run-examples.sh`), tras
los cuatro contadores:

```text
quick_win  high       77  slmp        127.0.0.1:5007
quick_win  high       67  melsoft     127.0.0.1:5007
utility    low        28  banner      127.0.0.1:5007
utility    low        28  banner      127.0.0.1:1502
utility    low        28  banner      127.0.0.1:4840
routine    high       67  opcua       127.0.0.1:4840
```

Un `quick_win` es un servicio sin autenticación con un finding high o
critical: lo primero que explota un framework de pentest multiagente.
La correspondencia entre comprobaciones y ese orden está en
[exposure-auditing.md](exposure-auditing.md#what-an-automated-attacker-takes-first).

Salida agrupada: una sección por bucket con los findings
de ese bucket.

### 7.13 `explain`

Toma UN finding (NDJSON v1 shape) y explica cómo se computó
su score: factor por factor.

```bash
# Ver explicación del primer finding:
head -1 findings.ndjson | elsereno explain

# Desde fichero:
elsereno explain --from-file single-finding.ndjson
```

Salida: tabla con `factor`, `weight`, `contribution`, +
severidad derivada.

### 7.14 `scoring`

Imprime los pesos + umbrales (ADR-006) usados por el
scorer.

```bash
elsereno scoring
# Salida: tabla con factors y sus weights.
```

### 7.15 `doctor`

Preflight local con seis comprobaciones, ninguna externa: versión del
runtime de Go, plataforma, privilegio de raw sockets (CAP_NET_RAW en
Linux, root en macOS), nmap en el PATH, alguna dirección IPv6 y disco
libre. No lee la config ni toca el vault, la base de datos ni la red.

```bash
elsereno doctor
# [OK]    go runtime, go1.26.12
# [OK]    platform, darwin/arm64
# [SKIP]  privileged scan, not root; not needed: scan and discover use ordinary TCP/UDP sockets
# [SKIP]  nmap, not on PATH; optional: elsereno never runs it, --input nmap:FILE reads XML made elsewhere
# [OK]    ipv6, at least one IPv6 address present
# [OK]    disk, 239340 MiB free
#
# 6 checks, 0 failed
```

Sale con 69 solo si alguna comprobación da `[FAIL]`; `[WARN]` y `[SKIP]`
no cambian el código de salida. Ni root ni nmap hacen falta para
escanear: los probes usan sockets TCP/UDP normales y `--input nmap:`
lee un XML que se generó en otra parte. Solo `goose monitor --iface`
(Linux) necesita CAP_NET_RAW. Para validar la config está `config
lint` (§7.9).

### 7.16 `tui`

Terminal UI interactivo (bubbletea). Sólo disponible en
default + offensive (no en mini).

**Flags importantes:**

| Flag                  | Uso                                                                 |
|-----------------------|---------------------------------------------------------------------|
| (sin)                 | modo interactivo con paneles vacíos (sanity check)                  |
| `--input KIND`        | scan desde el TUI; misma sintaxis que `scan` (`list:F`, `stdin`, etc.) |
| `--replay FILE`       | revisa un NDJSON pre-grabado                                        |
| `--feed -`            | consume NDJSON desde stdin                                          |
| `--watch URL --bearer T` | suscribirse a SSE stream remoto                                   |
| `--record FILE.ndjson`| (v1.41+) graba el feed para replay                                  |
| `--rate FLOAT`        | (v1.43+) eventos por segundo al reproducir `--replay` o `--feed -` (0 = lo más rápido posible) |
| `--api-creds-file F`  | para inputs API-keyed                                               |
| `--default-port N`    | con `--input list`/`stdin`, puerto para las líneas sin `:port`      |
| `--scope FILE.yaml`   | con `--input`: no prueba targets fuera de sus rangos y puertos      |
| `--profile NAME`      | con `--input`: perfil de ritmo de `scan` (§7.1); sin `--input`, exit 64 |
| `--inter-probe-delay D` | con `--input`: pausa mínima entre dos sondas al mismo host        |
| `--max-conns-per-host N` | con `--input`: sondas a la vez contra un host                    |

**Ejemplos:**

```bash
# UI vacío (test):
elsereno tui

# Scan vivo con el TUI:
elsereno tui --input list:targets.txt

# El mismo scan al ritmo de una planta en producción:
elsereno tui --input list:targets.txt --profile safe

# Replay de una sesión grabada:
elsereno tui --replay findings.ndjson --rate 2.0

# Consumir SSE remoto:
elsereno tui --watch https://remote-serve:8787/api/v1/stream --bearer "$TOKEN"
```

### 7.17 `api`

Meta-operaciones sobre la HTTP API.

```bash
# Imprimir el OpenAPI 3.1 spec generado del código:
elsereno api openapi > openapi.yaml
# o directamente a un fichero:
elsereno api openapi --out openapi.yaml
```

### 7.18 `schedule`

Gestiona escaneos programados contra el `serve` local (v2.3+). Cada
subcomando habla con la HTTP API, así que necesita un `serve` en marcha
(salvo con `--dry-run`, que no lo contacta); sin él, la llamada sale con
exit 1 y el error de conexión. Es uno de los
pocos comandos que implementan `--dry-run` de verdad (en `delete`,
`enable`, `disable`, `clone`, `import`, `pause-all` y `resume-all`).

**Flags importantes (persistentes del grupo):**

| Flag      | Para qué                                                           |
|-----------|-------------------------------------------------------------------|
| `--url`   | URL del serve (default `$ELSERENO_URL` o `http://127.0.0.1:8787`). |
| `--token` | Bearer token (default `$ELSERENO_TOKEN` o `~/.elsereno/token`).    |

**Subcomandos:**

| Subcomando                 | CLI desde              | Para qué                                                            |
|----------------------------|------------------------|--------------------------------------------------------------------|
| `list`                     | v2.3+                  | Lista los horarios.                                                 |
| `get <id>`                 | v2.3+                  | Muestra un horario.                                                 |
| `stats <id>`               | v2.3+ (server v2.2+)   | Estadísticas de ejecución (`--days` 1..365, default 7).            |
| `export`                   | v2.3+ (server v1.97+)  | Exporta (csv, ndjson, json; `--format`, default ndjson).           |
| `import <file>`            | v2.8+                  | Importa (`--on-conflict` skip, overwrite o rename; default skip).  |
| `delete <id>`              | v2.3+                  | Borra un horario. Exige `--yes` (o `--dry-run`): sin él sale con 1, `pass --yes to confirm (or --dry-run)`. |
| `enable` / `disable`       | v2.8+                  | Activa o desactiva un horario.                                      |
| `clone <id>`               | v2.8+                  | Duplica un horario (`--name`).                                      |
| `pause-all` / `resume-all` | v2.8+ (server v1.95+)  | Pausa o reanuda todos.                                              |

**Ejemplos:**

```bash
# Listar horarios (requiere serve en marcha):
elsereno schedule list

# Sin un serve en marcha, sale con exit 1 y el error de conexión:
elsereno schedule list
# elsereno: elsereno schedule: HTTP GET /api/v1/schedules: Get "http://127.0.0.1:8787/api/v1/schedules": dial tcp 127.0.0.1:8787: connect: connection refused

# Exportar a NDJSON (formato por defecto del propio subcomando):
elsereno schedule export > schedules.ndjson

# Importar sin pisar lo que ya existe:
elsereno schedule import schedules.ndjson --on-conflict skip

# Simular un borrado sin tocar nada (schedule sí honra --dry-run):
elsereno schedule delete 3f9a2b7c1d0e4f58 --dry-run
# [dry-run] would DELETE 3f9a2b7c1d0e4f58
```

### 7.19 `why`

Explica la postura de scoring para un target concreto: qué pesos de factor
se aplican (ADR-006) y de dónde sale la severidad. No tiene flags propios;
toma una dirección `host:puerto`.

**Ejemplos:**

```bash
elsereno why 192.0.2.10:502
```

Salida:

```
target: 192.0.2.10:502

Default factor weights (ADR-006):
  protocol_risk   0.25
  exposure        0.20
  auth_state      0.20
  capability      0.15
  impact_class    0.10
  cve_exposure    0.10

Severity derives from the score (see `elsereno scoring show`).
Run `elsereno explain` on an NDJSON finding to see a per-factor breakdown.
```

### 7.20 `fmt`

Re-emite un fichero de configuración YAML con el formato canónico: claves
ordenadas alfabéticamente e indentación de 4 espacios. Por defecto escribe
el resultado a stdout; con `--write` lo guarda en el propio fichero. Los
comentarios del YAML se pierden (`# comentario` y `name: demo # al lado`
salen como `name: demo`), y `--write` sobre un fichero que ya existe
conserva su modo.

**Flags importantes:**

| Flag      | Para qué                                            |
|-----------|-----------------------------------------------------|
| `--write` | Sobrescribe el fichero en vez de imprimir a stdout. |

**Ejemplos:**

```bash
# Un YAML con claves desordenadas e indentación irregular:
cat config.yaml
# targets:
#   -   192.0.2.10
# profiles:
#   quick:    true
# name:   demo

# fmt lo normaliza (claves alfabéticas, 4 espacios):
elsereno fmt config.yaml
```

Salida:

```
name: demo
profiles:
    quick: true
targets:
    - 192.0.2.10
```

### 7.21 `standards`

Vuelca la trazabilidad de cada plugin de protocolo a cinco referencias:
NIST SP 800-82 r4, MITRE ATT&CK for ICS v20, ISA/IEC 62443-3-3, NIST CSF
2.0 (la estructura sobre la que se reorganiza la SP 800-82 r4) y los
principios de Cyber-Informed Engineering (CIE) de DOE/INL. La
salida no es una tabla alineada: es un bloque por protocolo, con cada
referencia indentada debajo. Con `--protocol` se filtra a uno solo; con
`--standard` se elige un único catálogo.

**Flags importantes:**

| Flag         | Para qué                                                  |
|--------------|-----------------------------------------------------------|
| `--protocol` | Filtra a un único plugin (p. ej. `s7-exposure`).          |
| `--standard` | `nist` (por defecto el conjunto), `attack-ics`, `iec62443`, `csf2` o `cie`; un valor inválido sale con 64. |

**Ejemplos:**

```bash
# Catálogo completo (37 protocolos con mapeo):
elsereno standards

# Un solo protocolo, en JSON:
elsereno standards --protocol s7-exposure --json
```

Salida (`--protocol s7-exposure --json`):

```json
{
  "s7-exposure": [
    {
      "standard": "NIST SP 800-82 r4",
      "table": "Table 16",
      "vuln": "Authentication of users, data, or devices is substandard or nonexistent"
    },
    {
      "standard": "NIST SP 800-82 r4",
      "table": "Table 15",
      "vuln": "Installed security capabilities are not enabled by default"
    }
  ]
}
```

Un protocolo sin mapeo responde con un aviso, no con un error:

```bash
elsereno standards --protocol goose
# No standards mapping for that protocol.
```

### 7.22 `profinet`

Códec de PROFINET DCP a nivel de hilo (v2.41+): decodifica tramas offline
y genera una trama Identify-All. Todo es offline; no toca la red. Tiene dos
subcomandos: `decode` y `encode-identify`.

**Subcomandos y flags:**

| Subcomando        | Flag         | Para qué                                                    |
|-------------------|--------------|-------------------------------------------------------------|
| `decode`          | `--hex`      | Trama en hex (espacios, `0x` y `:` tolerados).              |
| `decode`          | `--file`     | Lee la trama de un fichero binario.                         |
| `decode`          | `--strip-l2` | Bytes de L2 a descartar (0 por defecto; 14 Ethernet, 18 VLAN). |
| `decode`          | `--json`     | Salida JSON.                                                |
| `encode-identify` | `--xid`      | Transaction ID (default `3405691582` = `0xCAFEBABE`).       |

**Ejemplos:**

```bash
# Generar la trama Identify-All por defecto (18 bytes):
elsereno profinet encode-identify
# fefe0500cafebabe00010006ffff00020000

# Con un XID propio:
elsereno profinet encode-identify --xid 1
# fefe05000000000100010006ffff00020000

# Decodificar esa misma trama (no lleva cabecera L2, así que no se
# descarta nada; --strip-l2 0 es el defecto):
elsereno profinet decode --hex fefe0500cafebabe00010006ffff00020000 --strip-l2 0
```

Salida:

```
DCP Frame
  FrameID:      0xFEFE
  ServiceID:    0x05 (Identify)
  ServiceType:  0x00 (Request)
  XID:          0xCAFEBABE
  DataLength:   6
  Blocks: 1
    [0] Option=0xFF(All) Sub=0xFF Length=2 BlockInfo=0x0000 DataLen=0
```

Con `--json`:

```json
{
  "blocks": [
    {
      "Option": 255,
      "Suboption": 255,
      "Length": 2,
      "BlockInfo": 0,
      "Data": null
    }
  ],
  "decode_error": "",
  "header": {
    "data_length": 6,
    "frame_id": 65278,
    "service_id": 5,
    "service_type": 0,
    "xid": 3405691582
  }
}
```

### 7.23 `goose`

Disector L2 de IEC 61850 GOOSE/SV más un monitor pasivo de spoofing, todo
offline. `decode` desarma una trama; `monitor` recorre un flujo de tramas y
marca anomalías (saltos de `stNum`, bit de simulación/test, cambios de
`ndsCom` o `confRev`, estancamiento de `sqNum`, regresiones de `smpCnt` en
SV). `monitor --iface` abre un socket AF_PACKET de solo recepción en Linux
(requiere CAP_NET_RAW) y nunca transmite.

**Subcomandos y flags:**

| Subcomando | Flag                     | Para qué                                                   |
|------------|--------------------------|------------------------------------------------------------|
| `decode`   | `--hex`                  | Trama en hex (espacios, `0x` y `:` tolerados).             |
| `decode`   | `--file`                 | Lee la trama de un fichero binario (una trama Ethernet).   |
| `decode`   | `--json`                 | Salida JSON.                                                |
| `monitor`  | `--file`                 | Un frame hex por línea (líneas en blanco y `#` ignoradas). |
| `monitor`  | `--iface`                | Interfaz AF_PACKET de solo recepción (Linux).              |
| `monitor`  | `--count`                | Con `--iface`: para tras N tramas (0 = hasta Ctrl-C).      |
| `monitor`  | `--stnum-jump-threshold` | Mayor salto de `stNum` que se toma por normal; por encima, `stnum_jump` (default 1). |
| `monitor`  | `--json`                 | Salida NDJSON.                                              |

**Ejemplos:**

```bash
# Decodificar una trama GOOSE (humano):
elsereno goose decode --hex "010ccd010001001122334455 88b8 0001 0019 00000000 610f 830174 81010a 850101 860100 880101"
# GOOSE appid=0x0001 goID="t" gocbRef="" stNum=1 sqNum=0 test=false confRev=1 ttl=10ms

# La misma trama en JSON:
elsereno goose decode --hex "010ccd010001001122334455 88b8 0001 0019 00000000 610f 830174 81010a 850101 860100 880101" --json
```

Salida JSON de `decode` (el binario la indenta un campo por línea, y
`Timestamp` un byte por línea; aquí va compactada, mismos campos y
valores):

```json
{
  "Kind": "goose", "VLAN": false, "VLANID": 0,
  "Goose": { "APPID": 1, "GocbRef": "", "TimeAllowedToLive": 10, "DatSet": "", "GoID": "t",
    "Timestamp": [0,0,0,0,0,0,0,0], "StNum": 1, "SqNum": 0, "Test": false, "TestPresent": false,
    "ConfRev": 1, "NdsCom": false, "NdsComPresent": false, "NumDatSetEntries": 0 },
  "SV": null
}
```

El monitor lee un fichero de tramas (una por línea) y reporta las anomalías:

```bash
# frames.txt: trama base + trama con stNum saltado
elsereno goose monitor --file frames.txt
# frame 2: [high] stnum_jump key="t" stNum jumped 1 -> 9 (+8)
# processed 2 GOOSE/SV frames, 1 anomaly events

# El mismo barrido en NDJSON:
elsereno goose monitor --file frames.txt --json
# {"Kind":"stnum_jump","Severity":"high","Key":"t","Detail":"stNum jumped 1 -\u003e 9 (+8)","StNum":9,"SqNum":0}
```

El script `scripts/demo-goose-monitor.sh` compila el binario y pasa un flujo
de ejemplo con una inyección y un bit de test:

```
:: building elsereno

:: decode the baseline frame
GOOSE appid=0x0001 goID="t" gocbRef="" stNum=1 sqNum=0 test=false confRev=1 ttl=10ms

:: run the anomaly monitor over the stream
frame 3: [high] stnum_jump key="t" stNum jumped 1 -> 9 (+8)
frame 4: [high] test_bit_set key="t" simulation/test bit set
frame 4: [info] state_change key="t" state change stNum 9 -> 10
processed 4 GOOSE/SV frames, 3 anomaly events

:: expected: a stnum_jump on the injected frame and a test_bit_set on the last.
```

Para producir `frames.txt` desde una captura real:

```bash
tshark -r substation.pcap -Y 'goose || sv' -T fields -e frame.raw > frames.txt
```

### 7.24 Otros verbos

| Verbo     | Estado    | Para qué sirve                                                    |
|-----------|-----------|-------------------------------------------------------------------|
| `legal`   | listo     | Imprime el disclaimer de uso autorizado.                          |
| `version` | listo     | Imprime versión, commit y fecha de build (`dev`/`none`/`unknown` en un build local sin ldflags). |
| `diff`    | planned   | Comparar dos runs.                                                |
| `proxy`   | planned   | Proxy de interception protocol-aware.                            |
| `repl`    | planned   | REPL de protocolo interactivo.                                   |
| `init`    | planned   | Wizard de primera ejecución.                                     |
| `token`   | planned   | Operaciones de web token (rotate / show).                        |
| `gen-man` | planned   | Generar man pages desde cobra; hoy las genera `scripts/gen-manpages.sh`. |
| `lint`    | listo     | Valida `elsereno.yaml` y, con `--scope`, un `scope.yaml`.         |
| `help`    | listo     | Ayuda sobre cualquier comando.                                    |
| `completion` | planned | Shell completions (bash/zsh/fish); hoy sale con 75.               |

Todos los `planned` salen con código 75 y un aviso en stderr, por
ejemplo `elsereno: "diff" is planned for a later phase`.

### 7.25 Probes de exposición profunda (read-only) y trazabilidad

Más allá del fingerprint, estos comandos confirman la exposición en el
hilo. Todo es read-only salvo `creds-check`, que vive en el build
offensive y exige `--confirm-authorized` (uso autorizado).

```sh
# S7: nivel de protección + identidad/firmware en un handshake
elsereno s7 probe            --target plc:102 --json
elsereno s7 probe-protection --target plc:102
elsereno s7 probe-identity   --target plc:102
# OPC UA: ¿abre sesión anónima? ¿qué puede escribir el anónimo?
elsereno opcua probe-anon  --target plc:4840 --json
elsereno opcua probe-write --target plc:4840 --max-nodes 500
# Transporte en claro: ¿el servicio negocia TLS? Si lo negocia, también
# reporta postura TLS (acepta TLS 1.0/1.1 obsoletos, cert caducado).
elsereno plaintext-check --target plc:502 --json
elsereno plaintext-check --target hmi:443 --json   # postura TLS
# Findings puntuados opt-in (OptIn: NO en el scan por defecto; DefaultPort 0: NO en
# discover. Nombrados en scan --plugin van contra todos los targets de la lista):
elsereno fingerprint probe --plugin s7-exposure    --target plc:102  --json
elsereno fingerprint probe --plugin opcua-exposure --target plc:4840 --json
# Credenciales por defecto (build offensive, USO AUTORIZADO):
elsereno-offensive creds-check http --target https://hmi.internal --scope ./scope.yaml --confirm-authorized
# Reutilización de credenciales IT en OT (build offensive, USO AUTORIZADO):
# credenciales de tu almacén (fichero 0600, Vault o endpoint JSON), solo
# verifica auth, cada intento auditado. Enviar credenciales exige canal
# autenticado: --tls-pin <sha256> (http-basic, fija el cert del leaf),
# --ssh-host-key SHA256:<base64> (ssh, la huella de `ssh-keygen -lf`) o
# --insecure-tls (ack de canal sin verificar, auditado en cada intento).
# Exige --scope (64 sin él):
elsereno-offensive creds-check reuse --protocol ssh --target plc:22 --scope ./scope.yaml --creds-file ./svc.600 --ssh-host-key SHA256:<43 base64> --vault-passphrase-file ~/.elsereno/pass.600 --confirm-authorized
elsereno-offensive creds-check reuse --protocol http-basic --target https://hmi.internal --scope ./scope.yaml --creds-file ./svc.600 --tls-pin 9f2c...<64 hex> --vault-passphrase-file ~/.elsereno/pass.600 --confirm-authorized
# Catálogo de trazabilidad al estándar:
elsereno standards --protocol opcua-exposure --json
```

Cada finding lleva la vulnerabilidad del NIST SP 800-82 r4 que evidencia,
en todas las salidas (ndjson, informe HTML, GitHub/Jira, CEF, syslog,
STIX, webhook). Guía completa: [`exposure-auditing.md`](exposure-auditing.md);
estado de validación de cada parser contra captura real:
[`parser-validation.md`](parser-validation.md).


### 7.26 `modbus monitor`

Monitor pasivo y offline de Modbus/TCP: lee un flujo de tramas (una trama
MBAP+PDU en hex por línea; las líneas en blanco y las que empiezan por `#`
se ignoran) y reporta las escrituras y los diagnósticos que cambian el
estado del equipo. Modbus no autentica nada, así que cada escritura es un
evento de exposición: quien la mandó nunca tuvo que demostrar quién era.
No abre ningún socket.

| Flag     | Para qué                                              |
|----------|-------------------------------------------------------|
| `--file` | Flujo de tramas, una trama Modbus/TCP en hex por línea. |
| `--json` | Un evento por línea en JSON (NDJSON).                  |

```bash
# modbus-frames.txt: lectura de registros (benigna), escritura de un
# registro, y diagnóstico 0x08 sub-función 0x0001 (reiniciar comunicaciones)
elsereno modbus monitor --file modbus-frames.txt
# frame 2: [medium] write_observed unit=1 fc=0x06 write fc=0x06 addr=1 value=0x00ff
# frame 3: [high] dangerous_diagnostic unit=1 fc=0x08 mutating diagnostic sub-function 0x0001
# processed 3 Modbus frames, 2 events

elsereno modbus monitor --file modbus-frames.txt --json
# {"Kind":"write_observed","Severity":"medium","Unit":1,"FC":6,"Detail":"write fc=0x06 addr=1 value=0x00ff"}
# {"Kind":"dangerous_diagnostic","Severity":"high","Unit":1,"FC":8,"Detail":"mutating diagnostic sub-function 0x0001"}
```

Sale con 0 aunque encuentre eventos. Para sacar el flujo de una captura
real:

```bash
tshark -r planta.pcap -Y mbtcp -T fields -e tcp.payload > modbus-frames.txt
```

El fichero de tramas de arriba es el de la receta offline de
[EXAMPLES](EXAMPLES.md) (`examples/run-examples.sh offline`).

### 7.27 `tristation`

Triconex / TriStation (sistema instrumentado de seguridad, UDP 1502): el
protocolo que usó TRITON en 2017. Un controlador de seguridad es la última
capa entre un proceso descontrolado y el daño a personas, así que el verbo
pide exactamente un modo:

| Flag        | Para qué                                                       |
|-------------|----------------------------------------------------------------|
| `--passive` | Decodifica una captura (`--file` pcap/pcapng). No toca la red.  |
| `--active`  | Manda CONNECT y DISCONNECT a `--target host:1502`; sin comando. |
| `--status`  | Con `--active`: manda un Get CP status de solo lectura.         |
| `--file`    | Captura para `--passive`.                                       |
| `--json`    | Informe en JSON.                                                |

```bash
# Offline, captura de ejemplo sintética del repo:
elsereno tristation --passive --file examples/captures/tristation-demo.pcap

# Contra un controlador en vivo (solo con autorización, en ventana):
elsereno tristation --active --target sis.example:1502 --status
```

El modo pasivo marca cada comando que cambia el programa de seguridad o el
estado de ejecución y decodifica el estado del CP (posición de la llave,
run state, proyecto y versión). El plugin es opt-in (`DefaultPort 0`): no
entra en un `discover`/`scan` por defecto. Detalle en
[docs/protocols/tristation.md](protocols/tristation.md). El sondeo
PROFINET-CM (UDP 34964, también opt-in, "spec-grounded") se lanza con
`fingerprint probe --plugin profinet-cm --target host:34964`.

**Otros añadidos de exposición:** `discover --it-ports` añade al barrido
los puertos TCP de IT (SSH, RDP, VNC, SMB, MS SQL, Kerberos, LDAP);
`plaintext-check --list-ports` imprime el catálogo de puertos con su
categoría; `scan --vantage <etiqueta>` marca cada finding (ndjson y STIX)
con el punto de red desde el que se vio.

### 7.28 `vnc`

`elsereno vnc probe --target host:5900` dice si un servidor VNC deja
entrar sin contraseña. Lee la versión RFB del servidor, contesta con la
que mandaría un visor (nunca mayor que la del servidor), lee la lista de
tipos de seguridad y cierra. No elige tipo, no responde al reto ni manda
credencial: no abre sesión, aunque el servidor puede registrar la
conexión. Tipo 1 (None) es el hallazgo: cualquiera que llegue al puerto
tiene el escritorio. Solo "VNC Authentication" (tipo 2) es contraseña,
pero débil (reto DES, 8 caracteres).

```bash
elsereno vnc probe --target hmi.example:5900
elsereno vnc probe --target hmi.example:5900 --json
elsereno fingerprint probe --plugin vnc --target hmi.example:5900
```

Salida contra un servidor de prueba en loopback que ofrece None, Tight y
VNC Authentication:

```text
RFB server:               true
Server version:           3.8
Version sent:             3.8
Security types offered:
    1  None
   16  Tight
    2  VNC Authentication
[!] EXPOSURE: the server offers security type None. Anyone who reaches this port gets the desktop without a password.
```

El plugin `vnc` es opt-in (`DefaultPort 0`): no entra en `discover` ni
en `scan` por defecto. Construido sobre RFC 6143, el registro IANA y
`vnc.lua` de nmap, sin validar contra una captura real. Detalle en
[docs/protocols/vnc.md](protocols/vnc.md).

### 7.29 `mcp serve`

`elsereno mcp serve` (desde el 08-12-2026) es un servidor MCP (Model
Context Protocol) por stdin/stdout para un asistente de IA (Claude,
Copilot, cualquier cliente MCP). El asistente consulta lo que ElSereno
ya registró; no toca equipos. Siete tools:

| Tool                     | Qué hace                                                    |
|--------------------------|-------------------------------------------------------------|
| `list_findings`          | findings, con filtros de severidad, protocolo y score       |
| `get_finding`            | un finding con su estado de revisión                        |
| `explain_score`          | el score factor a factor (como `explain`)                   |
| `triage`                 | los buckets de `triage`                                     |
| `standards_for`          | qué recomendaciones de los cinco catálogos evidencia (§7.21) |
| `posture`                | expuesto ahora por severidad y estado, y propuestas en cola |
| `propose_finding_status` | **propone** `fixed`, `accepted`, `false_positive` u `open`, con motivo obligatorio |

Las seis primeras son de solo lectura (`readOnlyHint`). Ninguna lanza
un scan, contacta un equipo ni llega al build offensive.

**El asistente propone, la persona decide.** `propose_finding_status`
escribe una propuesta y nunca cambia el estado: la aprueba o la rechaza
una persona en el panel *Review queue* del dashboard (§8), con su
identidad. La base de datos lo impone además (migración 00023: una
decisión con origen `mcp` no entra, cada propuesta se contesta una vez
y las filas no se editan). Como mucho 100 propuestas por proceso.

**Base y evidencia (desde el 17-12-2026).** Una propuesta `accepted`
puede llevar `basis` (`difficulty_assumed`, `difficulty_measured`,
`other`) y `evidence` (una medición de explotabilidad, §15, *Explotabilidad
medida*). `difficulty_measured` sin evidencia se rechaza: el asistente no
puede presentar una suposición como una medición, y las instrucciones del
servidor le dicen que no rebaje un finding por una dificultad que nadie
ha medido ni invente evidencia. El asistente no tiene ninguna tool que
mida nada: la evidencia es la que le dé el usuario.

**Read guard.** Todo texto que el servidor no escribió (la etiqueta de
vantage del fichero, el motivo de otra propuesta, el nombre del cliente)
sale como `{"untrusted": "...", "flags": [...]}`: escapado, truncado y
marcado (`instruction_like`, `role_markup`, `invisible_chars_removed`,
`control_chars_escaped`, `truncated`). Las instrucciones del servidor le
dicen al asistente que eso es dato, no orden: un equipo, un honeypot o
un atacante pueden escribir texto dirigido a un asistente.

**Fuentes:** `--findings <fichero>` sirve un NDJSON v1 de `scan` en
solo lectura (sin propuestas; las líneas que rompen el contrato se
descartan y se cuentan por stderr); sin el flag usa `DATABASE_URL`
(findings y revisiones en Postgres, TLS obligatorio fuera de loopback).
Los diagnósticos van solo a stderr: stdout es el protocolo.

Entrada de cliente MCP:

```json
{"command": "elsereno", "args": ["mcp", "serve", "--findings", "scan.ndjson"]}
```

Intercambio real (initialize, tools/list y dos llamadas) contra el
NDJSON del scan RFB de arriba; las respuestas JSON-RPC van abreviadas
a lo que importa:

```text
$ elsereno mcp serve --findings scan.ndjson
elsereno mcp: serving scan.ndjson read-only (0 lines rejected)      # stderr
tools: explain_score RO, get_finding RO, list_findings RO, posture RO,
       propose_finding_status, standards_for RO, triage RO
posture: {"counts": {"high": {"open": 1}}, "open": 1, "pending_proposals": 0, "source": "ndjson"}
propose_finding_status {"id":"L1",...}: error "review: no review store (needs DATABASE_URL)"
```

Con un fichero los ids son `L<línea>`; con la base de datos, los UUID
de los findings.

### 7.30 `zones`

`zones rate` agrupa findings NDJSON por zona OT y, en cada zona, los
ordena por riesgo con una línea de arreglo. Sigue la idea de partir la
planta en zonas unidas por conduits: tú declaras las zonas, ElSereno
pone la probabilidad a partir de lo que observó.

| Flag            | Uso |
|-----------------|-----|
| `--zones F`     | fichero YAML de zonas (obligatorio; 64 si falta, 78 si no valida) |
| `--from-file F` | findings NDJSON (por defecto, stdin) |
| `--json`        | los informes de zona como JSON |

Fichero de zonas (claves desconocidas se rechazan):

```yaml
version: 1
tolerable: 8            # 1-25, por defecto 8
zones:
  - name: cell-1
    cidrs: [10.0.1.0/24]
    consequence: 5      # 1-5: lo grave que sería comprometer la zona
    sl_target: 3        # 0-4: nivel de seguridad objetivo (solo se imprime)
    tolerable: 5        # opcional, sustituye al del fichero
conduits:
  - {name: dmz-cell-1, from: dmz, to: cell-1}
```

- **Probabilidad** 1-5: el score del finding en tramos de 20 (0-19 es 1,
  80-100 es 5). **Riesgo** = probabilidad x consecuencia.
- Una dirección cae en la zona con el prefijo más largo que la contiene,
  así una celda recortada de un área mayor es su propia zona.
- Por encima de lo tolerable, la línea de arreglo dice hasta qué
  probabilidad hay que bajar (cerrar, restringir o autenticar el
  servicio, o filtrarlo en el conduit). Si ni con probabilidad 1 se
  llega, lo dice: la consecuencia sola supera lo tolerable y hace falta
  un control compensatorio en los conduits o rebajar la consecuencia por
  diseño.
- Lo que no cae en ninguna zona sale en `(unzoned)` con consecuencia 5.

Es una ayuda de triage, no una evaluación de riesgo: la probabilidad sale
de un solo finding y la consecuencia es la que escribas.

```bash
elsereno scan --input list:targets.txt > findings.ndjson
elsereno zones rate --zones ./zones.yaml --from-file findings.ndjson
```

---

## 8. El dashboard web

Tras `elsereno serve`, abre `http://127.0.0.1:8787`. Verás:

### Paneles principales

- **Scans**: jobs recientes con su estado (queued/running/
  completed/failed/cancelled) y un botón Cancel para los que
  están en cola o en curso (§7.3). Sus findings están en el
  panel Findings y en el live feed, que dice dirección y puerto.
- **Submit a scan**: textarea para pegar targets o cargar
  archivo. Selecciona plugins + dispara. Es un scan real contra esos
  targets (§7.3).
- **Schedules** (v1.70+): scans recurrentes con cron o
  interval. CRUD inline. Botón "History" abre el audit log
  por schedule.
- **Findings**: paginación con filtros (severity, plugin,
  target).
- **Triage**: counts por bucket (v1.2+).
- **Posture** (desde el 08-12-2026): el finding más reciente por target
  y protocolo, contado por severidad y estado de revisión. Un finding
  marcado fixed vuelve a contar como open si un scan posterior lo ve.
  Debajo, cuatro enlaces descargan lo expuesto en SARIF 2.1.0 o en
  Markdown, solo lo abierto o todo (`/api/v1/findings/export`).
- **Review queue**: el formulario lleva un selector *If accepting, on
  what basis* (desde el 17-12-2026). Se envía solo cuando la decisión es
  `accepted`: `hard to exploit (assumed, not measured)` u `other`. Una
  aceptación sin base, o por dificultad supuesta, sale en la lista de
  aparcados de `/api/v1/reviews/exploitability`. La base *measured*
  exige evidencia y se registra por la API.
- **Trend** (desde el 08-12-2026): por día UTC, los pares target y
  protocolo vistos por primera vez, por severidad, y las decisiones
  `fixed`; debajo, el MTTR por severidad (de la primera vez que se vio
  el par a su primera decisión fixed, sobre los pares arreglados dentro
  de la ventana, con el número de muestras) y el backlog abierto.
  Ventana de 7, 30 (por defecto) o 90 días.
- **Review queue** (desde el 08-12-2026): las propuestas de estado de un
  asistente (`mcp serve`, §7.29), de mayor score a menor. Approve pone
  el estado propuesto; Reject deja el actual; las dos contestan la
  propuesta y quedan con tu identidad (OIDC, o el campo Operator en modo
  dev; sin identidad se rechaza con 401). El motivo del asistente se
  muestra como texto, nunca como HTML, con un aviso `instruction_like`
  cuando parece una orden.
- **Reload cadence**: gráfica de SIGUSR1 reloads (v1.19+).
- **Runs**: histórico de runs con timing.
- **Audit**: chain status + last entries.

### Acciones contextuales

- **Per-schedule**: Edit · Enable/Disable · History · Delete.
- **Edit form**: con preview de "next fire" (cron debounced
  350ms, multi-fire si es cron mode v1.79+).
- **Concurrent edit detection** (v1.78+): si otro operador
  cambió el schedule mientras tú editas, 412 → merge-view
  panel con diff por campo + radio "mine/server" (v1.83+).
- **Force overwrite** (v1.81+): re-submit sin If-Match;
  graba audit event `force_overwrite`.

### Autenticación

Loopback default no exige login. Para non-loopback bind, el
serve emite tokens TTL=30d (configurable). Login en
`/admin/security` por ahora rudimentario; OIDC vNext.

---

## 9. Workflows típicos

### 9.1 Scan ad-hoc + triage

```bash
echo -e "10.0.0.1\n10.0.0.2:502" > targets.txt
elsereno scan --input list:targets.txt --default-port 502 \
    | tee findings.ndjson \
    | elsereno triage
```

### 9.2 Discover → scan automático sobre una /24

```bash
elsereno discover --auto 10.0.0.0/24 --format list \
    | elsereno scan --input list:- \
    > findings.ndjson
```

### 9.3 Pipeline completo a CSV para reporting

```bash
elsereno scan --input list:targets.txt --output-format csv > findings.csv
# Después abres en Excel/Sheets.
```

### 9.4 Scan periódico via cron del sistema

```bash
# crontab -e
0 */6 * * * /usr/local/bin/elsereno scan \
    --input list:/etc/elsereno/targets.txt \
    --output /var/lib/elsereno/findings-$(date +\%Y\%m\%dT\%H).ndjson \
    --no-progress
```

### 9.5 Scan recurrente vía dashboard (en lugar de cron)

Dashboard → Schedules → Create:
- Name: `fleet-modbus-6h`
- Input: `list:/etc/elsereno/targets.txt`
- Plugins: `modbus`
- Cadence: cron `0 */6 * * *`
- Timezone: `America/New_York`

El Scheduler en serve dispara cada 6h, y cada disparo es un scan real
(hasta el 17-10-2026 el job se quedaba en cola, PITF-094). Audit log
registra cada fire. v1.78+ optimistic locking previene races si otro
operador edita.

### 9.6 Investigar un finding sospechoso

```bash
# Encontrar el finding:
grep "10.0.0.5" findings.ndjson > suspect.ndjson

# Ver score:
elsereno explain --from-file suspect.ndjson

# Ver score detallado de ese tipo:
elsereno scoring
elsereno why 10.0.0.5:502
```

### 9.7 Backup periódico

`backup create` no sirve si pierdes el vault (§20). Copia los ficheros
tal cual; `vault.v1.bin` ya va cifrado con la passphrase:

```bash
#!/usr/bin/env bash
# Diario; borra las copias de más de 7 días.
set -euo pipefail
D=/backups/elsereno/$(date +%Y%m%d)
DEST=$D
install -d -m 0700 "$D"
install -m 0600 ~/.elsereno/vault.v1.bin "$D/"
# La config, de donde la lee elSereno (orden de §13):
for c in "${ELSERENO_CONFIG:-}" "${XDG_CONFIG_HOME:-$HOME/.config}/elsereno/elsereno.yaml" \
         "$HOME/.config/elsereno/elsereno.yaml" "$HOME/.elsereno/elsereno.yaml"; do
  if [ -n "$c" ] && [ -e "$c" ]; then install -m 0600 "$c" "$DEST/elsereno.yaml"; break; fi
done
# audit.jsonl no existe hasta que algo escribe en él (los verbos del
# build offensive o `audit serve`):
if [ -e ~/.elsereno/audit.jsonl ]; then install -m 0600 ~/.elsereno/audit.jsonl "$D/"; fi
find /backups/elsereno -mindepth 1 -maxdepth 1 -mtime +7 -exec rm -rf {} +
```

### 9.8 Rotar credenciales API

```bash
# Genera nueva key en Shodan → la rotas (pide passphrase y valor):
elsereno creds rotate shodan_api_key
# Verifica:
elsereno creds list
elsereno scan --input shodan:'port:502' ...   # debe usar la nueva
```

### 9.9 Tras restart del servidor: bring-up del dashboard

```bash
# (Si usas el dev tooling, ver DEV-SETUP.md):
scripts/start.sh

# Manual:
docker compose -f docker-compose.dev.yml up -d db
export DATABASE_URL='postgres://elsereno@127.0.0.1:5433/elsereno?sslmode=disable'
elsereno serve --scan-store=db --vault-passphrase-file ~/.elsereno/dev.pp
```

### 9.10 Pruning manual del audit (sin pruner automático)

```bash
# Borra audit events de schedules > 90 días:
cutoff=$(date -u -v-90d '+%Y-%m-%dT%H:%M:%SZ')   # macOS
curl -X DELETE "http://127.0.0.1:8787/api/v1/schedules/audit?before=$cutoff"
```

Con pruner automático:

```bash
elsereno serve --scan-store=db --audit-retention-days 90 \
    --vault-passphrase-file ~/.elsereno/dev.pp
```

---

## 10. Troubleshooting

| Síntoma                                                          | Causa probable                                         | Solución                                                                  |
|------------------------------------------------------------------|--------------------------------------------------------|---------------------------------------------------------------------------|
| `vault: not initialised`                                         | Primera ejecución sin `vault init`                     | `elsereno vault init`                                                     |
| `non-loopback bind "0.0.0.0:8787" requires --tls-cert, --tls-key and --i-know-what-im-doing` (exit 64) | Bind que no es loopback sin TLS o sin el flag | Añade `--tls-cert`, `--tls-key` e `--i-know-what-im-doing` |
| `non-loopback bind ... requires OIDC auth (cfg.Auth.OIDC)` (exit 64) | Bind que no es loopback sin `auth.oidc` completo | Configura `auth.oidc.issuer`, `audience` y `jwks_url` (§2.3) |
| `curl` desde el host da respuesta vacía (exit 52) con `docker run -p 8787:8787 ... serve` | `serve` escucha en el loopback del contenedor | Receta del §2.3 (`--addr 0.0.0.0:8787` + TLS + OIDC) |
| `failed to authenticate caller: error obtaining token: expired_token` (cosign) | Device flow OIDC expira en 300s              | Re-ejecuta + abre el URL inmediatamente, o `--skip=sign`                  |
| `migrations failed, see output above`                           | Binario stale (no conoce las últimas migraciones)      | Rebuild: `go build -o elsereno ./cmd/elsereno && elsereno db migrate up`  |
| `Did not find any relation named "scan_schedule_audit"`          | Idem (migration 00011/00012 no aplicada por binario stale) | Mismo fix de arriba                                                       |
| `HTTP 401: Bad credentials` al usar `gh`                         | PAT revocado o expirado                               | `gh auth login -h github.com`                                             |
| `error=missing GITHUB_TOKEN, GITLAB_TOKEN and GITEA_TOKEN` (goreleaser) | Env var no setea (local, no en CI)             | `GITHUB_TOKEN=$(gh auth token) goreleaser release ...`                    |
| `template: failed to apply "...GITHUB_REPOSITORY..."` (goreleaser) | Env var no setea                                     | `GITHUB_REPOSITORY=user/repo` añadido al export                            |
| `serve: scheduler fire error (sched X): submit: ...`             | Plugin del schedule no existe en este build            | Verifica con `elsereno plugins list`                                       |
| Dashboard 503 en `/api/v1/scans` o `/schedules`                  | `--scan-store=off` (default)                           | Re-arranca con `--scan-store=memory` o `=db`                              |
| Job `failed` con `scan runner: start run: ...` o `record findings: ...` | Faltan las tablas `runs`/`targets`/`findings` o la base falla | `elsereno db migrate up`; mira el error de Postgres que acompaña      |
| `scanorch: feed: N queued jobs predate this start and will not run` | Jobs en cola de antes de arrancar `serve` (PITF-094)   | Cancélalos (`POST /api/v1/scans/{id}/cancel`) o vuelve a lanzarlos       |
| Audit chain reports `ErrChainBroken`                             | Alguien editó `audit.jsonl` a mano                     | Recovery manual; sin atajo                                                |
| `OCI image runtime: tzdata: cannot find zone "..."`              | Sistema sin tzdata bundle                              | `apt install tzdata` o equivalente                                        |
| `elsereno serve: scheduler exited: ...`                          | Bug del scheduler, reportar issue                     | Captura stderr + abre issue                                               |
| `401`/`403` en `/api/v1/*`                                        | `serve` con OIDC: falta el Bearer JWT o el rol          | Pasa `Authorization: Bearer <jwt>` del emisor configurado en `auth.oidc` |
| `429 Too Many Requests` de `serve` con `Retry-After: 300` y `too many failed authentications` | Diez `401`/`403` desde tu IP en cinco minutos (ráfaga de autenticación fallida; en stderr sale `auth_failure_burst`) | Arregla el token o el rol y espera cinco minutos; loopback nunca se frena |
| `egress: destination not on ELSERENO_EGRESS_ALLOW: "<host>"`        | `ELSERENO_EGRESS_ALLOW` está definida y ese host no está en la lista | Añade el host (o `.dominio`) a la variable, o quítala para volver a no tener límite |
| `429 Too Many Requests` de `serve` (con `Retry-After: 60`)        | Te pasaste de `web.rate_limit_per_min_ip` (100/min, no loopback) o de `web.rate_limit_per_min_token` (300/min por Bearer o `X-Operator`) | Espera los segundos de `Retry-After` o sube el límite en `elsereno.yaml` (`0` lo apaga); PITF-100 |
| `415` / `403` / `421` de `serve`                                   | Cuerpo o `Content-Type` que no es JSON/NDJSON, petición desde otro origen, o `Host` que no es loopback | Manda `-H 'Content-Type: application/json'` (curl `-d` manda form por defecto); llama a `127.0.0.1` o `localhost` (PITF-092) |

---

## 11. Glosario

| Término              | Significado                                                                                    |
|----------------------|------------------------------------------------------------------------------------------------|
| **finding**          | Hallazgo emitido por un plugin (NDJSON v1).                                                    |
| **probe**            | Función `Probe(ctx, target) (Finding, error)` que cada plugin implementa.                      |
| **plugin**           | Implementación de protocolo (modbus, opcua, …); registrado al arrancar via `init()`.            |
| **scope**            | Archivo YAML que limita los targets aceptados. Si presente, targets fuera de scope son `denied`. |
| **vault**            | Almacén cifrado AES-256-GCM con credenciales + master key.                                     |
| **master key**       | Clave derivada de la passphrase del vault con Argon2id. Cifra `creds` y deriva las claves de audit HMAC, backup y CSRF (esta, sin uso). |
| **audit chain**      | Hash chain HMAC en `audit.jsonl`. Cada entry incluye hash del previo.                          |
| **schedule**         | Scan recurrente con cadence (interval o cron) + timezone (v1.75+).                             |
| **scan_jobs**        | Tabla DB que registra jobs de scan-orch (queued/running/completed/failed).                      |
| **scan_schedule_audit** | Tabla DB (v1.84+) que registra eventos sobre schedules: force_overwrite, delete, set_enabled_{true,false}. |
| **scan-store**       | Backend del scan-orch: `off`, `memory`, `db`.                                                  |
| **scan-orch**        | El sub-sistema de orquestación de scans (v1.58+): submit → queue → worker pool → broadcast SSE. |
| **broadcaster**      | Bus SSE intra-proceso; el dashboard se suscribe.                                                |
| **build variant**    | Default / offensive / mini (ver §6).                                                            |
| **triple-confirm**   | `--accept-writes` + `--confirm-target` + `--confirm-token` + vault key (ADR-039).               |
| **goose**            | Library de migraciones DB embebida en el binario via `go:embed`.                                |
| **NDJSON**           | Newline-Delimited JSON: un objeto por línea. Es el formato canónico de finding.                 |
| **SSE**              | Server-Sent Events: stream HTTP unidireccional. `/api/v1/stream` usa esto.                      |
| **CSRF**             | Cross-Site Request Forgery. Sin token: `serve` rechaza las escrituras de otro origen y los cuerpos que no son JSON/NDJSON (PITF-092). |
| **If-Match**         | Header HTTP (v1.78+): optimistic-locking precondition para PUT /schedules/{id}.                 |
| **merge-view**       | Dashboard panel (v1.81+) que muestra el diff cuando un PUT recibe 412.                          |
| **force overwrite**  | PUT sin If-Match (v1.84+ con header `X-Schedule-Force-Overwrite: true`), audita el override.   |
| **PITF**             | Anti-pattern catalogued en `.context/pitfalls.md`.                                              |
| **ADR**              | Architecture Decision Record, en `.context/decisions/`.                                        |

---

---

## 12. `scope.yaml` reference

Un **scope file** limita a qué direcciones y puertos se conecta
elSereno, qué plugins corren y qué números acepta `dial`. Solo se aplica
cuando lo pasas con `--scope FILE`: no hay carga automática (un
`scope.yaml` en el directorio de trabajo o en `~/.elsereno/` no se lee).
Sin `--scope`, no se filtra nada.

Desde el 17-10-2026 lo acepta todo comando que se conecta a un target
(antes solo `scan`, `serve` y `dial`, PITF-095): `scan`, `serve` (scans
del dashboard, la API y los schedules), `discover`, `fingerprint probe`,
`plaintext-check`, `tui --input`, `opcua probe-anon` y `probe-write`,
`s7 probe`, `probe-protection` y `probe-identity` y, en el build
offensive, `write modbus send`, `exploit run`, `proxy listen`, `harvest`
y `creds-check http`, además de `dial validate|batch|wardial` (solo
`blocked_numbers`). `lint --scope` solo valida. Un fichero que no parsea
para el comando con 78.

### Formato

```yaml
version: 1
ranges:                  # direcciones permitidas (IPv4 e IPv6)
  - cidr: 10.0.0.0/24
    note: "planta norte, ticket SOC-12345"
  - cidr: 2001:db8::/48
ports:
  allow: [102, 502, 4840, 20000, 44818, 47808]
  deny: [23]
protocols:               # qué plugins corren
  allow: [modbus, s7, opcua, dnp3, enip, bacnet, banner]
  deny: [s7-exposure]
dial:                    # solo `dial`, build offensive
  blocked_numbers:
    - "+34112"           # "+" y "00" valen: se normaliza igual que el número
```

Cualquier clave fuera de `version`, `ranges`, `ports`, `protocols`,
`binds`, `dial` y `canary` es un error de parseo (`KnownFields`), así
que un typo no pasa en silencio. Cada CIDR es una entrada `cidr` (con
`note` opcional); no hay entradas `host` ni `range`, ni listas
`allow`/`deny` de primer nivel.

### Qué se aplica

| Sección                    | Dónde se aplica                     | Regla                                                                                   |
|----------------------------|-------------------------------------|-----------------------------------------------------------------------------------------|
| `ranges`                   | todo comando de red con `--scope`   | Sin entradas: cualquier dirección. Con entradas: fuera de todas, el target se descarta (o se rechaza con 77 si es el único). |
| `ports.allow`/`ports.deny` | todo comando de red con `--scope`   | `deny` gana. `allow` vacío: cualquier puerto salvo `deny`.                              |
| `protocols.allow`/`protocols.deny` | todo comando que lanza un plugin | Por nombre del plugin o por su protocolo (lo de antes del primer `-`): `s7` cubre `s7` y `s7-exposure`; `s7-exposure` solo ese; `opcuahttps` es un nombre propio. Sin distinguir mayúsculas. `deny` gana; `allow` vacío deja pasar todo lo no denegado, y uno con entradas tiene que incluir `banner` para que corra. |
| `dial.blocked_numbers`     | `dial` (offensive)                  | Bloquea el número exacto y todo lo que empiece por él, además del bloqueo fijo de 3 dígitos o menos. Número y entrada se normalizan igual (se quitan `+`, un `00` inicial y la puntuación), así que `"+34112"`, `"0034112"` y `"34112"` bloquean lo mismo. |
| `binds.allow`              | `serve` con `--scope`               | Si tiene entradas, `serve` solo puede atarse a una de ellas (si no, 77). Vacío: cualquier bind (sus flags de TLS/OIDC siguen rigiendo un bind no-loopback). |
| `canary`                   | ninguno                             | Se parsea pero no se aplica.                                                            |

Consecuencias que conviene saber:

- Un `scope.yaml` con solo `version: 1` lo deja pasar todo.
- Una CIDR mal escrita (`10.0.0.0/33`) o un puerto fuera de 0..65535 es
  un error al cargar: `lint --scope` y cualquier comando con `--scope`
  salen con 78 (antes se ignoraba en silencio, PITF-097).
- `scan`, `serve`, `discover` y `tui --input` descartan los targets fuera
  de scope antes de cualquier conexión. `scan`, `serve` y `tui --input`
  dicen por stderr cuántos descartaron (no hay aviso por target ni evento
  de auditoría todavía); si no queda ninguno, salen con 66 (`ExitNoInput`).
- Un comando de un solo `--target` lo rechaza con 77 (`ExitNoPerm`) sin
  conectar. Si le das un nombre, lo resuelve una vez, comprueba esa IP y
  se conecta a ella, así que el nombre no puede resolver a otra cosa
  después de la comprobación (`creds-check http` hace lo mismo y deja el
  nombre en la cabecera `Host`).
- `write modbus send`, `exploit run` y `proxy listen` exigen con
  `--scope` una IP:puerto, no un nombre (64): su token de confirmación
  cubre el target tal como lo escribes.
- Un plugin que `protocols` no deja correr: si lo pediste por nombre
  (`--plugin`, o en un job del dashboard), el scan para con 77 o el job
  falla; si no nombraste plugins, se queda fuera y `scan` lo dice en una
  línea por stderr. `discover` no barre los puertos de esos plugins.
- Los verbos cuentan como un plugin: `opcua probe-anon` y `probe-write`
  como `opcua-exposure`, los tres de `s7` como `s7-exposure`, `harvest`
  como su subverbo (`telnet`, `ftp`, `http-basic`, `snmp`),
  `creds-check http` como `http-basic`, `write modbus send` como
  `modbus` y `proxy listen` como su `--plugin`. `exploit run` y
  `plaintext-check` no nombran plugin: solo les aplican rangos y puertos.
- Las familias van por nombre: `deny: [s7]` no cubre `mms`, que también
  habla COTP en el 102; ponlo también. Una entrada que no casa con ningún
  plugin (un typo como `s7-`) no hace nada, y nadie avisa.
- Las sondas HTTP (`harvest http-basic`, `opcuahttps`, `cwmp`, `pbxhttp`,
  `creds-check http`) no siguen redirecciones: un 3xx es la respuesta, no
  una invitación a conectar a otro sitio.
- Con `--scope`, un nombre que no resuelve sale con 68 (y siempre en
  `fingerprint probe`); sin `--scope`, cada comando informa del fallo a su
  manera. Se comprueba la primera dirección del nombre: `localhost` suele
  resolver primero a `::1`, así que un scope con solo `127.0.0.1/32` lo
  rechaza.

### Cómo se usa

```bash
# Validar sin escanear (claves, tipos, CIDR y rango de puertos):
elsereno lint --scope ./fleet-scope.yaml

# Escanear solo lo que el scope permite:
elsereno scan --input list:targets.txt --scope ./fleet-scope.yaml

# El dashboard aplica el mismo scope a todos sus scans:
elsereno serve --scope ./fleet-scope.yaml

# Igual en cualquier comando de red:
elsereno discover --auto 10.0.0.0/24 --scope ./fleet-scope.yaml
elsereno fingerprint probe --plugin modbus --target 10.0.0.5:502 --scope ./fleet-scope.yaml
```

`scan` no tiene modo de prueba: con `--dry-run` se niega a arrancar
(salida 64). Para ver qué quedaría dentro del scope sin tocar nada,
compara la lista de targets con `ranges` y `ports` a mano.

### Best practices

- **Una sesión, un scope**: no recicles `scope.yaml` entre
  ventanas de pen-test. Crear uno fresco por engagement
  evita confusiones.
- **Deja constancia**: quién autorizó, ventana de tiempo y ticket,
  en comentarios YAML o en el `note` de cada rango. Tu futuro yo
  en una investigación post-incidente te lo agradecerá.
- **Modo paranoico**: poner el scope en el repo del SOC
  con git history. PR + review antes de aplicar.

---

## 13. `elsereno.yaml` reference

Config global. Se usa el primer fichero que existe, en este orden
(`internal/config/loader.go`):

1. `--config FILE` flag (si no existe, error).
2. `ELSERENO_CONFIG` env var.
3. `$XDG_CONFIG_HOME/elsereno/elsereno.yaml`, si `XDG_CONFIG_HOME` está
   definida.
4. `~/.config/elsereno/elsereno.yaml`.
5. `~/.elsereno/elsereno.yaml`.
6. `./elsereno.yaml`.

`/etc/elsereno/elsereno.yaml` no se lee (hasta el 17-10-2026 esta lista
lo daba por bueno).

Sin config, todo corre con defaults sensatos (mismo
output que `elsereno config show` con un binario virgen).

### Esqueleto comentado

Son los valores por defecto, tal como los imprime `elsereno config show`
con un binario virgen. Las duraciones se escriben como texto (`30s`,
`2m0s`); un número suelto se rechaza. Cualquier clave que no esté aquí
es un error (`unknown field`, salida 78).

```yaml
retention:
    findings_days: 0
    evidence_days: 0
    runs_days: 0
evidence:
    max_payload_bytes: 16384
scanner:                          # lo leen scan y los scans de serve
    max_concurrent_targets: 100   # targets en paralelo por plugin
    max_concurrent_per_host: 1    # sondas a la vez contra un mismo host
log:
    level: info
    output: stderr
shutdown:
    drain_timeout: 10s
doctor:
    ntp_server: ""
database:                         # lo lee todo comando con DATABASE_URL
    max_conns: 10
    tls_required: auto            # auto | always | disable
web:
    token_ttl_days: 30
    token_generation_cache_ttl: 5s
    rate_limit_per_min_ip: 100    # lo lee serve: por IP, loopback exento
    rate_limit_per_min_token: 300 # lo lee serve: por token o X-Operator
    max_body_bytes: 1048576
    read_header_timeout: 5s       # los cuatro timeouts los lee serve;
    read_timeout: 30s             # 0 = el valor por defecto, uno
    write_timeout: 30s            # negativo se rechaza
    idle_timeout: 2m0s
readyz:
    audit_tail_entries: 100
exec:
    allowed_paths:
        - /usr/bin
        - /usr/local/bin
        - /opt/homebrew/bin
outbox:
    max_attempts: 10
auth:
    oidc:                         # issuer, audience y jwks_url los lee serve
        issuer: ""
        audience: ""
        jwks_url: ""
        clock_skew: 0s
```

Las claves sin comentario "lo lee" se aceptan pero nada las lee todavía
(cambiarlas no cambia nada): `retention.*`, `evidence.*`, `log.*`,
`shutdown.*`, `doctor.*`, `web.token_*`,
`web.max_body_bytes`, `readyz.*` (solo el stub `audit verify`),
`exec.allowed_paths` (no limita qué binarios se ejecutan),
`outbox.*` y `auth.oidc.clock_skew` (fijo en 60 s en el código).


Hasta el 17-10-2026 un fichero con cualquier duración o lista no
cargaba ("incorrect types", salida 78), tampoco el volcado de
`config show`; y esta sección mostraba claves que no existen (`scan:`,
`scoring:`, `pool_max`...) (PITF-096).

### Validación

```bash
elsereno config lint                        # valida el config efectivo
elsereno config lint --config ./other.yaml  # valida un archivo concreto
```

### Reformatear canónicamente

```bash
elsereno fmt < elsereno.yaml > elsereno.formatted.yaml
```

---

## 14. Schema de finding (NDJSON v1)

Cada línea del output `--output-format ndjson` es un objeto
JSON con esta forma:

```json
{
  "schema": "ndjson:v1",
  "ts": "2026-05-11T12:34:56.123456Z",
  "target": {
    "host": "10.0.0.5",
    "port": 502
  },
  "plugin": "modbus",
  "capability": 60,
  "severity": "high",
  "score": 0.74,
  "factors": [
    { "name": "protocol_risk",   "weight": 0.30, "contribution": 0.25 },
    { "name": "cve_exposure",    "weight": 0.25, "contribution": 0.18 },
    { "name": "confidence",      "weight": 0.20, "contribution": 0.16 },
    { "name": "auth_state",      "weight": 0.15, "contribution": 0.12 },
    { "name": "network_reach",   "weight": 0.10, "contribution": 0.03 }
  ],
  "evidence": {
    "device_id": "Schneider M340 CPU 0x0040",
    "firmware":  "2.61",
    "vendor":    "Schneider Electric",
    "extras": {
      "function_codes": [3, 4, 6, 16, 43]
    }
  },
  "scope_state": "allowed",
  "run_id": "01HW4Z0F5J5K7Q8N9P2R3T4V5W",
  "operator": "alice@soc.local"
}
```

### Campos garantizados

| Campo            | Tipo       | Descripción                                                |
|------------------|------------|------------------------------------------------------------|
| `schema`         | string     | Siempre `ndjson:v1` mientras estás en v1.                  |
| `ts`             | string     | RFC3339 con μs (UTC). Timestamp de emisión.                |
| `target.host`    | string     | IPv4/IPv6/hostname.                                        |
| `target.port`    | int        | 1-65535.                                                   |
| `plugin`         | string     | Nombre del plugin que generó el finding.                   |
| `capability`     | int        | 0-100. Confianza del fingerprint.                          |
| `severity`       | string     | `critical` / `high` / `medium` / `low` / `info`.           |
| `score`          | float      | 0.0-1.0. ADR-006 weighted sum de factors.                  |
| `factors`        | array      | Lista de `{name, weight, contribution}` (ver §13).         |
| `evidence`       | object     | Bytes / metadata específicos del plugin.                   |
| `scope_state`    | string     | `allowed` / `denied`.                                      |
| `run_id`         | string     | ULID que agrupa todos los findings de un mismo run.        |
| `operator`       | string     | Identidad que disparó el scan.                             |

### Reglas de evolución

- **Campos sólo se añaden**. Nunca se rompe el shape v1 sin
  bump a `ndjson:v2`.
- **Order no garantizado** dentro del objeto (JSON), pero sí
  entre líneas (un finding por target+port en el orden de
  emisión del probe).
- **Bytes binarios** dentro de `evidence` van como
  hex-encoded strings (campo `_hex`) o base64 con `_b64`
  según el plugin. Documentado en `docs/protocols/<plugin>.md`.

### Pipelines útiles

```bash
# Filtrar por severidad:
elsereno scan ... | jq -c 'select(.severity == "high" or .severity == "critical")'

# Extraer solo host+port+plugin:
elsereno scan ... | jq -r '[.target.host, .target.port, .plugin] | @tsv'

# Agrupar por plugin (necesitas todo en memoria):
elsereno scan ... | jq -s 'group_by(.plugin) | map({plugin: .[0].plugin, count: length})'

# Convertir a CSV (jq-fu):
elsereno scan ... | jq -r '[.ts,.target.host,.target.port,.plugin,.severity,.score] | @csv'
```

---

## 15. HTTP API reference

El dashboard expone `/api/v1/*`. Sin OIDC (modo dev, que
`serve` solo admite en loopback) no piden autenticación: el
operador va en la cabecera opcional `X-Operator`. Con
`auth.oidc` configurado (obligatorio fuera de loopback), las rutas
con rol piden `Authorization: Bearer <JWT>` (401 sin token, 403 con
rol insuficiente); `/`, `/admin/security`, `/metrics`, `/healthz`,
`/readyz` y los `GET` de `plugins`, `scoring`, `health`,
`health/pool` y `openapi.yaml` siguen abiertos. No hay
cookie ni token CSRF. En su lugar, `serve` rechaza lo que una página del navegador podría mandarle sin que
lo quieras (desde el 17-10-2026, PITF-092): con bind en loopback, un
`Host` que no sea un nombre de loopback (421, DNS rebinding); las
escrituras (todo salvo GET, HEAD y OPTIONS) desde otro origen según
`Origin` o `Sec-Fetch-Site` (403); y las escrituras cuyo cuerpo o
`Content-Type` no sea JSON o NDJSON (415): una escritura sin cuerpo no
lleva `Content-Type`, o lleva uno de esos dos. El CLI y curl con JSON o
NDJSON no mandan `Origin` y pasan. Responden con `Content-Type:
application/json` (excepto SSE).

Desde el 18-10-2026 (PITF-100) `serve` limita las peticiones con dos
cubos de tokens: por IP del cliente (`web.rate_limit_per_min_ip`, 100
por minuto por defecto; loopback queda exento; una IPv6 cuenta por su
/64) y por token, que es el
Bearer o, si no hay, el valor de `X-Operator` (en cualquier modo de auth)
(`web.rate_limit_per_min_token`, 300 por minuto; también en loopback).
Se puede gastar el minuto entero de golpe y luego se recarga poco a
poco. Al pasarse de cualquiera de los dos, la respuesta es `429` con
`Retry-After: 60`, y una petición rechazada no gasta el otro cubo.
Cada cubo guarda como mucho 100.000 claves: lleno, una clave que no
está dentro pasa sin ese límite (las que ya están lo conservan), para
que nadie sin credenciales pueda llenar el mapa y dejar fuera a los
operadores; un cubo sin uso durante un minuto se olvida (ya está lleno
otra vez). El token no se guarda tal cual, solo su SHA-256.
`/healthz` y `/readyz` nunca se limitan, y un `0` apaga esa dimensión.
El token se cuenta antes de comprobar la autenticación, así que el
límite por token solo frena a un token desbocado: quien rota tokens, o
no manda ninguno, solo choca con el límite por IP. `X-Forwarded-For` se
ignora a propósito: detrás de un proxy inverso en la misma máquina todos
los clientes llegan desde loopback, que está exento, y entonces no hay
límite útil; el límite va en ese proxy. Al arrancar, `serve` escribe en stderr `elsereno
serve: rate limits per IP 100/min (loopback exempt), per token
300/min` (con los valores por defecto; un `0` sale como `off`).

Con `rate_limit_per_min_token: 3` y la misma `X-Operator`, cuatro
peticiones seguidas a `/api/v1/health` desde loopback devuelven `200
200 200 429`; otro `X-Operator`, una petición sin cabecera y
`/healthz` siguen en `200`.

Desde el 19-12-2026 `serve` frena además las ráfagas de autenticación
fallida por origen: diez respuestas `401` o `403` a la misma IP (o /64)
en cinco minutos y esa IP recibe `429` con `Retry-After: 300` el resto
de la ventana, antes de llegar a la autenticación, aunque traiga un
token bueno. Es lo que dejan el password spraying y una herramienta que
repite la misma llamada rechazada, muy por debajo del límite por IP. La
ráfaga sale una vez por ventana en stderr como evento propio, en JSON:
`"event":"auth_failure_burst"`, `at` (UTC), `source`, `count`, `window`
y `held`. El origen es la IP, nunca el token. Loopback se cuenta y se
avisa pero no se frena (`held: false`), por el mismo motivo que el
límite por IP: detrás de un proxy inverso en la misma máquina todos los
clientes son loopback. Solo cuentan las respuestas de la autenticación y
los handlers, no un `403` del guardián de origen.

### Scans

| Método | Path                                    | Qué hace                                               |
|--------|-----------------------------------------|--------------------------------------------------------|
| POST   | `/api/v1/scans`                         | Crea un scan job (body: SubmitRequest).                |
| POST   | `/api/v1/scans/bulk`                    | Crea varios jobs en una sola request (v1.69+).         |
| GET    | `/api/v1/scans`                         | Lista los últimos N jobs.                              |
| GET    | `/api/v1/scans/{id}`                    | Detalle de un job y sus contadores (sus findings, en `/api/v1/findings`). |
| POST   | `/api/v1/scans/{id}/cancel`             | Cancela un job en cola o en curso; uno en curso deja de abrir conexiones en un segundo como mucho. |

### Schedules (v1.70+)

| Método | Path                                          | Qué hace                                                |
|--------|-----------------------------------------------|---------------------------------------------------------|
| POST   | `/api/v1/schedules`                           | Crea un schedule (interval o cron).                     |
| GET    | `/api/v1/schedules`                           | Lista todos los schedules.                              |
| GET    | `/api/v1/schedules/{id}`                      | Uno solo.                                               |
| PUT    | `/api/v1/schedules/{id}`                      | Edita un schedule (v1.74+); soporta `If-Match` v1.78+.  |
| DELETE | `/api/v1/schedules/{id}`                      | Borra; escribe audit `delete` event (v1.88+).           |
| POST   | `/api/v1/schedules/{id}/enable`               | Toggle on; audit `set_enabled_true` (v1.88+).           |
| POST   | `/api/v1/schedules/{id}/disable`              | Toggle off; audit `set_enabled_false` (v1.88+).         |
| POST   | `/api/v1/schedules/preview?count=N`           | Preview de los próximos N fires (v1.77+; cap 10 v1.79+).|
| GET    | `/api/v1/schedules/{id}/audit`                | Audit history del schedule (v1.84+).                    |
| DELETE | `/api/v1/schedules/audit?before=<rfc3339>`    | Prune audit log global (v1.86+).                        |
| GET    | `/api/v1/schedules/export?format=`            | Backup en `json`, `ndjson`, `csv` o `ics` (v1.97+).     |
| POST   | `/api/v1/schedules/import?on_conflict=`       | Restaura NDJSON o un array JSON (v1.99+). Cada fila conserva su `"enabled"`; sin él se crea desactivada (PITF-094). `on_conflict=skip\|overwrite\|rename`. |

### Findings + Runs + Triage

| Método | Path                              | Qué hace                                                |
|--------|-----------------------------------|---------------------------------------------------------|
| GET    | `/api/v1/findings`                | Findings paginados (`?page=`, `?limit=`, filtros).     |
| GET    | `/api/v1/findings/diff`           | Diff entre dos runs (`?old=<run_id>&new=<run_id>`).     |
| GET    | `/api/v1/runs`                    | Runs históricos.                                        |
| GET    | `/api/v1/triage`                  | Counts por bucket (quick-win / strategic / utility / routine). |

### Reviews + Posture (desde el 08-12-2026)

| Método | Path                              | Qué hace                                                |
|--------|-----------------------------------|---------------------------------------------------------|
| GET    | `/api/v1/reviews/pending`         | Propuestas sin contestar, de mayor score (`?limit=` 1..200). Viewer. |
| GET    | `/api/v1/findings/{id}/reviews`   | Historial de revisión de un finding y su estado actual. Viewer. |
| POST   | `/api/v1/findings/{id}/review`    | Decisión: `{"status", "reason", "proposal_id"?, "basis"?, "evidence"?}`. Operator; 401 sin identidad, 409 si la propuesta ya se contestó, 400 si la base o la evidencia no cuadran. |
| GET    | `/api/v1/reviews/exploitability`  | Qué arreglar primero, qué se aparcó por difícil y qué se suma en un mismo host (`?limit=` 1..5000, por defecto 100, por lista). Viewer. |
| GET    | `/api/v1/posture`                 | Expuesto ahora por severidad y estado, y propuestas en cola. Viewer. |
| GET    | `/api/v1/findings/export`         | Lo expuesto como fichero: `?format=sarif\|markdown`, `?status=open\|all` (por defecto open), `?limit=` 1..5000. Viewer. |
| GET    | `/api/v1/trend`                   | Nuevos por día y severidad, fixed por día, MTTR por severidad y backlog (`?days=` 1..365, por defecto 30). Viewer. |

`reason` y `actor` salen envueltos como dato no confiable
(`{"untrusted", "flags"}`), igual que `deployments` dentro de una
evidencia. Sin `DATABASE_URL` las siete dan 503.

El export es el finding más reciente de cada target y protocolo con su
estado efectivo; lleva `Content-Disposition: attachment` y
`Cache-Control: no-store`. El SARIF añade a cada resultado
`review_status` y `first_seen` en `properties`; el Markdown es un resumen
por severidad y estado y una tabla. Ningún campo es texto del equipo.

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8787/api/v1/findings/export?format=markdown&status=open' -o expuesto.md
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8787/api/v1/trend?days=30'
```

Desde el 19-12-2026 cada fila del export dice en qué se apoya. El
Markdown añade dos secciones tras la tabla: **Evidence coverage** (por
fila, las fuentes independientes que la corroboran, cuántas, las
observaciones y el SHA-256 de la observación) y **Data gaps** (lo que
nadie comprobó, contado). Las fuentes son `scan` (el finding), `rescan`
(un scan posterior lo volvió a ver), `review` (una persona decidió) y
`measurement` (una persona midió la explotabilidad). El SARIF lleva lo
mismo en las propiedades de cada resultado: `evidence_sources`,
`evidence_source_count`, `observations`, `observation_sha256` y
`data_gaps`. El hash identifica lo que vio el plugin junto con el
target; ElSereno no guarda hoy los bytes en bruto con el finding, y el
propio informe lo dice como hueco.

#### Explotabilidad medida (desde el 17-12-2026)

"Es difícil de explotar" deja de valer como motivo suelto para aceptar un
finding. La decisión dice en qué se apoya y, si hay medición, la lleva
dentro. ElSereno **registra y ordena** esas mediciones; no las produce:
ningún comando intenta explotar nada para rellenarlas. Las escribe quien
hizo la prueba, en un entorno suyo y autorizado.

`basis` (solo con `status: accepted`):

| Valor | Significa |
|-------|-----------|
| (vacío) | No se dijo. Es el caso de toda decisión anterior a la migración 00024. |
| `difficulty_assumed` | Se cree difícil de explotar y nadie lo ha medido. |
| `difficulty_measured` | Se probó y se midió como difícil. Exige `evidence`, y se rechaza si la tasa de éxito medida es de la mitad o más. |
| `other` | Otro motivo: control compensatorio, fecha de retirada, decisión del dueño. |

`evidence` (en cualquier estado; una medición sobre un finding que sigue
`open` es lo que lo ordena):

| Campo | Valores |
|-------|---------|
| `achieved` | Lo más lejos que llegó algún intento: `none`, `disruption`, `read`, `write`, `code_execution`. Es `none` exactamente cuando `successes` es 0. |
| `successes`, `attempts` | La fiabilidad: cuántos intentos lo lograron, de cuántos (`attempts` 1..100000). |
| `deployments` | Qué se probó (firmware, build, configuración, carga), 1..300 caracteres. El resultado vale para eso y no dice nada del resto. |
| `minutes` | Minutos de trabajo de la medición; 0 si no se apuntó. |
| `human_help` | `none` (sin atender), `guided` (alguien lo guio), `expert` (lo condujo un desarrollador de exploits). |

Medido sin medición se rechaza, y medido con una tasa alta también
(salida real del handler, almacén en memoria, 17-12-2026):

```text
POST /api/v1/findings/<uuid>/review
{"status":"accepted","reason":"hace falta la clave del HMI","basis":"difficulty_measured"}
HTTP 400
review: difficulty_measured needs evidence; without a measurement use difficulty_assumed

{"status":"accepted","basis":"difficulty_measured","evidence":{"achieved":"read","successes":9,"attempts":10,"deployments":"imagen del HMI, RealVNC 6.1","minutes":20,"human_help":"none"}}
HTTP 400
review: the evidence measures a success rate too high to call difficult: 9 of 10

{"status":"accepted","reason":"hace falta la clave del HMI","basis":"difficulty_assumed"}
HTTP 201
```

`GET /api/v1/reviews/exploitability` devuelve tres listas calculadas
sobre el finding más reciente de cada target y protocolo:

- **`priority`**: lo abierto, ordenado por
  `reliability x exposed x importance`. `reliability` es
  `successes/attempts` de la medición más reciente que registró una
  persona; `3/attempts` si ningún intento funcionó (regla del tres: unos
  cuantos fallos no demuestran una tasa cero, solo que probablemente
  está por debajo de 3/n); y **1 si nadie midió nada**, de modo que una
  dificultad sin medir nunca baja una prioridad. `exposed` es cuántos
  targets del listado muestran el mismo protocolo (cuántos equipos
  comparten el arreglo). `importance` es el factor `impact_class`/100, o
  score/100 si el finding no lo trae. Cada fila dice de dónde salió cada
  término (`reliability_from`: `measured` o `assumed`;
  `importance_from`: `impact_class` o `score`). `value` ordena; no es un
  score ni tiene rango fijo.
- **`parked`**: lo aceptado por `difficulty_assumed` o sin base, de la
  decisión más antigua a la más nueva. Es la lista a repasar: cuanto más
  tiempo lleva una suposición en pie, más han cambiado las formas de
  explotarla.
- **`chains`**: direcciones con dos o más exposiciones abiertas o
  aparcadas. `combined` es `100 x (1 - producto de (1 - score/100))`:
  nunca menos que el miembro más alto, y más cuantos más miembros.
  `escalates` es `true` cuando eso da una severidad por encima de la de
  cualquier miembro. Es una señal para revisarlos juntos, no una medición
  de que la cadena funcione: el vínculo es solo "misma dirección".

Ejemplo (el de `internal/web/handlers/testdata/exploitability.golden.json`,
que el test `TestExploitabilityReport` compara byte a byte; aquí
abreviado a una fila por lista): un PLC con S7 medido en laboratorio
(18 de 20) y un VNC aparcado por difícil sin medir, y tres equipos
Modbus sin medición.

```json
{
  "priority": [
    {"finding_id": "aaaaaaaa-0000-0000-0000-000000000003", "protocol": "modbus",
     "severity": "medium", "score": 52, "address": "192.0.2.21", "port": 502, "status": "open",
     "priority": {"value": 2.1, "reliability": 1, "reliability_from": "assumed",
                  "exposed": 3, "importance": 0.7, "importance_from": "impact_class"}},
    {"finding_id": "aaaaaaaa-0000-0000-0000-000000000001", "protocol": "s7",
     "severity": "high", "score": 78, "address": "192.0.2.10", "port": 102, "status": "open",
     "evidence": {"achieved": "write", "successes": 18, "attempts": 20,
                  "deployments": {"untrusted": "S7-1200 fw 4.2 and 4.4, default protection level"},
                  "minutes": 45, "human_help": "none"},
     "priority": {"value": 0.81, "reliability": 0.9, "reliability_from": "measured",
                  "exposed": 1, "importance": 0.9, "importance_from": "impact_class"}}
  ],
  "parked": [
    {"finding_id": "aaaaaaaa-0000-0000-0000-000000000002", "protocol": "vnc",
     "severity": "medium", "score": 55, "address": "192.0.2.10", "port": 5900,
     "status": "accepted", "basis": "difficulty_assumed", "decided_at": "2026-12-02T11:00:00Z"}
  ],
  "chains": [
    {"address": "192.0.2.10", "combined": 90, "severity": "critical",
     "escalates": true, "parked": 1, "members": ["s7 (78, open)", "vnc (55, accepted)"]}
  ],
  "truncated": false
}
```

(En la respuesta real `members` son las exposiciones completas y cada
fila lleva `first_seen`; el fichero golden tiene la salida entera.) Los
tres Modbus van delante del S7 aunque puntúan menos, porque comparten un
solo arreglo (1 x 3 x 0,70 = 2,1 frente a 0,9 x 1 x 0,90 = 0,81). El PLC
de 192.0.2.10 sale como cadena crítica: un S7 high y un VNC medium que
alguien aceptó por difícil sin medirlo.

Límites, dichos de una vez. `exposed` cuenta dentro de lo que ElSereno
ha escaneado y guarda (hasta 5000 exposiciones; `truncated` avisa), no en
internet. La rúbrica es la aproximada que propone OpenAI en "Dynamic
Weird Machine Programming" (15-12-2026): fiabilidad por sistemas
expuestos por importancia. Una evidencia vale para los `deployments`
que nombra y para el método con que se midió: un método mejor puede dar
otra tasa, así que una medición antigua también caduca. La exportación
SARIF añade `review_basis` y `exploitability_evidence` a `properties`.

### Audit + Cadence

| Método | Path                              | Qué hace                                                |
|--------|-----------------------------------|---------------------------------------------------------|
| GET    | `/api/v1/audit`                   | Audit log entries (paginadas).                          |
| GET    | `/api/v1/audit/cadence`           | Series temporales: `proxy_allowlist_reload` por día.    |

### Inputs + plugins + scoring

| Método | Path                              | Qué hace                                                |
|--------|-----------------------------------|---------------------------------------------------------|
| GET    | `/api/v1/inputs/preview`          | Preview de input source (`?kind=list:F`, etc).          |
| GET    | `/api/v1/plugins`                 | Lista plugins compilados (v1.68+).                      |
| GET    | `/api/v1/scoring`                 | Weights + thresholds (mismo output que `elsereno scoring`). |
| GET    | `/api/v1/health`                  | Health endpoint (sin auth).                             |
| GET    | `/healthz`                        | Health simple, sin auth, para load balancers.            |
| GET    | `/readyz`                         | Readiness check.                                        |
| GET    | `/api/v1/openapi.yaml`            | Spec OpenAPI 3.1 emitido del código.                    |

### Streaming (SSE)

| Método | Path                | Eventos                                                                                  |
|--------|---------------------|------------------------------------------------------------------------------------------|
| GET    | `/api/v1/stream`    | `finding`, `run_start`, `run_end`, `scan_state_change`, `scan_stats_progress`, … (v1.63+) |

### Ejemplo: crear un schedule via curl

```bash
# Modo dev (loopback, sin OIDC). Con OIDC, añade
#   -H "Authorization: Bearer $JWT"
curl -X POST http://127.0.0.1:8787/api/v1/schedules \
    -H "X-Operator: alice" \
    -H "Content-Type: application/json" \
    -d '{
      "name": "weekday-modbus-09am-ny",
      "template": {"input": "list:/etc/elsereno/fleet.txt", "plugins": ["modbus"]},
      "cron_expr": "0 9 * * 1-5",
      "timezone": "America/New_York"
    }'
```

---

## 16. Plugins por protocolo

Lista del build default: **38 plugins** registrados, 32 en el barrido
por defecto (`discover` / `scan`) más 6 sondas opt-in que solo corren
nombradas con `--plugin` (`s7-exposure`, `opcua-exposure`,
`codesys-active`, `tristation`, `profinet-cm`, `vnc`). La fuente autoritativa es `elsereno plugins list`
sobre tu binario. La columna Status sale del código: **RO + WG** son
los 18 protocolos que `elsereno-offensive proxy listen --plugin` sabe
servir con write-gate (verificado 2026-10-07 contra el despacho de
`cmd/elsereno/cmd_proxy_offensive.go`). `offensive/write/` contiene además
código gated para atg, dlms, fox, hartip, iec104, knxip y mbustcp que
ningún comando conecta todavía; esos figuran como RO.

| Plugin       | Puerto(s)         | Familia                                                               | Status   |
|--------------|-------------------|-----------------------------------------------------------------------|----------|
| `atg`        | TCP/10001         | ATG Veeder-Root TLS-350/4 (gasolinera tank monitor)                   | RO       |
| `atmodem`    | (modem)           | AT modem Hayes/GSM/EN 81-28                                           | RO       |
| `bacnet`     | UDP/47808         | BACnet/IP (HVAC, edificios)                                            | RO + WG  |
| `banner`     | (cualquiera)      | TCP banner grab (fallback)                                            | RO       |
| `codesys`    | TCP/1217          | CoDeSys V3 (Wago/Beckhoff alt/Schneider M251/Eaton/Bosch Rexroth)     | RO + WG  |
| `codesys-active` | opt-in, sin puerto (usar contra 1217) | CoDeSys V3: sonda activa channel-open; confirma por una trama Block Driver (un banner CoDeSys cuenta, con nota) | RO (opt-in) |
| `cwmp`       | TCP/7547          | TR-069 CWMP ACS (FreeACS, GenieACS, Nokia, etc.)                       | RO + WG  |
| `dlms`       | TCP/4059          | DLMS/COSEM (IEC 62056-46 smart meters)                                 | RO       |
| `dnp3`       | TCP/20000         | DNP3 IEEE 1815 (power/water utility)                                  | RO + WG  |
| `enip`       | TCP/44818         | EtherNet/IP CIP (Rockwell, Allen-Bradley, Omron)                       | RO + WG  |
| `finsudp`    | UDP/9600          | Omron FINS (CJ/CS/CP/NJ/NX)                                            | RO + WG  |
| `fox`        | TCP/1911 + 4911   | Niagara Fox (Tridium, edificios)                                       | RO       |
| `gesrtp`     | TCP/18245         | GE-SRTP (GE Fanuc, Emerson PACSystems, Series 90)                      | RO + WG  |
| `hartip`     | UDP/5094          | HART-IP (process instrumentation)                                      | RO       |
| `iax2`       | UDP/4569          | Asterisk IAX2 (PBX)                                                   | RO + WG  |
| `iec104`     | TCP/2404          | IEC 60870-5-104 (power SCADA)                                          | RO       |
| `knxip`      | UDP/3671          | KNXnet/IP (BAS / edificios)                                            | RO       |
| `mbustcp`    | TCP/10001         | M-Bus over TCP (smart meters water/gas/heat)                          | RO       |
| `melsoft`    | TCP/5007          | Mitsubishi MELSOFT (GX Works, puerto de comunicación MELSOFT de la CPU) | RO       |
| `mms`        | TCP/102           | IEC 61850 MMS (substation protection)                                  | RO + WG  |
| `modbus`     | TCP/502           | Modbus/TCP (PLC + RTU industrial generalista)                          | RO + WG  |
| `mqtt`       | TCP/1883 (8883 TLS) | MQTT broker (CONNECT anónimo, suscripción wildcard, Sparkplug B)    | RO       |
| `opcua`      | TCP/4840          | OPC UA TCP                                                            | RO + WG  |
| `opcua-exposure` | opt-in, sin puerto (usar contra 4840) | OPC UA: sesión anónima + walk de tags escribibles               | RO (opt-in) |
| `opcuahttps` | TCP/4843          | OPC UA HTTPS (binding Part 6): GetEndpoints + postura de seguridad    | RO + WG  |
| `pbxhttp`    | TCP/443/80/8088   | HTTP admin pages PBX (FreePBX, 3CX, Yeastar, etc.)                     | RO + WG  |
| `pcworx`     | TCP/1962          | Phoenix Contact PCWorx (ILC + AXC F + RFC)                             | RO + WG  |
| `proconos`   | TCP/20547         | KW-Software ProConOS                                                  | RO       |
| `redlion`    | TCP/789           | Red Lion Crimson v3 / CR3 (HMIs/RTUs)                                  | RO + WG  |
| `s7`         | TCP/102           | Siemens S7comm                                                        | RO + WG  |
| `s7-exposure` | opt-in, sin puerto (usar contra 102) | S7: nivel de protección + identidad vía SZL                          | RO (opt-in) |
| `sip`        | UDP/5060          | SIP / PBX                                                             | RO + WG  |
| `slmp`       | TCP/5007          | Mitsubishi MELSEC SLMP                                                | RO + WG  |
| `twincat`    | TCP/48898         | Beckhoff TwinCAT ADS                                                  | RO       |
| `vnc`        | opt-in, sin puerto (usar contra 5900) | VNC / RFB: tipos de seguridad antes de credencial (None = sin contraseña) | RO (opt-in) |
| `xot`        | TCP/1998 / 5555   | X.25 over TCP (RFC 1613), legacy banking/airline                     | RO       |

**Leyenda:** `RO` = read-only (default build); `WG` = write-gated
proxy disponible en offensive build con triple-confirm.

Notas por protocolo: cada plugin tiene su archivo en
[`docs/protocols/<name>.md`](protocols/) con detalles del wire
protocol, byte-level details del fingerprint, y las CVEs
relevantes (cuando `cve_exposure` está mapeado).

---

## 17. Offensive build

El binario `elsereno-offensive` (build tag `offensive`)
añade **escrituras gateadas** y otras superficies activas
sobre el binario default. Cada acción ofensiva requiere
una secuencia de confirmaciones (ADR-039) para impedir
disparos accidentales.

### Triple-confirm fence

Todas las operaciones de escritura/explote requieren:

1. `--accept-writes` (flag explícito en la CLI).
2. `--confirm-target <ip>:<port>` (confirma que sabes a
   qué estás disparando, fail-fast en typos).
3. `--confirm-token <STRING>` (string mostrado en el log
   de inicio para confirmar que estás viendo la sesión
   correcta).
4. **Vault desbloqueado**: el audit HMAC se firma con la
   master key. Si está locked, la operación se rechaza.

### Ejemplo: write Modbus

```bash
# 1) Build offensive (binary aparte, con el build-tag):
go build -tags offensive -o elsereno-offensive ./cmd/elsereno

# 2) Mint del confirm-token para la sesión (dry-run):
#    allowlist = FC 6 sobre unit 1, registros 100..200.
elsereno-offensive write modbus proxy-dry-run \
    --target 10.0.0.5:502 \
    --write "unit=1;fc=6;start=100;end=200" \
    --vault-passphrase-file ~/.elsereno/dev.pp
#    -> imprime PayloadHash y, con el passphrase, el Confirm-token.

# 3) Arranca el proxy write-gated con ese token:
elsereno-offensive proxy listen --plugin modbus \
    --listen 127.0.0.1:5020 \
    --target 10.0.0.5:502 --scope ./scope.yaml \
    --write "unit=1;fc=6;start=100;end=200" \
    --accept-writes \
    --confirm-target 10.0.0.5:502 \
    --confirm-token "<TOKEN-del-paso-2>" \
    --vault-passphrase-file ~/.elsereno/dev.pp
```

El proxy:
- Acepta el handshake del cliente Modbus.
- Forwardea reads (FC 1-4) sin filtrar.
- Para writes (FC 5/6/15/16/22/23): aplica el allowlist por
  `(unit, FC, rango-de-direcciones)`. Match → forward. Miss →
  excepción IllegalFunction (0x01) + audit entry; upstream no lo ve.
  Una entrada con `fc` 0 (fila en blanco o `fc: 0`) se rechaza al
  cargar: `fc` 0 no es un write FC y nunca actúa como comodín.
- Para FC 8 (Diagnostics) gatea por sub-función: lecturas/contadores
  pasan; las mutantes (Force Listen Only 0x04 = DoS, Clear Counters
  0x0A, Restart 0x01, ...) se deniegan por defecto. Para autorizar una
  concreta añade `--diag-subfunction 0x04` (repetible) **tanto al
  dry-run como al proxy**: queda atada al confirm-token.

El allowlist round-trip a YAML con `--emit-allow-file` (claves
`writes:` y `diag_subfunctions:`); luego `proxy listen --allow-file
<path>`. Demo end-to-end con simulador: `scripts/demo-modbus-proxy.sh`.

### Dial / SMS

Disponible sólo en offensive. Hoy ningún comando marca ni envía
SMS: `dial validate` valida un número, y `dial batch` y `dial wardial`
validan, clasifican y auditan listas; la entrega por hardware es vNext.
Registrar intención de entrega (`--disposition delivery-requested`) exige
`--dial-allowed`: un dry-run no se convierte en registro de envío por
descuido. `--disposition` sólo acepta `preview` (por defecto) o
`delivery-requested`; cualquier otro valor se rechaza antes de tocar la
cadena de auditoría. Números ≤3 dígitos están **bloqueados duro** (evita
marcar 911, emergency, asistencia operador, etc.).

### Audit obligatorio

Cada escritura ofensiva produce en el audit log:
- `offensive_write` con todos los parámetros + hash del
  payload.
- `offensive_creds_reuse`, un apunte por credencial probada por
  `creds-check reuse`: usuario, destino, veredicto y la huella salada
  de la contraseña (nunca la contraseña en claro).

(El catálogo tiene un tipo `scope_applied`, pero nada lo emite: las
escrituras ofensivas no pasan por el scope.)

`elsereno audit verify-file` debe completar exit-0 después.
Si reportes diff con un blue-team el archivo `audit.jsonl`
es la evidencia oficial.

---

## 18. Deployment

### systemd unit (Linux)

Crear `/etc/systemd/system/elsereno.service`:

```ini
[Unit]
Description=ElSereno ICS/OT exposure dashboard
Documentation=https://github.com/RobinR00T/elSereno
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=exec
User=elsereno
Group=elsereno
ExecStart=/usr/local/bin/elsereno serve \
    --addr 127.0.0.1:8787 \
    --scan-store=db \
    --scan-pool 8 \
    --audit-retention-days 90 \
    --vault-passphrase-file /etc/elsereno/vault.pp
EnvironmentFile=/etc/elsereno/environment
Restart=on-failure
RestartSec=5

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
RestrictRealtime=true
MemoryDenyWriteExecute=true
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=/var/lib/elsereno /var/log/elsereno
StateDirectory=elsereno
LogsDirectory=elsereno
ConfigurationDirectory=elsereno

[Install]
WantedBy=multi-user.target
```

`/etc/elsereno/environment` (mode 0640, root:elsereno):

```bash
DATABASE_URL=postgres://elsereno@/elsereno?host=/var/run/postgresql&sslmode=disable
ELSERENO_CONFIG=/etc/elsereno/elsereno.yaml
ELSERENO_LOG_LEVEL=info
```

Activar:

```bash
sudo useradd -r -s /usr/sbin/nologin elsereno
sudo install -d -m 0750 -o elsereno -g elsereno /var/lib/elsereno /var/log/elsereno /etc/elsereno
sudo install -m 0600 -o elsereno -g elsereno vault.pp /etc/elsereno/vault.pp
sudo systemctl daemon-reload
sudo systemctl enable --now elsereno.service
sudo systemctl status elsereno
```

Logs: `journalctl -u elsereno -f`.

### Docker / OCI

Para `docker compose`, lo mismo que la receta del §2.3 (bind
`0.0.0.0` dentro del contenedor, TLS, OIDC en `elsereno.yaml` y el
vault montado). La imagen se construye en local (`docker build -t
elsereno .`): no hay imagen pública. Probado el 18-10-2026 con Docker
Desktop (`listening on 0.0.0.0:8787`, `OIDC enforcement ENABLED`,
`/healthz` 200):

```yaml
# compose.prod.yml
services:
  elsereno:
    image: elsereno
    restart: unless-stopped
    user: "1000:1000"              # el dueño de ./state en el host
    environment:
      HOME: /data
    volumes:
      - ./state:/data/.elsereno    # vault.v1.bin y vault.pass (0600)
      - ./tls:/tls:ro
      - ./conf:/cfg:ro             # elsereno.yaml con auth.oidc
    ports:
      - "127.0.0.1:8787:8787"
    command:
      - --config=/cfg/elsereno.yaml
      - serve
      - --addr=0.0.0.0:8787
      - --tls-cert=/tls/cert.pem
      - --tls-key=/tls/key.pem
      - --i-know-what-im-doing
      - --vault-passphrase-file=/data/.elsereno/vault.pass
      - --audit-retention-days=90
```

Sin `healthcheck` de Docker: la imagen es distroless y no trae `curl`
ni shell (un `curl` dentro del contenedor falla con `executable file
not found`). Comprueba `/healthz` desde fuera. Para Postgres, añade
`DATABASE_URL` en `environment` y `--scan-store=db` (sin probar en
contenedor).

### Kubernetes (sin receta probada)

No hay manifiesto probado. Lo que el pod necesita, sacado de la receta
Docker del §2.3, que sí está probada:

- Los mismos argumentos: `--addr=0.0.0.0:8787`, `--tls-cert`,
  `--tls-key`, `--i-know-what-im-doing`, `--vault-passphrase-file` y
  `--config` con un `elsereno.yaml` que lleve `auth.oidc` completo (sin
  eso, `serve` sale con 64 antes de escuchar). Las sondas, con
  `scheme: HTTPS` contra `/healthz` y `/readyz`.
- `HOME` apuntando a un directorio escribible (con
  `readOnlyRootFilesystem`, un `emptyDir`) con `vault.v1.bin` dentro de
  `$HOME/.elsereno/`.
- La passphrase en un fichero del uid del contenedor con modo 0600 o más
  estricto: `serve` rechaza cualquier bit de grupo u otros (`passphrase
  file must be mode 0600 or stricter`), y tiene que ser un fichero
  regular: un Secret montado es un symlink de root, que `serve`
  rechaza. Hace falta copiarlo a ese `emptyDir` como fichero, con el
  dueño correcto, antes de arrancar (por ejemplo, un initContainer).
- Una imagen construida por ti y subida a tu registro: no hay imagen
  pública.

Detrás de un Service, según el tipo y `externalTrafficPolicy`, los
clientes pueden llegar con la IP del nodo o del proxy y compartir el
límite por IP de `serve` (100/min).

Sin réplicas múltiples por ahora: el Scheduler asume
single-process; multi-replica race el carryover v1.90+
(advisory lock).

### Detrás de un proxy inverso

No: `serve` en loopback detrás de Nginx u otro proxy deja expuesto a la
red el modo dev, que no autentica, y la guarda contra peticiones de otras
webs lo rechaza (421 por el `Host` público, 403 por el `Origin`). Para
servir fuera de loopback, `serve` hace TLS por su cuenta y exige OIDC:
`--addr 0.0.0.0:8443 --tls-cert ... --tls-key ... --i-know-what-im-doing`
con `auth.oidc` configurado.

### Salida a terceros (egress)

Sin configurar nada, el binario solo habla con los targets que le das,
y eso lo gobierna `--scope`. No comprueba versiones ni manda telemetría
fuera. Estos son todos los destinos que no son targets, y solo existen
si los configuras:

| Destino | Cuándo | Dónde se configura |
|---|---|---|
| `api.shodan.io`, `internetdb.shodan.io`, `search.censys.io`, `fofa.info`, `api.zoomeye.org`, `www.onyphe.io`, `api.binaryedge.io` | `scan --input <proveedor>:...` | el prefijo de `--input` |
| URL del webhook, Jira, `api.github.com` (o tu GitHub Enterprise) | sinks de salida | config del sink |
| webhook del canary | eventos de violación de scope | config del canary |
| endpoint JWKS del IdP | `serve` con `auth.oidc` | `auth.oidc.jwks_url` |
| URL de `tui --watch` | TUI contra un `serve` remoto | el argumento |
| colector OTLP (por defecto `127.0.0.1:4317`) | `OTEL_TRACES_EXPORTER=otlp` | `OTEL_EXPORTER_OTLP_ENDPOINT` |
| Postgres | `--scan-store=db`, `db migrate` | `DATABASE_URL` (no lo cubre la variable de abajo; fuera de loopback exige TLS verificado) |

`ELSERENO_EGRESS_ALLOW` lo convierte en denegado por defecto: definida,
aunque esté vacía, cualquier petición de las filas de arriba (salvo
Postgres) a un host fuera de la lista falla antes de abrir conexión,
redirecciones incluidas. Entradas separadas por comas: un host o IP
exactos (`api.shodan.io`) o `.dominio` para el dominio y sus subdominios
(`.example.com`). Loopback siempre pasa, para no romper un IdP, colector
o sidecar locales. Un host en la lista no entra en el scope: el tráfico
a targets sigue mandado por `--scope`.

```bash
# Solo InternetDB y el IdP de la empresa; todo lo demás, denegado:
export ELSERENO_EGRESS_ALLOW=internetdb.shodan.io,.idp.example.com
```

Con la variable vacía, el laboratorio de ejemplos da:

```text
$ ELSERENO_EGRESS_ALLOW= elsereno scan --input internetdb:192.0.2.10 --scope scope.yaml --no-progress
elsereno: internetdb: http: Get "https://internetdb.shodan.io/192.0.2.10": egress: destination not on ELSERENO_EGRESS_ALLOW: "internetdb.shodan.io"
[exit 65]
```

Para `serve` en producción, combínalo con un cortafuegos de salida en el
host: la variable cubre lo que hace el binario, no otros procesos.

---

## 19. Shell completion + man pages

### Bash / zsh / fish completions

Todavía no hay: `elsereno completion` es un stub que sale con 75
("planned for a later phase"). Mientras tanto, `elsereno --help` y
`elsereno <verbo> --help` listan verbos y flags.

### Man pages

Las páginas vienen ya generadas en el repo y en el tarball de release
por defecto (`man/man1`, `man/man5`, `man/man7`; el tarball mini solo
lleva `elsereno.1`). `elsereno gen-man` es
un stub; para regenerarlas desde las fuentes Markdown hace falta
`pandoc`:

```bash
scripts/gen-manpages.sh                # escribe man/man{1,5,7}/

# Instalar (Linux):
sudo cp man/man1/*.1 /usr/local/share/man/man1/
sudo cp man/man5/*.5 /usr/local/share/man/man5/
sudo cp man/man7/*.7 /usr/local/share/man/man7/
sudo mandb

# Consultar:
man elsereno
man elsereno-scope        # sección 5: scope.yaml
man elsereno.yaml         # sección 5: configuración
man elsereno-security     # sección 7: modelo de seguridad
```

El paquete `elsereno` (`.deb` / `.rpm` / `.apk`) instala `elsereno(1)`
bajo `/usr/share/man/man1/`; los paquetes offensive y mini no instalan
páginas man, y las de las secciones 5 y 7 solo van en el tarball.

---

## 20. Backup & disaster recovery

### Lo que hace `backup` hoy (y lo que no)

`elsereno backup create` guarda **solo `vault.v1.bin`**, cifrado con
una clave que se deriva de la master del propio vault. Por eso un
backup solo se puede restaurar donde ese mismo vault sigue existiendo
(comprobado el 17-10-2026): en una máquina sin vault, `backup restore`
sale con 64 ("vault not initialised"), y con un vault nuevo creado con
la misma passphrase falla con "wrong key", porque la sal es otra. No
sirve, por tanto, para recuperarse de perder el vault, que es justo
cuando haría falta. Cambiarlo exige un formato de backup nuevo
(decisión abierta en TODO-vNext, PITF-093).

`audit.jsonl` y `elsereno.yaml` **no** van en el backup, ni las tablas
de Postgres (`scan_jobs`, `scan_schedules`...), que tienen su propio
`pg_dump`.

### Recuperación que sí funciona hoy

`vault.v1.bin` ya va cifrado con tu passphrase (Argon2id + AES-GCM) y
lleva dentro su sal: copiado a otra máquina, se desbloquea con la misma
passphrase. Copia el fichero tal cual, junto con el resto, a un
almacenamiento separado:

```bash
#!/usr/bin/env bash
set -euo pipefail
DEST=/var/backups/elsereno/$(date -u +%Y%m%dT%H%M%S)
install -d -m 0700 "$DEST"
install -m 0600 ~/.elsereno/vault.v1.bin "$DEST/"
# La config, de donde la lee elSereno (orden de §13):
for c in "${ELSERENO_CONFIG:-}" "${XDG_CONFIG_HOME:-$HOME/.config}/elsereno/elsereno.yaml" \
         "$HOME/.config/elsereno/elsereno.yaml" "$HOME/.elsereno/elsereno.yaml"; do
  if [ -n "$c" ] && [ -e "$c" ]; then install -m 0600 "$c" "$DEST/elsereno.yaml"; break; fi
done
# audit.jsonl no existe hasta que algo escribe en él (los verbos del
# build offensive o `audit serve`):
if [ -e ~/.elsereno/audit.jsonl ]; then install -m 0600 ~/.elsereno/audit.jsonl "$DEST/"; fi
find /var/backups/elsereno -mindepth 1 -maxdepth 1 -mtime +30 -exec rm -rf {} +
```

Un fichero que no existe se salta a propósito; cualquier otro fallo
(permisos, disco lleno) para el script.

Para restaurar en una máquina nueva: pon `vault.v1.bin` en
`~/.elsereno/` (0600), `audit.jsonl` y la configuración en su sitio, y
comprueba con `elsereno vault status`, `elsereno creds list` (pide la
passphrase) y `elsereno audit verify-file`.

**Restore drill**: cada trimestre, en una máquina limpia, restaura así y
abre el vault con la passphrase; es la única prueba de que no se ha
perdido.

---

## 21. Performance tuning

### Worker pool

```
elsereno serve --scan-pool N    # clamped [1, 64]
```

- **Default**: 2 (conservador para no saturar la red al
  arrancar).
- **Recomendado**: `nproc - 2` o el throughput de tu link
  upstream / 50 (cada scan target es ~10-20 KB/s pico).
- **Máximo útil**: 64 (clamp). Más allá los kernel-level
  socket budgets dominan.

### `scanner` (concurrencia de cada scan)

```yaml
scanner:
  max_concurrent_targets: 32
  max_concurrent_per_host: 1
```

Distinto del worker pool: limita cuántos targets puede
tener un scan en vuelo (por plugin) y cuántas sondas a la
vez recibe un mismo host. Lo leen `scan` (`--max-concurrent`
lo sobreescribe) y, desde el 17-10-2026, los scans de
`serve`. El worker pool limita cuántos scans simultáneos
ejecuta serve.

### Postgres connection pool

```yaml
database:
  max_conns: 10
```

A nivel binario. La DB también tiene su `max_connections`
(default 100 en pg 16); deja margen para `--scan-pool`
más el dashboard.

### Garbage collection

Default GOGC=100 va bien para findings hasta ~10k/min. Si
tu deployment los excede:

```bash
GOGC=200 elsereno serve ...    # menos GC pauses, más RSS
GOMEMLIMIT=512MiB elsereno serve ...    # hard cap (Go 1.19+)
```

### Profiling on-demand

```bash
# pprof endpoints (default off; activa con flag):
ELSERENO_DEBUG_PPROF=1 elsereno serve ...
curl http://127.0.0.1:8787/debug/pprof/heap > heap.pprof
go tool pprof -http=:9090 heap.pprof
```

(El endpoint pprof sólo escucha con la env var explícita
para no leak metadata en deploy normal.)

---

## 22. FAQ rápida

**¿Necesito Postgres?**
No para `scan` / `discover` / lotes, el binario es
stateless. Sí si quieres que el dashboard (`serve`) recuerde
scans/schedules tras reinicio (`--scan-store=db`).

**¿Funciona contra IPv6?**
Sí desde v1.14. `targets.txt` acepta IPv6 entre brackets:
`[2001:db8::5]:502`.

**¿Tiene rate-limiting per-target?**
Sí, desde el 21-10-2026. `--inter-probe-delay D` (en `scan` y
`discover`) pone una pausa mínima entre dos sondas al mismo host,
también de un plugin al siguiente, y `--max-conns-per-host N` limita
cuántas van a la vez contra él (por defecto
`scanner.max_concurrent_per_host`, 1). `--profile safe` o `fragile`
los fija de una vez (§7.1). `scan --rate N` sigue siendo el tope
global de sondas por segundo. Desde el 10-11-2026 `serve` y
`tui --input` toman los mismos tres flags, y en `serve` el tope por
host lo comparten todos los jobs del proceso (§7.3). El límite de peticiones de
`serve` (`web.rate_limit_*`) es otra cosa: protege la API, no los
targets.

**¿Puede mandar findings directos a Splunk / SIEM?**
No nativo (todavía). El patrón canónico es: scan →
NDJSON file → forwarder. Ver [`docs/INTEGRATIONS.md`](INTEGRATIONS.md).

**¿Funciona en Windows?**
No actualmente. Bloqueador: `syscall.*` por-plataforma en
`internal/audit` (file locking) + sandboxing. Item v1.x
en TODO-vNext.md.

**¿Soporta autenticación OIDC?**
Sí, en la API de `serve` (desde v2.59): con `auth.oidc.issuer`,
`audience` y `jwks_url` configurados, las rutas con rol piden
`Authorization: Bearer <JWT>` (401 sin token, 403 con rol
insuficiente), y fuera de loopback es obligatorio. Sin OIDC, modo dev
solo en loopback con `X-Operator`. Detalle en el §15.

**¿Cómo se renueva el master del vault?**
`elsereno vault rotate` (planeado). De momento un backup no sirve
(se descifra con la master vieja): hay que crear un vault nuevo y
volver a guardar cada credencial. Receta en la FAQ, "¿Puedo cambiar
la passphrase del vault?".

**¿Puedo correr múltiples `serve` contra la misma DB?**
v1.88 sólo soporta single-process Scheduler. v1.90+
añadirá advisory lock pruner. Para alta-disponibilidad
hoy, usa un único serve activo + replicas read-only del
DB.

**Olvido la passphrase del vault**
Sin recuperación. Borra `vault.v1.bin`, re-init con nueva
passphrase, vuelve a guardar credenciales. La master del
vault está derivada con Argon2id + sin escape-hatch a
propósito.

**¿Funciona offline / air-gapped?**
Sí. Tarball + paquete `.deb`/`.rpm` no requiere conexión a
internet en runtime salvo para las APIs de input externas
(Shodan/Censys/etc). Para air-gap real, usa `list:` o
`nmap:` como input.

**¿Cómo verifico la integridad del binario instalado?**
`shasum -a 256 -c checksums.txt` (provisto en cada
release). Y `gpg --verify` con la clave pública del
mantenedor (`ACE3B86BACACE7D6`).

---

## Más documentación

- [`INSTALL.md`](../INSTALL.md), instalación detallada con
  todos los paquetes y SBOM verification.
- [`README.md`](../README.md), overview + Quickstart.
- [`docs/DEV-SETUP.md`](DEV-SETUP.md), workflow de
  desarrollo (clonar repo, scripts/bootstrap.sh, scripts/start.sh).
- [`docs/SECURITY.md`](SECURITY.md), modelo de seguridad,
  threat model, hardening checklist.
- [`docs/INTEGRATIONS.md`](INTEGRATIONS.md), SIEM /
  observability recipes (Splunk, Elastic, Loki, Prometheus).
- [`docs/OPERATIONS.md`](OPERATIONS.md), runbooks
  operacionales: release flow, Dependabot policy, post-public-
  flip checklist, troubleshooting CI, admin handoff.
- [`docs/EXAMPLES.md`](EXAMPLES.md), una receta práctica por
  feature con su salida real, contra simuladores en loopback
  (`examples/run-examples.sh` las reproduce todas).
- [`docs/FAQ.md`](FAQ.md), preguntas frecuentes
  expandidas.
- [`docs/ARCHITECTURE.md`](ARCHITECTURE.md), diseño
  interno, con el diagrama del flujo de datos (`scan` y `serve`,
  del verbo a Postgres, SSE y `/metrics`) sacado del código.
- [`docs/openapi.yaml`](openapi.yaml), spec de la API.
- [`docs/protocols/`](protocols/), engineering notes por
  protocolo.
- [`docs/exposure-auditing.md`](exposure-auditing.md): guía de las
  probes de exposición read-only (S7, OPC UA, plaintext-check,
  creds-check) y su trazabilidad al NIST SP 800-82 r4.
- [`docs/parser-validation.md`](parser-validation.md): estado de
  validación de cada parser de protocolo (captura real vs fixture).
- [`docs/standards/nist-sp800-82r4.md`](standards/nist-sp800-82r4.md):
  mapeo de detecciones a vulnerabilidades del estándar.
- [`docs/manual/elsereno-manual.md`](manual/elsereno-manual.md)
manual narrativo histórico (casos de uso con detalle).
- `.context/`: internal context (state, decisions,
  pitfalls). Lectura recomendada antes de modificar
  código.

¿Algo no cubre este manual? Abre un issue o expande la
sección directamente, es markdown vivo.
