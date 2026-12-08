---
status: fases 1 y 2 construidas el 08-12-2026 (commit 226b28a); tendencia/MTTR y exportar desde la vista, construidos el mismo día (sin commit)
date: 2026-12-08
source: LinkedIn, post de "Gurman K" (lnkd.in/p/eFwMuhEr; slug con id 7535610903560482816, la página enlaza urn:li:activity:7535610904554663936), que comparte github.com/cyr-ius/security-review (Apache 2.0, Python + Angular)
---

# Security Review MCP: qué ideas se llevan a ElSereno

## Conclusión

El post no es de OT: comparte un servidor MCP que convierte un asistente
de IA en revisor de seguridad de código. Lo aprovechable para ElSereno es
el **patrón**, no la herramienta:

1. **Un servidor MCP de solo lectura** para que un asistente (Claude,
   Copilot) consulte findings, explique scores, agrupe con `triage` y
   mapee a estándares, sin tocar equipos.
2. **El agente propone, la persona decide.** Cada finding tiene un estado
   (`open`, `fixed`, `accepted`, `false_positive`); el agente solo
   propone, la decisión se toma en el dashboard y queda auditada.
3. **Read guard: el banner es dato, no instrucción.** En ElSereno esto es
   más grave que en revisión de código: cada string que devuelve un
   equipo (banner, nombre de estación OPC UA, razón de rechazo VNC, tags)
   lo escribe quien controla el equipo, y un honeypot o un atacante puede
   meter texto dirigido al asistente. Hoy `render.SafeBytes` y
   `telemetry.SafeField` evitan inyección en logs y terminal, no en un LLM.
4. **SARIF 2.1.0, puerta de CI y tendencia** (nuevos, corregidos, backlog,
   MTTR por severidad).

## Lo que ya hay y lo que falta (comprobado en el repo el 08-12-2026)

| Idea | Hoy en ElSereno |
|---|---|
| MCP | no existe (cero coincidencias en el código) |
| Estado de un finding y decisión humana | no existe; `triage` agrupa, no tiene estados |
| SARIF | solo en workflows de CI del repo; ningún `internal/outputs/sarif` |
| Puerta de CI por severidad | no existe (`scan` no falla por severidad) |
| Dashboard | sí: `serve` con `/api/v1/`, SSE, OIDC, CSRF, browser guard |
| Mapeo a estándares | sí: 5 catálogos en `internal/standards` |

## Propuesta en dos fases

**Fase 1, CLI (`elsereno mcp serve`, stdio, build por defecto):**
- Tools de solo lectura sobre NDJSON o la base de datos: `list_findings`,
  `get_finding`, `explain_score`, `triage`, `standards_for`,
  `posture` (abiertos por severidad), `trend`.
- `propose_finding_status`: escribe una propuesta, nunca cambia el estado.
- Ninguna tool del build offensive se expone nunca. Lanzar sondas por MCP
  queda fuera de la fase 1; si se añade, solo contra `scope.yaml`, con el
  pacing de `scanner.ResolvePace` y opt-in explícito.
- Read guard: todo campo controlado por el objetivo sale envuelto como
  dato (`{"untrusted": "..."}`), escapado, truncado, y marcado si parece
  una instrucción dirigida a un asistente.
- `scan --output-format sarif` y `scan --fail-on <severidad>` (exit
  dedicado) para CI.

**Fase 2, web (dentro de `serve`):**
- Cola de revisión: propuestas del agente con su evidencia y el texto del
  equipo marcado como no confiable; aprobar o rechazar con CSRF y OIDC
  existentes.
- Panel de postura y tendencia (MTTR por severidad, backlog).
- Exportar SARIF y Markdown desde la vista.

## Qué se construyó (08-12-2026)

Daniel pidió "Fase 1 y 2 juntas". Construido: `mcp serve` con 6 tools
de solo lectura y `propose_finding_status` (sin `trend`); read guard;
estados con propuesta y decisión; `scan --output-format sarif` y
`--fail-on`; API de revisión y paneles Posture y Review queue. Cambio
frente a la propuesta: la auditoría de revisiones va en una tabla
propia de solo inserción (migración 00023, como la de schedules), no
en tipos de evento nuevos del enum `event_type`. La tendencia y el MTTR
por severidad (`GET /api/v1/trend`, panel Trend) y exportar SARIF o
Markdown desde la vista (`GET /api/v1/findings/export`) se construyeron
después, el mismo 08-12-2026. El MTTR va de la primera vez que se vio un
par target y protocolo a su primera decisión `fixed`; no hay tool
`trend` en el MCP.

## Decisiones y riesgos antes de construir

- **Dependencia nueva:** SDK MCP en Go (`modelcontextprotocol/go-sdk`).
  Versión y API a verificar antes de usarla (PITF-008); pasa por
  govulncheck y la revisión de supply chain.
- **Auditoría:** `finding_status_proposed` y `finding_status_decided`
  serían tipos de evento nuevos: necesitan migración del CHECK del DDL
  (el enum `event_type` vive en SQL).
- **Estado persistente:** los estados viven en Postgres (tabla nueva +
  migración); sin `DATABASE_URL`, el MCP es solo lectura sobre un NDJSON.
- **Repo público:** el read guard y el modelo propuesta/decisión son
  diseño propio y pueden ir; nada del estándar interno.
- **Fase:** es trabajo de fase futura; según CLAUDE.md necesita
  aprobación expresa de Daniel.

## Método y límites

- Post y repositorio leídos como invitado por un subagente web el
  08-12-2026: resumen traducido, citas literales solo las marcadas. El
  segundo enlace del post (`security-review-mc`, sin "p") no se siguió.
- Fecha del post: la página solo dice "1d"; no se ha derivado del ID por
  la discrepancia entre los dos IDs.
- Autor: solo el nombre mostrado; cargo y empresa no constan.
- Cifras del repositorio (264 reglas OpenGrep, 1.076 commits, 3
  estrellas) son las que muestra su página, sin verificar.
