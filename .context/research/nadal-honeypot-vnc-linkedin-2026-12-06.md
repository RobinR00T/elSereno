---
status: hueco 3 construido el 06-12-2026 (plugin opt-in `vnc` y verbo `vnc probe`, sin commit hasta la firma de Daniel)
date: 2026-12-06
source: LinkedIn, post de José Israel Nadal Vidal (activity 7534927296252559360, 05-12-2026 10:30 UTC según el ID), enlace corto lnkd.in/p/e8skTs3V
---

# Honeypot de una láctea con intrusión por VNC: qué aplica a ElSereno

## Conclusión

El post cuenta un incidente en un honeypot, no trae herramienta, CVE ni
repositorio. Su valor para ElSereno es de **escenario**: la cadena que
describe (VNC expuesto en una estación de ingeniería, contraseña débil,
salto directo a los bloques del PLC, intento de pasar a online frenado por
la contraseña del PLC) cae en dos verbos que ElSereno ya tiene, y en un
hueco de solo lectura:

1. **Ya cubierto: VNC como puerto de gestión IT dentro de OT.**
   `internal/exposure/ports.go` lista TCP/5900 (`vnc`, categoría
   it-management, "classic VNC (RFB) does not encrypt the session; common on
   HMI panels"); `discover --it-ports` y `plaintext-check` lo miran. Docs:
   MANUAL (línea ~1529) y EXAMPLES (línea ~491).
2. **Ya cubierto: la barrera que paró al intruso.** La contraseña del PLC
   al pasar a online es el nivel de protección que lee
   `elsereno s7 probe-protection` (S7, solo lectura). Un PLC sin protección
   habría dejado al intruso en T0843 Program Download, que ya está en el
   catálogo ATT&CK for ICS (`internal/standards/attackics.go`), junto a
   T0822 External Remote Services y T0886 Remote Services.
3. **Hueco (idea, solo lectura): saber si un VNC pide contraseña.** Hoy
   ElSereno dice que 5900 está abierto y en claro, pero no si el servidor
   ofrece el tipo de seguridad RFB "None" (sin autenticación) o solo
   "VNC Authentication". Eso se lee del saludo RFB (versión del protocolo y
   lista de tipos de seguridad que el servidor manda antes de cualquier
   credencial), sin probar contraseñas. Encaja como sonda opt-in o como
   comprobación de `plaintext-check`, con severidad alta si ofrece "None".
   Antes de construirlo: validar contra una captura real o el RFC 6143
   (PITF-008, no suponer el comportamiento).
   **Construido el 06-12-2026** contra RFC 6143, el registro IANA y
   `vnc.lua` de nmap (sin captura real): plugin opt-in `vnc` y verbo
   `vnc probe`, ver `docs/protocols/vnc.md`. Solo lectura: manda la
   versión de 12 bytes y nada más.

Fuera de alcance a propósito: probar contraseñas contra VNC sería capacidad
ofensiva nueva (`harvest` hoy cubre telnet, ftp, http-basic y snmp); no se
propone sin decisión expresa de Daniel.

## Método y límites

- Post leído como invitado (HTTP 200 en es.linkedin.com, la página pide
  login pero muestra el texto) a través de un subagente de lectura web:
  resumen traducido, no texto literal. 10 comentarios, la mayoría elogios.
- Fecha: la página solo dice "1 día"; la hora sale del ID de la actividad
  (`id >> 22` = milisegundos Unix), 05-12-2026 11:30 CET.
- Autor: solo el nombre que muestra la página; no se ha verificado su cargo
  ni la empresa más allá del enlace a "Officer Compliance Security"
  (OCSCiber.com) que aparece en el post.
- Cifras del post (3 min 27 s, 248 pulsaciones, 50 clics, acceso a los
  ~50 s al tercer intento, VPN comercial) son afirmaciones del autor, sin
  informe público que las respalde ("difusión limitada").
- Cobertura de ElSereno comprobada en el código el 06-12-2026
  (`ports.go:87`, `attackics.go:18-23`); no se ha ejecutado nada contra
  ningún equipo.
