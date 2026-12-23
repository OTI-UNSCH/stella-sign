# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/); versiones con
[SemVer](https://semver.org/lang/es/).

## [Unreleased]

## [0.5.2] - 2026-12-23

La confirmación de firma en Windows ya no queda escondida detrás del navegador.

### Corregido

- Windows: la ventana «Firma digital — confirmar» se abría detrás del navegador (el agente corre en
  segundo plano y Windows no le deja tomar el foco), así que nadie la respondía y la firma fallaba
  a los 75 s con «La confirmación no respondió». Ahora se abre encima de todo y con el foco.

## [0.5.1] - 2026-12-23

Firma PDF que antes se rechazaban por una línea en blanco en la tabla xref, y explica por qué no
aparece un certificado instalado en el almacén del equipo.

### Agregado

- Windows: si hay certificados de firma (con clave privada) instalados en el almacén «Equipo
  local» y no en «Usuario actual», `/v1/certificates` lo avisa en `X-Certificate-Notice` con el
  nombre del certificado y cómo reimportarlo. Antes la lista salía vacía sin explicación.

### Corregido

- PDF con una línea en blanco dentro de la tabla xref (p. ej. antes de `trailer`) se rechazaban
  con «tabla xref dañada (subsección inválida: "")»; ahora se aceptan como hacen los lectores.

### Cambiado

- Solo existe la rama `main`: los cambios llegan por PR a `main` y la release es un PR
  `release-X.Y.Z` seguido del tag (sin `develop` ni back-merge). `docs/agent.md` describe el flujo.

## [0.5.0] - 2026-12-04

Firma más rápida, canal beta para probar versiones antes de publicarlas y un instalador de
Windows que deja el agente listo antes de terminar.

### Agregado

- **Pre-releases** (`X.Y.Z-alpha.N`, `-beta.N`, `-rc.N`, SemVer §9): el tag publica la release de
  GitHub como _Pre-release_ y solo actualiza el canal beta (`latest-beta.json`); `latest.json`, la
  página y los scripts no cambian. Las versiones estables actualizan los dos canales.
- `STELLA_CHANNEL=beta` en `install.sh` / `install.ps1` instala desde el canal beta (si aún no
  hay, instala la estable).
- Windows: el instalador guarda la versión numérica (`VersionInfoVersion`) aparte de la completa.

### Cambiado

- **Firma más rápida** (medido con `cargo test --release -p sign-application --test perf -- --ignored`):
  un PDF con marca de agua pasa de ~49 a ~6 ms, 12 sellos en un PDF de 12 páginas de ~395 a
  ~114 ms y un lote de 20 documentos de ~1,15 s a ~0,33 s.
  - Leer un PDF ya no es cuadrático en el número de revisiones: la comprobación de la tabla xref
    solo decodifica la tabla y su trailer (antes, hasta 1 MB por cada revisión).
  - Fuentes, logo y marca de agua se decodifican, reescalan y comprimen una sola vez y se
    reutilizan entre firmas, documentos y solicitudes.
  - El logo se incrusta una sola vez por documento (`/StellaImageId`, como ya se hacía con las
    fuentes): varios sellos en un PDF ya no repiten la imagen y el archivo pesa menos.
  - Un solo análisis del PDF por solicitud (antes, dos).
- **LTV con menos consultas de red**: los sellos de un mismo documento reutilizan la cadena y la
  revocación obtenidas para el primero, y los certificados de emisor (AIA) y las CRL descargados
  se reutilizan durante 10 minutos. El OCSP se pide siempre de nuevo, para que sea posterior a
  cada firma.
- **Instalador de Windows**: inicia el agente y espera (hasta 30 s) a que responda en `/health`
  antes de terminar, así la página que lo pidió lo detecta en cuanto el usuario vuelve. El primer
  arranque de un `.exe` nuevo sin firmar puede tardar unos segundos mientras Defender lo analiza.
- `install.ps1` comprueba `/health` cada medio segundo (hasta 20 s) y, si el agente no está
  abierto, lo inicia él mismo en vez de pedir cerrar sesión.
- Los PR `release-*` y `chore/back-merge-*` ya no construyen los instaladores (se construyeron en
  sus PR a `develop` y el tag los vuelve a construir): el PR de la 0.4.0 esperó por la compilación
  de macOS sin necesidad.

## [0.4.0] - 2026-12-01

DNIe 3.0 en macOS y Linux. Incluye lo de la 0.3.2, que no llegó a publicarse.

### Agregado

- **DNIe 3.0 en macOS y Linux**: el agente lista su certificado de firma y firma con él por
  PC/SC, con los comandos del manual de APDUs de RENIEC (applet IAS, PIN de 12 bytes, llave
  `0x82`, RSA PKCS#1 v1.5 con SHA-256). Si una tarjeta exige canal seguro (PACE con el CAN), el
  agente sigue avisando con `X-Certificate-Notice` / `unsupported_card`.

### Cambiado

- CI más rápida al publicar: los PR `release-*` y `chore/back-merge-*` se comprueban solo en
  Linux (unos 2 minutos), un push nuevo cancela la ejecución anterior del PR y ya no se repite
  la CI al hacer push a `main`. Cada job tiene un límite de 30 minutos.
- macOS se construye y prueba en runners Intel (`macos-15-intel`): los arm64 se quedaron sin
  capacidad y GitHub canceló la compilación de la 0.3.2, que por eso no llegó a publicarse. El
  instalador sigue siendo universal.

## [0.3.2] - 2026-12-01

Aviso claro cuando se usa un DNIe 3.0 en macOS o Linux.

### Corregido

- **DNIe 3.0 en macOS y Linux**: el agente lo detectaba pero lo ocultaba sin explicación, y la
  página mostraba una lista vacía. Ahora `GET /v1/certificates` agrega el encabezado
  `X-Certificate-Notice` con un mensaje para el usuario (`certs.notices` en el cliente JS), y
  firmar con él responde `unsupported_card` (422). El DNIe 3.0 sigue funcionando en Windows con
  el controlador de RENIEC.
- El README decía que `sign-dnie` soportaba «v3 con CAN»; no es así.

## [0.3.1] - 2026-11-30

Scripts de instalación más claros.

### Cambiado

- Los scripts de instalación y desinstalación hablan en inglés, con colores (salvo `NO_COLOR` o
  salida redirigida) y una barra de progreso con porcentaje y MB en lugar de la de `curl`.
  Al terminar muestran el comando para desinstalar (o para volver a instalar).
- macOS: la contraseña se pide con un mensaje claro (`Password for <usuario>:`).

## [0.3.0] - 2026-11-29

Puerto propio para el agente y desinstalación con un comando.

### Agregado

- **Desinstalación con un comando**: `curl -fsSL https://agent.stella.org.pe/uninstall.sh | sh`
  (macOS y Linux) e `irm https://agent.stella.org.pe/uninstall.ps1 | iex` (Windows). Detienen el
  agente, lo quitan del inicio de sesión y conservan la configuración y la auditoría de cada
  usuario. También en la página de descarga, y la CI los prueba tras instalar en cada PR.

### Corregido

- Linux: actualizar no detenía el agente anterior (`pkill -x` no coincide con nombres de más
  de 15 caracteres), y el nuevo no podía usar el puerto.

### Cambiado

- **Puerto del agente: `8790`** (antes `8765`). El `8765` lo usa también el agente del SGD
  (`tramitedoc-agent`), y con los dos instalados stella-sign no arrancaba («Address already in
  use»). Los sistemas que llaman al agente deben usar `http://127.0.0.1:8790`.

## [0.2.1] - 2026-11-29

Instalación del agente con un comando, sin los avisos de Gatekeeper ni SmartScreen.

### Agregado

- **Instalación con un comando**: `curl -fsSL https://agent.stella.org.pe/install.sh | sh`
  (macOS y Linux) e `irm https://agent.stella.org.pe/install.ps1 | iex` (Windows). Descargan
  la última versión, verifican su SHA-256 y comprueban que el agente responda.
- La página de descarga muestra los comandos con un botón «Copiar».
- La CI prueba los scripts de instalación en Windows, macOS y Linux en cada PR.

### Cambiado

- `docs/agent.md` y `docs/integration.md` (antes en español) y los PDF de prueba, en inglés.

## [0.2.0] - 2026-11-29

Agente instalable y distribución pública de los instaladores.

### Agregado

- **Instaladores del agente**:
  - Windows: por usuario, sin administrador (Inno Setup).
  - macOS: `.pkg` universal con un LaunchAgent por sesión.
  - Linux: `.tar.gz` con `install.sh` y arranque XDG.
  - Todos arrancan con la sesión y traen la configuración institucional (`agent.toml` junto
    al ejecutable). Cada PC puede reemplazarla con `agent.local.toml`.
- **Orígenes con comodín**: `allowed_origins` acepta `https://*.unsch.edu.pe` (cualquier
  subdominio; no el dominio raíz, otro esquema ni otro puerto). Los instaladores publicados
  lo traen, así que un sistema nuevo de la universidad usa el agente sin otra versión.
- **Publicación**: la CI construye los tres instaladores, y en cada tag los adjunta a la
  release de GitHub y los publica en Cloudflare R2 (`https://agent.stella.org.pe`), con
  `latest/`, `latest.json` y `SHA256SUMS.txt`.
- **Página de descarga** en la raíz del dominio: ofrece el instalador del sistema del
  visitante, con versión, SHA-256 y pasos de instalación.
- **Cliente JS**: `status()` del agente e `installerUrl()` para el aviso de descarga.
- `make package/{macos,linux,windows}`, `.env.example` y `make github/config` para configurar
  la CI.
- Documentación: instalación del agente, configuración paso a paso de R2 y GitHub, y flujo del
  sistema de certificados.

### Corregido

- `AGENT_ALLOWED_ORIGINS` vacío con bash 3.2 (macOS). Los tags fallan si falta la variable.

## [0.1.0] - 2026-11-28

Primera versión del firmador digital PAdES de la UNSCH.

### Agregado

- **`stella-sign-server`**: servidor de firma con certificados `.pfx` en memoria. Cada sistema
  tiene su API key (guardada como hash SHA-256) y los certificados que puede usar. CLI:
  `serve`, `config check|show`, `key generate|hash`.
- **`stella-sign-agent`**: agente local para que las páginas web firmen con el DNIe, el Keychain
  de macOS o el almacén de Windows. Solo escucha en loopback, acepta solo los orígenes
  permitidos y pide confirmación al usuario.
- **API REST `/v1`**, común a los dos binarios:
  - `POST /v1/sign` y `POST /v1/sign/batch` (firma en lote: ZIP con `resultado.json`, o JSON).
  - `POST /v1/validate`.
  - `GET /v1/certificates`, `/v1/fonts`, `/v1/info` y `/health`.
  - Errores RFC 9457.
- **Firmas** PAdES-B-B, B-T (con TSA) y B-LT (con DSS). Cada firma va en una revisión
  incremental propia, así que las firmas anteriores siguen válidas.
- **Sello de firma** con:
  - Logo personalizable: configurado, por solicitud o ninguno.
  - Ubicación por página y posición, o automática sin solapar otras firmas. Admite varias
    firmas por documento y varios firmantes uno tras otro.
  - Fuentes TrueType incrustadas: Liberation Sans/Serif, DejaVu Sans Condensed, Roboto,
    Agency FB y las de `stamp.fonts_dir`.
- **Firma en lote**: abre el certificado una sola vez (un PIN y una confirmación), y un
  documento con error no detiene a los demás.
- **Marca de agua** institucional, aplicada antes de firmar.
- **Validación**: integridad, firma, cobertura, cadena hasta la TSL de INDECOPI, revocación y
  sello de tiempo.
- **Configuración** por capas (TOML, entorno y `STELLA__…`), sin secretos en los archivos.
- **Observabilidad**:
  - `tracing` con logs JSON que llevan `trace_id` y `request_id`.
  - OpenTelemetry (OTLP gRPC/HTTP) para trazas, métricas y logs, con propagación W3C
    `traceparent`.
  - Auditoría JSONL de cada intento de firma.
- **Arquitectura hexagonal** verificada por `make arch`. `Makefile` con `make check` (formato,
  clippy, arquitectura y pruebas), imagen Docker distroless, `compose.yml` con Grafana + OTLP y
  CI en Linux, macOS y Windows.
- Documentación: README, guía de integración (`docs/integration.md`), contrato OpenAPI y
  cliente JavaScript (`clients/js/stella-sign.js`).

[0.5.2]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.5.2
[0.5.1]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.5.1
[0.5.0]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.5.0
[0.4.0]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.4.0
[0.3.2]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.3.2
[0.3.1]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.3.1
[0.3.0]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.3.0
[0.2.1]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.2.1
[0.2.0]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.2.0
[0.1.0]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.1.0
