<p align="center"><img src="assets/logo.png" alt="UNSCH" width="96"></p>

# stella-sign

Firmador digital **PAdES** de la Universidad Nacional de San Cristóbal de Huamanga, para que
cualquier sitio o plataforma web de la universidad firme y valide PDF con una sola API REST.

Hay dos binarios sobre el mismo núcleo:

| Binario              | Dónde corre             | Con qué firma                                               |
| -------------------- | ----------------------- | ----------------------------------------------------------- |
| `stella-sign-server` | Servidor de la UNSCH    | Certificados `.pfx` del servidor (agente automatizado)       |
| `stella-sign-agent`  | PC de cada usuario      | DNIe, Keychain de macOS o almacén de certificados de Windows |

Los dos exponen la **misma API `/v1`** (`/v1/sign`, `/v1/validate`, `/v1/certificates`,
`/v1/fonts`, `/v1/info`) y la **firma en lote** (`/v1/sign/batch`), así que un sistema puede pasar de firmar en el servidor a firmar con el DNIe del
usuario cambiando solo la URL y la autenticación.

- Firmas **PAdES-B-B**; con TSA, **B-T**; con TSA y revocación disponible, **B-LT** (DSS con
  cadenas, OCSP y CRL). Cada página firmada es una revisión incremental propia.
- Sello de firma visible, configurable en tres cosas:
  - **Logo**: el escudo de la UNSCH, uno propio por solicitud o ninguno.
  - **Ubicación**: una o varias firmas por solicitud (página + posición). Sin posición, el sello
    va al siguiente lugar libre de la página y nunca tapa otra firma, así que varias personas
    pueden firmar el mismo documento una tras otra.
  - **Fuente**: TrueType incrustada en el PDF (Liberation Sans/Serif, DejaVu Sans Condensed,
    Roboto, Agency FB o las de la carpeta `stamp.fonts_dir`).
- **Firma en lote** (`POST /v1/sign/batch`): varios PDF con el mismo certificado y las mismas
  opciones, abriendo el certificado una sola vez (con DNIe: un solo PIN y una sola confirmación).
  Devuelve un ZIP con los firmados y un `resultado.json`; si un documento falla, los demás se
  firman igual.
- **Marca de agua** institucional (`assets/watermark.png`), aplicada antes de firmar para que la
  firma la cubra. Nunca se aplica a un PDF ya firmado.
- Validación: integridad, firma, cobertura, cadena hasta la TSL de INDECOPI, revocación y sello de
  tiempo.
- Observabilidad completa: `tracing`, logs JSON y **OpenTelemetry** (trazas, métricas y logs
  por OTLP), con propagación W3C `traceparent` y `trace_id` en cada error y registro de auditoría.

El motor PAdES, de sellos y X.509 viene de `tramitedoc-agent` (Gobierno Regional de Ayacucho).
Aquí solo está el firmador: nada de trámite documentario.

## Inicio rápido

```bash
make help          # todos los objetivos
make dev/setup     # config/server.local.toml con la PKI de prueba + una API key de desarrollo
make run/server    # http://localhost:8080
curl -H "Authorization: Bearer <key>" -F document=@testdata/pdf/vertical.pdf -o firmado.pdf \
     localhost:8080/v1/sign
make check         # formato, clippy, arquitectura hexagonal y pruebas (como la CI)
```

Requisitos: Rust estable ≥ 1.88. En Linux, `libpcsclite-dev` para compilar el agente (DNIe) y
`pcscd` para usarlo. Docker solo para la imagen y la observabilidad local.

## Documentación

| Documento                                        | Contenido                                                         |
| ------------------------------------------------ | ----------------------------------------------------------------- |
| [`docs/integration.md`](docs/integration.md)     | Cómo lo integra un sistema: servidor a servidor y navegador→agente |
| [`docs/agent.md`](docs/agent.md)                 | Agente: instaladores, descargas en R2, configuración y versiones  |
| [`docs/openapi.yaml`](docs/openapi.yaml)         | Contrato de la API `/v1`                                          |
| [`config/server.toml`](config/server.toml)       | Todas las claves del servidor con su valor por defecto            |
| [`config/agent.toml`](config/agent.toml)         | Todas las claves del agente                                       |
| [`clients/js/stella-sign.js`](clients/js/stella-sign.js) | Cliente mínimo para navegador y Node                      |

## Arquitectura

Hexagonal: el dominio y los casos de uso no hacen E/S ni conocen frameworks; los adaptadores
implementan sus puertos; los binarios son la raíz de composición. `make arch` lo verifica
(`scripts/check-arch.py`) y forma parte de `make check`.

```
crates/
├── sign-domain/        entidades, errores y PUERTOS (traits): Signer, CertificateStore, TrustList,
│                       Timestamper, RevocationSource, ClientDirectory, SignConfirmer, AuditLog, Clock
├── sign-application/   casos de uso: firmar (autoriza, marca de agua, sella, firma, LTV, audita),
│                       validar, listar certificados
├── sign-pades/         motor PAdES: revisión incremental, CMS, sello de tiempo, DSS/LTV, validación,
│                       marca de agua
├── sign-stamp/         sello de firma: fuentes TrueType, logo, diseño y ubicación sin solapamientos
├── sign-x509/          certificados, cadenas, OCSP/CRL, TSL de INDECOPI, DER
├── sign-platform/      configuración por capas + telemetría (tracing + OpenTelemetry)
├── sign-runtime/       piezas comunes de las raíces de composición (ajustes compartidos, imágenes
│                       incrustadas, armado de casos de uso, apagado ordenado)
└── adapters/
    ├── sign-http/              entrada: API REST /v1 (axum), auth, CORS, trazas y métricas HTTP
    ├── sign-pkcs12/            salida: .pfx en memoria y perfiles de certificados del servidor
    ├── sign-net/               salida: TSA, OCSP/CRL/AIA, TSL
    ├── sign-os/                salida: reloj, diálogo de confirmación nativo, auditoría JSONL
    ├── sign-dnie/              salida: DNIe 1 y 2 por PC/SC (el 3.0 se detecta y se avisa; en Windows va por el almacén)
    ├── sign-certstore-macos/   salida: Keychain
    └── sign-certstore-windows/ salida: almacén MY (CNG/CAPI)
services/
├── stella-sign-server/  binario del servidor (CLI: serve, config check|show, key generate|hash)
└── stella-sign-agent/   binario del agente local
```

```mermaid
flowchart LR
  web[Sistemas web UNSCH] -->|API key| http
  browser[Navegador del usuario] -->|Origin permitido| http
  http[sign-http /v1] --> app[sign-application]
  app --> domain[sign-domain: puertos]
  app --> engine[sign-pades · sign-stamp · sign-x509]
  pkcs12[sign-pkcs12] -.implementa.-> domain
  dnie[sign-dnie / Keychain / Windows] -.implementa.-> domain
  net[sign-net: TSA, OCSP, TSL] -.implementa.-> domain
  os[sign-os: auditoría, confirmación] -.implementa.-> domain
```

Reglas: el núcleo (`sign-domain`, `sign-application`, `sign-pades`, `sign-stamp`, `sign-x509`)
no depende de tokio, axum, reqwest ni APIs del sistema; un adaptador nunca depende de otro.
La clave privada nunca sale del dispositivo: el puerto `Signer` firma digests, así que el motor
funciona igual con un `.pfx`, el DNIe o el almacén del sistema.

## Configuración

Por capas (de menor a mayor prioridad): valores por defecto incrustados (`config/<app>.toml`) <
`config/<app>.toml` < `config/<app>.<STELLA_ENV>.toml` < `config/<app>.local.toml` <
`--config ARCHIVO` < variables `STELLA__SECCION__CLAVE` (listas separadas por comas).

```bash
STELLA_ENV=production STELLA__SERVER__PORT=9000 stella-sign-server serve
stella-sign-server config check      # abre los .pfx y valida clientes sin escuchar
stella-sign-server config show       # configuración efectiva
```

Los secretos nunca van en los TOML versionados: la contraseña de cada `.pfx` viene de
`password_env` o `password_file` (secretos de Docker/Kubernetes), y las API keys se guardan
como hash SHA-256:

```bash
make key/generate CLIENT=sga CERTS=unsch   # imprime la key (para el sistema) y el bloque [[clients]]
```

```toml
# config/server.production.toml
[signing]
tsa_url = "https://tsa.ejemplo.gob.pe"

[[certificates]]
id = "unsch"
pfx = "/run/secrets/unsch.pfx"
password_file = "/run/secrets/unsch-pfx-password"

[[clients]]
id = "sga"
name = "Sistema de Gestión Académica"
key_sha256 = "…"
certificates = ["unsch"]
```

## Observabilidad

- **Logs**: JSON por línea (`telemetry.log.format = "json"`), `pretty` o `compact` en
  desarrollo. Cada evento lleva sus spans: `request_id`, `trace_id`, ruta, sistema que llama.
- **Trazas**: span por solicitud con convenciones semánticas HTTP de OpenTelemetry, y spans
  hijos `sign_document` → `load_signer` → `watermark` → `sign_page` → `ltv`. Respeta el
  `traceparent` entrante y devuelve `x-trace-id`.
- **Métricas**: `http.server.request.duration`, `stella_sign.signatures` (por resultado, sistema y
  nivel PAdES), `stella_sign.signed_pages`, `stella_sign.document.size`, `stella_sign.validations`.
- **OTLP** gRPC o HTTP (`[telemetry.otlp]`); también respeta `OTEL_EXPORTER_OTLP_*`.
  `telemetry.trace_level` es independiente del nivel de logs.

```bash
make observability/up    # Grafana + colector OTLP (grafana/otel-lgtm) en http://localhost:3000
make dev                 # servidor exportando a ese colector
```

## Seguridad

- Servidor: API key por sistema (hash SHA-256, comparación en tiempo constante) y lista de
  certificados que cada sistema puede usar. Auditoría JSONL de cada intento.
- Agente: escucha **solo en loopback**, rechaza `Host` que no sea local (DNS rebinding), atiende
  solo a los `allowed_origins` y pide confirmación al usuario en un diálogo del sistema antes de
  que una página firme.
- Certificados vencidos se rechazan; los PDF cifrados o con xref dañada también.

## Pruebas

```bash
make test       # unitarias + integración (PKI de prueba en testdata/test/pki, sin red)
make test/out   # deja el PDF firmado de la prueba de punta a punta en target/test-out/
```

`testdata/test/pki` es una PKI **de prueba sin valor legal** (contraseña de los `.p12`:
`prueba123`). `testdata/pdf` tiene solo dos PDF, `vertical.pdf` y `horizontal.pdf` (A4), con
guías: fracciones `x`/`y` de `placements`, regla en puntos, margen y los lugares de la ubicación
automática. Se regeneran con `make test/pdfs` (`scripts/make-test-pdfs.py`).

## Despliegue

```bash
make release         # dist/stella-sign-server y dist/stella-sign-agent para este sistema
make docker/build    # imagen distroless del servidor (usuario nonroot)
docker compose --profile server up -d
```
