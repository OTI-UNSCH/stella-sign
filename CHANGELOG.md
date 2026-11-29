# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/); versiones con
[SemVer](https://semver.org/lang/es/).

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
- Documentación: README, guía de integración (`docs/integracion.md`), contrato OpenAPI y
  cliente JavaScript (`clients/js/stella-sign.js`).

[0.1.0]: https://github.com/OTI-UNSCH/stella-sign/releases/tag/v0.1.0
