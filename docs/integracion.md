# Integración con stella-sign

Guía para los equipos que integran un sitio o plataforma de la UNSCH. Contrato completo:
[`openapi.yaml`](openapi.yaml).

## ¿Servidor o agente?

| Necesito…                                                                                                                      | Uso                                     |
| ------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------- |
| Firmar automáticamente con el certificado de la universidad (constancias, certificados, resoluciones generadas por el sistema) | **Servidor** `stella-sign-server`       |
| Que la persona firme con **su** DNIe o certificado personal                                                                    | **Agente** `stella-sign-agent` en su PC |

La API es la misma; cambian la URL y la autenticación:

|               | Servidor                                                                 | Agente                                                         |
| ------------- | ------------------------------------------------------------------------ | -------------------------------------------------------------- |
| URL           | `https://firma.unsch.edu.pe/v1/...`                                      | `http://127.0.0.1:8765/v1/...`                                 |
| Quién llama   | El backend del sistema                                                   | La página web, desde el navegador                              |
| Autenticación | `Authorization: Bearer <API key>`                                        | El `Origin` de la página debe estar en `agent.allowed_origins` |
| `certificate` | Perfil asignado (`unsch`); si el sistema tiene uno solo, se puede omitir | `id` devuelto por `GET /v1/certificates`                       |
| Confirmación  | No                                                                       | Diálogo del sistema operativo al usuario                       |

**Nunca** pongas la API key del servidor en código que corre en el navegador: el servidor se
llama desde el backend.

## Firmar: `POST /v1/sign`

`multipart/form-data` con:

| Parte      | Tipo | Obligatorio | Descripción                                 |
| ---------- | ---- | ----------- | ------------------------------------------- |
| `document` | PDF  | sí          | Documento a firmar (máx. `max_document_mb`) |
| `options`  | JSON | no          | Opciones (abajo)                            |
| `logo`     | PNG  | no          | Logo del sello solo para esta firma         |

```json
{
  "certificate": "unsch",
  "reason": "Constancia de estudios",
  "role": "Jefe de la Oficina de Registro Académico",
  "placements": [{ "page": "last" }, { "page": 1, "x": 0.62, "y": 0.04 }],
  "font": "liberation-sans",
  "font_size": 7,
  "logo": true,
  "watermark": true,
  "timestamp": true
}
```

| Opción        | Valores                                                          | Por defecto                                                   |
| ------------- | ---------------------------------------------------------------- | ------------------------------------------------------------- |
| `certificate` | perfil (servidor) o id de certificado (agente)                   | el único permitido / `default_certificate`                    |
| `pin`         | PIN del DNIe (agente)                                            | `""`                                                          |
| `placements`  | lista de ubicaciones; **una firma por cada una** (abajo)         | una firma en el siguiente lugar libre de `stamp.default_page` |
| `reason`      | motivo de la firma                                               | `Firma Digital`                                               |
| `role`        | cargo, impreso bajo el nombre                                    | `""`                                                          |
| `font`        | id de `GET /v1/fonts`                                            | `stamp.font`                                                  |
| `font_size`   | 4–16 pt                                                          | `stamp.font_size`                                             |
| `logo`        | `false` = sin logo; si se envía la parte `logo` (PNG) se usa esa | logo configurado                                              |
| `watermark`   | `true`, `false`, o ausente = lo que diga el servidor             | config                                                        |
| `timestamp`   | `false` evita la TSA (PAdES-B-B)                                 | `true`                                                        |

**Ubicación** (`placements[]`):

| Campo    | Valores                                                                                                                                                 |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `page`   | número (1 = primera), `"first"` o `"last"`                                                                                                              |
| `x`, `y` | esquina superior izquierda del sello, como fracción del ancho y alto de la página vista (0–1, desde arriba a la izquierda). Sin `x`/`y`: **automático** |

En modo automático el sello ocupa el primer lugar libre empezando abajo a la derecha, de derecha
a izquierda y luego hacia arriba, sin tapar las firmas que ya tenga la página ni las otras de la
misma solicitud. Así, si varias personas firman el mismo PDF una tras otra sin indicar posición,
sus sellos quedan uno al lado del otro. Cada firma posterior conserva válidas las anteriores.

El sello tiene el logo a la izquierda y, a la derecha: «Firmado digitalmente por:», el nombre
del titular (en negrita si la fuente tiene negrita), el cargo, el motivo y la fecha con hora de
Perú. El ancho lo fija `stamp.width` y el alto depende del texto.

**Respuesta** (200): el PDF firmado (`application/pdf`) con estas cabeceras:

| Cabecera              | Ejemplo                                    |
| --------------------- | ------------------------------------------ |
| `Content-Disposition` | `attachment; filename="constancia[F].pdf"` |
| `X-Signature-Level`   | `PAdES-B-LT`                               |
| `X-Document-Sha256`   | hash del PDF firmado                       |
| `X-Signed-Pages`      | `1,2`                                      |
| `X-Watermarked`       | `true`                                     |
| `X-Trace-Id`          | para soporte                               |

Con `Accept: application/json` la respuesta es JSON, con el PDF en base64 en `document` y los
mismos metadatos.

## Firma en lote: `POST /v1/sign/batch`

Varios PDF con el **mismo certificado y las mismas opciones**. El certificado se abre una sola
vez; con el agente y el DNIe eso significa **un PIN y una confirmación** para todo el lote.

`multipart/form-data` con:

| Parte       | Tipo | Obligatorio | Descripción                                   |
| ----------- | ---- | ----------- | --------------------------------------------- |
| `documents` | PDF  | sí, 1 o más | Repetir la parte por cada archivo             |
| `options`   | JSON | no          | Las mismas opciones de `/v1/sign`, para todos |
| `logo`      | PNG  | no          | Logo para todos los sellos del lote           |

Límites: `signing.max_batch_documents` documentos (100 por defecto) y `signing.max_batch_mb` MB
en total (200 por defecto).

**Respuesta** (200): un ZIP (`firmados.zip`) con los PDF firmados (`nombre[F].pdf`; si dos
archivos se llaman igual, `nombre[F] (2).pdf`) y `resultado.json`:

```json
{
  "signed": 2,
  "failed": 1,
  "trace_id": "4bf92f35…",
  "documents": [
    { "filename": "a.pdf", "status": "signed", "signed_filename": "a[F].pdf", "sha256": "…", "level": "PAdES-B-B", "pages": [3], "watermarked": true },
    { "filename": "roto.pdf", "status": "failed", "error": { "type": "unsupported_document", "detail": "El documento no es un PDF" } },
    { "filename": "b.pdf", "status": "signed", "signed_filename": "b[F].pdf", "…": "…" }
  ]
}
```

Cabeceras: `X-Batch-Signed`, `X-Batch-Failed`. Con `Accept: application/json` la respuesta es ese
mismo JSON y cada documento firmado trae el PDF en base64 en `document`.

- Un documento que falla (no es PDF, está dañado, no tiene la página pedida) **no detiene el
  lote**: queda en `resultado.json` con su error.
- Problemas del certificado o de permisos (API key, certificado no permitido, PIN incorrecto,
  usuario rechazó) rechazan **todo** el lote con un error normal (401/403/400).
- Si no se pudo firmar ninguno: `422` con `type: "batch_failed"`.
- Cada documento queda en la auditoría con su resultado.

```bash
curl -fsS https://firma.unsch.edu.pe/v1/sign/batch \
  -H "Authorization: Bearer $STELLA_API_KEY" \
  -F documents=@constancia-001.pdf -F documents=@constancia-002.pdf -F documents=@constancia-003.pdf \
  -F 'options={"reason":"Constancias de estudios","placements":[{"page":"last"}]}' \
  -o firmados.zip
```

Desde el navegador con el agente (DNIe del usuario):

```js
const lote = await agent.signBatch([...fileInput.files], {
  certificate: cert.id,
  pin,
  reason: "Conformidad",
  font: "agency-fb",
});
lote.documents.filter((d) => d.status === "signed").forEach((d) => subir(d.blob, d.signed_filename));
```

## Fuentes: `GET /v1/fonts`

```json
[
  { "id": "liberation-sans", "name": "LiberationSans", "bold": true, "default": true },
  { "id": "roboto", "name": "Roboto-Regular", "bold": false, "default": false },
  { "id": "agency-fb", "name": "AgencyFB-Reg", "bold": true, "default": false }
]
```

Fuentes propias (por ejemplo, la institucional): copiar los `.ttf` en `stamp.fonts_dir`
(`Nombre-Regular.ttf` + `Nombre-Bold.ttf`) y reiniciar; aparecen con id `nombre`.

## Validar: `POST /v1/validate`

`multipart/form-data` con `document`. Responde `{ "valid": bool, "signatures": [...] }`; cada
firma trae `valid`, `intact`, `signature_valid`, `coverage`, `trusted` (cadena hasta la TSL de
INDECOPI), `revocation`, `timestamp`, `ltv` y `problems`.

`valid` no implica `trusted`: un PDF puede estar íntegro y firmado correctamente con un
certificado de una CA no acreditada. Muestra ambos al usuario.

## Errores

Siempre `application/problem+json` (RFC 9457):

```json
{ "type": "forbidden", "title": "Prohibido", "status": 403, "detail": "El sistema 'sga' no tiene permiso para firmar con 'rectorado'", "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736" }
```

| `type`                        | HTTP | Qué hacer                                                                            |
| ----------------------------- | ---- | ------------------------------------------------------------------------------------ |
| `invalid_request`             | 400  | Corregir la solicitud (`detail` dice qué)                                            |
| `invalid_pin`, `can_required` | 400  | Pedir de nuevo el PIN / el CAN del DNIe                                              |
| `unauthorized`                | 401  | API key ausente o inválida                                                           |
| `forbidden`                   | 403  | Certificado no permitido, origen no autorizado, usuario rechazó, certificado vencido |
| `not_found`                   | 404  | Certificado inexistente (¿DNIe retirado?)                                            |
| `unsupported_document`        | 422  | No es PDF, está cifrado o dañado                                                     |
| `unavailable`                 | 503  | TSA/OCSP caídos: reintentar más tarde                                                |
| `batch_failed`                | 422  | Lote en el que ningún documento se pudo firmar                                       |
| `internal`                    | 500  | Reportar con el `trace_id`                                                           |

Envía tu `traceparent` (W3C) si tu sistema ya usa OpenTelemetry: la firma aparece dentro de tu
misma traza.

## Ejemplos: servidor a servidor

**curl**

```bash
curl -fsS https://firma.unsch.edu.pe/v1/sign \
  -H "Authorization: Bearer $STELLA_API_KEY" \
  -F document=@constancia.pdf \
  -F 'options={"reason":"Constancia de estudios","placements":[{"page":"last"}]}' \
  -F logo=@logo-facultad.png \
  -o constancia-firmada.pdf
```

**Node.js / TypeScript** (Node ≥ 18)

```js
import { readFile, writeFile } from "node:fs/promises";

const form = new FormData();
form.append("document", new Blob([await readFile("constancia.pdf")], { type: "application/pdf" }), "constancia.pdf");
form.append(
  "options",
  JSON.stringify({
    reason: "Constancia de estudios",
    placements: [{ page: "last" }], // siguiente lugar libre de la última página
    font: "roboto",
  }),
);

const res = await fetch("https://firma.unsch.edu.pe/v1/sign", {
  method: "POST",
  headers: { Authorization: `Bearer ${process.env.STELLA_API_KEY}` },
  body: form,
});
if (!res.ok) throw new Error((await res.json()).detail);
await writeFile("constancia[F].pdf", Buffer.from(await res.arrayBuffer()));
```

**Python** (`requests`)

```python
import json, os, requests

with open("constancia.pdf", "rb") as f:
    r = requests.post(
        "https://firma.unsch.edu.pe/v1/sign",
        headers={"Authorization": f"Bearer {os.environ['STELLA_API_KEY']}"},
        files={"document": ("constancia.pdf", f, "application/pdf")},
        data={"options": json.dumps({
            "reason": "Constancia de estudios",
            "placements": [{"page": 1, "x": 0.62, "y": 0.04}],
        })},
        timeout=120,
    )
r.raise_for_status()
open("constancia[F].pdf", "wb").write(r.content)
```

**PHP** (cURL)

```php
$ch = curl_init('https://firma.unsch.edu.pe/v1/sign');
curl_setopt_array($ch, [
  CURLOPT_POST => true,
  CURLOPT_RETURNTRANSFER => true,
  CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . getenv('STELLA_API_KEY')],
  CURLOPT_POSTFIELDS => [
    'document' => new CURLFile('constancia.pdf', 'application/pdf', 'constancia.pdf'),
    'options'  => json_encode(['reason' => 'Constancia de estudios', 'placements' => [['page' => 'last']]]),
  ],
]);
$pdf = curl_exec($ch);
if (curl_getinfo($ch, CURLINFO_RESPONSE_CODE) !== 200) { throw new Exception($pdf); }
file_put_contents('constancia[F].pdf', $pdf);
```

**Java** (`java.net.http`, Java 11+): arma el `multipart/form-data` igual que arriba, o usa
Spring `WebClient` con `MultipartBodyBuilder` (`document` y `options`).

## Ejemplo: navegador → agente (DNIe del usuario)

Requisitos: el agente instalado en la PC de quien firma ([`agente.md`](agente.md)) y el origen
del sitio en `allowed_origins`. Los instaladores ya traen `AGENT_ALLOWED_ORIGINS`
(`https://*.unsch.edu.pe`: todo subdominio de la universidad con `https`);
para probar en una PC sin publicar una versión, `agent.local.toml` en la carpeta del usuario
(`%APPDATA%\stella-sign\`, `~/Library/Application Support/stella-sign/` o `~/.config/stella-sign/`):

```toml
[agent]
allowed_origins = ["https://*.unsch.edu.pe", "http://localhost:5173"]
```

Flujo típico (por ejemplo, el sistema de certificados: el funcionario firma con su DNIe o con
el certificado instalado en su equipo, y el PDF firmado vuelve al backend):

```html
<script type="module">
  import { StellaSign } from "/js/stella-sign.js"; // clients/js/stella-sign.js

  const DESCARGAS = "https://agent.stella.org.pe"; // R2_PUBLIC_URL (luego, el dominio de la UNSCH)
  const agent = new StellaSign("http://127.0.0.1:8765");

  switch (await agent.status()) {
    case "not_running":
      // Ofrecer la descarga del instalador para su sistema (null en celulares).
      showInstall(StellaSign.installerUrl(DESCARGAS));
      return;
    case "origin_not_allowed":
      alert("Este sitio no está autorizado en el agente de firma. Contacte a la OTI.");
      return;
  }

  // DNIe y certificados del equipo; con DNIe se puede filtrar por DNI: agent.certificates(dni)
  const certs = await agent.certificates();
  const cert = await chooseCertificate(certs); // id, common_name, dni, issuer, not_after, is_valid, source
  const pin = await askPin(cert); // PIN del DNIe o del token; vacío si el certificado no lo pide

  const signed = await agent.sign(pdfBlob, {
    certificate: cert.id,
    pin,
    reason: "Certificado de estudios",
    role: "Secretario General",
    placements: [{ page: "last" }], // o {page: 1, x: 0.62, y: 0.88}
  }); // el usuario confirma en un diálogo
  await fetch("/api/certificados/123/firmado", { method: "POST", body: signed.blob });

  // Varios certificados de una vez: un solo PIN y una sola confirmación
  // const r = await agent.signBatch(pdfs, { certificate: cert.id, pin });
</script>
```

El backend debería validar lo que recibe antes de guardarlo (`POST /v1/validate` del servidor,
o al menos comprobar que el PDF trae la firma esperada): la página corre en el navegador del
usuario.

Chrome pide permiso de **Private Network Access** para que una página pública llame a
`127.0.0.1`; el agente responde ese preflight cuando el origen está permitido.
