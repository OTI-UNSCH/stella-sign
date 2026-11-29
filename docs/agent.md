# Agente de firma: instalación y distribución

`stella-sign-agent` corre en la PC de quien firma y deja que las páginas de la UNSCH firmen con
**su DNIe** o con **el certificado digital instalado en su equipo**. Atiende la misma API `/v1`
que el servidor, solo en `http://127.0.0.1:8765`, solo para los sitios permitidos y pidiendo
confirmación en cada firma. Cómo lo usa una página: [`integracion.md`](integracion.md#ejemplo-navegador--agente-dnie-del-usuario).

## Qué necesita cada PC

| Sistema                                     | Instalador                                                                | Certificados que ve el agente                                                                                     |
| ------------------------------------------- | ------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Windows 10/11 (x64)                         | `stella-sign-agent-windows-x64-setup.exe`, por usuario, sin administrador | Almacén personal de Windows (`certmgr.msc`): `.pfx` importados, tokens y el **DNIe con el controlador de RENIEC** |
| macOS 11 o superior (Intel y Apple Silicon) | `stella-sign-agent-macos-universal.pkg` (pide la contraseña del equipo)   | Llavero de inicio de sesión y DNIe (lector PC/SC, sin controlador adicional)                                      |
| Linux x64 (glibc 2.35+)                     | `stella-sign-agent-linux-x64.tar.gz` + `./install.sh`                     | DNIe (`pcscd` y el controlador del lector); diálogo con `zenity` o `kdialog`                                      |

Para el DNIe hace falta un lector de tarjetas. El PIN lo escribe la persona en la página; el
agente no lo guarda.

## Descargas

Por ahora los instaladores se descargan de **`https://agent.stella.org.pe`** (`R2_PUBLIC_URL`).
Cuando la universidad adquiera el plan pasarán a un subdominio de `unsch.edu.pe` (ver
[Cambio de dominio](#cambio-de-dominio)).

La página **https://agent.stella.org.pe** detecta el sistema del visitante y ofrece su
instalador, con los pasos de instalación (`packaging/download/index.html`, la sube la CI en cada
versión). Es el enlace para compartir con los usuarios.

Enlaces directos a la última versión:

```
https://agent.stella.org.pe/stella-sign-agent/latest/stella-sign-agent-windows-x64-setup.exe
https://agent.stella.org.pe/stella-sign-agent/latest/stella-sign-agent-macos-universal.pkg
https://agent.stella.org.pe/stella-sign-agent/latest/stella-sign-agent-linux-x64.tar.gz
https://agent.stella.org.pe/stella-sign-agent/latest.json     versión, URL y SHA-256 de cada instalador
https://agent.stella.org.pe/stella-sign-agent/v0.2.0/...       cada versión, sin cambios, con SHA256SUMS.txt
```

Las páginas pueden armar el enlace con `StellaSign.installerUrl(R2_PUBLIC_URL)` del cliente
JavaScript, que elige el instalador según el sistema del visitante.

## Instalar, actualizar y desinstalar

- **Windows:** ejecutar el `.exe`. Queda en `%LOCALAPPDATA%\Programs\stella-sign`, arranca al
  iniciar sesión y se inicia al terminar la instalación. Para actualizar se ejecuta el
  instalador nuevo (detiene el agente anterior). Se desinstala desde _Configuración →
  Aplicaciones_.
- **macOS:** abrir el `.pkg`. Queda en `/Library/Application Support/stella-sign/bin` con un
  LaunchAgent que lo arranca en la sesión de cada usuario. Actualizar: abrir el `.pkg` nuevo.
  Desinstalar: `sudo "/Library/Application Support/stella-sign/bin/uninstall.sh"`.
- **Linux:** `tar xzf stella-sign-agent-*-linux-x64.tar.gz && cd stella-sign-agent-*/ && ./install.sh`.
  Queda en `~/.local/share/stella-sign/bin` y arranca con la sesión gráfica.

Mientras los instaladores **no tengan firma de código**, los sistemas avisan:

- Windows SmartScreen: _"Windows protegió su PC"_ → **Más información → Ejecutar de todas formas**.
- macOS: _"no se puede abrir porque es de un desarrollador no identificado"_ → **Configuración
  del Sistema → Privacidad y seguridad → Abrir de todos modos**.

Para quitar esos avisos hace falta un certificado de firma de código para Windows y una cuenta
Apple Developer (Developer ID Installer + notarización). `build-pkg.sh` ya firma el `.pkg` si
existe `MACOS_INSTALLER_IDENTITY`; la notarización y la firma en Windows todavía no están en la CI.

Comprobar que funciona: abrir `http://127.0.0.1:8765/health` en el navegador (responde `ok`).

## Configuración

El instalador deja un `agent.toml` junto al ejecutable con la configuración de la UNSCH: los
sitios permitidos (`allowed_origins`) y, si se definió, la TSA. Lo genera
`packaging/agent-config.sh` a partir de la variable `AGENT_ALLOWED_ORIGINS` de la CI.

Para cambiar algo en una sola PC no se edita ese archivo (lo reemplaza la próxima
actualización), sino `agent.local.toml` en la carpeta del usuario, que tiene prioridad:

| Sistema | Carpeta                                      |
| ------- | -------------------------------------------- |
| Windows | `%APPDATA%\stella-sign\`                     |
| macOS   | `~/Library/Application Support/stella-sign/` |
| Linux   | `~/.config/stella-sign/`                     |

```toml
# agent.local.toml: reemplaza la lista completa
[agent]
allowed_origins = ["https://*.unsch.edu.pe", "http://localhost:5173"]
```

Después de cambiarlo hay que reiniciar el agente (cerrar sesión, o terminar el proceso
`stella-sign-agent` y volver a iniciarlo). `stella-sign-agent config` muestra los archivos que
leyó y la configuración efectiva. La auditoría de cada firma queda en
`%LOCALAPPDATA%\stella-sign\audit\` (Windows) o en la carpeta del usuario de la tabla
(`audit/signatures.jsonl`).

Los instaladores publicados permiten `https://*.unsch.edu.pe`, así que **cualquier sistema en
un subdominio de la universidad** puede usar el agente sin cambiar nada. Un sitio fuera de ese
dominio se agrega en `AGENT_ALLOWED_ORIGINS` y se publica una versión nueva; las PC lo reciben
al actualizar.

## Publicar una versión

La CI (`.github/workflows/agent-release.yml`) construye los tres instaladores en cada PR que
toca el agente o `packaging/`, y al publicar un tag `v*` los adjunta a la release de GitHub y
los sube a R2.

### Una sola vez: Cloudflare R2 y GitHub

Todo en el panel de Cloudflare de la cuenta donde está `stella.org.pe`.

**1. Bucket.** _R2 Object Storage → Create bucket_, nombre `stella-sign-agent`, ubicación
automática. Las demás opciones quedan por defecto.

**2. Dominio público.** En el bucket: _Settings → Custom Domains → Add_, escribe
`agent.stella.org.pe` y confirma con los valores por defecto:

- **Minimum TLS: 1.2** (el valor por defecto, déjalo así). Lo aceptan todos los navegadores y
  sistemas actuales; 1.3 dejaría fuera equipos antiguos (Windows 7/8.1, navegadores viejos) sin
  ganar nada real para descargar instaladores, cuya integridad se verifica con SHA-256.
- Cloudflare crea solo el registro DNS (tipo **R2**, _Proxied_, apuntando a
  `stella-sign-agent`) en la zona `stella.org.pe`; no se toca a mano, se administra desde el
  bucket. El dominio tiene que estar en la misma cuenta.

Espera a que la fila muestre _Status: Active_ y _Access: Enabled_. Deja _Public Development
URL_ (`r2.dev`) **deshabilitada**: es para pruebas y tiene límites.

**3. Token de escritura para la CI.** _R2 Object Storage → API Tokens_ (en la página principal
de R2, _Manage API tokens_) → **Create Account API token** (no el de usuario: el de cuenta
sigue funcionando aunque la persona que lo creó deje la organización):

| Campo                       | Valor                                                      |
| --------------------------- | ---------------------------------------------------------- |
| Token name                  | `stella-sign-agent-ci`                                     |
| Permissions                 | **Object Read & Write**                                    |
| Specify bucket(s)           | _Apply to specific buckets only_ → `stella-sign-agent`     |
| TTL                         | _Forever_ (o una fecha, y anotar cuándo hay que renovarlo) |
| Client IP Address Filtering | vacío (los runners de GitHub no tienen IP fija)            |

Al crearlo Cloudflare muestra **una sola vez** _Token value_, _Access Key ID_, _Secret Access
Key_ y el endpoint S3: copia el **Access Key ID** y el **Secret Access Key** en ese momento
(van en `.env.prod`, paso 6). El _Token value_ (`cfat_…`) es para la API de Cloudflare y la CI
no lo usa: no hace falta guardarlo, pero no revoques el token, porque las claves S3 dependen de él. No reutilices otro token de la cuenta (por ejemplo uno aplicado a
otro bucket): no tendría permiso sobre `stella-sign-agent`.

El **Account ID** está en _R2 Object Storage → Overview_ (_Account details_) y también es el
subdominio de la URL _S3 API_ que muestra el bucket en _Settings → General_:
`https://<ACCOUNT_ID>.r2.cloudflarestorage.com/stella-sign-agent`.

**4. Página de descargas en la raíz.** R2 no sirve `index.html` en `/` por sí solo. Cloudflare
→ dominio `stella.org.pe` → _Rules → Overview → Create rule → URL Rewrite Rule_:

| Campo                      | Valor                                                                                             |
| -------------------------- | ------------------------------------------------------------------------------------------------- |
| Rule name                  | `agent: raíz a index.html`                                                                        |
| If incoming requests match | _Custom filter expression_: _Hostname_ equals `agent.stella.org.pe` **And** _URI Path_ equals `/` |
| Path                       | _Rewrite to → Static_ `/index.html`                                                               |
| Query                      | _Preserve_                                                                                        |

Con el editor de expresiones es:
`(http.host eq "agent.stella.org.pe" and http.request.uri.path eq "/")`.

**5. CORS del bucket: no hace falta.** Los enlaces de descarga y la página de
`agent.stella.org.pe` no lo usan. Solo si una página de otro dominio (por ejemplo un sistema
en `*.unsch.edu.pe`) lee `latest.json` con `fetch` desde el navegador, agrega en _Settings →
CORS Policy → Add_:

```json
[
  {
    "AllowedOrigins": ["https://*.unsch.edu.pe"],
    "AllowedMethods": ["GET", "HEAD"],
    "AllowedHeaders": ["*"],
    "MaxAgeSeconds": 3600
  }
]
```

R2 acepta **un** comodín `*` por origen: `https://*.unsch.edu.pe` vale para cualquier
subdominio (`https://intranet.unsch.edu.pe`, `https://a.b.unsch.edu.pe`), pero no para
`https://unsch.edu.pe` ni `http://`. Si hacen falta, se agregan como elementos aparte de la
lista (`"https://unsch.edu.pe"`, o `"http://localhost:5173"` para desarrollo: los puertos no
admiten comodín). Cada origen es `esquema://host[:puerto]`, sin ruta ni `/` final.
Después de cambiar la CORS, purga la caché de `agent.stella.org.pe` (_Caching → Purge
Cache → Custom Purge → Hostname_). Para comprobarla:
`curl -sI -H "Origin: https://intranet.unsch.edu.pe" https://agent.stella.org.pe/stella-sign-agent/latest.json | grep -i access-control`.

(Esto es la CORS del **bucket**, para descargar. La del **agente** en cada PC es
`AGENT_ALLOWED_ORIGINS`, con la misma forma `https://*.unsch.edu.pe`.)

**6. GitHub.** La configuración vive en `.env.prod` (no se versiona; plantilla:
`.env.example`):

```bash
cp .env.example .env.prod      # completa R2_ACCOUNT_ID, R2_ACCESS_KEY_ID y R2_SECRET_ACCESS_KEY
gh auth login                  # una vez, con una cuenta con permiso de admin en el repo
make github/config             # sube cada valor a GitHub (secreto o variable según corresponda)
```

`make github/config` deja estos valores en _Settings → Secrets and variables → Actions_ (se
pueden cargar también a mano ahí):

| Pestaña       | Nombre                  | Valor                         | Para qué                                                    |
| ------------- | ----------------------- | ----------------------------- | ----------------------------------------------------------- |
| **Secrets**   | `R2_ACCOUNT_ID`         | Account ID (paso 3)           | endpoint S3 de R2                                           |
| **Secrets**   | `R2_ACCESS_KEY_ID`      | Access Key ID (paso 3)        | credencial de escritura en el bucket                        |
| **Secrets**   | `R2_SECRET_ACCESS_KEY`  | Secret Access Key (paso 3)    | credencial de escritura en el bucket                        |
| **Variables** | `R2_BUCKET`             | `stella-sign-agent`           | bucket donde sube la CI                                     |
| **Variables** | `R2_PUBLIC_URL`         | `https://agent.stella.org.pe` | URLs de `latest.json`                                       |
| **Variables** | `AGENT_ALLOWED_ORIGINS` | `https://*.unsch.edu.pe`      | sitios que pueden usar el agente (va dentro del instalador) |
| **Variables** | `AGENT_TSA_URL`         | (opcional) URL de la TSA      | sello de tiempo por defecto del agente                      |

Las variables también funcionan si se cargaron como secretos (la CI lee ambas), pero como
variables se ven en el panel y en los logs; `make github/config` las mueve a _Variables_ y
borra el secreto duplicado. **Sin `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` o `R2_BUCKET` la
CI no sube nada a R2.**

`AGENT_ALLOWED_ORIGINS` es una lista separada por comas. Cada elemento es un origen exacto
(`https://intranet.unsch.edu.pe`) o un comodín de dominio: **`https://*.unsch.edu.pe` acepta
cualquier subdominio** (`https://intranet.unsch.edu.pe`, `https://a.b.unsch.edu.pe`), pero no
`https://unsch.edu.pe` sin subdominio, ni `http://`, ni otro puerto. Si también hace falta el
dominio raíz o un puerto, se agregan aparte:
`https://*.unsch.edu.pe,https://unsch.edu.pe`. Con el comodín, un sistema nuevo de la
universidad funciona sin publicar otra versión del agente.

**7. Probar.** Publica una versión (ver abajo). Al terminar la CI:

```bash
curl -sI https://agent.stella.org.pe/ | head -1                          # 200: página de descargas
curl -s https://agent.stella.org.pe/stella-sign-agent/latest.json        # versión y SHA-256
curl -sI https://agent.stella.org.pe/stella-sign-agent/latest/stella-sign-agent-windows-x64-setup.exe | head -1
```

En el bucket (_Objects_) deben verse `index.html`, `logo.png` y la carpeta `stella-sign-agent/`
con `latest/`, `latest.json` y `vX.Y.Z/`.

Sin los secretos de R2 la release se publica igual en GitHub y la CI avisa que no subió nada a
R2. Como el repositorio es privado, los archivos de la release de GitHub solo los descargan
quienes tienen acceso al repositorio; R2 es la descarga pública.

### En cada versión

Con el flujo de ramas del repositorio: rama `release-X.Y.Z` desde `develop`, versión en
`Cargo.toml` y `CHANGELOG.md`, PR a `main`, y luego el tag:

```bash
git tag -a vX.Y.Z -m "stella-sign X.Y.Z" && git push origin vX.Y.Z
```

El tag tiene que coincidir con la versión de `Cargo.toml`, si no la CI falla.

### Cambio de dominio

Cuando haya un subdominio de la universidad (por ejemplo `agent.unsch.edu.pe`):

1. En el mismo bucket, _Settings → Custom Domains → Add_ con el dominio nuevo (la zona
   `unsch.edu.pe` tiene que estar en la misma cuenta de Cloudflare), y la misma regla de
   reescritura de `/` a `/index.html` en esa zona, con _Hostname_ el dominio nuevo. Deja
   conectado también `agent.stella.org.pe` durante la transición: los dos sirven los mismos
   archivos, así que los enlaces viejos siguen funcionando.
2. En GitHub, cambia la variable `R2_PUBLIC_URL` al dominio nuevo. Desde la siguiente versión,
   `latest.json` apunta ahí.
3. En cada sistema que muestre el enlace de descarga, cambia la URL que pasa a
   `StellaSign.installerUrl(...)`.
4. Cuando ningún sistema use ya el dominio viejo, desconéctalo del bucket.

El agente instalado en las PC no depende de ese dominio (no se actualiza solo), así que no hay
que reinstalar nada.

### Construir a mano

```bash
AGENT_ALLOWED_ORIGINS='https://*.unsch.edu.pe' make package/macos    # en macOS
AGENT_ALLOWED_ORIGINS='https://*.unsch.edu.pe' make package/linux    # en Linux
AGENT_ALLOWED_ORIGINS='https://*.unsch.edu.pe' make package/windows  # Git Bash + Inno Setup 6
```

Los instaladores quedan en `dist/`.

## Problemas frecuentes

| Síntoma                                        | Causa y solución                                                                                                                                                                                      |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| La página dice que el agente no está instalado | Comprobar `http://127.0.0.1:8765/health`. Si no responde, iniciarlo (cerrar y abrir sesión, o reinstalar). Chrome y Edge piden permiso de **acceso a la red local** la primera vez: hay que aceptarlo |
| `status()` devuelve `origin_not_allowed`       | El sitio no está en `allowed_origins` (fuera de `*.unsch.edu.pe`, `http://` o con puerto): agregarlo en `AGENT_ALLOWED_ORIGINS` (o en `agent.local.toml` de esa PC)                                   |
| No aparece el DNIe en Windows                  | Falta el controlador del DNIe de RENIEC o el lector; el certificado debe verse en `certmgr.msc → Personal`                                                                                            |
| No aparece el DNIe en macOS o Linux            | Lector desconectado, o en Linux `pcscd` detenido (`systemctl status pcscd`)                                                                                                                           |
| "no se pudo escuchar en 127.0.0.1:8765"        | Ya hay otro agente abierto (o un programa usando ese puerto)                                                                                                                                          |
| No aparece el diálogo de confirmación en Linux | Instalar `zenity` o `kdialog`                                                                                                                                                                         |
