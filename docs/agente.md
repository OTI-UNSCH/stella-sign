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
allowed_origins = ["https://certificados.unsch.edu.pe", "http://localhost:5173"]
```

Después de cambiarlo hay que reiniciar el agente (cerrar sesión, o terminar el proceso
`stella-sign-agent` y volver a iniciarlo). `stella-sign-agent config` muestra los archivos que
leyó y la configuración efectiva. La auditoría de cada firma queda en
`%LOCALAPPDATA%\stella-sign\audit\` (Windows) o en la carpeta del usuario de la tabla
(`audit/signatures.jsonl`).

**Un sitio nuevo** que quiera usar el agente se agrega en `AGENT_ALLOWED_ORIGINS` y se publica
una versión nueva; las PC lo reciben al actualizar.

## Publicar una versión

La CI (`.github/workflows/agent-release.yml`) construye los tres instaladores en cada PR que
toca el agente o `packaging/`, y al publicar un tag `v*` los adjunta a la release de GitHub y
los sube a R2.

### Una sola vez: Cloudflare R2 y GitHub

1. **Bucket:** Cloudflare → R2 → _Create bucket_ (por ejemplo `stella-sign-agent`).
2. **Acceso público:** en el bucket, _Settings → Custom Domains → Connect domain_
   (`agent.stella.org.pe`; el dominio tiene que estar en Cloudflare, `stella.org.pe` ya lo está). No uses la URL
   `r2.dev`, que es solo para pruebas y tiene límites.
3. **Token de escritura:** R2 → _Manage API tokens → Create API token_, permiso **Object Read &
   Write** solo para ese bucket. Anota el _Access Key ID_, el _Secret Access Key_ y el
   _Account ID_.
4. **GitHub** → _Settings → Secrets and variables → Actions_:
   - Secretos: `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`.
   - Variables: `R2_BUCKET` (`stella-sign-agent`), `R2_PUBLIC_URL` (`https://agent.stella.org.pe`),
     `AGENT_ALLOWED_ORIGINS` (`https://certificados.unsch.edu.pe,https://intranet.unsch.edu.pe`)
     y, opcional, `AGENT_TSA_URL`.
5. **Página de descargas en la raíz:** R2 no sirve `index.html` en `/` por sí solo. En
   Cloudflare → `stella.org.pe` → _Rules → Transform Rules → URL Rewrite Rules_, crea una regla:
   si _Hostname_ es `agent.stella.org.pe` y _URI Path_ es `/`, reescribir la ruta a `/index.html`.
6. Si una página de otro dominio lee `latest.json` desde el navegador, agrega en el bucket una regla CORS con
   `GET` para esos orígenes. Los enlaces de descarga no la necesitan.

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

1. En el mismo bucket, _Settings → Custom Domains → Connect domain_ con el dominio nuevo, y
   la misma regla de reescritura de `/` a `/index.html` para ese dominio. Deja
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
AGENT_ALLOWED_ORIGINS=https://certificados.unsch.edu.pe make package/macos    # en macOS
AGENT_ALLOWED_ORIGINS=https://certificados.unsch.edu.pe make package/linux    # en Linux
AGENT_ALLOWED_ORIGINS=https://certificados.unsch.edu.pe make package/windows  # Git Bash + Inno Setup 6
```

Los instaladores quedan en `dist/`.

## Problemas frecuentes

| Síntoma                                        | Causa y solución                                                                                                                                                                                      |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| La página dice que el agente no está instalado | Comprobar `http://127.0.0.1:8765/health`. Si no responde, iniciarlo (cerrar y abrir sesión, o reinstalar). Chrome y Edge piden permiso de **acceso a la red local** la primera vez: hay que aceptarlo |
| `status()` devuelve `origin_not_allowed`       | El sitio no está en `allowed_origins`: agregarlo en `AGENT_ALLOWED_ORIGINS` (o en `agent.local.toml` de esa PC)                                                                                       |
| No aparece el DNIe en Windows                  | Falta el controlador del DNIe de RENIEC o el lector; el certificado debe verse en `certmgr.msc → Personal`                                                                                            |
| No aparece el DNIe en macOS o Linux            | Lector desconectado, o en Linux `pcscd` detenido (`systemctl status pcscd`)                                                                                                                           |
| "no se pudo escuchar en 127.0.0.1:8765"        | Ya hay otro agente abierto (o un programa usando ese puerto)                                                                                                                                          |
| No aparece el diálogo de confirmación en Linux | Instalar `zenity` o `kdialog`                                                                                                                                                                         |
