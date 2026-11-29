# Fuentes incluidas

Se incrustan en el binario y, al firmar, en el PDF (permitido por sus licencias).

| Id (`font`)             | Archivos                                                  | Licencia                                                                        |
| ----------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `liberation-sans`       | `LiberationSans-Regular.ttf`, `LiberationSans-Bold.ttf`   | SIL Open Font License 1.1 — https://github.com/liberationfonts/liberation-fonts |
| `liberation-serif`      | `LiberationSerif-Regular.ttf`                             | SIL Open Font License 1.1                                                       |
| `dejavu-sans-condensed` | `DejaVuSansCondensed.ttf`, `DejaVuSansCondensed-Bold.ttf` | Bitstream Vera / DejaVu (libre) — https://dejavu-fonts.github.io/License.html   |
| `roboto`                | `Roboto-Regular.ttf`                                      | Apache License 2.0 — https://github.com/googlefonts/roboto                      |
| `agency-fb`             | `AgencyFB-Regular.ttf`, `AgencyFB-Bold.ttf`               | **Comercial** (The Font Bureau, distribuida con Microsoft Office) — ver nota    |

**Agency FB**: la fuente declara `fsType = 8` (incrustación editable), así que puede ir incrustada
en los PDF firmados. Redistribuir el archivo `.ttf` (este repositorio y los binarios lo contienen)
requiere que la universidad tenga una licencia que lo cubra; si el repositorio se publica,
quitarla de aquí y cargarla por `stamp.fonts_dir` en los servidores.

Para otras fuentes (por ejemplo, la tipografía institucional), copiar los `.ttf` en la carpeta
`stamp.fonts_dir` de la configuración: `Nombre-Regular.ttf` (o `Nombre.ttf`) y opcionalmente
`Nombre-Bold.ttf`; el id es el nombre en minúsculas (`nombre`). Verificar que la licencia de la
fuente permita incrustarla en documentos.
