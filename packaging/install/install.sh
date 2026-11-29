#!/bin/sh
# Installs the latest signing agent on macOS or Linux:
#
#   curl -fsSL https://agent.stella.org.pe/install.sh | sh
#
# Downloads the installer listed in latest.json, checks its SHA-256 and installs it. A file
# downloaded by curl carries no quarantine flag, so macOS does not show the Gatekeeper warning.
# STELLA_AGENT_URL overrides the download domain.
set -eu

base="${STELLA_AGENT_URL:-https://agent.stella.org.pe}"
base="${base%/}"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "falta el comando $1"; }

need curl
case "$(uname -s)" in
  Darwin) os=macos ;;
  Linux)
    os=linux
    [ "$(uname -m)" = x86_64 ] || fail "el agente para Linux solo está disponible para x86_64 (este equipo es $(uname -m))"
    ;;
  *) fail "sistema no soportado: $(uname -s) (en Windows use install.ps1)" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "falta sha256sum o shasum"
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/stella-sign.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

latest=$(curl -fsSL "$base/stella-sign-agent/latest.json") || fail "no se pudo leer $base/stella-sign-agent/latest.json"
# latest.json has one line per installer: "macos": {"file": "…", "url": "…", "sha256": "…"}
entry=$(printf '%s\n' "$latest" | grep "\"$os\":") || fail "latest.json no tiene instalador para $os"
field() { printf '%s\n' "$entry" | sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p"; }
version=$(printf '%s\n' "$latest" | sed -n 's/.*"version": *"\([^"]*\)".*/\1/p')
file=$(field file)
url=$(field url)
expected=$(field sha256)
[ -n "$file" ] && [ -n "$url" ] && [ -n "$expected" ] || fail "latest.json incompleto para $os"
case "$file" in */* | .*) fail "nombre de archivo inválido en latest.json: $file" ;; esac

say "Descargando el agente de firma $version para ${os}…"
curl -fSL --progress-bar -o "$tmp/$file" "$url" || fail "no se pudo descargar $url"
actual=$(sha256 "$tmp/$file")
[ "$actual" = "$expected" ] || fail "SHA-256 no coincide (esperado $expected, obtenido $actual)"
say "SHA-256 verificado."

case "$os" in
  macos)
    say "Instalando (se pide la contraseña del equipo)…"
    if [ "$(id -u)" -eq 0 ]; then
      installer -pkg "$tmp/$file" -target /
    else
      sudo installer -pkg "$tmp/$file" -target /
    fi
    ;;
  linux)
    tar -xzf "$tmp/$file" -C "$tmp"
    dir=$(find "$tmp" -mindepth 1 -maxdepth 1 -type d -name 'stella-sign-agent-*' | head -1)
    [ -n "$dir" ] || fail "el paquete no tiene la carpeta esperada"
    sh "$dir/install.sh"
    ;;
esac

# The agent starts in the background; give it a moment.
i=0
while [ $i -lt 10 ]; do
  if curl -fsS -o /dev/null http://127.0.0.1:8765/health 2>/dev/null; then
    say "Listo: el agente $version está en ejecución (http://127.0.0.1:8765/health)."
    exit 0
  fi
  i=$((i + 1))
  sleep 1
done
say "Instalado. El agente se inicia con la sesión; si no responde en http://127.0.0.1:8765/health, cierre y vuelva a abrir la sesión."
