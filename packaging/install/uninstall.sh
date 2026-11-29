#!/bin/sh
# Uninstalls the signing agent on macOS or Linux:
#
#   curl -fsSL https://agent.stella.org.pe/uninstall.sh | sh
#
# Stops the agent, removes the program and its start at login. Each user's configuration
# (agent.local.toml) and signing audit log are kept; the script says where they are.
set -eu

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

case "$(uname -s)" in
  Darwin)
    app="/Library/Application Support/stella-sign"
    plist=/Library/LaunchAgents/pe.edu.unsch.stella-sign-agent.plist
    if [ ! -e "$app" ] && [ ! -e "$plist" ]; then
      say "El agente de firma no está instalado."
      exit 0
    fi
    say "Desinstalando (se pide la contraseña del equipo)…"
    sudo=sudo
    [ "$(id -u)" -eq 0 ] && sudo=
    uid=$(stat -f %u /dev/console)
    [ "$uid" -gt 0 ] && $sudo launchctl bootout "gui/$uid" "$plist" 2>/dev/null || true
    $sudo pkill -f "$app/bin/stella-sign-agent" 2>/dev/null || true
    $sudo rm -f "$plist"
    $sudo rm -rf "$app"
    $sudo pkgutil --forget pe.edu.unsch.stella-sign-agent >/dev/null 2>&1 || true
    data="$HOME/Library/Application Support/stella-sign"
    ;;
  Linux)
    dest="${XDG_DATA_HOME:-$HOME/.local/share}/stella-sign/bin"
    desktop="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/stella-sign-agent.desktop"
    if [ ! -e "$dest" ] && [ ! -e "$desktop" ]; then
      say "El agente de firma no está instalado."
      exit 0
    fi
    pkill -f "$dest/stella-sign-agent" 2>/dev/null || true
    rm -rf "$dest"
    rm -f "$desktop"
    rmdir "${dest%/bin}" 2>/dev/null || true  # the audit log lives next to bin/; kept if present
    data="${XDG_CONFIG_HOME:-$HOME/.config}/stella-sign
${dest%/bin}"
    ;;
  *) fail "sistema no soportado: $(uname -s) (en Windows use uninstall.ps1)" ;;
esac

say "Listo: el agente de firma se desinstaló."
# One folder per line (macOS paths have spaces).
printf '%s\n' "$data" | while IFS= read -r d; do
  [ ! -d "$d" ] || say "Se conservan la configuración y la auditoría de firmas en $d (puede borrar esa carpeta)."
done
exit 0
