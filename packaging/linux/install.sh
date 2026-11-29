#!/bin/sh
# Instala el agente de firma para el usuario actual (sin root):  ./install.sh
# Requiere pcscd y el controlador del lector para el DNIe, y zenity o kdialog para la confirmación.
set -e
here=$(cd "$(dirname "$0")" && pwd)
dest="${XDG_DATA_HOME:-$HOME/.local/share}/stella-sign/bin"
autostart="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
mkdir -p "$dest" "$autostart"
# -f: process names are cut to 15 characters, so -x stella-sign-agent never matches.
pkill -f "$dest/stella-sign-agent" 2>/dev/null || true
install -m 755 "$here/stella-sign-agent" "$dest/stella-sign-agent"
install -m 644 "$here/agent.toml" "$dest/agent.toml"
cat >"$autostart/stella-sign-agent.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Agente de firma digital UNSCH
Exec="$dest/stella-sign-agent" serve
NoDisplay=true
X-GNOME-Autostart-enabled=true
DESKTOP
nohup "$dest/stella-sign-agent" serve >/dev/null 2>&1 &
echo "Agente instalado en $dest y en ejecución (se inicia con la sesión)."
echo "Desinstalar: curl -fsSL https://agent.stella.org.pe/uninstall.sh | sh"
