#!/bin/sh
# Desinstala el agente de firma:  sudo "/Library/Application Support/stella-sign/bin/uninstall.sh"
# La configuración y la auditoría de cada usuario (~/Library/Application Support/stella-sign) se conservan.
set -e
[ "$(id -u)" -eq 0 ] || { echo "Ejecútelo con sudo" >&2; exit 1; }
PLIST=/Library/LaunchAgents/pe.edu.unsch.stella-sign-agent.plist
uid=$(stat -f %u /dev/console)
[ "$uid" -gt 0 ] && launchctl bootout "gui/$uid" "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
rm -rf "/Library/Application Support/stella-sign"
pkgutil --forget pe.edu.unsch.stella-sign-agent >/dev/null 2>&1 || true
echo "Agente de firma desinstalado."
