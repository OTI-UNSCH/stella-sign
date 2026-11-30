#!/bin/sh
# Uninstalls the signing agent:  sudo "/Library/Application Support/stella-sign/bin/uninstall.sh"
# Each user's settings and audit log (~/Library/Application Support/stella-sign) are kept.
set -e
[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo" >&2; exit 1; }
PLIST=/Library/LaunchAgents/pe.edu.unsch.stella-sign-agent.plist
uid=$(stat -f %u /dev/console)
[ "$uid" -gt 0 ] && launchctl bootout "gui/$uid" "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
rm -rf "/Library/Application Support/stella-sign"
pkgutil --forget pe.edu.unsch.stella-sign-agent >/dev/null 2>&1 || true
echo "Signing agent uninstalled."
