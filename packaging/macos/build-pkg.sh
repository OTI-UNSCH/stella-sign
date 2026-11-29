#!/usr/bin/env bash
# Builds the macOS installer (.pkg) of the agent from an already-built binary.
#
#   packaging/macos/build-pkg.sh VERSION BINARY AGENT_TOML OUT_DIR
#
# Installs the binary and agent.toml in /Library/Application Support/stella-sign/bin and a
# LaunchAgent that starts it in every user's session. MACOS_INSTALLER_IDENTITY (a "Developer ID
# Installer" identity in the keychain) signs the package; without it the .pkg is unsigned.
set -euo pipefail

version=${1:?versión} bin=${2:?binario} config=${3:?agent.toml} out=${4:?carpeta de salida}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

app="$work/root/Library/Application Support/stella-sign/bin"
mkdir -p "$app" "$work/root/Library/LaunchAgents"
install -m 755 "$bin" "$app/stella-sign-agent"
install -m 644 "$config" "$app/agent.toml"
install -m 755 "$here/uninstall.sh" "$app/uninstall.sh"
install -m 644 "$here/pe.edu.unsch.stella-sign-agent.plist" "$work/root/Library/LaunchAgents/"
mkdir -p "$work/scripts"
install -m 755 "$here/scripts/preinstall" "$here/scripts/postinstall" "$work/scripts/"

# No extended attributes in the payload (they become ._* AppleDouble files).
xattr -cr "$work/root" "$work/scripts"
export COPYFILE_DISABLE=1

mkdir -p "$out"
pkg="$out/stella-sign-agent-$version-macos-universal.pkg"
sign=()
[ -n "${MACOS_INSTALLER_IDENTITY:-}" ] && sign=(--sign "$MACOS_INSTALLER_IDENTITY")
pkgbuild --root "$work/root" --scripts "$work/scripts" \
  --identifier pe.edu.unsch.stella-sign-agent --version "$version" \
  --install-location / ${sign[@]+"${sign[@]}"} "$pkg" >/dev/null
echo "$pkg"
