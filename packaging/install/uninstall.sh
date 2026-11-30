#!/bin/sh
# Uninstalls the signing agent on macOS or Linux:
#
#   curl -fsSL https://agent.stella.org.pe/uninstall.sh | sh
#
# Stops the agent, removes the program and its start at login. Each user's configuration
# (agent.local.toml) and signing audit log are kept; the script says where they are.
# NO_COLOR turns colors off.
set -eu

base="${STELLA_AGENT_URL:-https://agent.stella.org.pe}"
base="${base%/}"

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
  b=$(printf '\033[1m') d=$(printf '\033[2m') r=$(printf '\033[0m')
  red=$(printf '\033[31m') green=$(printf '\033[32m') cyan=$(printf '\033[36m')
else
  b= d= r= red= green= cyan=
fi
step() { printf '%s==>%s %s%s%s\n' "$cyan" "$r" "$b" "$*" "$r"; }
ok() { printf '%s✓%s %s\n' "$green" "$r" "$*"; }
fail() { printf '%s✗ error:%s %s\n' "$red" "$r" "$*" >&2; exit 1; }
not_installed() {
  ok "The signing agent is not installed"
  exit 0
}

case "$(uname -s)" in
  Darwin)
    app="/Library/Application Support/stella-sign"
    plist=/Library/LaunchAgents/pe.edu.unsch.stella-sign-agent.plist
    [ -e "$app" ] || [ -e "$plist" ] || not_installed
    step "Uninstalling the signing agent"
    sudo=
    if [ "$(id -u)" -ne 0 ]; then
      printf '  %sRemoving it needs administrator rights.%s\n' "$d" "$r"
      sudo -p "  Password for $(id -un): " true
      sudo=sudo
    fi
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
    [ -e "$dest" ] || [ -e "$desktop" ] || not_installed
    step "Uninstalling the signing agent"
    pkill -f "$dest/stella-sign-agent" 2>/dev/null || true
    rm -rf "$dest"
    rm -f "$desktop"
    rmdir "${dest%/bin}" 2>/dev/null || true # the audit log lives next to bin/; kept if present
    data="${XDG_CONFIG_HOME:-$HOME/.config}/stella-sign
${dest%/bin}"
    ;;
  *) fail "unsupported system: $(uname -s) (on Windows use uninstall.ps1)" ;;
esac

ok "Stopped and removed, including its start at login"
# One folder per line (macOS paths have spaces).
printf '%s\n' "$data" | while IFS= read -r f; do
  [ ! -d "$f" ] || printf '  %sKept your settings and signing audit log in %s (delete it if you no longer need it)%s\n' "$d" "$f" "$r"
done
printf '\n  %sInstall again:%s curl -fsSL %s/install.sh | sh\n\n' "$d" "$r" "$base"
