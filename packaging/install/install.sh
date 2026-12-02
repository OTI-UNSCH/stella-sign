#!/bin/sh
# Installs the latest signing agent on macOS or Linux:
#
#   curl -fsSL https://agent.stella.org.pe/install.sh | sh
#
# Downloads the installer listed in latest.json, checks its SHA-256 and installs it. A file
# downloaded by curl carries no quarantine flag, so macOS does not show the Gatekeeper warning.
# STELLA_AGENT_URL overrides the download domain; NO_COLOR turns colors off.
# STELLA_CHANNEL=beta installs the newest version including pre-releases (-alpha, -beta, -rc):
#
#   curl -fsSL https://agent.stella.org.pe/install.sh | STELLA_CHANNEL=beta sh
set -eu

base="${STELLA_AGENT_URL:-https://agent.stella.org.pe}"
base="${base%/}"
case "${STELLA_CHANNEL:-stable}" in
  stable) manifest=latest.json channel= ;;
  beta) manifest=latest-beta.json channel=" (beta channel)" ;;
  *) printf 'error: STELLA_CHANNEL must be stable or beta, not %s\n' "$STELLA_CHANNEL" >&2; exit 1 ;;
esac

# Colors and the progress bar only on a terminal.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
  tty=1 b=$(printf '\033[1m') d=$(printf '\033[2m') r=$(printf '\033[0m')
  red=$(printf '\033[31m') green=$(printf '\033[32m') yellow=$(printf '\033[33m') cyan=$(printf '\033[36m')
else
  tty= b= d= r= red= green= yellow= cyan=
fi
step() { printf '%s==>%s %s%s%s\n' "$cyan" "$r" "$b" "$*" "$r"; }
ok() { printf '%s✓%s %s\n' "$green" "$r" "$*"; }
warn() { printf '%s!%s %s\n' "$yellow" "$r" "$*"; }
fail() { printf '%s✗ error:%s %s\n' "$red" "$r" "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing command: $1"; }

need curl
case "$(uname -s)" in
  Darwin) os=macos label=macOS ;;
  Linux)
    os=linux label=Linux
    [ "$(uname -m)" = x86_64 ] || fail "the Linux agent is only available for x86_64 (this computer is $(uname -m))"
    ;;
  *) fail "unsupported system: $(uname -s) (on Windows use install.ps1)" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "missing sha256sum or shasum"
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/stella-sign.XXXXXX")
pid=
trap '[ -z "$pid" ] || kill "$pid" 2>/dev/null; rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM

latest=$(curl -fsSL "$base/stella-sign-agent/$manifest" 2>/dev/null) || {
  # No beta channel published yet: the stable version is the newest.
  [ "$manifest" = latest-beta.json ] || fail "could not read $base/stella-sign-agent/$manifest"
  manifest=latest.json
  latest=$(curl -fsSL "$base/stella-sign-agent/$manifest") || fail "could not read $base/stella-sign-agent/$manifest"
}
# latest.json has one line per installer: "macos": {"file": "…", "url": "…", "sha256": "…"}
entry=$(printf '%s\n' "$latest" | grep "\"$os\":") || fail "$manifest has no installer for $os"
field() { printf '%s\n' "$entry" | sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p"; }
version=$(printf '%s\n' "$latest" | sed -n 's/.*"version": *"\([^"]*\)".*/\1/p')
file=$(field file)
url=$(field url)
expected=$(field sha256)
[ -n "$file" ] && [ -n "$url" ] && [ -n "$expected" ] || fail "$manifest is incomplete for $os"
case "$file" in */* | .*) fail "invalid file name in $manifest: $file" ;; esac

printf '\n  %sUNSCH digital signature agent%s %s%s%s for %s%s\n\n' "$b" "$r" "$cyan" "$version" "$r" "$label" "$channel"

# Progress bar: "  ██████████░░░░░░░░░░  52%  6.1 / 11.8 MB"
# Braces in "${done}█": the macOS sh takes UTF-8 bytes after $name as part of the name.
mb() { awk -v n="$1" 'BEGIN { printf "%.1f", n / 1048576 }'; }
bar() {
  now=$1 total=$2 width=28
  pct=$((now * 100 / total)); [ "$pct" -le 100 ] || pct=100
  full=$((pct * width / 100)) i=0 done= left=
  while [ $i -lt $width ]; do
    if [ $i -lt $full ]; then done="${done}█"; else left="${left}░"; fi
    i=$((i + 1))
  done
  printf '\r  %s%s%s%s%s%s %3d%%  %s / %s MB ' "$cyan" "$done" "$r" "$d" "$left" "$r" "$pct" "$(mb "$now")" "$(mb "$total")"
}

step "Downloading $file"
total=$(curl -fsSLI "$url" 2>/dev/null | tr -d '\r' | awk 'tolower($1) == "content-length:" { n = $2 } END { print n + 0 }')
if [ -n "$tty" ] && [ "$total" -gt 0 ]; then
  curl -fsSL -o "$tmp/$file" "$url" &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    bar "$({ wc -c <"$tmp/$file"; } 2>/dev/null || echo 0)" "$total"
    sleep 0.2
  done
  wait "$pid" || { printf '\n'; fail "could not download $url"; }
  pid=
  bar "$total" "$total"
  printf '\n'
else
  curl -fsSL -o "$tmp/$file" "$url" || fail "could not download $url"
fi

actual=$(sha256 "$tmp/$file")
[ "$actual" = "$expected" ] || fail "SHA-256 mismatch (expected $expected, got $actual)"
ok "SHA-256 verified ${d}$actual${r}"

step "Installing"
case "$os" in
  macos)
    if [ "$(id -u)" -eq 0 ]; then
      installer -pkg "$tmp/$file" -target / >/dev/null
    else
      printf '  %sThe macOS installer needs administrator rights.%s\n' "$d" "$r"
      sudo -p "  Password for $(id -un): " installer -pkg "$tmp/$file" -target / >/dev/null
    fi
    ;;
  linux)
    tar -xzf "$tmp/$file" -C "$tmp"
    dir=$(find "$tmp" -mindepth 1 -maxdepth 1 -type d -name 'stella-sign-agent-*' | head -1)
    [ -n "$dir" ] || fail "the package does not have the expected folder"
    sh "$dir/install.sh" >/dev/null
    ;;
esac
ok "Installed; it starts by itself at every login"

# The agent starts in the background; give it a moment.
health=http://127.0.0.1:8790/health
i=0 running=
while [ $i -lt 10 ]; do
  if curl -fsS -o /dev/null "$health" 2>/dev/null; then running=1; break; fi
  i=$((i + 1))
  sleep 1
done
if [ -n "$running" ]; then
  ok "Agent $version is running ${d}$health${r}"
else
  warn "The agent does not answer on $health yet: log out and back in"
fi

printf '\n  %sUninstall:%s curl -fsSL %s/uninstall.sh | sh\n\n' "$d" "$r" "$base"
