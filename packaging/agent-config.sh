#!/usr/bin/env bash
# Writes the agent.toml the installers put next to the executable: the institution's settings.
#
#   AGENT_ALLOWED_ORIGINS="https://*.unsch.edu.pe" \
#   AGENT_TSA_URL="" packaging/agent-config.sh dist/agent.toml
#
# Each user can still override it in their own agent.local.toml (see config/agent.toml).
set -euo pipefail

out=${1:?uso: packaging/agent-config.sh ARCHIVO}
origins=()
IFS=',' read -r -a raw <<<"${AGENT_ALLOWED_ORIGINS:-}"
# ${a[@]+…}: bash 3.2 (macOS) treats an empty array as unset under `set -u`.
for o in ${raw[@]+"${raw[@]}"}; do
  o=$(echo "$o" | tr -d '[:space:]')
  [ -z "$o" ] && continue
  # scheme://host[:port] or scheme://*.domain[:port] (every subdomain), nothing else: it is
  # written into TOML as is.
  if ! [[ $o =~ ^https?://(\*\.)?[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*(:[0-9]{1,5})?$ ]]; then
    echo "origen inválido: '$o' (se espera https://host[:puerto] o https://*.dominio)" >&2
    exit 1
  fi
  origins+=("\"$o\"")
done
tsa=${AGENT_TSA_URL:-}
if [ -n "$tsa" ] && ! [[ $tsa =~ ^https?://[A-Za-z0-9.:/_%?=\&-]+$ ]]; then
  echo "AGENT_TSA_URL inválida: '$tsa'" >&2
  exit 1
fi
[ ${#origins[@]} -gt 0 ] || echo "aviso: AGENT_ALLOWED_ORIGINS vacío, ninguna página podrá usar el agente" >&2

mkdir -p "$(dirname "$out")"
{
  echo "# Configuración institucional del agente de firma (la deja el instalador)."
  echo "# Para cambiarla en una PC: agent.local.toml en la carpeta del usuario (ver la documentación)."
  echo
  echo "[agent]"
  echo "allowed_origins = [$(IFS=,; echo "${origins[*]-}" | sed 's/,/, /g')]"
  if [ -n "$tsa" ]; then
    echo
    echo "[signing]"
    echo "tsa_url = \"$tsa\""
  fi
} >"$out"
echo "$out"
