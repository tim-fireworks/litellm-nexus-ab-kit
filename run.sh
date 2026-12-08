#!/usr/bin/env bash
# run.sh - launch LiteLLM Proxy with the Nexus A/B hook.
# Works on Linux and macOS. Loads .env from this directory if present.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "${SCRIPT_DIR}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${SCRIPT_DIR}/.env"
  set +a
fi

missing=()
for var in LITELLM_MASTER_KEY NEXUS_API_KEY AB_ARM_A_KEY AB_HMAC_SALT; do
  val="${!var:-}"
  if [[ -z "$val" || "$val" == *replace-with* ]]; then
    missing+=("$var")
  fi
done

if (( ${#missing[@]} > 0 )); then
  echo "Error: set these required environment variables (in .env or shell):" >&2
  for m in "${missing[@]}"; do
    echo "  - $m" >&2
  done
  echo "Tip: cp .env.example .env && edit .env (generate salt with: openssl rand -hex 16)" >&2
  exit 1
fi

if ! command -v litellm >/dev/null 2>&1; then
  echo "Error: 'litellm' not found on PATH. Install with: pip install 'litellm[proxy]'" >&2
  exit 1
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
export AB_EXPERIMENT_ID="${AB_EXPERIMENT_ID:-exp-001}"
export AB_MODEL_ALIAS="${AB_MODEL_ALIAS:-ab-model}"
export AB_BLINDING="${AB_BLINDING:-client_and_judge}"
PORT="${PORT:-4000}"

exec litellm --config "${SCRIPT_DIR}/litellm_ab_config.yaml" --port "$PORT" "$@"
