#!/usr/bin/env bash
# verify.sh - quick smoke test for a running LiteLLM Nexus A/B proxy.
# Checks: proxy reachability, arm blinding (no leak headers), sticky session
# manifest logging, and missing-session-id fallback.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${SCRIPT_DIR}/.env"
  set +a
fi

PORT="${PORT:-4000}"
BASE_URL="${BASE_URL:-http://127.0.0.1:${PORT}}"
API_KEY="${LITELLM_API_KEY:-${LITELLM_MASTER_KEY:-}}"
MODEL="${AB_MODEL_ALIAS:-ab-model}"
MANIFEST="${AB_SESSION_MANIFEST:-session_manifest.jsonl}"

if [[ -z "$API_KEY" ]]; then
  echo "Error: set LITELLM_MASTER_KEY or LITELLM_API_KEY" >&2
  exit 1
fi

python3 - "$BASE_URL" "$API_KEY" "$MODEL" "$MANIFEST" <<'PY'
import json
import os
import sys
import urllib.error
import urllib.request

base_url, api_key, model, manifest_path = sys.argv[1:5]
endpoint = f"{base_url.rstrip('/')}/v1/chat/completions"

LEAK_PREFIXES = ("x-litellm-", "llm_provider-", "x-firerouter-", "x-bifrost-", "x-portkey-")


def call(session_id=None):
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    if session_id is not None:
        headers["x-session-id"] = session_id
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": "Reply with one word: ok"}],
        "max_tokens": 8,
    }).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        body = json.loads(resp.read().decode("utf-8"))
        return resp.status, resp_headers, body


failed = False

# 1. Sticky sessions: 4 sessions x 2 turns
sessions = [f"smoke-session-{i}" for i in range(1, 5)]
leaks = set()
for sid in sessions:
    for turn in (1, 2):
        try:
            status, hdrs, body = call(sid)
        except Exception as exc:
            print(f"[FAIL] {sid} turn {turn}: {exc}")
            sys.exit(1)
        for h in hdrs:
            if h.startswith(LEAK_PREFIXES):
                leaks.add(h)
print(f"[PASS] 4 sessions x 2 turns completed against {endpoint}")

# 2. Leak header check
if leaks:
    print(f"[FAIL] arm-leaking headers returned: {sorted(leaks)}")
    failed = True
else:
    print("[PASS] no arm-leaking response headers detected")

# 3. Missing session ID bypass (must succeed, routes to control)
try:
    status, _, _ = call(session_id=None)
    print(f"[PASS] missing x-session-id safely handled (HTTP {status})")
except Exception as exc:
    print(f"[FAIL] missing x-session-id failed: {exc}")
    failed = True

# 4. Gateway manifest check
if os.path.exists(manifest_path):
    arms = {}
    flips = 0
    with open(manifest_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            sh = row.get("session_hash")
            arm = row.get("arm")
            if sh in arms and arms[sh] != arm:
                flips += 1
            arms[sh] = arm
    counts = {a: sum(1 for v in arms.values() if v == a) for a in sorted(set(arms.values()))}
    if flips == 0 and len(arms) > 0:
        print(f"[PASS] manifest sticky check: {len(arms)} sessions, 0 flips, split={counts}")
    else:
        print(f"[FAIL] manifest check: sessions={len(arms)}, flips={flips}")
        failed = True
else:
    print(f"[WARN] manifest not found at {manifest_path} (expected if proxy runs on another host or AB_PATH_A=true)")

sys.exit(1 if failed else 0)
PY
