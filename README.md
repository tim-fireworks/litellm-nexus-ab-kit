# LiteLLM A/B Testing Kit: Current Provider vs Fireworks Nexus `auto`

Drop-in LiteLLM Proxy setup to A/B test your current model provider (**Arm A**, control) against Fireworks **Nexus `auto`** (**Arm B**, treatment) behind a single model alias (`ab-model`).

- **Sticky per session:** deterministic HMAC-SHA256 hashing keeps every turn of a session on the same arm.
- **Zero extra Python dependencies:** `abkit_litellm_hook.py` uses only the Python standard library and works on LiteLLM Proxy OSS >= 1.111.0 (no Enterprise license required).
- **Arm-blinded:** strips `x-litellm-*`, `llm_provider-*`, and `x-firerouter-*` headers so clients cannot tell which arm served a request.
- **Gateway-side ledgers:** logs arm assignment, session affinity, token counts, cache tokens, latency, and cost to local JSONL files so your readout joins cleanly with Fireworks billing.

## Contents

| File | Purpose |
|---|---|
| `litellm_ab_config.yaml` | LiteLLM model list (`ab-model`, `__arm_a`, `__arm_b`, and `_direct` diagnostic routes) |
| `abkit_litellm_hook.py` | LiteLLM custom callback for sticky splitting, header blinding, and JSONL logging |
| `.env.example` | Environment variable template |
| `run.sh` | Portable launcher (Linux and macOS) |
| `verify.sh` | Smoke test for stickiness, leak headers, and missing-ID fallback |
| `nginx_blinding.conf` | Optional edge reverse proxy for defense-in-depth header stripping |

## 1. Install LiteLLM Proxy

```bash
pip install "litellm[proxy]"
```

## 2. Configure your control arm (Arm A)

Open `litellm_ab_config.yaml` and replace the three `# EDIT: Arm A` blocks (`ab-model`, `ab-model__arm_a`, and `ab-model__arm_a_direct`) with your current provider's model and endpoint.

Examples:
- **OpenAI-compatible endpoint:** `model: openai/gpt-4o`, `api_base: https://api.openai.com/v1`
- **Anthropic:** `model: anthropic/claude-sonnet-4-5` (remove `api_base`)
- **Existing gateway:** `model: openai/<your-model>`, `api_base: https://your-gateway/v1`

Leave `ab-model__arm_b` as-is: `openai/accounts/fireworks/routers/auto` with `api_base: https://api.fireworks.ai/inference/v1` supports both `/v1/chat/completions` and `/v1/messages`. Always keep the full router path (`accounts/fireworks/routers/auto`); a bare `auto` returns 404.

## 3. Set credentials and start

```bash
cp .env.example .env
# Edit .env with LITELLM_MASTER_KEY, NEXUS_API_KEY, AB_ARM_A_KEY, and AB_HMAC_SALT
# Generate a salt with: openssl rand -hex 16

./run.sh
```

Or drop `abkit_litellm_hook.py` onto your existing LiteLLM `PYTHONPATH`, merge the `model_list` and `litellm_settings.callbacks` entries into your existing `config.yaml`, and export the env vars in `.env.example`.

## 4. Send traffic with a session header

Point clients at `model: "ab-model"` and pass a stable session identifier in any of these locations (checked in order):
1. Header `x-claude-code-session-id`
2. Header `x-session-id`
3. Body `metadata.user_id`, `metadata.session_id`, `litellm_metadata.user_id`, or `user`

Requests without a session ID safely bypass to Arm A (control) and are not enrolled in the experiment. Unrelated models in your LiteLLM config pass through untouched.

```bash
curl http://localhost:4000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $LITELLM_MASTER_KEY" \
  -H "x-session-id: user-1234" \
  -d '{"model":"ab-model","messages":[{"role":"user","content":"hi"}]}'
```

## 5. Verify

With the proxy running:

```bash
./verify.sh
```

This checks multi-turn requests, verifies no arm-leaking headers are returned, confirms missing-session fallback, and verifies zero arm flips in `session_manifest.jsonl`.

## 6. Pass your end users' IDs

Nexus can personalize per user when the gateway forwards the caller's user ID. Send it on each request in `x-fireworks-end-user-id`; the hook re-stamps it upstream as the same header.

```bash
curl http://localhost:4000/v1/chat/completions \
  -H "Authorization: Bearer $LITELLM_MASTER_KEY" \
  -H "x-session-id: sess-1234" \
  -H "x-fireworks-end-user-id: user-1234" \
  -d '{"model":"ab-model","messages":[{"role":"user","content":"hi"}]}'
```

- If your app already uses a different header, list it in `AB_END_USER_ID_HEADERS` (JSON array, first match wins) and the hook will read it instead.
- The raw ID is sent upstream to Nexus only. The spend log records `end_user_id_hash`, never the raw value.
- Set `AB_FORWARD_END_USER_ID=false` to disable forwarding entirely.
- This works in both modes: Path B (local split) and Path A (Nexus server-side split).

## 7. Inspect logs and tune the split

Two JSONL files are written on the gateway:
- `session_manifest.jsonl`: one row per enrolled session (`fw_session_affinity`, `session_hash`, `arm`, `experiment_id`). Use `fw_session_affinity` to join 1:1 with Fireworks usage/billing records (`session_id`).
- `litellm_ab_spend_log.jsonl`: one row per request with arm, upstream model, prompt/completion/cache tokens, latency, and cost.

Tune rollout via env vars without editing code:
- **Canary ramp:** set `AB_ENROLL_BPS=2000` (20% enrolled, 80% control bypass), then raise to `10000`.
- **Arm ratio:** set `AB_WEIGHTS_BPS='{"arm_a": 5000, "arm_b": 5000}'` (basis points, sum to 10000).
- **Direct arm testing:** call `ab-model__arm_a_direct` or `ab-model__arm_b_direct` to hit either arm directly without splitting.

## Rollback

Point clients back to your original LiteLLM `model_name`, or remove the `ab-model*` entries and `callbacks` line and restart LiteLLM.

## Notes

- **POC starter kit:** provided as-is under the MIT License to accelerate A/B evaluations, not a supported production package.
- To let Nexus `auto` route to Anthropic/OpenAI models under your own keys, connect Provider Keys in your Fireworks Nexus account.
- Gateway reference: https://docs.fireworks.ai/nexus/llm-gateways
