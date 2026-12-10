"""abkit_litellm_hook.py - standalone LiteLLM proxy hook for A/B splitting.

Zero external dependencies (stdlib only). Drop onto LiteLLM's pythonpath and
reference via `litellm_settings.callbacks`. Deterministic HMAC-SHA256 bucketing:

  payload = "<len_e>:<exp>|<len_t>:<tenant>|<len_k>:<key>" (UTF-8 byte lengths)
  bucket  = (int.from_bytes(HMAC_SHA256(salt, domain + payload)[:8], "big")
             * 10000) >> 64

Behavior:
  1. Missing session ID -> deterministic control bypass; never hashes an
     ephemeral anon-* id and never stamps experiment headers.
  2. Header merging across litellm_params, model_info, and request layers
     without overwriting deployment auth headers; unrelated models pass through
     untouched (guarded on AB_MODEL_ALIAS).
  3. Arm-leaking response headers (x-litellm-*, llm_provider-*,
     x-firerouter-*, x-bifrost-*, x-portkey-*) stripped via pure-ASGI
     middleware.
  4. Canonical fw_session_affinity (ab1_<hmac24>, <=28 chars) sent upstream and
     logged verbatim in JSONL + session_manifest.jsonl (1:1 joinable).
  5. Single spend-log row per request written in the post-call hook with
     token/cache/latency/cost fields; manifest written once per affinity.
  6. Server-side split mode (AB_PATH_A): forwards the client's User-Agent
     untouched and performs no local splitting or header stamping.
  7. End-user identity: a client header (default x-fireworks-end-user-id) is
     re-stamped upstream so Nexus can personalize per user; only a hash of the
     value is written to the spend log.
"""
from __future__ import annotations

import collections
import hashlib
import hmac
import json
import os
import time

# ------------------------------------------------------------- configuration
AB_EXPERIMENT_ID = os.environ.get("AB_EXPERIMENT_ID", "exp-001")
AB_TENANT_ID = os.environ.get("AB_TENANT_ID", "tenant-default")
AB_SALT = os.environ.get("AB_HMAC_SALT", "abkit-local-salt").encode()
AB_ENROLL_BPS = int(os.environ.get("AB_ENROLL_BPS", "10000"))
AB_WEIGHTS_BPS = json.loads(
    os.environ.get("AB_WEIGHTS_BPS", '{"arm_a": 5000, "arm_b": 5000}'))
AB_ALIAS = os.environ.get("AB_MODEL_ALIAS", "ab-model")
AB_BLINDING = os.environ.get("AB_BLINDING", "client_and_judge")
AB_STRIP_LEAK = os.environ.get("AB_STRIP_LEAK_HEADERS", "true").lower() == "true"
AB_LOG_PATH = (os.environ.get("AB_SPEND_LOG")
               or os.environ.get("AB_LOG_PATH")
               or "litellm_ab_spend_log.jsonl")
AB_MANIFEST_PATH = os.environ.get("AB_SESSION_MANIFEST",
                                  "session_manifest.jsonl")
AB_PATH_A = os.environ.get("AB_PATH_A", "").lower() in ("1", "true", "yes")
# End-user identity: forward the caller's user ID upstream so Nexus can
# personalize per user. The client sends one of AB_END_USER_ID_HEADERS and the
# hook re-stamps it as AB_END_USER_ID_UPSTREAM_HEADER for FireRouter.
AB_FORWARD_END_USER_ID = os.environ.get(
    "AB_FORWARD_END_USER_ID", "true").lower() in ("1", "true", "yes")
AB_END_USER_ID_HEADERS = json.loads(os.environ.get(
    "AB_END_USER_ID_HEADERS", '["x-fireworks-end-user-id"]'))
AB_END_USER_ID_UPSTREAM_HEADER = os.environ.get(
    "AB_END_USER_ID_UPSTREAM_HEADER", "x-fireworks-end-user-id")
AB_STICKY_SOURCES = json.loads(os.environ.get("AB_STICKY_SOURCES", json.dumps([
    {"header": "x-claude-code-session-id"},
    {"header": "x-session-id"},
    {"body": "metadata.user_id"},
    {"body": "metadata.session_id"},
    {"body": "litellm_metadata.user_id"},
    {"body": "user"},
])))

AB_MANAGED_MODELS = {AB_ALIAS, f"{AB_ALIAS}__arm_a", f"{AB_ALIAS}__arm_b"}

LEAK_HEADERS = {
    b"x-litellm-model-id", b"x-litellm-model-name",
    b"x-litellm-model-api-base", b"x-litellm-call-id",
    b"x-litellm-response-cost", b"x-litellm-attempt-number",
    b"x-litellm-key-alias", b"x-litellm-overhead-duration-ms",
}
# any of these prefixes can expose deployment/arm internals — strip them all
LEAK_PREFIXES = (b"x-litellm-", b"llm_provider-", b"x-firerouter-",
                 b"x-bifrost-", b"x-portkey-")


def _is_leak_header(name: bytes) -> bool:
    n = name.lower()
    return n in LEAK_HEADERS or n.startswith(LEAK_PREFIXES)
SENSITIVE_HEADERS = {"x-openai-api-key", "x-anthropic-api-key",
                     "authorization", "x-api-key"}


# --------------------------------------------------------------- HMAC engine
def _hmac(salt: bytes, data: bytes) -> bytes:
    return hmac.new(salt, data, hashlib.sha256).digest()


def _payload(exp: str, tenant: str, key: str) -> bytes:
    e, t, k = (len(s.encode("utf-8")) for s in (exp, tenant, key))
    return f"{e}:{exp}|{t}:{tenant}|{k}:{key}".encode("utf-8")


def _bucket(domain: bytes, payload: bytes) -> int:
    return (int.from_bytes(_hmac(AB_SALT, domain + payload)[:8], "big")
            * 10000) >> 64


def _slug(s: str) -> str:
    import re
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "exp"


# ------------------------------------------------------------ sticky key get
def _lookup_dotted(body, dotted):
    cur = body
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _extract_value(v):
    if not isinstance(v, str):
        return None
    v = v.strip()
    if not v:
        return None
    if v.startswith("{"):
        try:
            parsed = json.loads(v)
        except (json.JSONDecodeError, ValueError):
            return v
        if isinstance(parsed, dict):
            for k in ("session_id", "sessionId"):
                inner = parsed.get(k)
                if isinstance(inner, str) and inner.strip():
                    return inner.strip()
        return v
    return v


def extract_sticky_key(headers: dict, body: dict):
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    for src in AB_STICKY_SOURCES:
        val = None
        if "header" in src:
            val = _extract_value(lower.get(src["header"].lower()))
        elif "body" in src:
            val = _extract_value(_lookup_dotted(body or {}, src["body"]))
        if val:
            return val
    return None


def _header_get(headers: dict, name: str):
    for hk, hv in (headers.items() if isinstance(headers, dict) else []):
        if hk.lower() == name:
            return hv
    return None


def extract_end_user_id(headers: dict):
    """Return the caller's end-user ID from the first configured header that
    carries one, or None. Forwarded verbatim upstream; only a hash is logged."""
    if not AB_FORWARD_END_USER_ID:
        return None
    for name in AB_END_USER_ID_HEADERS:
        val = _header_get(headers, str(name).lower())
        if val is not None and str(val).strip():
            return str(val).strip()
    return None


def _end_user_id_hash(value):
    if not value:
        return None
    return "eu_" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _get(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _extract_usage(response):
    """Normalize usage across OpenAI Chat and Anthropic Messages shapes."""
    usage = _get(response, "usage") or {}
    details = _get(usage, "prompt_tokens_details") or {}
    return {
        "prompt_tokens": _get(usage, "prompt_tokens")
            or _get(usage, "input_tokens"),
        "completion_tokens": _get(usage, "completion_tokens")
            or _get(usage, "output_tokens"),
        "cached_prompt_tokens": _get(details, "cached_tokens"),
        "cache_read_input_tokens": _get(usage, "cache_read_input_tokens"),
        "cache_creation_input_tokens":
            _get(usage, "cache_creation_input_tokens"),
        "response_usage_cost_usd": _get(usage, "cost"),
    }


# ---------------------------------------------------------------- assignment
def assign(sticky_key):
    """Return dict(arm, enrolled, sticky, bypass_reason, session_hash,
    fw_session_affinity, enroll_bucket, arm_bucket)."""
    if sticky_key is None or not str(sticky_key).strip():
        return {"arm": "arm_a", "enrolled": False, "sticky": False,
                "bypass_reason": "missing_session_id",
                "session_hash": None, "fw_session_affinity": None,
                "enroll_bucket": None, "arm_bucket": None}
    key = str(sticky_key).strip()
    p = _payload(AB_EXPERIMENT_ID, AB_TENANT_ID, key)
    eb = _bucket(b"enroll\x00", p)
    ab = _bucket(b"arm\x00", p)
    if eb >= AB_ENROLL_BPS:
        return {"arm": "arm_a", "enrolled": False, "sticky": True,
                "bypass_reason": "not_enrolled", "session_hash": None,
                "fw_session_affinity": None,
                "enroll_bucket": eb, "arm_bucket": ab}
    cum, sel = 0, None
    for name in sorted(AB_WEIGHTS_BPS):
        cum += AB_WEIGHTS_BPS[name]
        if ab < cum:
            sel = name
            break
    sh = "s_" + _hmac(AB_SALT, b"session_hash\x00" + p).hex()[:20]
    aff = "ab1_" + _hmac(
        AB_SALT, b"affinity\x00" + sel.encode() + b"\x00" + p).hex()[:24]
    return {"arm": sel, "enrolled": True, "sticky": True,
            "bypass_reason": None, "session_hash": sh,
            "fw_session_affinity": aff,
            "enroll_bucket": eb, "arm_bucket": ab}


# -------------------------------------------------------------- bounded maps
MAX_TRACKED = 10000


def _lru_add(d, key, value=True):
    """Insert key into an OrderedDict LRU set/map, evicting the oldest entry
    once past MAX_TRACKED so long-running proxies don't grow unboundedly."""
    d[key] = value
    d.move_to_end(key)
    while len(d) > MAX_TRACKED:
        d.popitem(last=False)


# ----------------------------------------------------------------- the hook
class ABKitHook:
    """LiteLLM CustomLogger-compatible hook class."""

    def __init__(self):
        self.unassigned_bypass_count = 0
        self._seen_call_ids = collections.OrderedDict()
        self._manifest_written = collections.OrderedDict()
        self._pending = collections.OrderedDict()
        self._middleware_ready = False
        self._arm_model_map = {
            "arm_a": os.environ.get("AB_ARM_A_DEPLOYMENT",
                                    f"{AB_ALIAS}__arm_a"),
            "arm_b": os.environ.get("AB_ARM_B_DEPLOYMENT",
                                    f"{AB_ALIAS}__arm_b"),
        }
        self._install_blinding_middleware()

    # -- Pure-ASGI leak-header stripping --------------------------------------
    def _install_blinding_middleware(self):
        if self._middleware_ready:
            return
        if not (AB_STRIP_LEAK or AB_BLINDING == "client_and_judge"):
            return
        try:
            from litellm.proxy.proxy_server import app
        except Exception:
            return
        try:
            for m in getattr(app, "user_middleware", []) or []:
                if getattr(m, "cls", m) is ABBlindingHeaderMiddleware:
                    self._middleware_ready = True
                    return
        except Exception:
            pass
        try:
            app.add_middleware(ABBlindingHeaderMiddleware)
        except RuntimeError:
            # stack already built: insert into user_middleware and rebuild
            from starlette.middleware import Middleware
            app.user_middleware.insert(0, Middleware(ABBlindingHeaderMiddleware))
        if getattr(app, "middleware_stack", None) is not None:
            app.middleware_stack = app.build_middleware_stack()
        self._middleware_ready = True

    async def async_pre_call_hook(self, user_api_key_dict=None, cache=None,
                                  data=None, call_type=None):
        """Pre-router hook: extract sticky key, assign arm, rewrite
        data["model"] to <alias>__<arm>, stamp experiment headers via
        data["extra_headers"]. Missing session IDs bypass to control
        unlabelled; models outside AB_MODEL_ALIAS pass through untouched.
        In AB_PATH_A mode, forwards User-Agent and end-user ID only."""
        data = data or {}
        psr = data.get("proxy_server_request") or {}
        headers = psr.get("headers") or (data.get("metadata") or {}).get(
            "headers") or {}
        in_ua = _header_get(headers, "user-agent")
        end_user_id = extract_end_user_id(headers)

        # unmanaged models pass through untouched, Path A included
        if data.get("model") != AB_ALIAS:
            return data

        if AB_PATH_A:
            # Path A: 100% to Nexus, FireRouter splits. Only preserve the
            # client's User-Agent and end-user ID; never split or stamp
            # experiment headers.
            if in_ua or end_user_id:
                extra = dict(data.get("extra_headers") or {})
                if in_ua:
                    extra["User-Agent"] = in_ua
                if end_user_id:
                    extra[AB_END_USER_ID_UPSTREAM_HEADER] = end_user_id
                data["extra_headers"] = extra
            return data

        # lazy middleware install: proxy_server.app may postdate the import
        if not self._middleware_ready:
            self._install_blinding_middleware()

        key = extract_sticky_key(headers, data)
        a = assign(key)
        extra = dict(data.get("extra_headers") or {})
        # forward client User-Agent: LiteLLM's SDK client overwrites it
        if in_ua:
            extra["User-Agent"] = in_ua
        if end_user_id:
            extra[AB_END_USER_ID_UPSTREAM_HEADER] = end_user_id
        if a["enrolled"] and a["fw_session_affinity"]:
            data["model"] = f"{AB_ALIAS}__{a['arm']}"
            extra["X-Session-Affinity"] = a["fw_session_affinity"]
            extra["Fireworks-Annotations"] = (
                f"team={a['arm']},project={AB_EXPERIMENT_ID},environment=ab")
            self._write_manifest_once(a)
            # metadata dual-write for downstream hooks + spend logging
            for meta in (data.setdefault("metadata", {}),
                         data.setdefault("litellm_metadata", {})):
                meta["ab_arm"] = a["arm"]
                meta["ab_session_hash"] = a["session_hash"]
        else:
            if a["bypass_reason"] == "missing_session_id":
                self.unassigned_bypass_count += 1
            data["model"] = f"{AB_ALIAS}__arm_a"  # deterministic control

        state = {"_ab_managed": True, "_ab_orig_model": AB_ALIAS,
                 "_ab_start_ts": time.monotonic(), "_ab_assignment": a,
                 "_ab_client_ua": in_ua, "_ab_sticky_key": key,
                 "_ab_end_user_id": end_user_id}
        for meta in (data.setdefault("metadata", {}),
                     data.setdefault("litellm_metadata", {})):
            meta.update(state)
        call_id = data.get("litellm_call_id")
        if call_id:
            _lru_add(self._pending, call_id, dict(state))
        data["extra_headers"] = extra
        return data

    async def async_pre_call_deployment_hook(self, kwargs, call_type=None):
        """Pick the deployment per deterministic assignment and merge all
        configured header layers. Signature mirrors LiteLLM's hook contract.
        Requests for models outside the A/B set are returned untouched."""
        kwargs = kwargs or {}
        request_data = kwargs.get("request_data") or {}
        headers = request_data.get("headers") or {}
        body = request_data.get("body") or request_data
        if not isinstance(body, dict):
            body = {}
        meta = (kwargs.get("metadata") or kwargs.get("litellm_metadata")
                or request_data.get("metadata")
                or request_data.get("litellm_metadata") or {})

        requested = body.get("model") or kwargs.get("model") \
            or meta.get("_ab_orig_model")
        if requested is not None and requested not in AB_MANAGED_MODELS \
                and not meta.get("_ab_managed"):
            return kwargs  # unrelated model: no split, no A/B headers

        in_ua = _header_get(headers, "user-agent") \
            or meta.get("_ab_client_ua")
        end_user_id = extract_end_user_id(headers) \
            or meta.get("_ab_end_user_id")

        if AB_PATH_A:
            # Path A: forward the client User-Agent and end-user ID only;
            # never stamp experiment headers or write the manifest here.
            rd_extra = dict(request_data.get("extra_headers") or {})
            kw_extra = dict(kwargs.get("extra_headers") or {})
            if in_ua:
                rd_extra["User-Agent"] = in_ua
                kw_extra["User-Agent"] = in_ua
            if end_user_id:
                rd_extra[AB_END_USER_ID_UPSTREAM_HEADER] = end_user_id
                kw_extra[AB_END_USER_ID_UPSTREAM_HEADER] = end_user_id
            if rd_extra:
                request_data["extra_headers"] = rd_extra
                kwargs["request_data"] = request_data
            if kw_extra:
                kwargs["extra_headers"] = kw_extra
            return kwargs
        key = extract_sticky_key(headers, body)
        a = meta.get("_ab_assignment") or assign(key)

        litellm_params = kwargs.get("litellm_params") or {}
        if not litellm_params.get("extra_headers") and \
                not litellm_params.get("headers"):
            # 1.111+: kwargs["litellm_params"] is empty at hook time; the
            # deployment's configured extra_headers live on the logging obj.
            logging_obj = kwargs.get("litellm_logging_obj")
            lp = getattr(logging_obj, "litellm_params", None)
            if lp is not None:
                if not isinstance(lp, dict):
                    lp = getattr(lp, "__dict__", {})
                litellm_params = {**lp, **litellm_params}
        model_info = kwargs.get("model_info") or {}
        if not litellm_params.get("extra_headers"):
            # last resort: look the deployment up in the router's model_list.
            # In LiteLLM >=1.111 the live router is proxy_server.llm_router;
            # litellm.router is a different (empty) instance.
            routers = []
            try:
                import litellm as _ll
                routers.append(getattr(_ll, "router", None))
            except Exception:
                pass
            try:
                from litellm.proxy import proxy_server as _ps
                routers.append(getattr(_ps, "llm_router", None))
            except Exception:
                pass
            try:
                dep_model = (model_info.get("litellm_params", {}) or {}).get("model") \
                    if isinstance(model_info, dict) else None
                if not dep_model:
                    dep_model = kwargs.get("model")
                dep_id = model_info.get("id") if isinstance(model_info, dict) else None
                for router in routers:
                    if litellm_params.get("extra_headers") or \
                            litellm_params.get("headers"):
                        break
                    for dep in getattr(router, "model_list", []) or []:
                        dp = dep.get("litellm_params") or {}
                        if not isinstance(dp, dict):
                            if hasattr(dp, "model_dump"):
                                dp = dp.model_dump()
                            else:
                                dp = getattr(dp, "__dict__", {})
                        if dep.get("model_info", {}).get("id") == dep_id or \
                                dp.get("model") == dep_model:
                            if dp.get("extra_headers") or dp.get("headers"):
                                litellm_params = {**dp, **litellm_params}
                            break
            except Exception:
                pass

        # Merge header layers without overwriting deployment auth.
        merged = {}
        for layer in (litellm_params.get("extra_headers") or {},
                      litellm_params.get("headers") or {},
                      model_info.get("extra_headers") or {},
                      request_data.get("extra_headers") or {}):
            for k, v in layer.items():
                if k not in merged:
                    merged[k] = v
        if in_ua:
            merged["User-Agent"] = in_ua
        if end_user_id:
            merged[AB_END_USER_ID_UPSTREAM_HEADER] = end_user_id
        # Only stamp experiment headers for enrolled sessions.
        if a["enrolled"] and a["fw_session_affinity"]:
            merged.setdefault("X-Session-Affinity", a["fw_session_affinity"])
            merged.setdefault(
                "Fireworks-Annotations",
                f"team={a['arm']},project={AB_EXPERIMENT_ID},environment=ab")
            self._write_manifest_once(a)
        request_data["extra_headers"] = merged
        kwargs["request_data"] = request_data
        # LiteLLM forwards top-level kwargs["extra_headers"] to the provider
        kw_extra = dict(kwargs.get("extra_headers") or {})
        for k, v in merged.items():
            kw_extra.setdefault(k, v)
        if in_ua:
            kw_extra["User-Agent"] = in_ua
        if end_user_id:
            kw_extra[AB_END_USER_ID_UPSTREAM_HEADER] = end_user_id
        kwargs["extra_headers"] = kw_extra

        if not a["enrolled"]:
            if a["bypass_reason"] == "missing_session_id":
                self.unassigned_bypass_count += 1
            return kwargs  # deterministic control, unlabelled

        # Only rewrite model if not already resolved to an upstream deployment
        # (live LiteLLM resolves ab-model__arm_* -> upstream model before this
        # hook runs; overwriting kwargs["model"] would send the alias upstream).
        cur_model = kwargs.get("model")
        if cur_model in (None, AB_ALIAS):
            target = self._arm_model_map.get(a["arm"])
            if target:
                kwargs["model"] = target
                litellm_params["model"] = target
        dep_call_id = kwargs.get("litellm_call_id")
        if dep_call_id and dep_call_id not in self._pending:
            _lru_add(self._pending, dep_call_id, {
                "_ab_managed": True,
                "_ab_start_ts": meta.get("_ab_start_ts") or time.monotonic(),
                "_ab_assignment": a,
                "_ab_end_user_id": end_user_id,
            })
        return kwargs

    async def async_post_call_success_deployment_hook(self, kwargs,
                                                      response, call_type=None):
        """One spend-log row per request (deduped by litellm_call_id)."""
        self._record_spend(kwargs, response)
        return None

    def _record_spend(self, kwargs, response, start_time=None, end_time=None):
        """Write exactly one spend-log row per litellm_call_id, deduped across
        the post-call hook and the streaming success-event hook."""
        kwargs = kwargs or {}
        call_id = kwargs.get("litellm_call_id") or id(kwargs)
        if call_id in self._seen_call_ids:
            return
        _lru_add(self._seen_call_ids, call_id)

        lp = kwargs.get("litellm_params") or {}
        meta = (kwargs.get("metadata") or kwargs.get("litellm_metadata")
                or (lp.get("metadata") if isinstance(lp, dict) else None)
                or (lp.get("litellm_metadata") if isinstance(lp, dict) else None)
                or (kwargs.get("request_data") or {}).get("metadata") or {})
        state = self._pending.pop(call_id, None) or {}
        a = meta.get("_ab_assignment") or state.get("_ab_assignment")
        if a is None:
            return  # unmanaged call: nothing to log
        end_user_id = meta.get("_ab_end_user_id") or state.get("_ab_end_user_id")

        start_ts = meta.get("_ab_start_ts") or state.get("_ab_start_ts")
        latency_ms = None
        if start_ts is not None:
            try:
                latency_ms = (time.monotonic() - float(start_ts)) * 1000.0
            except (TypeError, ValueError):
                latency_ms = None
        if latency_ms is None:
            st, et = start_time, end_time
            if st is None:
                st, et = kwargs.get("start_time"), kwargs.get("end_time")
            try:
                if st is not None and et is not None:
                    latency_ms = (et - st).total_seconds() * 1000.0
            except (AttributeError, TypeError):
                pass

        # usage from the response, falling back to standard_logging_object
        # (streaming responses carry usage there, not on the chunk object)
        usage = _extract_usage(response)
        if all(usage.get(k) is None for k in
               ("prompt_tokens", "completion_tokens")):
            slo = kwargs.get("standard_logging_object")
            if slo is not None:
                usage = _extract_usage(
                    {"usage": _get(slo, "usage")
                             or _get(slo, "response", {})})
        cost = usage["response_usage_cost_usd"]
        if cost is None:
            cost = kwargs.get("response_cost")
        row = {
            "ts_ms": int(time.time() * 1000),
            "call_id": str(call_id),
            "experiment_id": AB_EXPERIMENT_ID,
            "tenant_id": AB_TENANT_ID,
            "arm": a["arm"],
            "enrolled": a["enrolled"],
            "bypass_reason": a["bypass_reason"],
            "session_hash": a["session_hash"],
            "fw_session_affinity": a["fw_session_affinity"],
            # hash only: never write the caller's raw end-user ID to disk
            "end_user_id_hash": _end_user_id_hash(end_user_id),
            "upstream_model": _get(response, "model"),
            "prompt_tokens": usage["prompt_tokens"],
            "completion_tokens": usage["completion_tokens"],
            "cached_prompt_tokens": usage["cached_prompt_tokens"],
            "cache_read_input_tokens": usage["cache_read_input_tokens"],
            "cache_creation_input_tokens":
                usage["cache_creation_input_tokens"],
            "latency_ms": latency_ms,
            "response_usage_cost_usd": cost,
        }
        with open(AB_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    # ------------------------------------------------------ success events
    async def async_log_success_event(self, kwargs, response_obj,
                                      start_time, end_time):
        """Streaming calls (e.g. `claude -p`) reach the spend log via this
        event hook; deduped by litellm_call_id so each request logs once."""
        kwargs = kwargs or {}
        call_id = kwargs.get("litellm_call_id")
        lp = kwargs.get("litellm_params") or {}
        meta = (kwargs.get("metadata") or kwargs.get("litellm_metadata")
                or (lp.get("metadata") if isinstance(lp, dict) else None)
                or kwargs.get("standard_logging_object") or {})
        asg = _get(meta, "_ab_assignment")
        if call_id is not None and asg and call_id not in self._pending:
            _lru_add(self._pending, call_id, {"_ab_assignment": asg})
        self._record_spend(kwargs, response_obj,
                           start_time=start_time, end_time=end_time)

    def log_success_event(self, kwargs, response_obj, start_time, end_time):
        """Sync variant; some LiteLLM paths invoke the sync logger."""
        self._record_spend(kwargs or {}, response_obj,
                           start_time=start_time, end_time=end_time)

    # ------------------------------------------------------------- logging
    def _write_manifest_once(self, a):
        aff = a.get("fw_session_affinity")
        if not aff or aff in self._manifest_written:
            return
        _lru_add(self._manifest_written, aff)
        with open(AB_MANIFEST_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "fw_session_affinity": aff,
                "session_hash": a["session_hash"],
                "arm": a["arm"],
                "experiment_id": AB_EXPERIMENT_ID,
            }) + "\n")

    def _log_assignment(self, a, sticky_key, headers, extra_fields=None):
        row = {
            "ts_ms": int(time.time() * 1000),
            "experiment_id": AB_EXPERIMENT_ID,
            "tenant_id": AB_TENANT_ID,
            "arm": a["arm"],
            "enrolled": a["enrolled"],
            "bypass_reason": a["bypass_reason"],
            # Log both the internal session hash and the upstream affinity value
            # so gateway logs join 1:1 with Fireworks usage records.
            "session_hash": a["session_hash"],
            "fw_session_affinity": a["fw_session_affinity"],
        }
        if extra_fields:
            row.update(extra_fields)
        with open(AB_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        if a["fw_session_affinity"]:
            self._write_manifest_once(a)

    @staticmethod
    def redact_headers(headers: dict) -> dict:
        return {k: ("sha256:" + hashlib.sha256(str(v).encode()).hexdigest()[:8]
                    if k.lower() in SENSITIVE_HEADERS else v)
                for k, v in (headers or {}).items()}


# --------------------------------------------------------- ASGI middleware
class ABBlindingHeaderMiddleware:
    """Zero-buffering pure-ASGI middleware stripping x-litellm-model-* and
    other arm-leaking response headers on http.response.start."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                message["headers"] = [
                    (k, v) for k, v in message.get("headers", [])
                    if not _is_leak_header(k)
                ]
            await send(message)

        await self.app(scope, receive, send_wrapper)


try:
    from litellm.integrations.custom_logger import CustomLogger as _CLBase
except Exception:  # standalone/test use
    _CLBase = object


class _ABKitHookImpl(ABKitHook, _CLBase):
    pass


proxy_handler_instance = _ABKitHookImpl()
