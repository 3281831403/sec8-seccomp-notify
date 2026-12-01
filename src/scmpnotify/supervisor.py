"""seccomp user notification supervisor: filters, verdict cache and resume stages."""

from __future__ import annotations

import copy
import hashlib
import json
import string

STAGES = ("received", "parsed", "filtered", "notified", "resumed")
API_VERSION = "scmp-notify/1"
ARCHES = ("x86_64", "aarch64")
DEFAULT_ACTIONS = ("allow", "errno")
NOTIFY_ACTIONS = ("allow", "deny")
MAX_SYSCALLS = 32
MAX_CALLS = 64
MAX_ARGS = 8
MAX_TTL = 300
MAX_NOTIFICATIONS = 1024
_SYSCALL_CHARS = frozenset(string.ascii_lowercase + string.digits + "_")
_ARG_CHARS = frozenset(string.ascii_letters + string.digits + "-_/@.:=")


def _syscall_ok(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 32:
        return False
    if name[0] not in string.ascii_lowercase:
        return False
    return all(ch in _SYSCALL_CHARS for ch in name)


def _args_ok(args):
    if not isinstance(args, (list, tuple)) or len(args) > MAX_ARGS:
        return False
    for arg in args:
        if not isinstance(arg, str) or not 1 <= len(arg) <= 64:
            return False
        if any(ch not in _ARG_CHARS for ch in arg):
            return False
    return True


def parse_filter(raw):
    """Parse one notification filter description."""
    if not isinstance(raw, dict):
        return None
    if not str(raw.get("apiVersion", "")).startswith("scmp-notify"):
        return None
    name = raw.get("filter")
    if not _syscall_ok(name):
        return None
    arch = raw.get("arch")
    if not isinstance(arch, str) or not arch:
        return None
    default_action = raw.get("defaultAction")
    if default_action not in DEFAULT_ACTIONS:
        return None
    ttl = raw.get("cache_ttl")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 0 <= ttl <= MAX_TTL:
        return None
    budget = raw.get("max_notifications")
    if not isinstance(budget, int) or isinstance(budget, bool):
        return None
    if not 1 <= budget <= MAX_NOTIFICATIONS:
        return None
    entries = raw.get("notify")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SYSCALLS:
        return None
    seen = set()
    folded = []
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        syscall = entry.get("syscall")
        if not _syscall_ok(syscall):
            return None
        seen.add(syscall)
        action = entry.get("action")
        if action not in NOTIFY_ACTIONS:
            return None
        cache = entry.get("cache")
        if not isinstance(cache, bool):
            return None
        folded.append({"syscall": syscall, "action": action, "cache": cache})
    return {
        "apiVersion": API_VERSION,
        "filter": name,
        "arch": arch,
        "defaultAction": default_action,
        "cache_ttl": ttl,
        "max_notifications": budget,
        "notify": folded,
    }


def _call_ok(call):
    if not isinstance(call, dict):
        return False
    pid = call.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
        return False
    if not _syscall_ok(call.get("syscall")):
        return False
    return _args_ok(call.get("args"))


def _cache_key(call):
    args = call.get("args") or []
    return f"{call.get('pid')}:{call.get('syscall')}:" + ",".join(args)


def cache_put(state, key, verdict, ttl, now):
    """Store one verdict when the time to live is positive."""
    if not isinstance(state, dict) or not isinstance(key, str) or not key:
        return None
    if verdict not in NOTIFY_ACTIONS:
        return None
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 0 <= ttl <= MAX_TTL:
        return None
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        return None
    entries = state.get("entries")
    if not isinstance(entries, dict):
        return None
    updated = dict(entries)
    updated[key] = {"verdict": verdict, "expires": now + ttl}
    return {"entries": updated}


def cache_get(state, key, now):
    """Read one unexpired verdict."""
    if not isinstance(state, dict) or not isinstance(key, str):
        return None
    entries = state.get("entries")
    if not isinstance(entries, dict):
        return None
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        return None
    entry = entries.get(key)
    if not isinstance(entry, dict):
        return None
    expires = entry.get("expires")
    verdict = entry.get("verdict")
    if verdict not in NOTIFY_ACTIONS or not isinstance(expires, int):
        return None
    if now > expires:
        return None
    return verdict


def evaluate_syscall(filter, call, state=None, now=0):
    """Decide whether one syscall is monitored, cached or default handled."""
    invalid = {"verdict": "errno", "source": "invalid"}
    if not isinstance(filter, dict) or not _call_ok(call):
        return invalid
    monitored = {entry["syscall"]: entry for entry in filter.get("notify") or []}
    entry = monitored.get(call["syscall"])
    if entry is None:
        return {"verdict": filter.get("defaultAction"), "source": "default"}
    if entry.get("cache"):
        cached = cache_get(state or {"entries": {}}, _cache_key(call), now)
        _ = cached
    return {"verdict": "notify", "source": "filter"}


def notify_response(filter, call, verdict):
    """Build the supervisor response for one notification."""
    if not isinstance(filter, dict) or not _call_ok(call):
        return None
    if verdict not in NOTIFY_ACTIONS:
        return None
    body = "|".join(
        [
            str(call["pid"]),
            call["syscall"],
            verdict,
        ]
    )
    return {
        "id": hashlib.sha256(body.encode("utf-8")).hexdigest()[:12],
        "verdict": verdict,
        "errno": 0 if verdict == "allow" else 1,
    }


def new_context():
    """Create a fresh supervisor context parked at the received stage."""
    return {
        "stage": "received",
        "filter": None,
        "cache": None,
        "responses": None,
        "audit": [],
        "checkpoint": {
            "stage": "received",
            "filter": None,
            "cache": None,
            "responses": None,
        },
    }


def _checkpoint(ctx):
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "filter": copy.deepcopy(ctx["filter"]),
        "cache": copy.deepcopy(ctx["cache"]),
        "responses": copy.deepcopy(ctx["responses"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) <= current:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if not isinstance(payload, dict):
        return False
    if stage == "parsed":
        ctx["filter"] = copy.deepcopy(payload)
    elif stage == "filtered":
        ctx["cache"] = copy.deepcopy(payload.get("cache"))
    elif stage in ("notified", "resumed"):
        ctx["responses"] = copy.deepcopy(payload.get("responses"))
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent stage checkpoint."""
    if not isinstance(ctx, dict):
        return None
    ctx["stage"] = "received"
    ctx["filter"] = None
    ctx["cache"] = None
    ctx["responses"] = None
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _fingerprint(filter, calls, responses):
    payload = {
        "apiVersion": filter.get("apiVersion"),
        "filter": filter.get("filter"),
        "arch": filter.get("arch"),
        "defaultAction": filter.get("defaultAction"),
        "cache_ttl": filter.get("cache_ttl"),
        "notify": sorted(filter.get("notify") or [], key=lambda item: item["syscall"]),
        "calls": sorted(
            [
                {
                    "pid": call.get("pid"),
                    "syscall": call.get("syscall"),
                    "args": list(call.get("args") or []),
                }
                for call in calls
                if isinstance(call, dict)
            ],
            key=lambda item: (item["pid"], item["syscall"], item["args"]),
        ),
        "responses": sorted(
            [
                {"id": item["id"], "verdict": item["verdict"]}
                for item in responses
                if isinstance(item, dict)
            ],
            key=lambda item: item["id"],
        ),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_supervisor(raw, calls):
    """Drive one supervision pass over a batch of syscalls."""
    ctx = new_context()

    def result(reason=None, fingerprint=None):
        responses = ctx.get("responses") or []
        return {
            "filter": (ctx.get("filter") or {}).get("filter"),
            "allowed": sum(1 for item in responses if item["verdict"] == "allow"),
            "denied": sum(1 for item in responses if item["verdict"] == "deny"),
            "notified": len(responses),
            "responses": copy.deepcopy(responses),
            "blocked": reason is not None,
            "reason": reason or "ok",
            "stage": ctx["stage"],
            "fingerprint": fingerprint,
            "audit": list(ctx["audit"]),
        }

    filter_spec = parse_filter(raw)
    if filter_spec is None:
        ctx["audit"].append("parse-failed")
        return result("invalid-filter")
    advance(ctx, "parsed", filter_spec)
    if not isinstance(calls, (list, tuple)) or len(calls) > MAX_CALLS:
        ctx["audit"].append("filter-failed")
        return result("invalid-calls")
    monitored = {entry["syscall"]: entry for entry in filter_spec["notify"]}
    state = {"entries": {}}
    responses = []
    for index, call in enumerate(calls):
        if not _call_ok(call):
            ctx["audit"].append("filter-failed")
            return result("invalid-calls")
        outcome = evaluate_syscall(filter_spec, call, state, index)
        if outcome["source"] == "invalid":
            ctx["audit"].append("filter-failed")
            return result("invalid-calls")
        if outcome["verdict"] != "notify":
            continue
        if len(responses) > filter_spec["max_notifications"]:
            ctx["responses"] = copy.deepcopy(responses)
            advance(ctx, "filtered", {"cache": state})
            ctx["audit"].append("budget-exceeded")
            return result("budget-exceeded")
        entry = monitored[call["syscall"]]
        response = notify_response(filter_spec, call, entry["action"])
        if response is None:
            ctx["audit"].append("notify-failed")
            return result("invalid-response")
        responses.append(response)
        if entry.get("cache"):
            updated = cache_put(
                state, _cache_key(call), entry["action"], filter_spec["cache_ttl"], index
            )
            if updated is None:
                ctx["audit"].append("cache-failed")
                return result("invalid-cache")
            state = updated
    advance(ctx, "filtered", {"cache": state})
    advance(ctx, "notified", {"responses": responses})
    advance(ctx, "resumed", {"responses": responses})
    return result(None, _fingerprint(filter_spec, calls, responses))