"""seccomp user notification supervisor: filters, verdict cache and resume stages.

Implements protocol PN-7 (see README.md):

* Clause 1/2/3: strict validation of the filter manifest and call records.
* Clause 4/5: fixed decision order with a TTL verdict cache.
* Clause 6: response identity over pid, syscall, args and verdict.
* Clause 7: notification budget enforcement at the filtering stage.
* Clause 8/9: one-step stage machine with out-of-order auditing and
  checkpoint-based rollback.
* Clause 10: order-independent canonical fingerprint.
"""

from __future__ import annotations

import copy
import hashlib
import json
import string

STAGES = ("received", "parsed", "filtered", "notified", "resumed")
STAGE_INDEX = {stage: index for index, stage in enumerate(STAGES)}
API_VERSION = "scmp-notify/1"
ARCHES = ("x86_64", "aarch64")
DEFAULT_ACTIONS = ("allow", "errno")
NOTIFY_ACTIONS = ("allow", "deny")
MAX_SYSCALLS = 32
MAX_CALLS = 64
MAX_ARGS = 8
MAX_ARG_LEN = 64
MAX_NAME_LEN = 32
MAX_TTL = 300
MAX_NOTIFICATIONS = 1024
_SYSCALL_CHARS = frozenset(string.ascii_lowercase + string.digits + "_")


def _syscall_ok(name):
    """Name rule (clauses 1-3): ^[a-z][a-z0-9_]{0,31}$."""
    if not isinstance(name, str) or not 1 <= len(name) <= MAX_NAME_LEN:
        return False
    if name[0] not in string.ascii_lowercase:
        return False
    return all(ch in _SYSCALL_CHARS for ch in name)


def _args_ok(args):
    """Clause 3: at most eight arguments, each a string of 1..64 characters.

    The protocol constrains only count and length; the character set is not
    restricted.
    """
    if not isinstance(args, (list, tuple)) or len(args) > MAX_ARGS:
        return False
    for arg in args:
        if not isinstance(arg, str) or not 1 <= len(arg) <= MAX_ARG_LEN:
            return False
    return True


def parse_filter(raw):
    """Parse one notification filter description (clauses 1 and 2)."""
    if not isinstance(raw, dict):
        return None
    # Clause 1: the manifest version must equal the agreed value as a whole
    # string -- a prefix such as "scmp-notify/1x" is not accepted.
    if raw.get("apiVersion") != API_VERSION:
        return None
    name = raw.get("filter")
    if not _syscall_ok(name):
        return None
    arch = raw.get("arch")
    if arch not in ARCHES:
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
        # Clause 2: monitored syscalls must not repeat.
        if syscall in seen:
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
    """Validate one call record (clause 3)."""
    if not isinstance(call, dict):
        return False
    pid = call.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
        return False
    if not _syscall_ok(call.get("syscall")):
        return False
    return _args_ok(call.get("args"))


def _cache_key(call):
    """Clause 5: cache key is determined by pid, syscall name and args."""
    args = call.get("args") or []
    return f"{call.get('pid')}:{call.get('syscall')}:" + ",".join(args)


def cache_put(state, key, verdict, ttl, now):
    """Store one verdict when the time to live is positive (clause 5).

    Returns a new state mapping; the input state is never mutated.  A TTL of
    zero means "do not write" and leaves the entry set unchanged.
    """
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
    if ttl == 0:
        return {"entries": dict(entries)}
    updated = dict(entries)
    updated[key] = {"verdict": verdict, "expires": now + ttl}
    return {"entries": updated}


def cache_get(state, key, now):
    """Read one unexpired verdict (clause 5).

    Expiry is ``now >= expires``: once the TTL has elapsed (including the
    exact expiry instant) the entry is considered expired and never hits.
    """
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
    if now >= expires:
        return None
    return verdict


def evaluate_syscall(filter, call, state=None, now=0):
    """Decide one syscall using the fixed order of clause 4.

    Returns an outcome dict with ``verdict``/``source``:

    * ``{"verdict": <defaultAction>, "source": "default"}`` for syscalls that
      are not monitored;
    * ``{"verdict": "allow"|"deny", "source": "cache"}`` for a monitored,
      cache-enabled call with a fresh cache hit (handled by the cached
      conclusion);
    * ``{"verdict": "notify", "source": "filter"}`` for a monitored call that
      needs a notification (cache disabled, or cache miss/expired).
    """
    invalid = {"verdict": "errno", "source": "invalid"}
    if not isinstance(filter, dict) or not _call_ok(call):
        return invalid
    monitored = {entry["syscall"]: entry for entry in filter.get("notify") or []}
    entry = monitored.get(call["syscall"])
    if entry is None:
        return {"verdict": filter.get("defaultAction"), "source": "default"}
    if entry.get("cache"):
        cached = cache_get(state, _cache_key(call), now)
        if cached is not None:
            return {"verdict": cached, "source": "cache"}
    return {"verdict": "notify", "source": "filter"}


def notify_response(filter, call, verdict):
    """Build the supervisor response for one notification (clause 6).

    The response identifier is derived from pid, syscall name, arguments and
    conclusion together.  Allow carries errno 0, deny carries errno 1.
    """
    if not isinstance(filter, dict) or not _call_ok(call):
        return None
    if verdict not in NOTIFY_ACTIONS:
        return None
    body = "|".join(
        [
            str(call["pid"]),
            call["syscall"],
            ",".join(call["args"]),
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
    """Move exactly one stage forward (clause 8).

    Only the immediate next stage is accepted.  Replaying the current stage
    or jumping ahead is recorded as ``out-of-order:<stage>`` in the audit
    trail and the context is left unchanged.
    """
    if not isinstance(ctx, dict) or stage not in STAGE_INDEX:
        return False
    current = STAGE_INDEX.get(ctx.get("stage"), -1)
    if STAGE_INDEX[stage] != current + 1:
        ctx.setdefault("audit", []).append("out-of-order:" + str(stage))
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
    ctx.setdefault("audit", []).append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the checkpoint of the most recent successful stage (clause 9).

    The checkpoint is taken after every successful stage transition, so a
    late rollback at/after the resumed stage restores the already produced
    responses instead of overwriting them.
    """
    if not isinstance(ctx, dict):
        return None
    checkpoint = ctx.get("checkpoint")
    if isinstance(checkpoint, dict):
        ctx["stage"] = checkpoint.get("stage", "received")
        ctx["filter"] = copy.deepcopy(checkpoint.get("filter"))
        ctx["cache"] = copy.deepcopy(checkpoint.get("cache"))
        ctx["responses"] = copy.deepcopy(checkpoint.get("responses"))
    else:
        ctx["stage"] = "received"
        ctx["filter"] = None
        ctx["cache"] = None
        ctx["responses"] = None
    ctx.setdefault("audit", []).append("rollback:" + str(reason))
    return ctx


def _fingerprint(filter, calls, responses):
    """Clause 10: canonical fingerprint over the contract fields only.

    Monitored items are sorted by syscall name, call records are sorted and
    response identifiers are sorted; call/notification order never affects
    the digest.
    """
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
    """Drive one supervision pass over a batch of syscalls.

    The pipeline walks received -> parsed -> filtered -> notified -> resumed.
    A budget exhaustion blocks inside the filtering stage and returns at
    ``filtered``; every other validation failure returns at the stage reached
    before the failing step.
    """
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
        # Logical clock for the deterministic batch is the call position;
        # cache expiry is evaluated against it (clause 5 boundary).
        outcome = evaluate_syscall(filter_spec, call, state, index)
        if outcome["source"] == "invalid":
            ctx["audit"].append("filter-failed")
            return result("invalid-calls")
        if outcome["verdict"] != "notify":
            # Unmonitored calls use the default action; fresh cache hits use
            # the cached conclusion.  Neither produces a notification and
            # neither consumes notification budget (clauses 4 and 7).
            continue
        if len(responses) >= filter_spec["max_notifications"]:
            # Budget already reached: block the next notification and stop at
            # the filtering stage.  The triggering call produces no response.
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
