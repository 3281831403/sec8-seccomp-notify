"""Public smoke tests for the seccomp notification supervisor."""

from __future__ import annotations

from scmpnotify import (
    advance,
    cache_get,
    cache_put,
    new_context,
    parse_filter,
)


def _filter(**over):
    raw = {
        "apiVersion": "scmp-notify/1",
        "filter": "guard",
        "arch": "x86_64",
        "defaultAction": "allow",
        "cache_ttl": 60,
        "max_notifications": 4,
        "notify": [{"syscall": "openat", "action": "allow", "cache": True}],
    }
    raw.update(over)
    return raw


def test_public_api_version_must_match_exactly() -> None:
    assert parse_filter(_filter()) is not None
    assert parse_filter(_filter(apiVersion="scmp-notify/1x")) is None


def test_public_architecture_must_be_known() -> None:
    assert parse_filter(_filter(arch="riscv64")) is None
    assert parse_filter(_filter(arch="aarch64")) is not None


def test_public_monitored_syscalls_must_be_unique() -> None:
    entries = [
        {"syscall": "openat", "action": "allow", "cache": True},
        {"syscall": "openat", "action": "deny", "cache": False},
    ]
    assert parse_filter(_filter(notify=entries)) is None


def test_public_cache_entries_expire() -> None:
    state = cache_put({"entries": {}}, "k1", "allow", 30, 10)
    assert cache_get(state, "k1", 39) == "allow"
    assert cache_get(state, "k1", 40) is None


def test_public_zero_ttl_does_not_cache() -> None:
    state = cache_put({"entries": {}}, "k1", "allow", 0, 10)
    assert state["entries"] == {}
    assert cache_get(state, "k1", 10) is None