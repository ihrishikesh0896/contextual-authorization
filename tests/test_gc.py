"""Session GC — a long-lived daemon must not grow without bound.

Two unbounded-growth vectors, both flagged by the review and neither
previously addressed:

  * every distinct session_id a daemon has ever seen stayed in memory forever
    (no evict/prune/TTL) — a laptop daemon running for weeks accumulates one
    dict entry per session forever;
  * a single very long session's history list grew without bound, so
    history()'s per-call deep copy (and session.analyse's per-decision fold)
    got more expensive for the rest of that session's life.

What this file pins:
  * stale sessions are evicted from memory after session_ttl, and a resumed
    stale session re-verifies rather than silently reusing ancient state
    (fail-safe, not fail-open);
  * a single session's history is bounded (_compact_session), and — the part
    that actually matters — compaction must not silently break the
    session.category_sequence kill-chain pattern the policy relies on
    (kill-chain-cred-priv: [credential, privilege] with the credential read
    arbitrarily far in the past);
  * the on-disk log gets rewritten (not left to grow forever) once enough
    staleness has accumulated, without the ephemeral in-process fallback path
    (a fresh SessionStore per call) ever paying for that rewrite.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Action, ActionCategory, Principal, Request, Resource  # noqa: E402
from engine.store import (  # noqa: E402
    MAX_SESSION_ENTRIES,
    SessionStore,
    _compact_session,
    _COMPACT_EVICTIONS_THRESHOLD,
)


def _tmp():
    return tempfile.mkdtemp()


def _req(ts, *, category=ActionCategory.READ, classification=None,
         human="u", agent="a"):
    return Request(
        principal=Principal(human=human, agent=agent),
        action=Action(tool="t", operation="op", category=category),
        resource=Resource(type="file", id="r", classification=classification),
        timestamp=ts,
    )


# =============================================================================
# Whole-session eviction by TTL
# =============================================================================

def test_stale_session_is_evicted_from_memory():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"), session_ttl=10.0)
    store.append("old", _req(1000.0))
    assert store.known("old")
    # A later action (any session) advances "now" past old's TTL.
    store.append("new", _req(1000.0 + 11.0))
    assert not store.known("old")
    assert store.known("new")


def test_session_within_ttl_survives():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"), session_ttl=10.0)
    store.append("s", _req(1000.0))
    store.append("other", _req(1005.0))
    assert store.known("s")


def test_eviction_is_fail_safe_not_fail_open():
    # A resumed stale session must come back "unknown" (so the enforcement
    # point re-verifies it) rather than quietly resurrecting old trust.
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"), session_ttl=10.0)
    store.append("s", _req(1000.0, category=ActionCategory.CREDENTIAL))
    store.append("bump", _req(1020.0))  # ages "s" out
    assert not store.known("s")
    assert store.history("s") == []


# =============================================================================
# Loading from disk applies the same TTL filter — a daemon restart must not
# resurrect what a live daemon would already have forgotten.
# =============================================================================

def test_load_from_disk_drops_stale_sessions():
    d = _tmp()
    path = os.path.join(d, "s.jsonl")
    store1 = SessionStore(path, session_ttl=10.0)
    store1.append("old", _req(1000.0))
    store1.append("recent", _req(1005.0))

    # Simulate a restart long after "old" (and "recent") went stale relative
    # to wall-clock "now" — patch the module's time.time() for the reload.
    import engine.store as store_mod
    real_time = store_mod.time.time
    store_mod.time.time = lambda: 1000.0 + 3600.0
    try:
        store2 = SessionStore(path, session_ttl=10.0)
    finally:
        store_mod.time.time = real_time
    assert not store2.known("old")
    assert not store2.known("recent")


# =============================================================================
# Per-session compaction — bounded size, kill-chain signal preserved
# =============================================================================

def test_short_session_is_never_compacted():
    entries = [{"action": {"category": "read"}, "resource": {}, "data": {},
               "timestamp": float(i)} for i in range(10)]
    assert _compact_session(entries) == entries


def test_long_session_is_bounded():
    store = SessionStore(None)  # in-memory only, no disk churn for this one
    for i in range(MAX_SESSION_ENTRIES + 300):
        store.append("marathon", _req(float(i)))
    assert len(store.history("marathon")) < MAX_SESSION_ENTRIES + 300


def test_compaction_preserves_the_credential_then_privilege_pattern():
    # The exact shape policies/local-dev.yaml's kill-chain-cred-priv rule
    # relies on: session.category_sequence == [credential, privilege],
    # matched by subsequence — with the credential read pushed far enough
    # into the past that compaction has to fold it into a synthetic entry.
    store = SessionStore(None)
    store.append("s", _req(0.0, category=ActionCategory.CREDENTIAL))
    for i in range(1, MAX_SESSION_ENTRIES + 250):
        store.append("s", _req(float(i)))  # ordinary reads pad the history
    store.append("s", _req(float(MAX_SESSION_ENTRIES + 250),
                           category=ActionCategory.PRIVILEGE))

    from engine.session import analyse
    facts = analyse(store.history("s"))
    assert facts.category_sequence[:1] == ["credential"] or "credential" in facts.category_sequence
    assert "privilege" in facts.category_sequence
    cred_idx = facts.category_sequence.index("credential")
    priv_idx = len(facts.category_sequence) - 1 - facts.category_sequence[::-1].index("privilege")
    assert cred_idx < priv_idx, "credential must still precede privilege after compaction"
    assert len(store.history("s")) < MAX_SESSION_ENTRIES + 251


def test_compaction_preserves_the_read_max_classification_high_water_mark():
    store = SessionStore(None)
    store.append("s", _req(0.0, classification="restricted"))
    for i in range(1, MAX_SESSION_ENTRIES + 250):
        store.append("s", _req(float(i), classification="internal"))

    from engine.session import analyse
    facts = analyse(store.history("s"))
    assert facts.read_max_classification == "restricted"


def test_compaction_does_not_affect_destructive_last_60s():
    # Compacted entries are, by construction, never within the last 60s —
    # only the kept recent tail can be, and that stays raw.
    store = SessionStore(None)
    for i in range(MAX_SESSION_ENTRIES + 250):
        store.append("s", _req(float(i)))
    now = float(MAX_SESSION_ENTRIES + 260)
    for i in range(3):
        store.append("s", _req(now - i, category=ActionCategory.DESTRUCTIVE))

    from engine.session import analyse
    facts = analyse(store.history("s"), now_ts=now)
    assert facts.destructive_last_60s == 3


# =============================================================================
# On-disk compaction — rewritten, not left to grow forever; throttled so the
# ephemeral fallback path (fresh store per call) never pays for it
# =============================================================================

def test_compact_rewrites_the_file_to_match_memory():
    d = _tmp()
    path = os.path.join(d, "s.jsonl")
    store = SessionStore(path, session_ttl=10.0)
    store.append("old", _req(1000.0))
    store.append("keep", _req(1005.0))
    store.append("bump", _req(1020.0))  # ages "old" out in memory, not on disk yet

    lines_before = open(path).read().splitlines()
    assert len(lines_before) == 3  # append-only: nothing removed yet

    store.compact()
    lines_after = [json.loads(l)["session_id"] for l in open(path).read().splitlines()]
    assert "old" not in lines_after
    assert set(lines_after) <= {"keep", "bump"}


def test_automatic_compaction_triggers_after_threshold_evictions():
    # Disk is allowed to lag memory BETWEEN compactions (each append still
    # appends its own line regardless) — what must be true is that once
    # enough staleness accumulates, a rewrite happens at all, so the file
    # doesn't just grow by one line per append forever.
    d = _tmp()
    path = os.path.join(d, "s.jsonl")
    store = SessionStore(path, session_ttl=1.0)
    for i in range(30):
        store.append(f"s{i}", _req(float(i)))   # each ages the earlier ones out
    line_count = len(open(path).read().splitlines())
    assert line_count < 30, "the log must have been rewritten, not just appended to"
    assert store._evictions_since_compact < _COMPACT_EVICTIONS_THRESHOLD


def test_ephemeral_fallback_store_rarely_triggers_a_rewrite():
    # decide_once-style usage: a fresh SessionStore per call. One append
    # evicts at most the sessions already stale relative to it — far short of
    # the threshold — so the file is never rewritten from a single call.
    d = _tmp()
    path = os.path.join(d, "s.jsonl")
    SessionStore(path, session_ttl=10.0).append("a", _req(1000.0))
    mtime_before = os.path.getmtime(path)
    SessionStore(path, session_ttl=10.0).append("b", _req(1005.0))
    # The file was appended to (mtime changes on write) but not replaced.
    assert os.path.exists(path)
    lines = open(path).read().splitlines()
    assert len(lines) == 2  # both entries still present — no premature rewrite


if __name__ == "__main__":
    import types

    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and isinstance(fn, types.FunctionType):
            try:
                fn()
                print(f"PASS {name}")
            except AssertionError as e:
                failures += 1
                print(f"FAIL {name}: {e}")
    print(f"\n{'OK' if not failures else str(failures) + ' FAILED'}")
    raise SystemExit(1 if failures else 0)
