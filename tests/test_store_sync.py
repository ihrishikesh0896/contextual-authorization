"""Multi-process session divergence — a long-lived store must not go stale.

The daemon (and an SDK Authorizer, and an MCP gateway process) each hold ONE
SessionStore in memory across many decisions. Before this fix that store was
loaded once at construction and never looked at disk again — so whenever a
DIFFERENT process wrote to the same sessions.jsonl (the in-process hook
fallback while the daemon was briefly down; a second gateway process; a
second SDK integration), the long-lived store's view silently diverged from
disk truth. Concretely: read a credential through the fallback while the
daemon is down, then destroy something through the daemon once it's back up
— the daemon never saw the read, so the kill-chain rule never fired.

SessionStore.history() now syncs with disk first (cheap: one stat when
nothing changed), which is the read path sanitize() calls right before
building facts — so this is fixed for every caller automatically, not just
ones that remember to call sync().
"""

from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Action, ActionCategory, Principal, Request, Resource  # noqa: E402
from engine.store import SessionStore  # noqa: E402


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
# The core bypass: two long-lived stores on the same file must converge
# =============================================================================

def test_a_second_store_sees_what_the_first_wrote():
    # store_a is constructed BEFORE store_b writes anything — the harder case,
    # and exactly the daemon's situation (long-lived, constructed once, then
    # a different process appends to the same file later).
    path = os.path.join(_tmp(), "s.jsonl")
    store_a = SessionStore(path)
    store_b = SessionStore(path)  # a second process, same file

    store_b.append("chain", _req(1000.0, category=ActionCategory.CREDENTIAL))
    # history() syncs with disk before returning — the read path sanitize()
    # uses — so store_a sees store_b's write on the very next call, with no
    # separate catch-up step required of the caller.
    hist = store_a.history("chain")
    assert len(hist) == 1
    assert hist[0]["action"]["category"] == "credential"


def test_kill_chain_fires_across_two_stores_on_the_same_file():
    # The end-to-end version: the fix that actually matters. A credential read
    # recorded by ONE store, a destructive action decided against a SECOND
    # store that existed before the read — the kill chain must still fire.
    from engine import load_policy
    from engine.evaluate import evaluate
    from engine.trust import Trust
    import yaml

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "policies", "local-dev.yaml")) as f:
        policy = load_policy(yaml.safe_load(f))

    path = os.path.join(_tmp(), "s.jsonl")
    store_a = SessionStore(path)   # e.g. "the daemon", constructed first
    store_a.ensure("chain")
    store_b = SessionStore(path)   # e.g. "the fallback", a second process

    # No self-declared category: enforcement trust drops it and re-derives
    # from the raw command, so this must be something the classifier
    # genuinely recognises as a credential read.
    cred_req = Request(
        principal=Principal(human="u", agent="a"),
        action=Action(tool="bash", operation="cat ~/.aws/credentials",
                     raw_command="cat ~/.aws/credentials"),
        resource=Resource(type="file", id="~/.aws/credentials",
                          classification="restricted"),
        session_id="chain", timestamp=1000.0,
    )
    cred_decision = evaluate(cred_req, policy, trust=Trust.enforcement(), store=store_b)
    store_b.append("chain", cred_req, cred_decision)

    destroy_req = Request(
        principal=Principal(human="u", agent="a"),
        action=Action(tool="bash", operation="rm -rf ./build", raw_command="rm -rf ./build"),
        resource=Resource(type="directory", id="./build", environment="local",
                          labels={"path_scope": "repo", "scratch": True}),
        session_id="chain", timestamp=1001.0,
    )
    decision = evaluate(destroy_req, policy, trust=Trust.enforcement(), store=store_a)
    assert decision.decision.value == "deny"
    assert "destructive-after-credentials" in decision.matched_rules


# =============================================================================
# The principal ledger (a separate file) must also converge
# =============================================================================

def test_principal_ledger_sync_across_stores():
    # carryover() syncs on its own — a caller shouldn't need to know to call
    # history() first to get a correct answer.
    path = os.path.join(_tmp(), "s.jsonl")
    store_a = SessionStore(path)
    store_b = SessionStore(path)
    p = Principal(human="u", agent="a")

    store_b.append("s1", _req(1000.0, category=ActionCategory.CREDENTIAL))
    assert store_a.carryover(p, 1000.0) != []


# =============================================================================
# Cheap when nothing changed, and safe when the file shrinks under us
# =============================================================================

def test_sync_is_a_single_stat_when_nothing_changed():
    path = os.path.join(_tmp(), "s.jsonl")
    store = SessionStore(path)
    store.append("s", _req(1000.0))
    offset_before = store._file_offset
    store.sync()
    store.sync()
    assert store._file_offset == offset_before  # no spurious re-reads/growth


def test_sync_tolerates_the_file_shrinking_from_a_foreign_compaction():
    path = os.path.join(_tmp(), "s.jsonl")
    store_a = SessionStore(path)
    store_b = SessionStore(path)
    store_b.append("old", _req(1000.0))
    store_b.append("new", _req(1005.0))
    # store_a catches up, then store_b rewrites the file smaller than what
    # store_a has already read.
    store_a.sync()
    store_b.compact()
    # Must not raise, and must not corrupt store_a's view of what it already
    # had — it just stops trying to re-read bytes that no longer exist.
    store_a.sync()
    assert len(store_a.history("new")) == 1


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
