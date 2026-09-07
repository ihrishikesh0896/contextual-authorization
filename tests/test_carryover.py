"""Principal-scoped context carryover — kill chains must survive a session reset.

Session-aware rules (kill-chain-destructive-after-credentials, exfil via
flow.source_classification) were keyed purely by session_id, and the caller —
the agent — picks that id. A proven bypass: read a credential, open a new
session, and the destructive step that follows is judged with no memory of the
read at all. tests/test_hook.py pins the end-to-end fix through the real hook
path; this file is the unit-level contract on SessionStore's ledger:
principal-keyed, TTL-bounded, and inert for actions that were never sensitive.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Action, ActionCategory, Principal, Request, Resource  # noqa: E402
from engine.store import SessionStore  # noqa: E402


def _req(human="u", agent="a", *, category=ActionCategory.READ,
         classification=None, ts=None):
    return Request(
        principal=Principal(human=human, agent=agent),
        action=Action(tool="t", operation="op", category=category),
        resource=Resource(type="file", id="r", classification=classification),
        timestamp=ts if ts is not None else time.time(),
    )


def _tmp():
    return tempfile.mkdtemp()


# =============================================================================
# The ledger only tracks what's carry-worthy
# =============================================================================

def test_ordinary_read_is_not_carried():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    req = _req(classification="internal")
    store.append("s1", req)
    assert store.carryover(req.principal, time.time()) == []


def test_credential_access_is_carried():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    req = _req(category=ActionCategory.CREDENTIAL)
    store.append("s1", req)
    carry = store.carryover(req.principal, time.time())
    assert len(carry) == 1
    assert carry[0]["action"]["category"] == "credential"


def test_confidential_read_is_carried_but_internal_is_not():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    store.append("s1", _req(classification="internal"))
    assert store.carryover(Principal(human="u", agent="a"), time.time()) == []
    store.append("s1", _req(classification="confidential"))
    carry = store.carryover(Principal(human="u", agent="a"), time.time())
    assert carry and carry[0]["data"]["classification"] == "confidential"


def test_writes_never_populate_the_ledger():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    req = _req(category=ActionCategory.WRITE, classification="restricted")
    store.append("s1", req)
    assert store.carryover(req.principal, time.time()) == []


# =============================================================================
# TTL — carryover fades, it does not persist forever
# =============================================================================

def test_carryover_expires_after_ttl():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"), carryover_ttl=1.0)
    req = _req(category=ActionCategory.CREDENTIAL, ts=1000.0)
    store.append("s1", req)
    assert store.carryover(req.principal, 1000.5) != []   # still fresh
    assert store.carryover(req.principal, 1002.0) == []   # past the TTL


def test_expired_principal_entries_are_pruned_on_write():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"), carryover_ttl=1.0)
    store.append("s1", _req(human="stale", category=ActionCategory.CREDENTIAL, ts=1000.0))
    # A later, unrelated append should evict the now-expired "stale" entry.
    store.append("s2", _req(human="fresh", category=ActionCategory.CREDENTIAL, ts=2000.0))
    assert "stale|a" not in store._principals
    assert "fresh|a" in store._principals


# =============================================================================
# Ranking — the highest classification seen wins, credential access is sticky
# =============================================================================

def test_classification_high_water_mark_within_the_ttl():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    p = Principal(human="u", agent="a")
    store.append("s1", _req(classification="confidential", ts=1.0))
    store.append("s1", _req(classification="restricted", ts=2.0))
    carry = store.carryover(p, 2.0)
    assert carry[0]["data"]["classification"] == "restricted"


def test_credential_flag_is_sticky_across_later_plain_reads():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    p = Principal(human="u", agent="a")
    store.append("s1", _req(category=ActionCategory.CREDENTIAL, ts=1.0))
    store.append("s1", _req(classification="confidential", ts=2.0))
    carry = store.carryover(p, 2.0)
    assert carry[0]["action"]["category"] == "credential"


# =============================================================================
# Isolation — keyed by principal, not global
# =============================================================================

def test_no_principal_no_carryover():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    anon = Principal(human=None, agent=None)
    store.append("s1", _req(human=None, agent=None, category=ActionCategory.CREDENTIAL))
    assert store.carryover(anon, time.time()) == []


def test_different_agent_same_human_is_a_different_principal():
    store = SessionStore(os.path.join(_tmp(), "s.jsonl"))
    store.append("s1", _req(human="u", agent="claude-code",
                            category=ActionCategory.CREDENTIAL))
    other = Principal(human="u", agent="some-other-agent")
    assert store.carryover(other, time.time()) == []


# =============================================================================
# Persistence — the ledger survives a process restart, like session history does
# =============================================================================

def test_ledger_round_trips_through_disk():
    d = _tmp()
    path = os.path.join(d, "s.jsonl")
    store1 = SessionStore(path)
    req = _req(category=ActionCategory.CREDENTIAL, ts=time.time())
    store1.append("s1", req)

    store2 = SessionStore(path)  # fresh process, same files
    carry = store2.carryover(req.principal, req.timestamp + 1)
    assert carry and carry[0]["action"]["category"] == "credential"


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
