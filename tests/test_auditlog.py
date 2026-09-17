"""Hash-chained audit log — a same-uid tamper must be detectable, not just forbidden.

The audit log is what a decision is judged by after the fact. Append-only-by-
convention isn't tamper-evident: the agent runs as the file's own owner, so
nothing but goodwill stopped a surgical edit of one past record — the
self-protection policy rule blocks `rm`/truncate of the file, but a targeted
`sed` on one line inside it was never caught by anything.

Each record commits to a SHA-256 of the record before it, so editing,
deleting, or reordering any record breaks the hash the NEXT record already
committed to. verify_chain finds exactly where. This file pins: the chain
survives real production (through hook.pdp.audit and sdk/guard.py's
Authorizer, not just direct calls to engine.auditlog), tampering of every
kind is caught, untouched-by-design edge cases (empty file, single record,
pre-chain legacy records) don't false-positive, and the windowed check used
by hook.verify's default path has the scope its docstring promises.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.auditlog import append_signed, verify_chain  # noqa: E402
from hook.pdp import decide_once  # noqa: E402
from sdk import Authorizer  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")


def _tmp():
    return tempfile.mkdtemp()


# =============================================================================
# A clean chain verifies clean
# =============================================================================

def test_empty_or_missing_file_is_clean():
    assert verify_chain(os.path.join(_tmp(), "nope.jsonl")) == \
        {"records": 0, "broken_at": None, "reason": None}


def test_single_record_verifies():
    path = os.path.join(_tmp(), "a.jsonl")
    append_signed(path, {"decision": {"outcome": "allow"}})
    result = verify_chain(path)
    assert result == {"records": 1, "broken_at": None, "reason": None}


def test_chain_of_many_records_verifies():
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(20):
        append_signed(path, {"seq_marker": i, "decision": {"outcome": "allow"}})
    result = verify_chain(path)
    assert result == {"records": 20, "broken_at": None, "reason": None}


def test_each_record_carries_an_increasing_sequence_number():
    path = os.path.join(_tmp(), "a.jsonl")
    seqs = [append_signed(path, {"i": i})["chain"]["seq"] for i in range(5)]
    assert seqs == [0, 1, 2, 3, 4]


# =============================================================================
# Tampering is caught — every mode
# =============================================================================

def _lines(path):
    with open(path) as f:
        return f.read().splitlines()


def _rewrite(path, lines):
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def test_editing_a_past_record_breaks_the_chain():
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(5):
        append_signed(path, {"i": i, "decision": {"outcome": "allow"}})
    lines = _lines(path)
    rec = json.loads(lines[2])
    rec["decision"]["outcome"] = "deny"  # the tamper: flip a past decision
    lines[2] = json.dumps(rec)
    _rewrite(path, lines)

    result = verify_chain(path)
    assert result["broken_at"] is not None
    assert "hash mismatch" in result["reason"]


def test_deleting_a_record_breaks_the_chain():
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(5):
        append_signed(path, {"i": i})
    lines = _lines(path)
    del lines[2]
    _rewrite(path, lines)

    result = verify_chain(path)
    assert result["broken_at"] is not None
    assert "prev-hash mismatch" in result["reason"]


def test_reordering_records_breaks_the_chain():
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(5):
        append_signed(path, {"i": i})
    lines = _lines(path)
    lines[2], lines[3] = lines[3], lines[2]
    _rewrite(path, lines)

    result = verify_chain(path)
    assert result["broken_at"] is not None


def test_truncating_the_tail_is_not_a_lie_about_what_remains():
    # Deleting the LAST record(s) leaves the remaining chain internally
    # consistent — there's nothing left to contradict. This is a known,
    # documented limit (same-uid tamper-evident, not tamper-proof): it is
    # caught only by an external witness to the true tail (e.g. hook.verify
    # run on a schedule, or shipping the log off-box), not by the file alone.
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(5):
        append_signed(path, {"i": i})
    lines = _lines(path)[:3]
    _rewrite(path, lines)
    result = verify_chain(path)
    assert result == {"records": 3, "broken_at": None, "reason": None}


def test_a_full_rewrite_from_scratch_is_internally_consistent_but_detectable_externally():
    # Same limit from the other direction: replacing the whole file with a
    # freshly-chained fake history verifies clean in isolation. Detecting
    # this requires comparing against a hash recorded elsewhere (an
    # out-of-band witness) — verify_chain alone cannot see outside its input.
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(5):
        append_signed(path, {"i": i, "decision": {"outcome": "deny"}})
    real_last_hash = json.loads(_lines(path)[-1])["chain"]["hash"]

    os.remove(path)
    for i in range(5):
        append_signed(path, {"i": i, "decision": {"outcome": "allow"}})  # forged
    result = verify_chain(path)
    assert result["broken_at"] is None  # consistent in isolation
    forged_last_hash = json.loads(_lines(path)[-1])["chain"]["hash"]
    assert forged_last_hash != real_last_hash  # but doesn't match the witness


# =============================================================================
# Legacy (pre-chain) records don't false-positive
# =============================================================================

def test_unchained_legacy_records_restart_the_chain_without_failing():
    path = os.path.join(_tmp(), "a.jsonl")
    with open(path, "w") as f:
        f.write(json.dumps({"decision": {"outcome": "allow"}}) + "\n")  # no "chain"
    append_signed(path, {"decision": {"outcome": "deny"}})
    result = verify_chain(path)
    assert result == {"records": 2, "broken_at": None, "reason": None}


# =============================================================================
# Windowed vs. full scan
# =============================================================================

def test_windowed_scan_catches_tampering_inside_the_window():
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(10):
        append_signed(path, {"i": i})
    lines = _lines(path)
    rec = json.loads(lines[8])  # within the last 5
    rec["i"] = "tampered"
    lines[8] = json.dumps(rec)
    _rewrite(path, lines)

    result = verify_chain(path, window=5)
    assert result["broken_at"] is not None


def test_windowed_scan_does_not_see_tampering_outside_the_window():
    # Documented scope limit: a windowed check only covers what it reads.
    path = os.path.join(_tmp(), "a.jsonl")
    for i in range(10):
        append_signed(path, {"i": i})
    lines = _lines(path)
    rec = json.loads(lines[1])  # well before the last 3
    rec["i"] = "tampered"
    lines[1] = json.dumps(rec)
    _rewrite(path, lines)

    result = verify_chain(path, window=3)
    assert result["broken_at"] is None  # clean *within the window it scanned*
    assert verify_chain(path, window=None)["broken_at"] is not None  # full scan catches it


# =============================================================================
# End-to-end through real production code paths — not just direct calls
# =============================================================================

def test_hook_audit_writes_a_chained_log():
    d = _tmp()
    audit_path = os.path.join(d, "audit.jsonl")
    for cmd in ("npm test", "rm -rf /", "cat ~/.aws/credentials"):
        decide_once({"session_id": "chain-e2e", "cwd": ROOT, "tool_name": "Bash",
                    "tool_input": {"command": cmd}},
                   POLICY, os.path.join(d, "s.jsonl"), os.path.join(d, "r.yaml"),
                   dry_run=True, audit_path=audit_path)
    result = verify_chain(audit_path)
    assert result == {"records": 3, "broken_at": None, "reason": None}


def test_sdk_audit_writes_a_chained_log():
    d = _tmp()
    audit_path = os.path.join(d, "audit.jsonl")
    a = Authorizer(os.path.join(ROOT, "examples", "protect-resources.yaml"),
                  sessions_path=os.path.join(d, "s.jsonl"), audit_path=audit_path)
    for i in range(3):
        a.check("fs", "read_file", {"path": f"/tmp/x{i}"})
    result = verify_chain(audit_path)
    assert result == {"records": 3, "broken_at": None, "reason": None}


def test_hook_and_sdk_audit_entries_stay_readable_by_existing_key_access():
    # Backward compatibility: the chain block is additive, existing PDR
    # consumers (hook.report, webapp) that key straight into the record must
    # not break.
    d = _tmp()
    audit_path = os.path.join(d, "audit.jsonl")
    decide_once({"session_id": "compat", "cwd": ROOT, "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /"}},
               POLICY, os.path.join(d, "s.jsonl"), os.path.join(d, "r.yaml"),
               dry_run=True, audit_path=audit_path)
    pdr = json.loads(open(audit_path).read().splitlines()[0])
    assert pdr["decision"]["outcome"] == "deny"
    assert pdr["versions"]["engine"]
    assert "chain" in pdr and pdr["chain"]["seq"] == 0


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
