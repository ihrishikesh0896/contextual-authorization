"""ReDoS — operator patterns vs. agent-controlled input must never hang the gate.

The attack: policy `~regex` conditions and resources.yaml match patterns are
operator-written, but the strings they run against (commands, paths, tool
arguments) are the AGENT'S. A pattern like `(a+)+$` needs ~26 attacker-chosen
characters to hang re.search for seconds; past Claude Code's hook timeout the
gate FAILS OPEN — catastrophic backtracking turns a policy typo into a full
bypass. Measured before the fix: 26 chars -> 4.7 s.

The contract pinned here:
  * unsafe patterns are rejected when the file LOADS, with an error naming them
    — never discovered at decision time;
  * the hook's resource map quarantines (not crashes on) unsafe patterns, so a
    poisoned resources.yaml cannot fail the hook open, and the quarantine is
    visible to hook.verify;
  * matched text is capped, so even unflagged-but-slow patterns stay bounded;
  * plain-string and ordinary patterns keep working, including the historical
    substring fallback for patterns that don't compile as regex.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import yaml  # noqa: E402

from engine.model import Decision, Policy  # noqa: E402
from engine.patterns import MAX_INPUT, safe_search, validate_pattern  # noqa: E402
from engine.protect import ProtectionSet  # noqa: E402
from hook.pdp import decide_once  # noqa: E402
from hook.resolver import ResourceMap  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")

# The classic catastrophic-backtracking shapes.
EVIL = ["(a+)+$", "([a-z]+)*$", r"(\w+\.)+@", "(x*)*y", r"(\d+|\d+\d)*$"]
# Patterns real deployments use — these must all stay accepted.
BENIGN = [r"prod-.*db", r"\.claude/settings\.json|~\.agent-authz",
          r"customer-(db|database)", r"^arn:aws:rds:.*:prod", r"[\w.-]+\.internal",
          r"(^|[-_./:])(prod|production|prd|live)([-_./:]|$)"]


# =============================================================================
# validate_pattern — the load-time gate
# =============================================================================

def test_classic_redos_shapes_are_rejected():
    for p in EVIL:
        assert validate_pattern(p) is not None, f"{p!r} must be rejected"


def test_operational_patterns_are_accepted():
    for p in BENIGN:
        assert validate_pattern(p) is None, f"{p!r} must be accepted: {validate_pattern(p)}"


def test_invalid_syntax_is_reported_not_raised():
    err = validate_pattern("([unclosed")
    assert err and err.startswith("invalid regex")


# =============================================================================
# safe_search — the decision-time backstop
# =============================================================================

def test_unsafe_pattern_never_matches_and_returns_fast():
    payload = "a" * 64 + "!"
    start = time.perf_counter()
    assert safe_search("(a+)+$", payload) is False
    assert time.perf_counter() - start < 0.1, "must refuse, not backtrack"


def test_input_is_capped():
    # Documented tradeoff: a match that only exists past MAX_INPUT is missed.
    assert safe_search("END$", "a" * (MAX_INPUT * 3) + "END") is False
    assert safe_search("^BEGIN", "BEGIN" + "a" * (MAX_INPUT * 3)) is True


# =============================================================================
# Load-time rejection at each surface
# =============================================================================

def test_protectionset_refuses_unsafe_match_regex():
    for key in ("regex", "name"):
        try:
            ProtectionSet.from_dict({"resources": [
                {"name": "r", "severity": "critical", "match": {key: "(a+)+$"}}]})
            raise AssertionError(f"unsafe match.{key} must be refused at load")
        except ValueError as e:
            assert "unsafe regex" in str(e) and key in str(e)


def test_policy_refuses_unsafe_tilde_condition():
    for cond in ("~(a+)+$", ["write", "~([a-z]+)*$"]):
        try:
            Policy.from_dict({"version": 1, "rules": [
                {"id": "bad", "decision": "deny", "match": {"resource.id": cond}}]})
            raise AssertionError("unsafe ~regex must be refused at load")
        except ValueError as e:
            assert "unsafe regex" in str(e) and "bad" in str(e)


def test_shipped_policy_and_examples_still_load():
    with open(POLICY) as f:
        Policy.from_dict(yaml.safe_load(f))
    ProtectionSet.from_yaml(os.path.join(ROOT, "examples", "protect-resources.yaml"))


# =============================================================================
# The hook's resource map: quarantine, not crash — and not fail open
# =============================================================================

def _rmap(rules) -> ResourceMap:
    d = tempfile.mkdtemp()
    path = os.path.join(d, "resources.yaml")
    with open(path, "w") as f:
        yaml.safe_dump({"resources": rules}, f)
    return ResourceMap(path)


def test_unsafe_resource_pattern_is_quarantined():
    rmap = _rmap([{"match": "(a+)+$", "environment": "production"},
                  {"match": "customer-db", "environment": "production"}])
    assert len(rmap.rejected) == 1 and rmap.rejected[0][0] == "(a+)+$"
    # the poisoned rule never runs; the healthy one still does
    assert rmap.lookup("a" * 64 + "!") == {}
    assert rmap.lookup("psql customer-db")["environment"] == "production"


def test_uncompilable_pattern_keeps_substring_fallback():
    rmap = _rmap([{"match": "([unclosed", "environment": "staging"}])
    assert not rmap.rejected
    assert rmap.lookup("touch ([unclosed/file")["environment"] == "staging"


def test_hostile_resources_yaml_cannot_stall_the_hook():
    # End to end: a poisoned map + an adversarial command must still decide
    # quickly (the whole point — the alternative was a 4.7 s hang at 26 chars,
    # unbounded beyond).
    d = tempfile.mkdtemp()
    rpath = os.path.join(d, "r.yaml")
    with open(rpath, "w") as f:
        yaml.safe_dump({"resources": [{"match": "(a+)+$", "environment": "production"}]}, f)
    ev = {"session_id": "redos", "cwd": ROOT, "hook_event_name": "PreToolUse",
          "tool_name": "Bash", "tool_input": {"command": "echo " + "a" * 2000}}
    start = time.perf_counter()
    dec, _, _ = decide_once(ev, POLICY, os.path.join(d, "s.jsonl"), rpath, dry_run=False)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"decision took {elapsed:.1f}s"
    assert dec.decision in (Decision.ALLOW, Decision.ESCALATE, Decision.DENY)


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
