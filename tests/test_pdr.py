"""Policy Decision Record — contract, reproducibility, and corpus replay.

A PDR is only useful if two things hold:

  * it is *complete* — principal, action, resource, decision, evidence, versions,
    so a decision can be explained after the fact without the original request;
  * it is *reproducible* — replaying its evidence through the same policy returns
    the same outcome, and replaying through a different policy returns the honest
    delta. That is what lets `report --against` answer "would this policy change
    my real traffic?" before anyone arms enforcement.
"""

from __future__ import annotations

import json
import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import (  # noqa: E402
    ANALYSIS,
    ENGINE_VERSION,
    Trust,
    build_pdr,
    evaluate,
    is_replayable,
    load_policy,
    load_request,
    replay_pdr,
)
from engine.pdr import PDR_VERSION  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _baseline():
    with open(os.path.join(ROOT, "policies", "baseline.yaml")) as f:
        return load_policy(yaml.safe_load(f))


def _pdr_for(req_dict, policy, trust=None):
    req = load_request(req_dict)
    dec = evaluate(req, policy, trust=trust)
    pdr = build_pdr(dec, mode="dry-run", enforcement_point="test",
                    session_id="s1", policy_version=policy.version)
    return dec, pdr


_PRINCIPAL = {"human": "alice", "agent": "claude", "identity_model": "user-inherited"}

_PROD_DELETE = {
    "principal": _PRINCIPAL,
    "action": {"tool": "aws", "operation": "delete_db_instance"},
    "resource": {"type": "rds", "environment": "production",
                 "classification": "restricted", "exposure": "private"},
}

_LOCAL_BUILD = {
    "principal": _PRINCIPAL,
    "action": {"tool": "bash", "operation": "rm -rf ./build"},
    "resource": {"type": "directory", "environment": "local",
                 "classification": "internal", "exposure": "private",
                 "labels": {"path_scope": "repo"}},
}

_READ_PUBLIC = {
    "principal": _PRINCIPAL,
    "action": {"tool": "bash", "operation": "cat README.md"},
    "resource": {"type": "file", "environment": "local",
                 "classification": "public", "exposure": "private"},
}

# Tiny inline policies for the diff test — same fact, opposite decision.
_LENIENT = load_policy({"version": 1, "default_decision": "allow", "rules": []})
_STRICT = load_policy({
    "version": 2, "default_decision": "allow",
    "rules": [{"id": "no-destructive", "match": {"action.category": "destructive"},
               "decision": "deny", "priority": 100,
               "description": "no destructive actions anywhere"}],
})


# =============================================================================
# CONTRACT — the record is complete and serializable
# =============================================================================

def test_pdr_has_the_full_schema():
    _, pdr = _pdr_for(_PROD_DELETE, _baseline())
    for key in ("pdr_version", "id", "ts", "mode", "enforcement_point",
                "principal", "action", "resource", "decision", "evidence",
                "versions"):
        assert key in pdr, f"missing top-level key {key!r}"
    assert pdr["pdr_version"] == PDR_VERSION
    assert pdr["principal"]["agent"] == "claude"
    assert pdr["action"]["semantic_category"] == "destructive"
    assert pdr["decision"]["reasons"], "reasons must explain the decision"
    assert pdr["evidence"]["facts"], "evidence.facts is the replayable ground truth"
    assert set(pdr["evidence"]["floors"]) == {"dataflow", "context_gaps"}


def test_pdr_stamps_engine_and_policy_versions():
    _, pdr = _pdr_for(_PROD_DELETE, _baseline())
    assert pdr["versions"]["engine"] == ENGINE_VERSION
    assert pdr["versions"]["policy"] == _baseline().version


def test_pdr_id_is_stable_and_shaped():
    _, pdr = _pdr_for(_PROD_DELETE, _baseline())
    assert len(pdr["id"]) == 16 and all(c in "0123456789abcdef" for c in pdr["id"])


def test_pdr_is_json_serializable():
    _, pdr = _pdr_for(_PROD_DELETE, _baseline())
    json.dumps(pdr)  # must not raise


# =============================================================================
# REPRODUCIBILITY — replaying the evidence returns the recorded outcome
# =============================================================================

def test_replay_same_policy_is_self_consistent():
    policy = _baseline()
    for req in (_PROD_DELETE, _LOCAL_BUILD, _READ_PUBLIC):
        dec, pdr = _pdr_for(req, policy, trust=Trust.enforcement())
        replayed = replay_pdr(pdr, policy)
        assert replayed["outcome"] == dec.decision.value, (
            f"replay drifted for {req['action']['operation']}: "
            f"{replayed['outcome']} != {dec.decision.value}")


def test_replay_against_stricter_policy_flips():
    # Under the lenient policy the destructive local build is allowed (analysis
    # mode, so the fail-closed session floor doesn't fire and we get a clean
    # allow to flip)...
    dec, pdr = _pdr_for(_LOCAL_BUILD, _LENIENT, trust=ANALYSIS)
    assert dec.decision.value == "allow"
    assert replay_pdr(pdr, _LENIENT)["outcome"] == "allow"
    # ...and the strict policy would DENY the very same recorded action.
    flipped = replay_pdr(pdr, _STRICT)
    assert flipped["outcome"] == "deny"
    assert "no-destructive" in flipped["matched_rules"]


def test_non_rule_floors_are_captured_and_reapplied_on_replay():
    # A destructive action with no environment: in enforcement mode the engine
    # fails closed (context gap) and escalates even though no rule fired.
    no_env = {
        "principal": _PRINCIPAL,
        "action": {"tool": "aws", "operation": "delete_db_instance"},
        "resource": {"type": "rds"},  # environment deliberately absent
    }
    dec, pdr = _pdr_for(no_env, _LENIENT, trust=Trust.enforcement())
    assert dec.decision.value == "escalate"
    assert pdr["evidence"]["floors"]["context_gaps"] is True
    # Replayed through a rule-less, allow-by-default policy it must STILL
    # escalate — proving the floor rides in the evidence, not just the rules.
    assert replay_pdr(pdr, _LENIENT)["outcome"] == "escalate"


# =============================================================================
# GUARDS — legacy records can't be silently mis-replayed
# =============================================================================

def test_legacy_thin_record_is_not_replayable():
    legacy = {"ts": 1, "decision": "allow", "risk": 0, "tool": "Bash",
              "command": "npm test", "rules": []}
    assert is_replayable(legacy) is False
    raised = False
    try:
        replay_pdr(legacy, _baseline())
    except ValueError:
        raised = True
    assert raised, "replaying an evidence-less record must raise, not guess"


def test_analysis_mode_pdr_also_round_trips():
    # Same guarantee holds regardless of trust mode, since evidence is captured
    # from the post-sanitize facts the decision was actually computed on.
    dec, pdr = _pdr_for(_PROD_DELETE, _baseline(), trust=ANALYSIS)
    assert replay_pdr(pdr, _baseline())["outcome"] == dec.decision.value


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
