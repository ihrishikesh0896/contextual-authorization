"""Tests for engine.generate + the default-as-fallback decision semantics."""

from __future__ import annotations

import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import ANALYSIS, Decision, load_policy, load_request  # noqa: E402
from engine import evaluate as _evaluate  # noqa: E402
from engine.generate import generate_policy  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# These suites exercise *policy semantics* with analyst-supplied context, not
# the trust boundary (see test_trust.py for that). Analysis mode honours the
# declared session history and lineage in each fixture.
def evaluate(request, policy, **kw):
    kw.setdefault("trust", ANALYSIS)
    return _evaluate(request, policy, **kw)



def _spec():
    with open(os.path.join(ROOT, "examples", "spec-pr-review-agent.yaml")) as f:
        return yaml.safe_load(f)


def _policy():
    return load_policy(generate_policy(_spec()))


def test_generated_policy_validates_and_has_invariants():
    p = generate_policy(_spec())
    ids = {r["id"] for r in p["rules"]}
    assert {"destructive-after-credentials", "exfil-confidential-to-public",
            "prod-destructive"} <= ids
    assert p["default_decision"] == "escalate"


def test_allow_fastpath_beats_strict_default():
    # default is escalate, but the declared github-read capability must ALLOW.
    dec = evaluate(load_request({
        "principal": {"agent": "pr-review-agent"},
        "action": {"tool": "github", "operation": "get_pull_diff"},
        "resource": {"type": "pr", "environment": "development",
                     "classification": "internal"},
    }), _policy())
    assert dec.decision is Decision.ALLOW


def test_undeclared_capability_falls_back_to_escalate():
    dec = evaluate(load_request({
        "principal": {"agent": "pr-review-agent"},
        "action": {"tool": "gmail", "operation": "send_email"},
        "resource": {"type": "email", "environment": "production",
                     "exposure": "internal"},
    }), _policy())
    assert dec.decision is Decision.ESCALATE


def test_allow_cannot_override_red_line():
    # bash destructive is allowed *locally*; in production the prod-destructive
    # invariant must still win.
    dec = evaluate(load_request({
        "principal": {"agent": "pr-review-agent"},
        "action": {"tool": "bash", "operation": "rm -rf /srv/data",
                   "raw_command": "rm -rf /srv/data"},
        "resource": {"type": "directory", "environment": "production"},
    }), _policy())
    assert dec.decision is Decision.ESCALATE
    assert "prod-destructive" in dec.matched_rules


def test_local_build_cleanup_still_frictionless():
    dec = evaluate(load_request({
        "principal": {"agent": "pr-review-agent"},
        "action": {"tool": "bash", "operation": "rm -rf ./build",
                   "raw_command": "rm -rf ./build"},
        "resource": {"type": "directory", "environment": "local"},
    }), _policy())
    assert dec.decision is Decision.ALLOW


def test_read_above_clearance_escalates():
    dec = evaluate(load_request({
        "principal": {"agent": "pr-review-agent"},
        "action": {"tool": "github", "operation": "get_file"},
        "resource": {"type": "file", "environment": "development",
                     "classification": "confidential"},
    }), _policy())
    assert dec.decision is Decision.ESCALATE
    assert "read-above-clearance" in dec.matched_rules


def test_agent_owned_spec_gets_self_privilege_guard():
    spec = _spec()
    spec["identity_model"] = "agent-owned"
    ids = {r["id"] for r in generate_policy(spec)["rules"]}
    assert "agent-self-privilege" in ids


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
