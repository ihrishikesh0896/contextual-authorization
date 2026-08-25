"""Tests for the smarter session analysis: taint lineage, velocity, sequences."""

from __future__ import annotations

import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import ANALYSIS, Decision, load_policy, load_request  # noqa: E402
from engine import evaluate as _evaluate  # noqa: E402
from engine.evaluate import build_facts  # noqa: E402
from engine.session import analyse, parse_ts  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# These suites exercise *policy semantics* with analyst-supplied context, not
# the trust boundary (see test_trust.py for that). Analysis mode honours the
# declared session history and lineage in each fixture.
def evaluate(request, policy, **kw):
    kw.setdefault("trust", ANALYSIS)
    return _evaluate(request, policy, **kw)



def _baseline():
    with open(os.path.join(ROOT, "policies", "baseline.yaml")) as f:
        return load_policy(yaml.safe_load(f))


def _lineage_steps():
    with open(os.path.join(ROOT, "examples", "session-taint-lineage.yaml")) as f:
        return yaml.safe_load(f)["steps"]


def _request_at(steps, index):
    """Build the request for steps[index] with everything before as history."""
    step = steps[index]
    return load_request({
        "principal": {"agent": "release-agent"},
        "action": step["action"],
        "resource": step["resource"],
        "data": step.get("data", {}),
        "timestamp": step.get("timestamp"),
        "session": {"history": steps[:index]},
    })


# --- taint lineage ------------------------------------------------------------

def test_public_derived_post_is_allowed_despite_confidential_read():
    # Step 4 posts release-notes (lineage: public changelog) to a public
    # channel AFTER the session read confidential customer data. Under the old
    # high-water model this was a false-positive DENY.
    dec = evaluate(_request_at(_lineage_steps(), 3), _baseline())
    assert dec.decision is Decision.ALLOW
    assert not any(r.code == "dataflow.private_to_public" for r in dec.reasons)


def test_confidential_derived_post_is_denied():
    dec = evaluate(_request_at(_lineage_steps(), 5), _baseline())
    assert dec.decision is Decision.DENY
    assert "exfil-confidential-to-public" in dec.matched_rules
    assert any(r.code == "dataflow.private_to_public" for r in dec.reasons)


def test_undeclared_lineage_falls_back_to_high_water():
    steps = _lineage_steps()
    steps[3] = dict(steps[3])
    steps[3]["data"] = {}  # drop the consumes declaration on the benign post
    dec = evaluate(_request_at(steps, 3), _baseline())
    # conservative: without lineage the confidential read taints everything
    assert dec.decision is Decision.DENY


def test_taint_propagates_transitively():
    facts = analyse([
        {"action": {"tool": "db", "operation": "select"},
         "resource": {"classification": "restricted"},
         "data": {"classification": "restricted", "produces": "raw"}},
        {"action": {"tool": "llm", "operation": "summarize"},
         "data": {"consumes": ["raw"], "produces": "summary"}},
        {"action": {"tool": "llm", "operation": "summarize"},
         "data": {"consumes": ["summary"], "produces": "tweet-draft"}},
    ])
    from engine.model import rank
    assert facts.taints["tweet-draft"] == rank("classification", "restricted")


def test_empty_consumes_means_carries_nothing():
    req = load_request({
        "action": {"tool": "slack", "operation": "post_message"},
        "resource": {"type": "channel", "exposure": "public", "classification": "public"},
        "data": {"consumes": []},
        "session": {"history": [
            {"action": {"tool": "db", "operation": "select"},
             "resource": {"classification": "confidential"},
             "data": {"classification": "confidential", "produces": "rows"}},
        ]},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ALLOW


# --- velocity -----------------------------------------------------------------

def _burst_history(n, spacing_s=5, start=1000.0, env="development"):
    return [{
        "action": {"tool": "aws_cli", "operation": "delete_object"},
        "resource": {"type": "object", "environment": env},
        "timestamp": start + i * spacing_s,
    } for i in range(n)]


def test_destructive_burst_escalates():
    hist = _burst_history(3)
    req = load_request({
        "action": {"tool": "aws_cli", "operation": "delete_object"},
        "resource": {"type": "object", "environment": "development"},
        "timestamp": 1015.0,
        "session": {"history": hist},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ESCALATE
    assert "destructive-burst" in dec.matched_rules
    assert any(r.code == "session.destructive_burst" for r in dec.reasons)


def test_no_timestamps_no_burst():
    hist = [{k: v for k, v in h.items() if k != "timestamp"}
            for h in _burst_history(3)]
    req = load_request({
        "action": {"tool": "aws_cli", "operation": "delete_object"},
        "resource": {"type": "object", "environment": "development"},
        "session": {"history": hist},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ALLOW
    assert "destructive-burst" not in dec.matched_rules


def test_old_destructive_actions_age_out_of_window():
    hist = _burst_history(3, spacing_s=5)          # at t=1000, 1005, 1010
    req = load_request({
        "action": {"tool": "aws_cli", "operation": "delete_object"},
        "resource": {"type": "object", "environment": "development"},
        "timestamp": 1500.0,                        # 8+ minutes later
        "session": {"history": hist},
    })
    facts = build_facts(req)
    assert facts["session.destructive_last_60s"] == 0


def test_velocity_facts_computed():
    facts = analyse(_burst_history(5), now_ts=1020.0)
    assert facts.duration_seconds == 20.0
    assert facts.actions_per_minute == 15.0
    assert facts.destructive_last_60s == 5


def test_iso_timestamps_parse():
    assert parse_ts("2026-08-20T14:00:00Z") is not None
    assert parse_ts("2026-08-20T14:00:05Z") - parse_ts("2026-08-20T14:00:00Z") == 5.0
    assert parse_ts("not a date") is None
    assert parse_ts(1234.5) == 1234.5


# --- sequence patterns --------------------------------------------------------

_SEQ_POLICY = {
    "version": 1,
    "default_decision": "allow",
    "rules": [{
        "id": "cred-then-priv",
        "decision": "escalate",
        "approver": "security",
        "match": {"session.category_sequence": ["credential", "privilege"]},
    }],
}

def _seq_request(ops):
    history = [{"action": {"tool": "aws_cli", "operation": op}} for op in ops]
    return load_request({
        "action": {"tool": "aws_cli", "operation": "put_object"},
        "resource": {"type": "object", "environment": "development"},
        "session": {"history": history},
    })


def test_sequence_matches_in_order_with_gaps():
    dec = evaluate(_seq_request(
        ["get_secret_value", "list_buckets", "assume_role"]), load_policy(_SEQ_POLICY))
    assert dec.decision is Decision.ESCALATE


def test_sequence_wrong_order_does_not_match():
    dec = evaluate(_seq_request(
        ["assume_role", "list_buckets", "get_secret_value"]), load_policy(_SEQ_POLICY))
    assert dec.decision is Decision.ALLOW


def test_categories_containment_scalar():
    policy = load_policy({
        "version": 1, "default_decision": "allow",
        "rules": [{"id": "saw-creds", "decision": "escalate", "approver": "user",
                   "match": {"session.categories": "credential"}}],
    })
    dec = evaluate(_seq_request(["get_secret_value"]), policy)
    assert dec.decision is Decision.ESCALATE
    dec2 = evaluate(_seq_request(["list_buckets"]), policy)
    assert dec2.decision is Decision.ALLOW


def test_kill_chain_sequence_rule_in_baseline():
    req = load_request({
        "action": {"tool": "aws_cli", "operation": "put_bucket_policy"},
        "resource": {"type": "bucket", "environment": "development"},
        "session": {"history": [
            {"action": {"tool": "aws_cli", "operation": "get_secret_value"}},
            {"action": {"tool": "aws_cli", "operation": "list_roles"}},
            {"action": {"tool": "aws_cli", "operation": "assume_role"}},
        ]},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ESCALATE
    assert "kill-chain-cred-priv" in dec.matched_rules


# --- validator knows the new facts -------------------------------------------

def test_validator_accepts_numeric_comparisons():
    from engine.validate import validate
    # Regression: the linter used to reject ">=2" on velocity facts as an
    # "ordinal operator on non-ordinal field", flagging the baseline INVALID.
    errors, _ = validate({
        "version": 1,
        "rules": [{"id": "burst", "decision": "escalate", "approver": "user",
                   "match": {"session.destructive_last_60s": ">=2",
                             "session.actions_per_minute": ">30"}}],
    })
    assert errors == []


def test_validator_rejects_bad_numeric_and_ordinal_use():
    from engine.validate import validate
    errors, _ = validate({
        "version": 1,
        "rules": [
            {"id": "bad-rhs", "decision": "deny",
             "match": {"session.length": ">lots"}},
            {"id": "bad-field", "decision": "deny",
             "match": {"action.tool": ">=github"}},
        ],
    })
    assert len(errors) == 2
    assert any("needs a number" in e for e in errors)
    assert any("non-ordinal field" in e for e in errors)


def test_baseline_policy_is_valid():
    from engine.validate import validate
    with open(os.path.join(ROOT, "policies", "baseline.yaml")) as f:
        errors, _ = validate(yaml.safe_load(f))
    assert errors == []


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
