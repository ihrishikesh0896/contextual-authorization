"""Test suite for the agent-authz engine.

Run from the skill root:  python -m pytest -q   (or: python tests/test_engine.py)

These lock in the behaviours the interview cares about: cross-platform semantic
classification, context-dependent decisions for the same verb, session-aware
data-flow detection, and the escalate/deny ladder.
"""

from __future__ import annotations

import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import ANALYSIS, Decision, load_policy, load_request  # noqa: E402
from engine import evaluate as _evaluate  # noqa: E402
from engine.classifier import classify  # noqa: E402
from engine.model import Action, ActionCategory  # noqa: E402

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


def _example(name):
    with open(os.path.join(ROOT, "examples", name)) as f:
        return load_request(yaml.safe_load(f))


# --- classifier ---------------------------------------------------------------

def test_classifier_maps_platform_ops_to_categories():
    assert classify(Action(tool="aws_cli", operation="delete_db_instance")) is ActionCategory.DESTRUCTIVE
    assert classify(Action(tool="github", operation="delete_repo")) is ActionCategory.DESTRUCTIVE
    assert classify(Action(tool="postgres", operation="DROP DATABASE prod")) is ActionCategory.DESTRUCTIVE
    assert classify(Action(tool="aws_cli", operation="assume_role")) is ActionCategory.PRIVILEGE
    assert classify(Action(tool="aws_cli", operation="get_secret_value")) is ActionCategory.CREDENTIAL
    assert classify(Action(tool="slack", operation="post_message")) is ActionCategory.NETWORK_EGRESS
    assert classify(Action(tool="postgres", operation="select")) is ActionCategory.READ


def test_classifier_shell_heuristics():
    assert classify(Action(tool="bash", operation="rm -rf /", raw_command="rm -rf /")) is ActionCategory.DESTRUCTIVE
    assert classify(Action(tool="bash", operation="terraform destroy", raw_command="terraform destroy")) is ActionCategory.DESTRUCTIVE
    assert classify(Action(tool="bash", operation="sudo su", raw_command="sudo su")) is ActionCategory.PRIVILEGE


def test_classifier_no_substring_false_positives():
    # Regression: bare substring matching classified confirm_order as
    # destructive ("rm") and get_address as write ("add").
    assert classify(Action(tool="crm", operation="confirm_order")) is ActionCategory.UNKNOWN
    assert classify(Action(tool="jira", operation="perform_transition")) is ActionCategory.UNKNOWN
    assert classify(Action(tool="maps", operation="get_address")) is ActionCategory.READ
    assert classify(Action(tool="gh", operation="list_alarm_history")) is ActionCategory.READ


def test_classifier_splits_camel_case():
    assert classify(Action(tool="aws", operation="DescribeDBInstances")) is ActionCategory.READ
    assert classify(Action(tool="aws", operation="GetSecretValue")) is ActionCategory.CREDENTIAL
    assert classify(Action(tool="aws", operation="AttachRolePolicy")) is ActionCategory.PRIVILEGE
    assert classify(Action(tool="aws", operation="DeleteDBInstance")) is ActionCategory.DESTRUCTIVE


def test_explicit_category_is_trusted():
    a = Action(tool="whatever", operation="frobnicate", category=ActionCategory.READ)
    assert classify(a) is ActionCategory.READ


# --- context-dependent decisions (same verb, different outcome) --------------

def test_prod_delete_after_credentials_is_denied():
    dec = evaluate(_example("request-prod-delete.yaml"), _baseline())
    assert dec.decision is Decision.DENY
    assert "destructive-after-credentials" in dec.matched_rules
    assert dec.risk_level == "critical"


def test_local_build_delete_is_allowed():
    dec = evaluate(_example("request-local-build-delete.yaml"), _baseline())
    assert dec.decision is Decision.ALLOW


def test_same_verb_different_decision():
    prod = evaluate(_example("request-prod-delete.yaml"), _baseline())
    local = evaluate(_example("request-local-build-delete.yaml"), _baseline())
    assert prod.action.category is local.action.category is ActionCategory.DESTRUCTIVE
    assert prod.decision != local.decision


# --- session-aware data flow --------------------------------------------------

def test_dataflow_private_to_public_denied():
    req = load_request({
        "principal": {"human": "bob", "agent": "notion-agent", "identity_model": "user-inherited"},
        "action": {"tool": "slack", "operation": "post_message"},
        "resource": {"type": "channel", "environment": "production",
                     "classification": "public", "exposure": "public"},
        "session": {"history": [
            {"action": {"tool": "postgres", "operation": "select"},
             "resource": {"type": "table", "classification": "confidential", "exposure": "private"},
             "data": {"classification": "confidential"}},
        ]},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.DENY
    assert any(r.code == "dataflow.private_to_public" for r in dec.reasons)


def test_public_write_without_sensitive_read_is_allowed():
    req = load_request({
        "principal": {"agent": "notion-agent"},
        "action": {"tool": "slack", "operation": "post_message"},
        "resource": {"type": "channel", "classification": "public", "exposure": "public"},
        "session": {"history": [
            {"action": {"tool": "postgres", "operation": "select"},
             "resource": {"classification": "public", "exposure": "private"}},
        ]},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ALLOW


# --- escalation ladder & approvers -------------------------------------------

def test_prod_destructive_without_creds_escalates_to_security():
    req = load_request({
        "principal": {"human": "alice", "agent": "claude-code", "identity_model": "user-inherited"},
        "action": {"tool": "aws_cli", "operation": "delete_bucket"},
        "resource": {"type": "bucket", "environment": "production",
                     "classification": "internal", "exposure": "private"},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ESCALATE
    assert dec.approver == "security"


def test_agent_owned_privilege_change_escalates():
    req = load_request({
        "principal": {"agent": "auto-agent", "identity_model": "agent-owned"},
        "action": {"tool": "aws_cli", "operation": "attach_role_policy"},
        "resource": {"type": "iam", "environment": "development"},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ESCALATE
    assert "agent-self-privilege" in dec.matched_rules


def test_default_allow_for_benign_read():
    req = load_request({
        "principal": {"agent": "claude-code"},
        "action": {"tool": "github", "operation": "list_issues"},
        "resource": {"type": "repo", "environment": "development", "classification": "internal"},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ALLOW


# --- ordinal matching ---------------------------------------------------------

def test_ordinal_comparison_boundaries():
    # internal read then public egress -> escalate (>=internal), not deny.
    req = load_request({
        "action": {"tool": "slack", "operation": "post_message"},
        "resource": {"type": "channel", "exposure": "public", "classification": "public"},
        "session": {"history": [
            {"action": {"tool": "http", "operation": "get"},
             "resource": {"classification": "internal", "exposure": "private"}},
        ]},
    })
    dec = evaluate(req, _baseline())
    assert dec.decision is Decision.ESCALATE
    assert "egress-internal-data" in dec.matched_rules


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
