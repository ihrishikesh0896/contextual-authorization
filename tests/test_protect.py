"""Resource protection as resolution + policy compilation (not a second engine).

`resources.yaml` states facts and compiles to rules; every decision goes through
evaluate(). These tests pin the unification: identity is canonical (so renaming an
argument cannot evade protection), unknown operations are treated as destructive,
and the SDK inherits session-awareness and PDRs from the real engine.

The bypasses in the ADVERSARIAL section were all found by a security review of the
earlier standalone-lookup design, and each one silently allowed a protected
production mutation.
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Decision  # noqa: E402
from engine.protect import ProtectionSet, identity_candidates, op_class_of  # noqa: E402
from sdk import Authorizer, Denied  # noqa: E402

SPEC = {
    "default_severity": "low",
    "default_environment": "local",
    "resources": [
        {"name": "billing", "environment": "production", "severity": "critical",
         "match": {"arg": "db_instance_id", "equals": "acme-billing-primary"}},
        {"name": "uploads", "environment": "production", "severity": "high",
         "match": {"path": "s3://customer-uploads/**"}},
    ],
}


def _ps():
    return ProtectionSet.from_dict(SPEC)


def _authz(**kw):
    d = tempfile.mkdtemp()
    kw.setdefault("sessions_path", os.path.join(d, "s.jsonl"))
    return Authorizer(protection=_ps(), **kw)


def _outcome(tool, op, args, authz=None):
    return (authz or _authz()).check(tool, op, args).decision


# =============================================================================
# OP CLASS — an unrecognised verb must not be downgraded
# =============================================================================

def test_known_op_classes():
    assert op_class_of("aws", "delete_db_instance") == "delete"
    assert op_class_of("aws", "describe_db_instances") == "read"
    assert op_class_of("aws", "put_object") == "write"


def test_unknown_operations_are_treated_as_destructive():
    # Vendor tool names the classifier can't place ('decommission', 'sunset_x')
    # used to fall into 'write', which downgrades deny -> escalate at high
    # severity. Unknown must be the most restrictive class.
    for op in ("decommission", "sunset_instance", "gc_run", "cleanup"):
        assert op_class_of("mcp", op) == "delete", op


# =============================================================================
# ADVERSARIAL — identity must be canonical, not tied to one argument name
# =============================================================================

def test_alias_argument_names_cannot_evade_protection():
    a = _authz()
    for args in ({"db_instance_id": "acme-billing-primary"},
                 {"DBInstanceIdentifier": "acme-billing-primary"},
                 {"identifier": "acme-billing-primary"},
                 {"resource_arn": "arn:aws:rds:us-east-1:1:db:acme-billing-primary"}):
        assert _outcome("aws", "delete_db_instance", args, a) is Decision.DENY, args


def test_unknown_verb_against_protected_resource_is_denied():
    assert _outcome("aws", "decommission",
                    {"db_instance_id": "acme-billing-primary"}) is Decision.DENY


def test_path_normalisation_blocks_evasion():
    a = _authz()
    for p in ("s3://customer-uploads/x.json",       # plain
              "S3://Customer-Uploads/x.json",       # case
              "s3://customer-uploads",              # container root
              " s3://customer-uploads/x.json",      # whitespace
              "s3://customer-uploads%2Fx"):         # url-encoded
        assert _outcome("s3", "put_object", {"path": p}, a) is not Decision.ALLOW, p


def test_reads_of_protected_resources_still_flow():
    assert _outcome("aws", "describe_db_instances",
                    {"db_instance_id": "acme-billing-primary"}) is Decision.ALLOW


# =============================================================================
# RESOLUTION — resources.yaml states facts, it does not decide
# =============================================================================

def test_resolve_emits_facts_not_decisions():
    p = _ps().resolve("aws", "delete_db_instance",
                      {"db_instance_id": "acme-billing-primary"}, session_id="s1")
    assert p["resource"]["environment"] == "production"
    assert p["resource"]["labels"]["severity"] == "critical"
    assert p["resource"]["labels"]["protected"] is True
    assert p["session"]["id"] == "s1"      # store is keyed by session.id
    assert "decision" not in p


def test_unmatched_resource_uses_defaults():
    p = _ps().resolve("aws", "delete_db_instance", {"db_instance_id": "whatever"})
    assert p["resource"]["labels"]["severity"] == "low"
    assert p["resource"]["labels"]["protected"] is False
    assert p["resource"]["environment"] == "local"   # default_environment


def test_identity_candidates_include_arn_tail():
    c = identity_candidates("aws", "delete_db_instance",
                            {"arn": "arn:aws:rds:us-east-1:1:db:acme-billing-primary"})
    assert "acme-billing-primary" in c


def test_bad_levels_table_is_rejected_at_load():
    raised = False
    try:
        ProtectionSet.from_dict({"levels": {"critical": {"delete": "block"}}})
    except ValueError:
        raised = True
    assert raised, "an invalid decision must fail at load, not at decision time"


# =============================================================================
# POLICY COMPILATION — levels become inspectable rules
# =============================================================================

def test_levels_compile_to_rules():
    pol = _ps().to_policy()
    ids = {r.id for r in pol.rules}
    assert "protect-critical-delete" in ids
    assert "protect-high-write" in ids
    # allow entries need no rule (policy default covers them)
    assert "protect-low-delete" not in ids
    # the contextual invariants ride along
    assert "kill-chain-destructive-after-credentials" in ids


def test_fail_closed_default_severity():
    ps = ProtectionSet.from_dict({**SPEC, "default_severity": "high"})
    d = tempfile.mkdtemp()
    a = Authorizer(protection=ps, sessions_path=os.path.join(d, "s.jsonl"))
    assert a.check("aws", "delete_db_instance",
                   {"db_instance_id": "anything"}).decision is Decision.DENY


# =============================================================================
# UNIFICATION — the SDK inherits the contextual engine
# =============================================================================

def test_sdk_gets_session_awareness_kill_chain():
    a = _authz()
    assert a.check("aws", "delete_db_instance",
                   {"db_instance_id": "sandbox"}).decision is Decision.ALLOW
    a.check("aws", "get_secret_value", {"secret_id": "prod/key"})   # taints session
    after = a.check("aws", "delete_db_instance", {"db_instance_id": "sandbox"})
    assert after.decision is Decision.DENY
    assert "kill-chain-destructive-after-credentials" in after.matched_rules


def test_sdk_emits_policy_decision_records():
    import json
    d = tempfile.mkdtemp()
    audit = os.path.join(d, "audit.jsonl")
    a = Authorizer(protection=_ps(), sessions_path=os.path.join(d, "s.jsonl"),
                   audit_path=audit)
    a.check("aws", "delete_db_instance", {"db_instance_id": "acme-billing-primary"})
    pdr = json.loads(open(audit).read().splitlines()[0])
    assert pdr["enforcement_point"] == "sdk"
    assert pdr["decision"]["outcome"] == "deny"
    assert "session.accessed_credentials" in pdr["evidence"]["facts"]


def test_enforce_raises_and_escalate_is_configurable():
    raised = False
    try:
        _authz().enforce("aws", "delete_db_instance",
                         {"db_instance_id": "acme-billing-primary"})
    except Denied:
        raised = True
    assert raised

    args = {"path": "s3://customer-uploads/x"}      # high + write -> escalate
    strict, lenient = _authz(), _authz(on_escalate="allow")
    denied = False
    try:
        strict.enforce("s3", "put_object", args)
    except Denied:
        denied = True
    assert denied
    assert lenient.enforce("s3", "put_object", args).decision is Decision.ESCALATE


def test_guard_decorator_gates_the_function_body():
    a = _authz()
    calls = []

    @a.guard(tool="aws", resource_arg="db_instance_id")
    def delete_db_instance(db_instance_id):
        calls.append(db_instance_id)
        return "DELETED"

    assert delete_db_instance("harmless-sandbox") == "DELETED"
    blocked = False
    try:
        delete_db_instance("acme-billing-primary")
    except Denied:
        blocked = True
    assert blocked
    assert calls == ["harmless-sandbox"], "the body must not run when denied"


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
