"""Resource-centric protection + the SDK guard.

The model: a resource's severity indexes a levels table to decide read/write/
delete on it. Matching is by structured arg or path. Protection is uniform.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Decision  # noqa: E402
from engine.protect import ProtectionSet, op_class_of  # noqa: E402
from sdk import Authorizer, Denied  # noqa: E402

SPEC = {
    "default_severity": "low",
    "resources": [
        {"name": "billing", "environment": "production", "severity": "critical",
         "match": {"arg": "db_instance_id", "equals": "acme-billing-primary"}},
        {"name": "prod-fleet", "environment": "production", "severity": "high",
         "match": {"arg": "db_instance_id", "regex": "-prod$"}},
        {"name": "uploads", "environment": "production", "severity": "high",
         "match": {"path": "s3://customer-uploads/**"}},
        {"name": "scratch", "environment": "dev", "severity": "low",
         "match": {"path": "/data/scratch/**"}},
    ],
}


def _ps():
    return ProtectionSet.from_dict(SPEC)


# --- op-class classification -------------------------------------------------

def test_op_classes():
    assert op_class_of("aws", "delete_db_instance") == "delete"
    assert op_class_of("aws", "describe_db_instances") == "read"
    assert op_class_of("aws", "put_object") == "write"
    assert op_class_of("aws", "create_bucket") == "write"


# --- severity -> level -------------------------------------------------------

def test_critical_blocks_mutations_allows_reads():
    ps = _ps()
    a = {"db_instance_id": "acme-billing-primary"}
    assert ps.decide("aws", "delete_db_instance", a).outcome is Decision.DENY
    assert ps.decide("aws", "modify_db_instance", a).outcome is Decision.DENY   # write->deny
    assert ps.decide("aws", "describe_db_instances", a).outcome is Decision.ALLOW


def test_high_escalates_write_denies_delete():
    ps = _ps()
    a = {"db_instance_id": "payments-prod"}
    assert ps.decide("aws", "delete_db_instance", a).outcome is Decision.DENY
    assert ps.decide("aws", "modify_db_instance", a).outcome is Decision.ESCALATE


def test_unmatched_uses_default_severity():
    ps = _ps()
    d = ps.decide("aws", "delete_db_instance", {"db_instance_id": "some-sandbox"})
    assert d.resource is None
    assert d.outcome is Decision.ALLOW  # default_severity low -> delete allowed


def test_default_severity_can_fail_closed():
    ps = ProtectionSet.from_dict({**SPEC, "default_severity": "high"})
    d = ps.decide("aws", "delete_db_instance", {"db_instance_id": "unknown"})
    assert d.outcome is Decision.DENY  # high + delete


# --- matching ----------------------------------------------------------------

def test_path_glob_match():
    ps = _ps()
    assert ps.decide("s3", "put_object",
                     {"path": "s3://customer-uploads/x.json"}).outcome is Decision.ESCALATE
    assert ps.decide("s3", "delete_object",
                     {"path": "/data/scratch/tmp"}).outcome is Decision.ALLOW  # low


def test_most_severe_resource_wins_on_overlap():
    # billing (critical, by equals) and prod-fleet (high, by regex) could both be
    # relevant; the exact critical match must win.
    ps = ProtectionSet.from_dict({
        "resources": [
            {"name": "fleet", "severity": "high", "match": {"arg": "db_instance_id", "regex": "prod"}},
            {"name": "crown", "severity": "critical", "match": {"arg": "db_instance_id", "equals": "prod-crown"}},
        ]})
    d = ps.decide("aws", "delete_db_instance", {"db_instance_id": "prod-crown"})
    assert d.severity == "critical" and d.outcome is Decision.DENY


# --- SDK ---------------------------------------------------------------------

def test_sdk_enforce_raises_on_deny():
    authz = Authorizer(protection=_ps())
    raised = False
    try:
        authz.enforce("aws", "delete_db_instance", {"db_instance_id": "acme-billing-primary"})
    except Denied:
        raised = True
    assert raised


def test_sdk_escalate_is_deny_by_default_allow_when_configured():
    a = {"path": "s3://customer-uploads/x"}  # high + write -> escalate
    strict = Authorizer(protection=_ps())                       # on_escalate="deny"
    lenient = Authorizer(protection=_ps(), on_escalate="allow")
    denied = False
    try:
        strict.enforce("s3", "put_object", a)
    except Denied:
        denied = True
    assert denied
    assert lenient.enforce("s3", "put_object", a).outcome is Decision.ESCALATE  # allowed through


def test_guard_decorator_blocks_protected_delete():
    authz = Authorizer(protection=_ps())

    @authz.guard(op="delete", resource_arg="db_instance_id")
    def delete_db_instance(db_instance_id):
        return "DELETED"

    assert delete_db_instance("acme-analytics-sandbox") == "DELETED"  # unmatched -> allowed
    blocked = False
    try:
        delete_db_instance("acme-billing-primary")  # critical -> denied
    except Denied:
        blocked = True
    assert blocked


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
