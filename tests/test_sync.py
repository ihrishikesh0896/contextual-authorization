"""Generating resources.yaml from where the truth lives, instead of by hand."""

from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Decision  # noqa: E402
from engine.protect import ProtectionSet  # noqa: E402
from sdk import Authorizer  # noqa: E402
from engine.sync import (  # noqa: E402
    SyncMapping,
    build_resources,
    from_audit,
    from_aws_tagging,
)

AWS = {
    "ResourceTagMappingList": [
        {"ResourceARN": "arn:aws:rds:us-east-1:1:db:acme-billing-primary",
         "Tags": [{"Key": "Environment", "Value": "production"},
                  {"Key": "DataClass", "Value": "PII"}]},
        {"ResourceARN": "arn:aws:rds:us-east-1:1:db:acme-sandbox",
         "Tags": [{"Key": "Environment", "Value": "dev"}]},
        {"ResourceARN": "arn:aws:s3:::untagged-bucket", "Tags": []},
    ]
}
MAPPING = SyncMapping(critical_tags={"DataClass": ["PII", "PHI"]})


def test_aws_parse():
    recs = from_aws_tagging(AWS)
    names = {r["name"] for r in recs}
    assert names == {"acme-billing-primary", "acme-sandbox", "untagged-bucket"}
    billing = next(r for r in recs if r["name"] == "acme-billing-primary")
    assert billing["tags"]["Environment"] == "production"


def test_severity_mapping():
    m = MAPPING
    assert m.severity_for("production", {}) == "high"
    assert m.severity_for("dev", {}) == "low"
    assert m.severity_for(None, {}) == "high"          # fail-closed default
    assert m.severity_for("production", {"DataClass": "PII"}) == "critical"


def _authz(doc):
    """Generated doc -> the same unified decision path every surface uses."""
    d = tempfile.mkdtemp()
    return Authorizer(protection=ProtectionSet.from_dict(doc),
                      sessions_path=os.path.join(d, "s.jsonl"))


def test_generated_doc_drives_protection():
    doc = build_resources(from_aws_tagging(AWS), MAPPING)
    doc["default_environment"] = "local"   # keep unmatched dev work quiet
    a = _authz(doc)
    # prod + PII -> critical -> delete denied, read allowed
    assert a.check("aws", "delete_db_instance",
                   {"db_instance_id": "acme-billing-primary"}).decision is Decision.DENY
    assert a.check("aws", "describe_db_instances",
                   {"db_instance_id": "acme-billing-primary"}).decision is Decision.ALLOW
    # dev sandbox -> low -> delete allowed
    assert a.check("aws", "delete_db_instance",
                   {"db_instance_id": "acme-sandbox"}).decision is Decision.ALLOW
    # untagged -> fail-closed high -> delete denied
    assert a.check("aws", "delete_db_instance",
                   {"db_instance_id": "untagged-bucket"}).decision is Decision.DENY


def test_suggest_mode_from_audit():
    d = tempfile.mkdtemp()
    audit = os.path.join(d, "audit.jsonl")
    with open(audit, "w") as f:
        f.write(json.dumps({"decision": {"outcome": "escalate"},
                            "resource": {"id": "payments-prod-db", "environment": "production"}}) + "\n")
        f.write(json.dumps({"decision": {"outcome": "allow"},
                            "resource": {"id": "payments-prod-db", "environment": "production"}}) + "\n")  # dup
        f.write(json.dumps({"decision": {"outcome": "allow"},
                            "resource": {"id": "scratch-1", "environment": "local"}}) + "\n")
    recs = from_audit(audit)
    ids = {r["name"] for r in recs}
    assert ids == {"payments-prod-db", "scratch-1"}          # de-duplicated
    doc = build_resources(recs, SyncMapping())
    # the prod db observed in traffic is now protected in the draft
    assert _authz(doc).check("aws", "delete_db_instance",
                             {"db_instance_id": "payments-prod-db"}).decision is Decision.DENY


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
