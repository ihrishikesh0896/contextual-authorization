"""Generate resources.yaml from where the truth already lives — don't hand-write it.

Maintaining a per-resource list by hand is hopeless; it drifts the day you write
it. So resources.yaml becomes a *generated* artifact. Every source (cloud tags,
Terraform, an observed-traffic draft) normalises to the same record shape:

    {"name": "acme-billing-primary", "arn": "arn:aws:rds:...:db:acme-...",
     "tags": {"Environment": "production", "DataClass": "PII"}}

...and a SyncMapping turns tags into a severity. The org already tags resources
for cost/ownership; you reuse that convention instead of curating inventory.

    python -m engine.sync --aws-tags export.json --out resources.yaml
    python -m engine.sync --audit ~/.agent-authz/audit.jsonl --out draft.yaml   # suggest-mode

New sources are just another `from_*` adapter that yields records — Terraform
(`terraform show -json`), GCP labels, K8s labels all fit the same shape.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Iterable

import yaml

# how the protection.levels table ships in a generated file (self-contained)
_LEVELS = {
    "critical": {"read": "allow", "write": "deny", "delete": "deny"},
    "high": {"read": "allow", "write": "escalate", "delete": "deny"},
    "medium": {"read": "allow", "write": "escalate", "delete": "escalate"},
    "low": {"read": "allow", "write": "allow", "delete": "allow"},
}

_DEFAULT_SEV_BY_ENV = {
    "production": "high", "prod": "high",
    "staging": "medium", "stage": "medium",
    "development": "low", "dev": "low", "test": "low", "qa": "low", "sandbox": "low",
}


@dataclass
class SyncMapping:
    """How your existing tags become a protection severity."""
    environment_tag: str = "Environment"
    severity_by_environment: dict[str, str] = field(
        default_factory=lambda: dict(_DEFAULT_SEV_BY_ENV))
    # bump to critical when a sensitive tag is present: {"DataClass": ["PII","PHI"]}
    critical_tags: dict[str, list[str]] = field(default_factory=dict)
    default_severity: str = "high"  # fail-closed: unknown env -> protected

    @classmethod
    def from_yaml(cls, path: str) -> "SyncMapping":
        with open(path) as f:
            d = yaml.safe_load(f) or {}
        base = cls()
        return cls(
            environment_tag=d.get("environment_tag", base.environment_tag),
            severity_by_environment={**base.severity_by_environment,
                                     **(d.get("severity_by_environment") or {})},
            critical_tags=d.get("critical_tags") or {},
            default_severity=d.get("default_severity", base.default_severity),
        )

    def severity_for(self, env: str | None, tags: dict[str, Any]) -> str:
        sev = self.severity_by_environment.get((env or "").lower(), self.default_severity)
        for key, vals in self.critical_tags.items():
            if str(tags.get(key)) in [str(v) for v in vals]:
                return "critical"
        return sev


# --- adapters: each yields normalized records -------------------------------

def from_aws_tagging(data: dict) -> list[dict]:
    """Parse `aws resourcegroupstaggingapi get-resources` JSON output."""
    out = []
    for item in data.get("ResourceTagMappingList", []):
        arn = item.get("ResourceARN", "")
        tags = {t["Key"]: t["Value"] for t in item.get("Tags", [])}
        name = arn.split(":")[-1].split("/")[-1] or arn
        out.append({"name": name, "arn": arn, "tags": tags})
    return out


def from_audit(audit_path: str) -> list[dict]:
    """Suggest-mode: draft records from resources agents actually touched.

    The hook already resolved an environment for each action, so we can propose
    entries for a human to review instead of starting from a blank file.
    """
    seen: dict[str, dict] = {}
    if not os.path.exists(audit_path):
        return []
    with open(audit_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            res = r.get("resource") or {}
            rid = res.get("id")
            env = res.get("environment")
            if not rid or rid in seen:
                continue
            seen[rid] = {"name": str(rid), "tags": {"Environment": env} if env else {}}
    return list(seen.values())


# --- generation --------------------------------------------------------------

def build_resources(records: Iterable[dict], mapping: SyncMapping | None = None,
                    include_levels: bool = True) -> dict:
    mapping = mapping or SyncMapping()
    resources = []
    for r in records:
        tags = r.get("tags") or {}
        env = tags.get(mapping.environment_tag)
        sev = mapping.severity_for(env, tags)
        name = r.get("name") or (r.get("arn", "").split(":")[-1].split("/")[-1])
        if not name:
            continue
        entry = {
            "name": name,
            "environment": env or "unknown",
            "severity": sev,
            # exact-match the identifier against structured tool args / paths
            "match": {"name": f"^{re.escape(name)}$"},
        }
        if r.get("arn"):
            entry["arn"] = r["arn"]
        resources.append(entry)
    doc: dict[str, Any] = {}
    if include_levels:
        doc["levels"] = _LEVELS
    doc["default_severity"] = mapping.default_severity
    doc["resources"] = resources
    return doc


def to_yaml(doc: dict) -> str:
    header = ("# GENERATED by `python -m engine.sync` — do not hand-edit.\n"
              "# Re-run the sync to refresh; tune the mapping, not this file.\n\n")
    return header + yaml.safe_dump(doc, sort_keys=False)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz sync", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--aws-tags", metavar="JSON",
                     help="output of `aws resourcegroupstaggingapi get-resources`")
    src.add_argument("--audit", metavar="JSONL", help="suggest-mode from the audit log")
    ap.add_argument("--mapping", help="tag->severity mapping YAML (optional)")
    ap.add_argument("--out", help="write here (default: stdout)")
    args = ap.parse_args(argv)

    mapping = SyncMapping.from_yaml(args.mapping) if args.mapping else SyncMapping()
    if args.aws_tags:
        with open(args.aws_tags) as f:
            records = from_aws_tagging(json.load(f))
    else:
        records = from_audit(os.path.expanduser(args.audit))

    text = to_yaml(build_resources(records, mapping))
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
        print(f"wrote {args.out}  ({len(records)} resource(s))", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
