"""Validate a policy file: structural checks the engine relies on.

    python -m engine.validate --policy policies/baseline.yaml

Checks:
  * rule ids are present and unique,
  * every decision is allow|escalate|deny,
  * escalate rules name an approver,
  * match fact-paths are known (typo guard),
  * ordinal operators are only used on ordinal fields,
  * ordinal comparison values exist in their domain.

Exit code 0 = valid, 1 = problems found. Warnings do not fail the build.
"""

from __future__ import annotations

import argparse
import sys

import yaml

from .evaluate import ORDINAL_FIELD_DOMAIN, _OP_RE
from .model import ORDINAL_DOMAINS, Decision, rank

# Fact paths the engine knows how to populate. Anything under context.* or
# resource.labels.* is caller-defined and allowed with the prefix.
KNOWN_FACTS = {
    "principal.human", "principal.agent", "principal.identity_model",
    "action.tool", "action.operation", "action.category",
    "resource.type", "resource.id", "resource.environment",
    "resource.classification", "resource.exposure",
    "data.classification",
    "session.length", "session.categories", "session.category_sequence",
    "session.accessed_credentials",
    "session.touched_production", "session.performed_privilege_escalation",
    "session.read_max_classification", "session.write_max_exposure",
    "session.duration_seconds", "session.actions_per_minute",
    "session.destructive_last_60s",
    "flow.source_classification", "flow.lineage_declared",
}

VALID_CATEGORIES = {
    "read", "write", "destructive", "execute", "privilege",
    "network-egress", "credential", "unknown",
}

# Numeric facts accept >, >=, <, <= as ordinary numeric comparisons (the engine
# falls back to float comparison for these). Ordinal operators on any *other*
# non-ordinal field really are an error.
NUMERIC_FACTS = {
    "session.length",
    "session.duration_seconds",
    "session.actions_per_minute",
    "session.destructive_last_60s",
}


def validate(doc: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    if "rules" not in doc or not isinstance(doc["rules"], list):
        errors.append("policy has no 'rules' list")
        return errors, warnings

    dd = doc.get("default_decision", "allow")
    if dd not in {d.value for d in Decision}:
        errors.append(f"default_decision {dd!r} is not allow|escalate|deny")

    seen = set()
    for i, rule in enumerate(doc["rules"]):
        where = f"rule[{i}]"
        rid = rule.get("id")
        if not rid:
            errors.append(f"{where}: missing 'id'")
        else:
            where = f"rule '{rid}'"
            if rid in seen:
                errors.append(f"{where}: duplicate id")
            seen.add(rid)

        decision = rule.get("decision")
        if decision not in {d.value for d in Decision}:
            errors.append(f"{where}: decision {decision!r} is not allow|escalate|deny")
        if decision == "escalate" and not rule.get("approver"):
            warnings.append(f"{where}: escalate rule has no 'approver' (who signs off?)")

        match = rule.get("match", {}) or {}
        if not match:
            warnings.append(f"{where}: empty match — this rule fires on every request")
        for field, cond in match.items():
            _check_field(where, field, cond, errors, warnings)

    return errors, warnings


def _check_field(where, field, cond, errors, warnings):
    known = (
        field in KNOWN_FACTS
        or field.startswith("context.")
        or field.startswith("resource.labels.")
    )
    if not known:
        warnings.append(f"{where}: unknown fact path {field!r} (typo? will never match)")

    if field in ("action.category", "session.categories", "session.category_sequence"):
        vals = cond if isinstance(cond, list) else [cond]
        for v in vals:
            if isinstance(v, str) and not v.startswith(("~", ">", "<", "=", "!")) and v not in VALID_CATEGORIES:
                warnings.append(f"{where}: {field} {v!r} is not a known category")

    if isinstance(cond, str):
        m = _OP_RE.match(cond)
        if m and m.group(1) in {">", ">=", "<", "<="}:
            domain = ORDINAL_FIELD_DOMAIN.get(field)
            rhs = m.group(2).strip()
            if field in NUMERIC_FACTS or (domain is None and field.startswith("context.")):
                try:
                    float(rhs)
                except ValueError:
                    errors.append(
                        f"{where}: numeric comparison on {field!r} needs a number, got {rhs!r}"
                    )
            elif domain is None:
                errors.append(f"{where}: ordinal operator on non-ordinal field {field!r}")
            elif rank(domain, rhs) == -1:
                errors.append(
                    f"{where}: value {m.group(2).strip()!r} not in {domain} domain "
                    f"{ORDINAL_DOMAINS[domain]}"
                )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz validate")
    ap.add_argument("--policy", required=True)
    args = ap.parse_args(argv)

    with open(args.policy) as f:
        doc = yaml.safe_load(f)

    errors, warnings = validate(doc)
    for w in warnings:
        print(f"WARN  {w}")
    for e in errors:
        print(f"ERROR {e}")

    name = doc.get("metadata", {}).get("name", args.policy)
    n = len(doc.get("rules", []))
    if errors:
        print(f"\n{name}: INVALID — {len(errors)} error(s), {len(warnings)} warning(s)")
        return 1
    print(f"\n{name}: OK — {n} rule(s), {len(warnings)} warning(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
