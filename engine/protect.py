"""Resource-centric protection — the source-of-truth model.

A `resources.yaml` declares *what you are protecting* (resources tagged with an
environment and a severity) and *how hard* (a severity -> per-operation-class
decision table). Enforcement is then agent-agnostic: any surface — an SDK
wrapper, an MCP gateway, a Claude Code hook — turns its tool call into
``(tool, operation, args)`` and asks this module.

    protect = ProtectionSet.from_yaml("resources.yaml")
    d = protect.decide("aws_rds", "delete_db_instance",
                       {"db_instance_id": "acme-billing-primary"})
    d.outcome            # 'deny'  (critical + delete)
    d.resource["name"]   # 'acme-billing-primary'

The model is deliberately small and declarative:

  * op class — every operation is reduced to read / write / delete (edit == write)
    by the classifier, unless the caller states it explicitly.
  * matching — a resource is identified from *structured* signals: a named
    argument (``arg`` + ``equals``/``regex``) or a path/URI glob (``path``).
  * severity -> level — the resource's severity indexes the ``levels`` table to
    get the decision for that op class. Unmatched resources use
    ``default_severity``.

Protection is *uniform* here: it does not depend on which agent is acting. That
is intentional for v1 — "these resources are protected, period."
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Optional

import yaml

from .classifier import classify
from .model import Action, ActionCategory, Decision

# ActionCategory -> the three protection op classes. Reads and executes are not
# resource mutations; writes/egress/privilege changes are "write"; destructive is
# "delete". Unknown is treated as "write" so an unrecognised op on a protected
# resource fails toward caution rather than silently mutating it.
_OPCLASS = {
    ActionCategory.READ: "read",
    ActionCategory.CREDENTIAL: "read",
    ActionCategory.EXECUTE: "read",
    ActionCategory.WRITE: "write",
    ActionCategory.NETWORK_EGRESS: "write",
    ActionCategory.PRIVILEGE: "write",
    ActionCategory.DESTRUCTIVE: "delete",
    ActionCategory.UNKNOWN: "write",
}

_DEFAULT_LEVELS: dict[str, dict[str, str]] = {
    "critical": {"read": "allow", "write": "deny", "delete": "deny"},
    "high": {"read": "allow", "write": "escalate", "delete": "deny"},
    "medium": {"read": "allow", "write": "escalate", "delete": "escalate"},
    "low": {"read": "allow", "write": "allow", "delete": "allow"},
}


@dataclass
class ProtectDecision:
    outcome: Decision
    op_class: str
    severity: str
    resource: Optional[dict[str, Any]] = None  # the matched resource, or None
    reason: str = ""

    @property
    def blocked(self) -> bool:
        return self.outcome is Decision.DENY

    @property
    def needs_approval(self) -> bool:
        return self.outcome is Decision.ESCALATE

    def to_dict(self) -> dict[str, Any]:
        r = self.resource or {}
        return {
            "outcome": self.outcome.value,
            "op_class": self.op_class,
            "severity": self.severity,
            "resource": r.get("name"),
            "environment": r.get("environment"),
            "reason": self.reason,
        }


def op_class_of(tool: str, operation: str) -> str:
    """Reduce an operation to read / write / delete via the semantic classifier."""
    cat = classify(Action(tool=tool, operation=operation))
    return _OPCLASS.get(cat, "write")


@dataclass
class ProtectionSet:
    levels: dict[str, dict[str, str]] = field(default_factory=lambda: dict(_DEFAULT_LEVELS))
    resources: list[dict[str, Any]] = field(default_factory=list)
    default_severity: str = "low"

    # --- loading -------------------------------------------------------------
    @classmethod
    def from_yaml(cls, path: str) -> "ProtectionSet":
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProtectionSet":
        levels = dict(_DEFAULT_LEVELS)
        for sev, table in (data.get("levels") or {}).items():
            levels[sev] = {**levels.get(sev, {}), **table}
        return cls(
            levels=levels,
            resources=list(data.get("resources") or []),
            default_severity=data.get("default_severity", "low"),
        )

    # --- matching ------------------------------------------------------------
    @staticmethod
    def _matches(res: dict, args: dict[str, Any], operation: str, tool: str) -> bool:
        m = res.get("match") or {}
        if "arg" in m:
            val = str(args.get(m["arg"], ""))
            if not val:
                return False
            if "equals" in m:
                return val == str(m["equals"])
            if "regex" in m:
                return re.search(m["regex"], val) is not None
            return True  # arg present is enough
        if "path" in m:
            pat = str(m["path"])
            cands = [str(v) for v in args.values()] + [operation, tool]
            # fnmatch treats * as any-char (incl. '/'), so '**' behaves loosely.
            return any(fnmatch.fnmatch(c, pat) for c in cands)
        if "name" in m:  # regex against any arg value / the operation
            cands = [str(v) for v in args.values()] + [operation]
            return any(re.search(str(m["name"]), c) for c in cands)
        return False

    def match(self, tool: str, operation: str, args: dict[str, Any]) -> Optional[dict]:
        """The first (highest-severity, then declared-order) resource that matches."""
        hits = [r for r in self.resources if self._matches(r, args, operation, tool)]
        if not hits:
            return None
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        hits.sort(key=lambda r: order.get(r.get("severity", "low"), 9))
        return hits[0]

    # --- decision ------------------------------------------------------------
    def decide(self, tool: str, operation: str,
               args: Optional[dict[str, Any]] = None,
               op_class: Optional[str] = None) -> ProtectDecision:
        args = args or {}
        op = op_class or op_class_of(tool, operation)
        res = self.match(tool, operation, args)
        severity = res.get("severity", self.default_severity) if res else self.default_severity
        outcome_str = self.levels.get(severity, {}).get(op, "allow")
        outcome = Decision(outcome_str)
        if res:
            reason = (f"{res.get('name', 'resource')} is {res.get('environment', '?')}/"
                      f"{severity}; {op} is {outcome_str} at this level")
        else:
            reason = f"no protected resource matched; {op} allowed by default ({severity})"
        return ProtectDecision(outcome, op, severity, res, reason)
