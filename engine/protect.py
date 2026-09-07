"""Resource protection — a *resolver* and a *policy compiler*, not a second engine.

`resources.yaml` answers **"what is this thing?"** (environment, severity,
classification) and **"how hard is each severity protected?"** (the `levels`
table). Both are inputs to the one contextual engine — they never decide alone:

    resources.yaml
        ├─ resolve(tool, operation, args) ──► request payload (facts)
        └─ to_policy() ────────────────────► Policy (rules from `levels`
                                              + session/data-flow invariants)
                                   │
                                   ▼
                     evaluate(request, policy, trust, store)
                       rules · session/kill-chain · data-flow · trust boundary → PDR

That layering is the whole point: every surface (Claude hook, SDK, MCP gateway)
resolves differently but *decides* identically, so session-awareness and the
trust boundary are never surface-specific.

Identity resolution is deliberately canonical rather than keyed to one argument
name: an AWS RDS call may say `db_instance_id`, `DBInstanceIdentifier`, or a full
ARN, and all three must resolve to the same protected resource.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional
from urllib.parse import unquote

import yaml

from .classifier import classify
from .model import Action, ActionCategory, Decision, Policy
from .patterns import safe_search, validate_pattern

# ActionCategory -> protection op class. UNKNOWN maps to "delete" (the most
# restrictive class) on purpose: an unrecognised operation against a protected
# resource must not be quietly downgraded to a write. Vendor tool names like
# `decommission` or `sunset_instance` classify as UNKNOWN, and those are exactly
# the destructive ones we cannot afford to under-protect.
_OPCLASS = {
    ActionCategory.READ: "read",
    ActionCategory.CREDENTIAL: "read",
    ActionCategory.EXECUTE: "read",
    ActionCategory.WRITE: "write",
    ActionCategory.NETWORK_EGRESS: "write",
    ActionCategory.PRIVILEGE: "write",
    ActionCategory.DESTRUCTIVE: "delete",
    ActionCategory.UNKNOWN: "delete",
}

# op class -> the action categories it covers, for compiling rules.
_OPCLASS_CATEGORIES = {
    "read": ["read", "credential", "execute"],
    "write": ["write", "network-egress", "privilege"],
    "delete": ["destructive", "unknown"],
}

_DEFAULT_LEVELS: dict[str, dict[str, str]] = {
    "critical": {"read": "allow", "write": "deny", "delete": "deny"},
    "high": {"read": "allow", "write": "escalate", "delete": "deny"},
    "medium": {"read": "allow", "write": "escalate", "delete": "escalate"},
    "low": {"read": "allow", "write": "allow", "delete": "allow"},
}

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# A protected resource's severity also implies how sensitive its data is, which
# feeds the built-in data-flow analysis.
_SEVERITY_CLASSIFICATION = {
    "critical": "restricted", "high": "confidential",
    "medium": "internal", "low": "internal",
}


def op_class_of(tool: str, operation: str) -> str:
    """Reduce an operation to read / write / delete via the semantic classifier."""
    return _OPCLASS.get(classify(Action(tool=tool, operation=operation)), "delete")


# --- canonical identity ------------------------------------------------------

def _norm(value: Any) -> str:
    """Normalise an identity string so trivial variations can't evade a match:
    URL-decoding, case-folding, whitespace, and `..` path traversal."""
    s = unquote(str(value)).strip().lower()
    if "://" in s:
        scheme, rest = s.split("://", 1)
        rest = rest.rstrip("/")
        return f"{scheme}://{posixpath.normpath(rest) if rest else ''}"
    if "/" in s:
        return posixpath.normpath(s)
    return s


def _real_candidate(value: Any) -> Optional[str]:
    """The symlink-resolved identity of a local filesystem path, when it differs.

    Resolved from the *original* string (before case-folding), because realpath
    needs the on-disk spelling. Non-path identifiers (ARNs, URIs, bare names)
    return None — realpath would wrongly anchor them to the process cwd.
    """
    s = str(value)
    if not s.startswith(("/", "~", "./", "../")):
        return None
    expanded = os.path.expanduser(s)
    try:
        real = os.path.realpath(expanded)
        if real != os.path.abspath(expanded):
            return _norm(real)
    except (OSError, ValueError):
        pass
    return None


def _candidates_for(value: Any) -> list[str]:
    """All identities one argument value answers to. The real (symlink-resolved)
    path comes FIRST when it differs: it is the truest name of the resource, and
    resolve() uses the first candidate as the resource id."""
    s = _norm(value)
    if not s:
        return []
    out: list[str] = []
    real = _real_candidate(value)
    if real and real != s:
        out.append(real)
    out.append(s)
    # an ARN / URI also identifies its trailing resource name
    if s.startswith("arn:"):
        out.append(s.split(":")[-1].split("/")[-1])
    elif "://" in s:
        out.append(s.split("://", 1)[1].split("/")[0])  # bucket/host
    return out


def identity_candidates(tool: str, operation: str, args: dict[str, Any]) -> list[str]:
    """Every string that could name the resource this action targets.

    Matching against the whole candidate set (rather than one declared argument
    name) is what makes protection robust to naming differences between SDKs,
    MCP tool schemas, and raw ARNs — and to symlink laundering, because a local
    path contributes its resolved real target as well as its written form.
    """
    out: list[str] = []
    for v in (args or {}).values():
        if isinstance(v, (str, int, float)):
            out.extend(_candidates_for(v))
        elif isinstance(v, (list, tuple)):
            for item in v:
                if isinstance(item, (str, int, float)):
                    out.extend(_candidates_for(item))
    if operation:
        out.append(_norm(operation))
    return [c for c in out if c]


def _glob_match(candidate: str, pattern: str) -> bool:
    p = _norm(pattern)
    if fnmatch.fnmatch(candidate, p):
        return True
    # `prefix/**` should also protect the container itself ("s3://bucket").
    for suffix in ("/**", "/*"):
        if p.endswith(suffix):
            base = p[: -len(suffix)]
            if candidate == base or candidate.startswith(base + "/"):
                return True
    return False


@dataclass
class ProtectionSet:
    levels: dict[str, dict[str, str]] = field(default_factory=lambda: dict(_DEFAULT_LEVELS))
    resources: list[dict[str, Any]] = field(default_factory=list)
    default_severity: str = "low"
    # Environment for resources that match nothing. Leave None to fail closed:
    # the engine escalates destructive actions whose environment is unknown.
    default_environment: Optional[str] = None

    # --- loading -------------------------------------------------------------
    @classmethod
    def from_yaml(cls, path: str) -> "ProtectionSet":
        with open(path) as f:
            return cls.from_dict(yaml.safe_load(f) or {})

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProtectionSet":
        levels = {sev: dict(t) for sev, t in _DEFAULT_LEVELS.items()}
        for sev, table in (data.get("levels") or {}).items():
            levels[sev] = {**levels.get(sev, {}), **table}
        for sev, table in levels.items():
            for op, decision in table.items():
                if decision not in ("allow", "escalate", "deny"):
                    raise ValueError(
                        f"levels.{sev}.{op}: {decision!r} is not allow/escalate/deny")
        # Match patterns run against agent-supplied argument strings; an unsafe
        # one is a ReDoS handle, so it is refused at load, not at decision time.
        for i, res in enumerate(data.get("resources") or []):
            for key in ("regex", "name"):
                pattern = (res.get("match") or {}).get(key)
                if pattern is not None:
                    err = validate_pattern(str(pattern))
                    if err:
                        raise ValueError(f"resources[{i}].match.{key}: {err}")
        return cls(
            levels=levels,
            resources=list(data.get("resources") or []),
            default_severity=data.get("default_severity", "low"),
            default_environment=data.get("default_environment"),
        )

    # --- matching ------------------------------------------------------------
    @staticmethod
    def _matches(res: dict, candidates: Iterable[str], args: dict[str, Any]) -> bool:
        m = res.get("match") or {}
        cands = list(candidates)
        # `arg` narrows matching to one argument when you want precision; the
        # value keeps its full candidate set (normalised + symlink-resolved),
        # so narrowing never reopens the laundering hole.
        if "arg" in m and m["arg"] in (args or {}):
            cands = _candidates_for(args[m["arg"]])
        if "equals" in m:
            target = _norm(m["equals"])
            return any(c == target for c in cands)
        if "regex" in m:
            return any(safe_search(str(m["regex"]), c, re.IGNORECASE) for c in cands)
        if "path" in m:
            return any(_glob_match(c, str(m["path"])) for c in cands)
        if "name" in m:
            return any(safe_search(str(m["name"]), c, re.IGNORECASE) for c in cands)
        return "arg" in m and bool(cands)

    def match(self, tool: str, operation: str, args: dict[str, Any]) -> Optional[dict]:
        """The most severe resource that matches this action's identity."""
        cands = identity_candidates(tool, operation, args)
        hits = [r for r in self.resources if self._matches(r, cands, args)]
        if not hits:
            return None
        hits.sort(key=lambda r: _SEVERITY_ORDER.get(r.get("severity", "low"), 9))
        return hits[0]

    # --- 1. resolution: facts for the engine ---------------------------------
    def resolve(self, tool: str, operation: str,
                args: Optional[dict[str, Any]] = None, *,
                agent: str = "agent", human: Optional[str] = None,
                session_id: Optional[str] = None) -> dict[str, Any]:
        """Turn a structured tool call into an authorization request payload.

        This is the SDK/MCP analogue of hook/resolver.py: it only states facts —
        which resource, what environment, how sensitive — and leaves every
        decision to evaluate().
        """
        args = args or {}
        res = self.match(tool, operation, args)
        severity = res.get("severity", self.default_severity) if res else self.default_severity
        cands = identity_candidates(tool, operation, args)

        resource: dict[str, Any] = {
            "type": (res or {}).get("type", "resource"),
            "id": (res or {}).get("name") or (cands[0] if cands else operation),
            "environment": (res or {}).get("environment", self.default_environment),
            "classification": (res or {}).get(
                "classification", _SEVERITY_CLASSIFICATION.get(severity)),
            "exposure": (res or {}).get("exposure", "private"),
            "labels": {"severity": severity, "protected": bool(res)},
        }
        payload: dict[str, Any] = {
            "principal": {"agent": agent, "human": human,
                          "identity_model": "agent-owned"},
            "action": {"tool": tool, "operation": operation, "args": args},
            "resource": resource,
        }
        if session_id:
            # Request reads the session id from session.id — the PDP-owned store
            # is keyed by it, so getting this shape wrong silently disables all
            # session-aware rules (kill chains, data flow).
            payload["session"] = {"id": session_id}
        return payload

    # --- 2. policy compilation: `levels` becomes rules ------------------------
    def to_policy(self, *, include_invariants: bool = True) -> Policy:
        """Compile the levels table into engine rules.

        The result is an ordinary Policy, so it is inspectable, lintable and
        replayable like any hand-written one — and the session/data-flow
        invariants ride along, which is what a standalone lookup table could
        never express.
        """
        rules: list[dict[str, Any]] = []
        for severity, table in self.levels.items():
            for op_class, decision in table.items():
                if decision == "allow":
                    continue  # default_decision covers it
                rules.append({
                    "id": f"protect-{severity}-{op_class}",
                    "description": (f"{op_class} against a {severity}-severity "
                                    f"resource is {decision}"),
                    "priority": 200 - _SEVERITY_ORDER.get(severity, 9) * 10,
                    "risk": {"deny": 50, "escalate": 30}.get(decision, 0),
                    "decision": decision,
                    "approver": "security" if decision == "escalate" else None,
                    "match": {
                        "resource.labels.severity": severity,
                        "action.category": _OPCLASS_CATEGORIES[op_class],
                    },
                })
        if include_invariants:
            rules.extend(self._invariants())
        return Policy.from_dict({
            "version": 1,
            "metadata": {"name": "compiled-from-resources.yaml"},
            "default_decision": "allow",
            "rules": rules,
        })

    @staticmethod
    def _invariants() -> list[dict[str, Any]]:
        """Context-dependent red lines a per-call lookup table cannot express."""
        return [
            {
                # A gate the agent can rewrite is no gate. Reads are fine;
                # mutations of the live control plane are refused.
                "id": "self-protection-control-plane",
                "description": "Modifying agent-authz's own configuration is not permitted.",
                "priority": 350, "risk": 60, "decision": "deny",
                "match": {
                    "action.category": ["write", "destructive", "privilege",
                                        "unknown"],
                    "resource.id": "~\\.agent-authz|\\.claude/settings\\.json|resources\\.yaml",
                },
            },
            {
                "id": "kill-chain-destructive-after-credentials",
                "description": "Destructive action after the session read credentials.",
                "priority": 300, "risk": 50, "decision": "deny",
                "match": {"action.category": ["destructive", "unknown"],
                          "session.accessed_credentials": True},
            },
            {
                "id": "exfil-sensitive-to-public",
                "description": "Sending confidential+ data to a public sink.",
                "priority": 290, "risk": 50, "decision": "deny",
                "match": {"action.category": ["write", "network-egress"],
                          "resource.exposure": "public",
                          "flow.source_classification": ">=confidential"},
            },
            {
                "id": "kill-chain-credential-then-privilege",
                "description": "Privilege change after credential access.",
                "priority": 285, "risk": 40, "decision": "escalate",
                "approver": "security",
                "match": {"action.category": "privilege",
                          "session.accessed_credentials": True},
            },
        ]
