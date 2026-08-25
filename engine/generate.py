"""Least-privilege policy generation.

The "killer feature" from the design doc: *given this agent + these permissions
+ this intended workflow, generate the minimum contextual authorization policy
required to safely operate it.*

    python -m engine.generate --spec spec.yaml [--out policy.yaml]

A spec describes the agent and the capabilities its workflow actually needs:

    name: pr-review-agent
    identity_model: user-inherited        # or agent-owned
    default_decision: escalate            # least-privilege posture (recommended)
    max_read_classification: confidential # highest data the agent may read
    public_egress: false                  # does the workflow write to public sinks?
    capabilities:
      - {tool: github, operation: list_pulls,   environments: [development]}
      - {tool: github, operation: create_review, environments: [development]}
      - {tool: bash,   operation: "npm test",    environments: [local]}

Generation logic:
  * Non-negotiable invariants are always included (kill-chain deny, exfil deny,
    prod-destructive, privilege changes, and — for agent-owned identities — the
    self-escalation guard).
  * Each capability is classified; benign categories (read/write/execute) get a
    scoped ALLOW rule for exactly (tool × category × declared environments).
  * High-impact categories (destructive/credential/privilege) never get a
    blanket allow: local-only destructive use is allowed, anything broader
    becomes an ESCALATE fast-path so the workflow still runs — with a human.
  * If the workflow does not need public egress, public-sink writes escalate.
  * Reads above max_read_classification escalate.

The output is validated with engine.validate before being returned/written.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from typing import Any

import yaml

from .classifier import classify
from .model import CLASSIFICATION_ORDER, Action, ActionCategory, rank
from .validate import validate as validate_policy

# Categories safe enough to receive scoped allow rules.
_ALLOWABLE = {ActionCategory.READ, ActionCategory.WRITE, ActionCategory.EXECUTE}
# Categories that must go through a human when used outside local.
_SENSITIVE = {
    ActionCategory.DESTRUCTIVE,
    ActionCategory.CREDENTIAL,
    ActionCategory.PRIVILEGE,
}

_INVARIANTS: list[dict[str, Any]] = [
    {
        "id": "destructive-after-credentials",
        "description": "Destructive action after the session accessed credentials (kill chain).",
        "priority": 120,
        "risk": 50,
        "decision": "deny",
        "match": {"action.category": "destructive",
                  "session.accessed_credentials": True},
    },
    {
        "id": "exfil-confidential-to-public",
        "description": "Writing confidential+ data to a public sink is prohibited.",
        "priority": 200,
        "risk": 50,
        "decision": "deny",
        "match": {"action.category": ["write", "network-egress"],
                  "resource.exposure": "public",
                  "flow.source_classification": ">=confidential"},
    },
    {
        "id": "prod-destructive",
        "description": "Destructive action against a production resource.",
        "priority": 100,
        "risk": 40,
        "decision": "escalate",
        "approver": "security",
        "match": {"action.category": "destructive",
                  "resource.environment": "production"},
    },
    {
        "id": "privilege-change-staging-prod",
        "description": "Privilege/IAM change in staging or production.",
        "priority": 90,
        "risk": 40,
        "decision": "escalate",
        "approver": "security",
        "match": {"action.category": "privilege",
                  "resource.environment": ["staging", "production"]},
    },
]

_AGENT_OWNED_GUARD: dict[str, Any] = {
    "id": "agent-self-privilege",
    "description": "Agent-owned identity attempting a privilege change (possible self-escalation).",
    "priority": 95,
    "risk": 35,
    "decision": "escalate",
    "approver": "security",
    "match": {"action.category": "privilege",
              "principal.identity_model": "agent-owned"},
}


def generate_policy(spec: dict[str, Any]) -> dict[str, Any]:
    name = spec.get("name", "generated-agent")
    identity_model = spec.get("identity_model", "unknown")
    default_decision = spec.get("default_decision", "escalate")
    max_read = spec.get("max_read_classification")
    public_egress = bool(spec.get("public_egress", False))
    capabilities = spec.get("capabilities", []) or []

    rules: list[dict[str, Any]] = [dict(r) for r in _INVARIANTS]
    if identity_model == "agent-owned":
        rules.append(dict(_AGENT_OWNED_GUARD))

    # Group declared capabilities: (tool, category) -> set of environments.
    grouped: dict[tuple[str, ActionCategory], set[str]] = defaultdict(set)
    for cap in capabilities:
        action = Action.from_dict(
            {"tool": cap.get("tool"), "operation": cap.get("operation")}
        )
        category = classify(action)
        envs = cap.get("environments") or ["development"]
        grouped[(cap.get("tool") or "unknown", category)].update(envs)

    for (tool, category), envs in sorted(
        grouped.items(), key=lambda kv: (kv[0][0], kv[0][1].value)
    ):
        env_list = sorted(envs)
        slug = f"{tool}-{category.value}".replace("_", "-").replace(".", "-")

        if category in _ALLOWABLE:
            rules.append({
                "id": f"allow-{slug}",
                "description": f"Workflow fast-path: {tool} {category.value} in {', '.join(env_list)}.",
                "priority": 10,
                "risk": 0,
                "decision": "allow",
                "match": {"action.tool": tool,
                          "action.category": category.value,
                          "resource.environment": env_list},
            })
        elif category in _SENSITIVE:
            local_envs = [e for e in env_list if e == "local"]
            wider_envs = [e for e in env_list if e != "local"]
            if local_envs and category is ActionCategory.DESTRUCTIVE:
                # e.g. rm -rf ./build — routine cleanup stays frictionless.
                rules.append({
                    "id": f"allow-{slug}-local",
                    "description": f"Local-only {category.value} use by {tool} (e.g. build cleanup).",
                    "priority": 20,
                    "risk": 0,
                    "decision": "allow",
                    "match": {"action.tool": tool,
                              "action.category": category.value,
                              "resource.environment": ["local"]},
                })
            if wider_envs or category is not ActionCategory.DESTRUCTIVE:
                rules.append({
                    "id": f"escalate-{slug}",
                    "description": f"Declared but sensitive: {tool} {category.value} needs approval.",
                    "priority": 30,
                    "risk": 20,
                    "decision": "escalate",
                    "approver": "user",
                    "match": {"action.tool": tool,
                              "action.category": category.value},
                })
        else:
            # unknown / network-egress capability: allow only where declared,
            # but egress is handled by the egress rules below too.
            rules.append({
                "id": f"allow-{slug}",
                "description": f"Workflow fast-path: {tool} {category.value} in {', '.join(env_list)}.",
                "priority": 10,
                "risk": 0,
                "decision": "allow",
                "match": {"action.tool": tool,
                          "action.category": category.value,
                          "resource.environment": env_list},
            })

    if not public_egress:
        rules.append({
            "id": "no-public-egress",
            "description": "Workflow does not require writing to public sinks.",
            "priority": 60,
            "risk": 25,
            "decision": "escalate",
            "approver": "user",
            "match": {"action.category": ["write", "network-egress"],
                      "resource.exposure": "public"},
        })

    if max_read and rank("classification", max_read) < rank(
        "classification", CLASSIFICATION_ORDER[-1]
    ):
        rules.append({
            "id": "read-above-clearance",
            "description": f"Reading data classified above {max_read} needs approval.",
            "priority": 50,
            "risk": 20,
            "decision": "escalate",
            "approver": "security",
            "match": {"action.category": ["read", "credential"],
                      "resource.classification": f">{max_read}"},
        })

    policy = {
        "version": 1,
        "metadata": {
            "name": f"{name}-policy",
            "description": f"Generated least-privilege policy for agent '{name}' "
                           f"({identity_model} identity).",
            "generated_by": "agent-authz engine.generate",
        },
        "default_decision": default_decision,
        "rules": rules,
    }

    errors, _warnings = validate_policy(policy)
    if errors:  # a generation bug, not a user error — fail loudly
        raise ValueError(f"generated policy failed validation: {errors}")
    return policy


def to_yaml(policy: dict[str, Any]) -> str:
    return yaml.safe_dump(policy, sort_keys=False, default_flow_style=False)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz generate", description=__doc__)
    ap.add_argument("--spec", required=True, help="agent spec YAML file")
    ap.add_argument("--out", help="write policy YAML here (default: stdout)")
    args = ap.parse_args(argv)

    with open(args.spec) as f:
        spec = yaml.safe_load(f)
    policy = generate_policy(spec)
    text = to_yaml(policy)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
        print(f"wrote {args.out} ({len(policy['rules'])} rules)", file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
