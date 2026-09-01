"""Policy Decision Record (PDR) — the reproducible, explainable unit of a decision.

Once the engine starts *enforcing*, "why did you block me?" becomes a first-class
security requirement, and "would this new policy change any of my past decisions?"
becomes the question that decides whether it is safe to arm. A PDR answers both.

A PDR is a versioned, self-contained record of one authorization decision:

    principal · action · resource        — who did what to what
    decision  · risk · matched_rules     — the outcome and why
    evidence.facts                       — the EXACT fact namespace the decision
                                           was computed from
    evidence.floors                      — the non-rule escalation floors that
                                           fired (data-flow, missing context)
    versions {engine, policy}            — what produced it

The point of ``evidence`` is reproducibility. ``facts`` is the same dict the rule
matcher saw, and ``floors`` captures the two escalations that do *not* come from a
rule (built-in data-flow analysis and fail-closed context gaps). Together they let
``replay_pdr`` recompute the outcome deterministically — against the original
policy (a self-consistency check) or against a *candidate* policy (the tuning
question) — without needing the raw tool call or re-running the resolver.

This is the normalized contract every enforcement point emits. The Claude Code
hook is the first producer; an MCP gateway or an eBPF sensor would emit the same
shape, so the policy plane never has to care where a signal came from.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Optional

from .evaluate import rule_matches
from .model import (
    ENGINE_VERSION,
    AuthzDecision,
    Decision,
    Policy,
    most_restrictive,
)

# Bump when the PDR shape changes in a way consumers must notice.
PDR_VERSION = 1

# Reason-code prefixes for the two escalations that are NOT driven by a policy
# rule. Captured as booleans so replay can re-apply them without the request.
_DATAFLOW_PREFIX = "dataflow."
_CONTEXT_GAP_PREFIX = "context."


def _floors_from_reasons(reasons) -> dict[str, bool]:
    """Which non-rule escalation floors fired, derived from the reason codes."""
    return {
        "dataflow": any(r.code.startswith(_DATAFLOW_PREFIX) for r in reasons),
        "context_gaps": any(r.code.startswith(_CONTEXT_GAP_PREFIX) for r in reasons),
    }


def _pdr_id(session_id: Optional[str], ts: float, facts: dict[str, Any]) -> str:
    """Stable short id for referencing a decision ("see PDR a1b2c3…")."""
    h = hashlib.sha256()
    h.update(f"{session_id}|{ts:.6f}|".encode())
    h.update(json.dumps(facts, sort_keys=True, default=str).encode())
    return h.hexdigest()[:16]


def build_pdr(
    decision: AuthzDecision,
    *,
    mode: str,
    enforcement_point: str,
    session_id: Optional[str],
    policy_version: int,
    ts: Optional[float] = None,
    engine_version: str = ENGINE_VERSION,
    config_fingerprint: Optional[str] = None,
) -> dict[str, Any]:
    """Assemble a Policy Decision Record from an engine decision.

    ``decision`` must carry ``.facts`` (i.e. it came from ``evaluate()``); that is
    what makes the record replayable. ``policy_version`` is ``Policy.version``.
    """
    ts = time.time() if ts is None else ts
    facts = decision.facts or {}
    p, a, r = decision.principal, decision.action, decision.resource

    return {
        "pdr_version": PDR_VERSION,
        "id": _pdr_id(session_id, ts, facts),
        "ts": ts,
        "mode": mode,
        "enforcement_point": enforcement_point,
        "session": session_id,
        "principal": {
            "human": p.human if p else None,
            "agent": p.agent if p else None,
            "identity_model": p.identity_model.value if p else None,
        },
        "action": {
            "tool": a.tool if a else None,
            "operation": a.operation if a else None,
            "semantic_category": a.category.value if a and a.category else None,
        },
        "resource": {
            "type": r.type if r else None,
            "id": r.id if r else None,
            "environment": r.environment if r else None,
            "classification": r.classification if r else None,
            "exposure": r.exposure if r else None,
            "labels": dict(r.labels) if r and r.labels else {},
        },
        "decision": {
            "outcome": decision.decision.value,
            "risk": {"score": decision.risk_score, "level": decision.risk_level},
            "approver": decision.approver,
            "matched_rules": list(decision.matched_rules),
            "reasons": [
                {
                    "code": rn.code,
                    "message": rn.message,
                    "weight": rn.weight,
                    "rule": rn.rule_id,
                }
                for rn in decision.reasons
            ],
        },
        "evidence": {
            "facts": facts,
            "floors": _floors_from_reasons(decision.reasons),
        },
        # `config` is a hash of the live control-plane files. Two decisions with
        # different fingerprints were made under different configuration — which
        # is how policy drift (or tampering) becomes visible after the fact.
        "versions": {"engine": engine_version, "policy": policy_version,
                     **({"config": config_fingerprint} if config_fingerprint else {})},
    }


def is_replayable(pdr: dict) -> bool:
    """True if the record carries the evidence needed to replay it.

    Records written before PDRs existed (the thin audit format) lack
    ``evidence.facts`` and cannot be replayed — callers should skip them.
    """
    return bool((pdr.get("evidence") or {}).get("facts"))


def replay_pdr(pdr: dict, policy: Policy) -> dict[str, Any]:
    """Recompute the outcome from a PDR's evidence against ``policy``.

    Reproduces exactly the rule-matching + escalation-floor logic of
    ``evaluate()``: sort rules by priority, take the most restrictive matched
    outcome (policy default as fallback when none match), then apply the recorded
    data-flow / context-gap floors. Risk scoring is not recomputed — this answers
    *what the decision would be*, which is what corpus replay needs.

    Replaying against the record's own policy version must return the recorded
    outcome (self-consistency). Replaying against a different policy is the tuning
    question: "would this policy have decided my real traffic differently?"
    """
    evidence = pdr.get("evidence") or {}
    facts = evidence.get("facts")
    if not facts:
        raise ValueError("PDR is not replayable: missing evidence.facts")
    floors = evidence.get("floors") or {}

    matched = [
        rule
        for rule in sorted(policy.rules, key=lambda r: r.priority, reverse=True)
        if rule_matches(rule, facts)
    ]
    if matched:
        outcome = matched[0].decision
        for rule in matched:
            outcome = most_restrictive(outcome, rule.decision)
    else:
        outcome = policy.default_decision

    if floors.get("dataflow") or floors.get("context_gaps"):
        outcome = most_restrictive(outcome, Decision.ESCALATE)

    return {"outcome": outcome.value, "matched_rules": [r.id for r in matched]}


def recorded_outcome(pdr: dict) -> Optional[str]:
    """The outcome as originally recorded (for comparing against a replay)."""
    return (pdr.get("decision") or {}).get("outcome")
