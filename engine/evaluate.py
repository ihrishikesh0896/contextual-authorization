"""The contextual authorization engine.

    Authorize(identity, agent, action, resource, data, session, context) -> Decision

This is the "AuthZ = f(...)" function from section 13 of the interview. It:

  1. classifies the action into a semantic category,
  2. folds the session history into facts,
  3. builds a flat fact namespace,
  4. runs a built-in data-flow analysis (private-data -> public-sink),
  5. evaluates every policy rule against the facts,
  6. combines matched rules into a single most-restrictive decision,
  7. computes an explainable risk score.

The matching DSL is intentionally small. A rule's ``match`` is a dict of
``fact-path: condition``; all conditions must hold (AND). Conditions may be:

  * scalar            -> equality               ``resource.environment: production``
  * list              -> membership (any-of)    ``resource.environment: [staging, production]``
  * "*"               -> field is present/non-null
  * ">=confidential"  -> ordinal comparison on an ordered domain
                         (operators: >, >=, <, <=; also != and =)
  * "~regex"          -> regex search against the stringified value

Ordinal comparisons only work on fields registered in ORDINAL_FIELD_DOMAIN.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from .classifier import classify
from .patterns import safe_search
from .model import (
    CLASSIFICATION_ORDER,
    Action,
    ActionCategory,
    AuthzDecision,
    Decision,
    Policy,
    Reason,
    Request,
    Rule,
    most_restrictive,
    rank,
)
from .session import analyse, parse_ts
from .trust import (
    ACTION_CATEGORY,
    DATA_LINEAGE,
    RESOURCE_CLASSIFICATION,
    RESOURCE_ENVIRONMENT,
    RESOURCE_EXPOSURE,
    SESSION_HISTORY,
    ENFORCEMENT,
    Trust,
)

# Which fact paths are ordinal, and which ordered domain they belong to.
ORDINAL_FIELD_DOMAIN: dict[str, str] = {
    "resource.classification": "classification",
    "resource.environment": "environment",
    "resource.exposure": "exposure",
    "data.classification": "classification",
    "session.read_max_classification": "classification",
    "session.write_max_exposure": "exposure",
    "flow.source_classification": "classification",
}

_OP_RE = re.compile(r"^(>=|<=|!=|>|<|=)\s*(.+)$")


# --- trust boundary -----------------------------------------------------------

def sanitize(request: Request, trust: Trust, store=None) -> tuple[Request, list[Reason]]:
    """Neutralise self-declared fields the caller does not vouch for.

    Returns a shallow-copied request safe to evaluate, plus reasons explaining
    what was dropped so the decision stays auditable. This is the single choke
    point where untrusted input is disarmed — evaluate() never sees raw input.
    """
    notes: list[Reason] = []
    safe = replace(request)

    # 1) A declared action.category can relabel a destructive call as a read,
    #    bypassing every category-based rule. Drop it and re-derive.
    if request.action.category is not None and not trust.trusts(ACTION_CATEGORY):
        safe.action = replace(request.action, category=None)
        notes.append(Reason(
            "trust.category_ignored",
            f"ignored self-declared action.category "
            f"{request.action.category.value!r}; derived from the operation instead",
        ))

    # 2) Session history: prefer the PDP-owned record. Inline history is only
    #    honoured when attested (or in analysis mode).
    stored = store.history(request.session_id) if (store and request.session_id) else None
    if stored is not None:
        # A brand-new session_id starts this list empty, which is exactly how
        # a session reset used to shed an in-progress kill chain for free —
        # the caller picks the session id. carryover() replays that
        # principal's still-fresh high-value context (credential access,
        # confidential+ reads) as synthetic leading entries, so kill-chain and
        # data-flow rules see it regardless of session id.
        carry = store.carryover(request.principal, parse_ts(request.timestamp)) \
            if hasattr(store, "carryover") else []
        safe.session_history = carry + stored
        ignored = len(request.session_history)
        notes.append(Reason(
            "trust.history_replaced",
            f"used PDP-recorded session history ({len(stored)} steps)"
            + (f"; carried {len(carry)} step(s) of prior-session context" if carry else "")
            + (f"; ignored {ignored} self-declared step(s)" if ignored else ""),
        ))
    elif request.session_history and not trust.trusts(SESSION_HISTORY):
        safe.session_history = []
        notes.append(Reason(
            "trust.history_ignored",
            f"ignored {len(request.session_history)} self-declared session step(s) — "
            f"no attestation and no PDP session record",
        ))

    # 3) Lineage: `consumes: []` claims "this carries nothing" and suppresses
    #    the conservative taint fallback. Only honour attested lineage.
    if request.data.consumes is not None and not trust.trusts(DATA_LINEAGE):
        safe.data = replace(request.data, consumes=None)
        notes.append(Reason(
            "trust.lineage_ignored",
            "ignored self-declared data lineage; falling back to session-wide taint",
        ))

    return safe, notes


# Context each category needs before a decision can be meaningful. Without it
# the engine cannot tell `rm -rf ./build` from `rm -rf /`.
_NEEDS_ENVIRONMENT = {
    ActionCategory.DESTRUCTIVE,
    ActionCategory.PRIVILEGE,
    ActionCategory.CREDENTIAL,
}
_NEEDS_EXPOSURE = {ActionCategory.WRITE, ActionCategory.NETWORK_EGRESS}
_SENSITIVE = _NEEDS_ENVIRONMENT | _NEEDS_EXPOSURE


def _context_gaps(request: Request, category: ActionCategory,
                  trust: Trust, session_verified: bool) -> list[Reason]:
    """Fail closed when a sensitive action lacks the context to judge it.

    An unresolved environment is not evidence of safety. Enforcement mode
    escalates rather than letting the request fall through to an allow default.
    """
    if not trust.is_enforcement or category not in _SENSITIVE:
        return []

    gaps: list[Reason] = []
    if category in _NEEDS_ENVIRONMENT and request.resource.environment is None:
        gaps.append(Reason(
            "context.missing_environment",
            f"{category.value} action with no resolved resource.environment — "
            f"cannot distinguish production from local",
            20,
        ))
    if category in _NEEDS_EXPOSURE and request.resource.exposure is None:
        gaps.append(Reason(
            "context.missing_exposure",
            f"{category.value} action with no resolved resource.exposure — "
            f"cannot tell a private sink from a public one",
            20,
        ))
    if not session_verified:
        gaps.append(Reason(
            "context.unverified_session",
            "no PDP-recorded session history for a sensitive action — "
            "prior credential access or data reads cannot be ruled out",
            15,
        ))
    return gaps


# --- fact namespace -----------------------------------------------------------

def build_facts(request: Request) -> dict[str, Any]:
    """Flatten a request (plus derived session + action facts) into one dict.

    Expects an already-sanitized request; call sanitize() first at any trust
    boundary.
    """
    category = classify(request.action)
    session_facts = analyse(request.session_history, parse_ts(request.timestamp))

    facts: dict[str, Any] = {
        "principal.human": request.principal.human,
        "principal.agent": request.principal.agent,
        "principal.identity_model": request.principal.identity_model.value,
        "action.tool": request.action.tool,
        "action.operation": request.action.operation,
        "action.category": category.value,
        "resource.type": request.resource.type,
        "resource.id": request.resource.id,
        "resource.environment": request.resource.environment,
        "resource.classification": request.resource.classification,
        "resource.exposure": request.resource.exposure,
        "data.classification": request.data.classification,
    }
    facts.update(session_facts.as_namespace())

    # --- flow facts: what classification of data is this action carrying? ---
    # If the action declares its input lineage (data.consumes), use the taint
    # of exactly those items; otherwise fall back to the conservative session
    # high-water mark. Rules should prefer flow.source_classification over
    # session.read_max_classification for exfil checks — it is precise when
    # lineage is available and identical when it is not.
    data_rank = rank("classification", request.data.classification) \
        if request.data.classification else -1
    consumes = request.data.consumes
    if consumes is not None:
        source_rank = max(
            (session_facts.taints.get(c, -1) for c in consumes), default=-1
        )
        facts["flow.lineage_declared"] = True
    else:
        source_rank = session_facts.read_max_classification_rank
        facts["flow.lineage_declared"] = False
    effective_rank = max(source_rank, data_rank)
    facts["flow.source_classification"] = (
        CLASSIFICATION_ORDER[effective_rank] if effective_rank >= 0 else None
    )

    # context.* passthrough
    for k, v in request.context.items():
        facts[f"context.{k}"] = v
    # resource labels as resource.labels.<k>
    for k, v in request.resource.labels.items():
        facts[f"resource.labels.{k}"] = v
    return facts


# --- condition matching -------------------------------------------------------

def _is_subsequence(needle: list, hay: list) -> bool:
    """True when needle appears in hay in order (not necessarily contiguous)."""
    it = iter(hay)
    return all(any(n == h for h in it) for n in needle)


def _match_condition(field: str, condition: Any, value: Any) -> bool:
    # presence check
    if condition == "*":
        return value is not None

    # List-valued facts (session.categories, session.category_sequence):
    #   scalar condition -> containment ("did the session ever do X?")
    #   list condition   -> ordered subsequence for category_sequence
    #                       (kill-chain patterns), subset for the rest.
    if isinstance(value, list):
        if isinstance(condition, list):
            if field == "session.category_sequence":
                return _is_subsequence(condition, value)
            return all(c in value for c in condition)
        return condition in value

    # list -> membership
    if isinstance(condition, list):
        return value in condition

    # operator / regex strings
    if isinstance(condition, str):
        if condition.startswith("~"):
            if value is None:
                return False
            # The value is agent-influenced; safe_search caps its length and
            # refuses backtracking-unsafe patterns (validated at policy load).
            return safe_search(condition[1:], str(value))

        m = _OP_RE.match(condition)
        if m:
            op, rhs = m.group(1), m.group(2).strip()
            return _match_operator(field, op, rhs, value)

    # bool / int / plain string equality
    return value == condition


def _match_operator(field: str, op: str, rhs: str, value: Any) -> bool:
    if op == "=":
        return str(value) == rhs
    if op == "!=":
        return str(value) != rhs

    # ordinal comparisons
    domain = ORDINAL_FIELD_DOMAIN.get(field)
    if domain is not None:
        lhs_rank = rank(domain, value) if value is not None else -1
        rhs_rank = rank(domain, rhs)
        if rhs_rank == -1:
            return False  # comparing against an undefined rung is never true
        if op == ">":
            return lhs_rank > rhs_rank
        if op == ">=":
            return lhs_rank >= rhs_rank
        if op == "<":
            return -1 < lhs_rank < rhs_rank
        if op == "<=":
            return -1 < lhs_rank <= rhs_rank

    # numeric comparison fallback (e.g. session.length > 5)
    try:
        lhs_n, rhs_n = float(value), float(rhs)
    except (TypeError, ValueError):
        return False
    return {
        ">": lhs_n > rhs_n,
        ">=": lhs_n >= rhs_n,
        "<": lhs_n < rhs_n,
        "<=": lhs_n <= rhs_n,
    }[op]


def rule_matches(rule: Rule, facts: dict[str, Any]) -> bool:
    for field, condition in rule.match.items():
        if not _match_condition(field, condition, facts.get(field)):
            return False
    return True


# --- built-in data-flow analysis ---------------------------------------------
# This runs regardless of policy, implementing the interview's headline example
# (section 12): reading private data and then publishing it publicly is a
# violation even if neither step is individually disallowed.

def _dataflow_reason(request: Request, facts: dict[str, Any]) -> Reason | None:
    category = ActionCategory(facts["action.category"])
    sink_exposure = request.resource.exposure
    # Only egress/write to a *public* sink can exfiltrate.
    if category not in (ActionCategory.NETWORK_EGRESS, ActionCategory.WRITE):
        return None
    if sink_exposure != "public":
        return None

    # flow.source_classification is lineage-aware: the taint of the items this
    # action declared as inputs when lineage is available, otherwise the
    # session read high-water mark (see build_facts).
    source_cls = facts.get("flow.source_classification")
    if rank("classification", source_cls) >= rank("classification", "confidential"):
        how = (
            "declared input lineage traces to"
            if facts.get("flow.lineage_declared")
            else "session read"
        )
        return Reason(
            code="dataflow.private_to_public",
            message=(
                f"{how} {source_cls!r}-classified data and this action writes "
                f"to a public sink ({request.resource.type or 'resource'}) — "
                f"cross-context data-flow violation"
            ),
            weight=45,
        )
    return None


# --- risk scoring -------------------------------------------------------------
# A factor-based score (0-100) computed independently of the rule outcome, so
# the number is explainable even when only the default decision applies.

_LEVELS = [(80, "critical"), (60, "high"), (30, "medium"), (0, "low")]


def _base_risk_reasons(request: Request, facts: dict[str, Any]) -> list[Reason]:
    reasons: list[Reason] = []
    category = ActionCategory(facts["action.category"])

    if category is ActionCategory.DESTRUCTIVE:
        reasons.append(Reason("action.destructive", "action is destructive", 25))
    if category is ActionCategory.PRIVILEGE:
        reasons.append(Reason("action.privilege", "action changes privileges", 25))
    if category is ActionCategory.CREDENTIAL:
        reasons.append(Reason("action.credential", "action accesses credentials/secrets", 20))

    if request.resource.environment == "production":
        reasons.append(Reason("resource.production", "target is in production", 20))
    if rank("classification", request.resource.classification) >= rank("classification", "confidential"):
        reasons.append(
            Reason("resource.sensitive", f"resource classified {request.resource.classification!r}", 15)
        )

    # machine-speed signals (only present when the trace carries timestamps)
    burst = facts.get("session.destructive_last_60s") or 0
    if category is ActionCategory.DESTRUCTIVE and burst >= 2:
        reasons.append(
            Reason("session.destructive_burst",
                   f"{burst} destructive actions in the last 60s (machine-speed burst)", 15)
        )
    apm = facts.get("session.actions_per_minute")
    if apm is not None and apm >= 30:
        reasons.append(
            Reason("session.velocity",
                   f"session running at {apm:g} actions/minute", 10)
        )

    if facts.get("session.accessed_credentials"):
        reasons.append(Reason("session.credentials", "session previously accessed credentials", 15))
    if facts.get("session.performed_privilege_escalation"):
        reasons.append(Reason("session.privilege", "session previously escalated privilege", 15))
    if facts.get("session.touched_production") and request.resource.environment != "production":
        reasons.append(Reason("session.prod_reach", "session previously touched production", 8))

    # user-inherited identity inherits human over-privilege (section 4/5)
    if request.principal.identity_model.value == "user-inherited" and category in (
        ActionCategory.DESTRUCTIVE,
        ActionCategory.PRIVILEGE,
    ):
        reasons.append(
            Reason("identity.inherited_overprivilege",
                   "agent inherits user identity for a high-impact action", 8)
        )
    return reasons


def _score_to_level(score: int) -> str:
    for threshold, name in _LEVELS:
        if score >= threshold:
            return name
    return "low"


# --- top-level entry point ----------------------------------------------------

def evaluate(request: Request, policy: Policy, trust: Trust | None = None,
             store=None) -> AuthzDecision:
    """Authorize one request against a policy.

    ``trust`` defaults to enforcement with nothing attested — the safe posture.
    Self-declared category, session history and lineage are dropped, and a
    sensitive action lacking context escalates rather than falling through to
    the policy default. Pass ``Trust.analysis()`` only for offline exploration.
    """
    trust = trust if trust is not None else ENFORCEMENT
    session_verified = bool(
        store and request.session_id and store.known(request.session_id)
    ) or trust.trusts(SESSION_HISTORY)

    request, trust_notes = sanitize(request, trust, store)
    facts = build_facts(request)
    # Pin the *derived* category for reporting. Assigning a new Action rather
    # than mutating keeps the caller's request object untouched.
    request.action = replace(
        request.action, category=ActionCategory(facts["action.category"])
    )

    reasons: list[Reason] = list(trust_notes)
    matched_rule_ids: list[str] = []
    approver: str | None = None

    # Evaluate every rule; collect the ones that match (high priority first so
    # the escalation approver comes from the most important matching rule).
    matched: list[Rule] = [
        r for r in sorted(policy.rules, key=lambda r: r.priority, reverse=True)
        if rule_matches(r, facts)
    ]

    # The default decision is a *fallback*: it applies only when no rule
    # matches. Among matched rules the most restrictive outcome wins, so an
    # allow fast-path can satisfy a strict default (e.g. default: escalate)
    # but can never override a matched escalate/deny rule.
    if matched:
        decision = matched[0].decision
        for rule in matched:
            decision = most_restrictive(decision, rule.decision)
            matched_rule_ids.append(rule.id)
            reasons.append(
                Reason(f"rule.{rule.id}", rule.description or rule.id, rule.risk, rule_id=rule.id)
            )
    else:
        decision = policy.default_decision
        reasons.append(
            Reason("policy.default", f"no rule matched; policy default is "
                   f"{decision.value}", 0)
        )

    # If the governing decision is ESCALATE, take the approver from the highest
    # priority matching rule that asked for escalation.
    if decision == Decision.ESCALATE:
        for rule in matched:
            if rule.decision == Decision.ESCALATE and rule.approver:
                approver = rule.approver
                break

    # Built-in data-flow analysis (adds a reason; escalates at minimum).
    df = _dataflow_reason(request, facts)
    if df is not None:
        reasons.append(df)
        decision = most_restrictive(decision, Decision.ESCALATE)
        if approver is None:
            approver = "security"

    # Fail closed: a sensitive action we lack the context to judge escalates to
    # a human instead of falling through to the policy's allow default.
    gaps = _context_gaps(request, request.action.category, trust, session_verified)
    if gaps:
        reasons.extend(gaps)
        decision = most_restrictive(decision, Decision.ESCALATE)
        if approver is None:
            approver = "security"

    # Risk score = base factors + rule-contributed risk, clamped to 100.
    base_reasons = _base_risk_reasons(request, facts)
    reasons = base_reasons + reasons
    score = min(100, sum(r.weight for r in reasons))
    # A DENY floor keeps the number honest.
    if decision == Decision.DENY:
        score = max(score, 80)
    elif decision == Decision.ESCALATE:
        score = max(score, 45)

    return AuthzDecision(
        decision=decision,
        risk_score=score,
        risk_level=_score_to_level(score),
        reasons=reasons,
        matched_rules=matched_rule_ids,
        approver=approver if decision == Decision.ESCALATE else None,
        principal=request.principal,
        action=request.action,
        resource=request.resource,
        facts=facts,
    )
