"""Core data model for the agent-authz contextual authorization engine.

Everything the engine reasons about is expressed as three things:

  * a *request*  — a single (principal, action, resource, data, context) tuple
                   plus the session history that preceded it,
  * a *policy*   — an ordered set of rules written in the YAML policy language,
  * a *decision* — ALLOW / ESCALATE / DENY, with a risk score and an explanation.

The model deliberately keeps ordinal, security-relevant fields (data
classification, resource exposure, environment) as *ordered* enums so the
policy language can express ``>=confidential`` style comparisons and so the
data-flow analyser can detect "high classification -> public sink" transitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

# Stamped into every Policy Decision Record so a recorded decision can be tied
# to the exact engine that produced it. Bump on any change to decision
# semantics (matching, scoring, fail-closed behaviour).
ENGINE_VERSION = "0.1.0"


class Decision(str, Enum):
    """The three terminal authorization outcomes.

    ESCALATE means "route to a human" — the interview's central point is that
    hard blocking is often undesirable (false positives), so the interesting
    middle ground is human-in-the-loop rather than ALLOW/DENY only.
    """

    ALLOW = "allow"
    ESCALATE = "escalate"
    DENY = "deny"


# How "restrictive" each decision is. When multiple rules match, the most
# restrictive outcome wins.
DECISION_SEVERITY: dict[Decision, int] = {
    Decision.ALLOW: 0,
    Decision.ESCALATE: 1,
    Decision.DENY: 2,
}


def most_restrictive(a: Decision, b: Decision) -> Decision:
    return a if DECISION_SEVERITY[a] >= DECISION_SEVERITY[b] else b


# --- Ordered (ordinal) domains ------------------------------------------------
# These lists define the ordering used by the ``>=`` / ``<=`` operators in the
# policy language and by the data-flow analyser. Index 0 is the *lowest* rung.

CLASSIFICATION_ORDER: list[str] = ["public", "internal", "confidential", "restricted"]
ENVIRONMENT_ORDER: list[str] = ["local", "development", "staging", "production"]
# Exposure describes the audience a resource is visible to when written to.
# "public" is the widest audience and therefore the riskiest sink.
EXPOSURE_ORDER: list[str] = ["private", "internal", "public"]

ORDINAL_DOMAINS: dict[str, list[str]] = {
    "classification": CLASSIFICATION_ORDER,
    "environment": ENVIRONMENT_ORDER,
    "exposure": EXPOSURE_ORDER,
}


def rank(domain: str, value: str) -> int:
    """Return the ordinal rank of ``value`` within a named ordered domain.

    Unknown values rank as -1 (below the lowest defined rung) so that an
    unclassified resource never *accidentally* satisfies a ``>=`` guard.
    """
    order = ORDINAL_DOMAINS.get(domain)
    if order is None or value is None:
        return -1
    try:
        return order.index(value)
    except ValueError:
        return -1


class IdentityModel(str, Enum):
    """The two agent identity models from the interview (section 4)."""

    USER_INHERITED = "user-inherited"  # agent inherits the human's permissions
    AGENT_OWNED = "agent-owned"        # agent has its own scoped identity
    UNKNOWN = "unknown"


# Coarse action categories. Real tool operations (``delete_rds``, ``rm``,
# ``DROP DATABASE``) are mapped onto these by engine.classifier, so that a
# single policy can talk about "destructive actions" across thousands of tools
# — the cross-platform invariant idea from section 8 of the interview.
class ActionCategory(str, Enum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"
    EXECUTE = "execute"
    PRIVILEGE = "privilege"      # assume-role, grant, attach-policy, add-user
    NETWORK_EGRESS = "network-egress"  # send/publish/post to an external sink
    CREDENTIAL = "credential"    # read/list secrets, keys, tokens
    UNKNOWN = "unknown"


@dataclass
class Principal:
    human: Optional[str] = None
    agent: Optional[str] = None
    identity_model: IdentityModel = IdentityModel.UNKNOWN

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Principal":
        return cls(
            human=d.get("human"),
            agent=d.get("agent"),
            identity_model=IdentityModel(d.get("identity_model", "unknown")),
        )


@dataclass
class Action:
    tool: Optional[str] = None
    operation: Optional[str] = None
    # category may be supplied explicitly; otherwise it is derived by the
    # classifier from (tool, operation, raw_command).
    category: Optional[ActionCategory] = None
    raw_command: Optional[str] = None
    args: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Action":
        cat = d.get("category")
        return cls(
            tool=d.get("tool"),
            operation=d.get("operation"),
            category=ActionCategory(cat) if cat else None,
            raw_command=d.get("raw_command"),
            args=d.get("args", {}) or {},
        )


@dataclass
class Resource:
    type: Optional[str] = None
    id: Optional[str] = None
    environment: Optional[str] = None      # local|development|staging|production
    classification: Optional[str] = None   # public|internal|confidential|restricted
    exposure: Optional[str] = None         # private|internal|public
    labels: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Resource":
        return cls(
            type=d.get("type"),
            id=d.get("id"),
            environment=d.get("environment"),
            classification=d.get("classification"),
            exposure=d.get("exposure"),
            labels=d.get("labels", {}) or {},
        )


@dataclass
class DataDescriptor:
    """The data an action reads or writes, when known separately from the
    resource (e.g. a query result rather than the table itself).

    ``produces``/``consumes`` are optional lineage declarations: a step may
    label its output (``produces: customer-rows``) and later steps may declare
    which labelled items they take as input (``consumes: [customer-rows]``).
    When the current action declares ``consumes``, the data-flow analysis uses
    the taint of exactly those items instead of the whole-session high-water
    mark. ``consumes is None`` means "lineage unknown" (conservative fallback);
    an empty list means "explicitly carries nothing".
    """

    classification: Optional[str] = None
    produces: Optional[str] = None
    consumes: Optional[list[str]] = None
    labels: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "DataDescriptor":
        consumes = d.get("consumes")
        return cls(
            classification=d.get("classification"),
            produces=d.get("produces"),
            consumes=list(consumes) if consumes is not None else None,
            labels=d.get("labels", {}) or {},
        )


@dataclass
class Request:
    """One authorization request plus the session that led to it."""

    principal: Principal = field(default_factory=Principal)
    action: Action = field(default_factory=Action)
    resource: Resource = field(default_factory=Resource)
    data: DataDescriptor = field(default_factory=DataDescriptor)
    context: dict[str, Any] = field(default_factory=dict)
    # When the action happens: epoch seconds or ISO 8601. Enables the velocity
    # facts (session.duration_seconds, actions_per_minute, destructive_last_60s)
    # when history entries carry timestamps too.
    timestamp: Optional[Any] = None
    # session.id names a PDP-owned record in a SessionStore. In enforcement mode
    # this — not inline history — is the trustworthy source of session state.
    session_id: Optional[str] = None
    # session.history is a list of *prior* actions in the same agent session,
    # each shaped like a mini-request:
    # {action:{...}, resource:{...}, data:{...}, timestamp: ...}.
    # SELF-DECLARED: dropped in enforcement mode unless attested. See trust.py.
    session_history: list[dict[str, Any]] = field(default_factory=list)
    # Fields the *enforcement point* vouches for (never the agent). See trust.py.
    attested: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Request":
        session = d.get("session", {}) or {}
        return cls(
            principal=Principal.from_dict(d.get("principal", {}) or {}),
            action=Action.from_dict(d.get("action", {}) or {}),
            resource=Resource.from_dict(d.get("resource", {}) or {}),
            data=DataDescriptor.from_dict(d.get("data", {}) or {}),
            context=d.get("context", {}) or {},
            timestamp=d.get("timestamp"),
            session_id=session.get("id"),
            session_history=session.get("history", []) or [],
            attested=list(d.get("attested") or []),
        )


@dataclass
class Rule:
    id: str
    decision: Decision
    match: dict[str, Any] = field(default_factory=dict)
    priority: int = 0
    description: str = ""
    approver: Optional[str] = None  # for ESCALATE: who signs off (user|security)
    risk: int = 0                   # risk weight contributed when this rule fires

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Rule":
        match = d.get("match", {}) or {}
        # `~regex` conditions run against agent-influenced strings, so an
        # unsafe pattern is rejected here — at load, facing the operator —
        # never at decision time, where a hang would fail the gate open.
        from .patterns import validate_pattern

        for field_name, cond in match.items():
            conds = cond if isinstance(cond, list) else [cond]
            for c in conds:
                if isinstance(c, str) and c.startswith("~"):
                    err = validate_pattern(c[1:])
                    if err:
                        raise ValueError(
                            f"rule {d.get('id')!r} match {field_name!r}: {err}")
        return cls(
            id=d["id"],
            decision=Decision(d["decision"]),
            match=match,
            priority=int(d.get("priority", 0)),
            description=d.get("description", ""),
            approver=d.get("approver"),
            risk=int(d.get("risk", 0)),
        )


@dataclass
class Policy:
    version: int
    rules: list[Rule]
    metadata: dict[str, Any] = field(default_factory=dict)
    default_decision: Decision = Decision.ALLOW

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Policy":
        return cls(
            version=int(d.get("version", 1)),
            rules=[Rule.from_dict(r) for r in d.get("rules", [])],
            metadata=d.get("metadata", {}) or {},
            default_decision=Decision(d.get("default_decision", "allow")),
        )


@dataclass
class Reason:
    """A single explainable contribution to the decision."""

    code: str
    message: str
    weight: int = 0
    rule_id: Optional[str] = None


@dataclass
class AuthzDecision:
    decision: Decision
    risk_score: int
    risk_level: str
    reasons: list[Reason]
    matched_rules: list[str]
    approver: Optional[str] = None
    principal: Optional[Principal] = None
    action: Optional[Action] = None
    resource: Optional[Resource] = None
    # The exact fact namespace this decision was matched against. Carried out so
    # a Policy Decision Record can be replayed against a different policy (see
    # engine/pdr.py). Not part of to_dict() — pdr.py owns its serialization.
    facts: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "risk": {"score": self.risk_score, "level": self.risk_level},
            "approver": self.approver,
            "principal": {
                "human": self.principal.human if self.principal else None,
                "agent": self.principal.agent if self.principal else None,
                "identity_model": self.principal.identity_model.value
                if self.principal
                else None,
            },
            "action": {
                "tool": self.action.tool if self.action else None,
                "operation": self.action.operation if self.action else None,
                "category": self.action.category.value
                if self.action and self.action.category
                else None,
            },
            "resource": {
                "type": self.resource.type if self.resource else None,
                "environment": self.resource.environment if self.resource else None,
                "classification": self.resource.classification
                if self.resource
                else None,
                "exposure": self.resource.exposure if self.resource else None,
            },
            "matched_rules": self.matched_rules,
            "reasons": [
                {
                    "code": r.code,
                    "message": r.message,
                    "weight": r.weight,
                    "rule": r.rule_id,
                }
                for r in self.reasons
            ],
        }
