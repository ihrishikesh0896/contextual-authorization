"""agent-authz — a contextual authorization engine for AI agents.

Public API:

    from engine import evaluate, load_policy, load_request

    decision = evaluate(load_request(req_dict), load_policy(policy_dict))
    print(decision.to_dict())
"""

from __future__ import annotations

from typing import Any

from .evaluate import build_facts, evaluate, sanitize
from .model import (
    ENGINE_VERSION,
    Action,
    ActionCategory,
    AuthzDecision,
    Decision,
    Policy,
    Principal,
    Reason,
    Request,
    Resource,
    Rule,
)
from .pdr import PDR_VERSION, build_pdr, is_replayable, replay_pdr
from .store import SessionStore
from .trust import ANALYSIS, ENFORCEMENT, Mode, Trust

__all__ = [
    "evaluate",
    "build_facts",
    "sanitize",
    "load_policy",
    "load_request",
    "Request",
    "Policy",
    "Decision",
    "AuthzDecision",
    "ActionCategory",
    "Action",
    "Resource",
    "Principal",
    "Rule",
    "Reason",
    "Trust",
    "Mode",
    "SessionStore",
    "ENFORCEMENT",
    "ANALYSIS",
    "ENGINE_VERSION",
    "PDR_VERSION",
    "build_pdr",
    "replay_pdr",
    "is_replayable",
]


def load_policy(data: dict[str, Any]) -> Policy:
    return Policy.from_dict(data)


def load_request(data: dict[str, Any]) -> Request:
    return Request.from_dict(data)
