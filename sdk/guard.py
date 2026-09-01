"""The SDK surface adapter: resolve a tool call, then decide with the real engine.

Every decision here goes through ``evaluate()`` with PDP-owned session state and
the enforcement trust boundary — the same path the Claude Code hook uses. So an
SDK-protected agent gets session awareness (kill chains), data-flow analysis and
Policy Decision Records, not just a per-call resource lookup.
"""

from __future__ import annotations

import functools
import inspect
import os
import sys
import time
import uuid
from typing import Any, Callable, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import yaml  # noqa: E402

from engine import (  # noqa: E402
    AuthzDecision,
    Decision,
    SessionStore,
    Trust,
    build_pdr,
    evaluate,
    load_policy,
    load_request,
)
from engine.protect import ProtectionSet  # noqa: E402


class Denied(Exception):
    """Raised by enforce()/guard() when an action is refused."""

    def __init__(self, decision: AuthzDecision):
        self.decision = decision
        self.reason = "; ".join(r.message for r in decision.reasons
                                if r.code.startswith(("rule.", "dataflow.", "context.")))
        super().__init__(f"agent-authz {decision.decision.value.upper()}: {self.reason}")


class NeedsApproval(Denied):
    """An escalation that no approver resolved."""


class Authorizer:
    """Protect any agent that runs tools.

        authz = Authorizer("resources.yaml")
        authz.enforce("aws", "delete_db_instance", {"db_instance_id": name})

    ``policy_path`` overrides the policy compiled from the resources file.
    ``on_escalate`` decides what ESCALATE means here: "deny" (default, fail
    closed), "allow" (observe-only), or a callable approver returning bool.
    """

    def __init__(self, resources_path: Optional[str] = None, *,
                 protection: Optional[ProtectionSet] = None,
                 policy_path: Optional[str] = None,
                 sessions_path: Optional[str] = None,
                 audit_path: Optional[str] = None,
                 agent: str = "sdk-agent",
                 human: Optional[str] = None,
                 session_id: Optional[str] = None,
                 on_escalate: Any = "deny"):
        if protection is None:
            if not resources_path:
                raise ValueError("Authorizer needs resources_path or protection=")
            protection = ProtectionSet.from_yaml(resources_path)
        self.protection = protection
        if policy_path:
            with open(policy_path) as f:
                self.policy = load_policy(yaml.safe_load(f))
        else:
            self.policy = protection.to_policy()
        self.store = SessionStore(sessions_path)
        self.audit_path = os.path.expanduser(audit_path) if audit_path else None
        self.agent = agent
        self.human = human
        self.session_id = session_id or f"sdk-{uuid.uuid4().hex[:12]}"
        self.on_escalate = on_escalate

    # --- decision ------------------------------------------------------------
    def check(self, tool: str, operation: str,
              args: Optional[dict[str, Any]] = None, *,
              session_id: Optional[str] = None) -> AuthzDecision:
        """Decide and record. Never raises, never executes the tool."""
        sid = session_id or self.session_id
        payload = self.protection.resolve(tool, operation, args or {},
                                          agent=self.agent, human=self.human,
                                          session_id=sid)
        payload["timestamp"] = time.time()
        request = load_request(payload)
        self.store.ensure(sid)
        decision = evaluate(request, self.policy,
                            trust=Trust.enforcement(), store=self.store)
        self.store.append(sid, request, decision)
        self._audit(decision, sid)
        return decision

    def enforce(self, tool: str, operation: str,
                args: Optional[dict[str, Any]] = None, *,
                session_id: Optional[str] = None) -> AuthzDecision:
        """Decide and act: raise on deny, resolve escalate via ``on_escalate``."""
        d = self.check(tool, operation, args, session_id=session_id)
        if d.decision is Decision.DENY:
            raise Denied(d)
        if d.decision is Decision.ESCALATE and not self._approved(d):
            raise NeedsApproval(d)
        return d

    def _approved(self, d: AuthzDecision) -> bool:
        if callable(self.on_escalate):
            return bool(self.on_escalate(d))
        return self.on_escalate == "allow"

    def _audit(self, decision: AuthzDecision, session_id: str) -> None:
        if not self.audit_path:
            return
        import json
        pdr = build_pdr(decision, mode="enforce", enforcement_point="sdk",
                        session_id=session_id, policy_version=self.policy.version)
        try:
            os.makedirs(os.path.dirname(self.audit_path) or ".", exist_ok=True)
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(pdr) + "\n")
        except OSError:
            pass

    # --- decorator -----------------------------------------------------------
    def guard(self, *, tool: Optional[str] = None, operation: Optional[str] = None,
              resource_arg: Optional[str] = None,
              resource_args: Optional[list[str]] = None) -> Callable:
        """Gate a tool function; raises Denied before the body runs."""
        names = resource_args or ([resource_arg] if resource_arg else None)

        def deco(fn: Callable) -> Callable:
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            def wrapper(*a, **kw):
                bound = sig.bind_partial(*a, **kw)
                bound.apply_defaults()
                all_args = dict(bound.arguments)
                args = {k: all_args[k] for k in names if k in all_args} if names else all_args
                self.enforce(tool or "tool", operation or fn.__name__, args)
                return fn(*a, **kw)

            return wrapper

        return deco
