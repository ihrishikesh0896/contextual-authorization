"""The SDK surface adapter: a small wrapper around the resource-protection model.

It turns a decision into something a program can act on — a return value, a
raised exception, or a decorator that gates a tool function before it runs.
"""

from __future__ import annotations

import functools
import inspect
import os
import sys
from typing import Any, Callable, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Decision  # noqa: E402
from engine.protect import ProtectDecision, ProtectionSet  # noqa: E402


class Denied(Exception):
    """Raised by enforce()/guard() when a protected action is refused."""

    def __init__(self, decision: ProtectDecision):
        self.decision = decision
        super().__init__(f"agent-authz DENY: {decision.reason}")


class NeedsApproval(Exception):
    """Raised when an escalate is not auto-resolved and no approver said yes."""

    def __init__(self, decision: ProtectDecision):
        self.decision = decision
        super().__init__(f"agent-authz ESCALATE: {decision.reason}")


class Authorizer:
    """Wraps a ProtectionSet with program-friendly enforcement.

    ``on_escalate`` decides what ESCALATE means at this surface:
      * "deny"  (default) — treat escalate as a refusal (fail closed)
      * "allow"           — let it through (log-only posture)
      * callable(decision) -> bool — your own approver (prompt a human, check a
        queue, etc.); return True to allow.
    """

    def __init__(self, resources_path: Optional[str] = None, *,
                 protection: Optional[ProtectionSet] = None,
                 on_escalate: Any = "deny"):
        if protection is None:
            if not resources_path:
                raise ValueError("Authorizer needs resources_path or protection=")
            protection = ProtectionSet.from_yaml(resources_path)
        self.protection = protection
        self.on_escalate = on_escalate

    # --- decision surface ----------------------------------------------------
    def check(self, tool: str, operation: str,
              args: Optional[dict[str, Any]] = None,
              op_class: Optional[str] = None) -> ProtectDecision:
        """Decide, and return the ProtectDecision. Never raises, never executes."""
        return self.protection.decide(tool, operation, args or {}, op_class)

    def enforce(self, tool: str, operation: str,
                args: Optional[dict[str, Any]] = None,
                op_class: Optional[str] = None) -> ProtectDecision:
        """Decide and act: raise Denied on deny, resolve escalate via on_escalate."""
        d = self.check(tool, operation, args, op_class)
        if d.outcome is Decision.DENY:
            raise Denied(d)
        if d.outcome is Decision.ESCALATE and not self._approved(d):
            raise Denied(d)
        return d

    def _approved(self, d: ProtectDecision) -> bool:
        if callable(self.on_escalate):
            return bool(self.on_escalate(d))
        return self.on_escalate == "allow"

    # --- decorator -----------------------------------------------------------
    def guard(self, *, tool: Optional[str] = None, operation: Optional[str] = None,
              op: Optional[str] = None, resource_arg: Optional[str] = None,
              resource_args: Optional[list[str]] = None) -> Callable:
        """Gate a tool function. ``op`` (read/write/delete) sets the op class
        explicitly; ``resource_arg``/``resource_args`` name which parameters carry
        the resource identity passed to matching."""
        names = resource_args or ([resource_arg] if resource_arg else None)

        def deco(fn: Callable) -> Callable:
            sig = inspect.signature(fn)

            @functools.wraps(fn)
            def wrapper(*a, **kw):
                bound = sig.bind_partial(*a, **kw)
                bound.apply_defaults()
                all_args = dict(bound.arguments)
                args = {k: all_args[k] for k in names if k in all_args} if names else all_args
                self.enforce(tool or fn.__name__, operation or fn.__name__, args, op_class=op)
                return fn(*a, **kw)

            return wrapper

        return deco
