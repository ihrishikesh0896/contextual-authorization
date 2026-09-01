"""The gateway core: decide on an MCP request with the full contextual engine.

Every inspected message is resolved and then decided by ``evaluate()`` through the
SDK Authorizer — same policy, same session store, same PDRs as every other
surface. A blocked call is answered by the gateway and never reaches the server.
"""

from __future__ import annotations

from typing import Any, Optional

from engine.model import Decision
from engine.protect import ProtectionSet
from sdk.guard import Authorizer, Denied

# Methods that can touch or expose a resource. `tools/call` executes; the others
# read data (an MCP *resource* or a prompt template can carry file/DB contents),
# so they are authorized as reads rather than waved through.
_INSPECTED = {
    "tools/call": ("name", "arguments"),
    "resources/read": ("uri", None),
    "prompts/get": ("name", "arguments"),
}


class Gateway:
    def __init__(self, protection: ProtectionSet, *,
                 server_name: str = "mcp",
                 on_escalate: Any = "deny",
                 audit_path: Optional[str] = None,
                 sessions_path: Optional[str] = None,
                 session_id: Optional[str] = None,
                 policy_path: Optional[str] = None):
        self.server_name = server_name
        self.authz = Authorizer(
            protection=protection,
            policy_path=policy_path,
            sessions_path=sessions_path,
            audit_path=audit_path,
            agent=f"mcp:{server_name}",
            session_id=session_id,
            on_escalate=on_escalate,
        )

    # --- interception --------------------------------------------------------
    def intercept(self, message: dict) -> Optional[dict]:
        """Return a synthetic response that blocks the call, or None to forward.

        Fails **closed**: if the decision itself errors (bad policy, bad input),
        the call is blocked rather than forwarded — a gateway that passes traffic
        when its own logic breaks is worse than one that refuses.
        """
        if not isinstance(message, dict):
            return None
        method = message.get("method")
        if method not in _INSPECTED:
            return None

        params = message.get("params") or {}
        name_key, args_key = _INSPECTED[method]
        name = str(params.get(name_key) or method)
        if args_key:
            args = params.get(args_key) or {}
            if not isinstance(args, dict):
                args = {"value": args}
        else:  # resources/read: the uri *is* the resource
            args = {name_key: params.get(name_key)}

        # A resource read is a read regardless of the tool's name.
        operation = name if method == "tools/call" else f"read_{method.split('/')[0]}"

        try:
            decision = self.authz.check(self.server_name, operation, args)
        except Exception as e:  # fail closed
            return self._error(message.get("id"), name,
                               f"authorization failed: {type(e).__name__}: {e}")

        if decision.decision is Decision.ALLOW:
            return None
        if decision.decision is Decision.ESCALATE and self.authz._approved(decision):
            return None
        drivers = [r.message for r in decision.reasons
                   if r.code.startswith(("rule.", "dataflow.", "context."))][:3]
        return self._error(message.get("id"), name,
                           f"{decision.decision.value.upper()} (risk "
                           f"{decision.risk_score}/100) — " + "; ".join(drivers))

    @staticmethod
    def _error(msg_id: Any, tool: str, detail: str) -> dict:
        """An MCP tool result flagged isError, so the agent sees the tool 'fail'
        with a reason instead of a transport-level error."""
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "isError": True,
                "content": [{"type": "text",
                             "text": f"agent-authz blocked {tool}: {detail}"}],
            },
        }
