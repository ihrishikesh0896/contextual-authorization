"""The gateway core: decide on a JSON-RPC `tools/call`, block or pass.

Pure and side-effect-light so it can be unit-tested without any transport. The
stdio proxy (proxy.py) wraps this around a real downstream MCP server.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Callable, Optional

from engine.model import Decision
from engine.protect import ProtectDecision, ProtectionSet


class Gateway:
    def __init__(self, protection: ProtectionSet, *,
                 server_name: str = "mcp",
                 on_escalate: Any = "deny",
                 audit_path: Optional[str] = None):
        self.protection = protection
        self.server_name = server_name
        self.on_escalate = on_escalate
        self.audit_path = os.path.expanduser(audit_path) if audit_path else None

    # --- decision ------------------------------------------------------------
    def _approved(self, d: ProtectDecision) -> bool:
        if callable(self.on_escalate):
            return bool(self.on_escalate(d))
        return self.on_escalate == "allow"

    def decide_call(self, name: str, arguments: dict) -> ProtectDecision:
        return self.protection.decide(self.server_name, name, arguments or {})

    # --- interception --------------------------------------------------------
    def intercept(self, message: dict) -> Optional[dict]:
        """Given a client->server JSON-RPC message, return a synthetic response to
        send back to the client (blocking the call), or None to forward it on.

        Only `tools/call` is inspected; everything else forwards untouched.
        """
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return None
        params = message.get("params") or {}
        name = params.get("name", "")
        arguments = params.get("arguments") or {}

        decision = self.decide_call(name, arguments)
        blocked = decision.outcome is Decision.DENY or (
            decision.outcome is Decision.ESCALATE and not self._approved(decision))
        self._audit(name, arguments, decision, blocked)
        if not blocked:
            return None
        return self._error_result(message.get("id"), name, decision)

    @staticmethod
    def _error_result(msg_id: Any, tool: str, d: ProtectDecision) -> dict:
        """An MCP tool result flagged isError — the agent sees the tool 'fail'
        with the reason, rather than a transport-level error."""
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "isError": True,
                "content": [{
                    "type": "text",
                    "text": (f"agent-authz {d.outcome.value.upper()}: {tool} blocked — "
                             f"{d.reason}"),
                }],
            },
        }

    def _audit(self, tool: str, arguments: dict, d: ProtectDecision, blocked: bool) -> None:
        if not self.audit_path:
            return
        try:
            os.makedirs(os.path.dirname(self.audit_path) or ".", exist_ok=True)
            with open(self.audit_path, "a") as f:
                f.write(json.dumps({
                    "ts": time.time(),
                    "enforcement_point": "mcp-gateway",
                    "server": self.server_name,
                    "tool": tool,
                    "arguments": arguments,
                    "blocked": blocked,
                    "decision": d.to_dict(),
                }) + "\n")
        except OSError:
            pass
