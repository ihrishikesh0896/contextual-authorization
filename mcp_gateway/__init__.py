"""agent-authz MCP gateway — protect any MCP-speaking agent, no code changes.

An MCP client (the agent) talks JSON-RPC to an MCP server that exposes tools. The
gateway sits in the middle: it forwards everything untouched *except* `tools/call`,
which it runs through the resource-protection model first. A denied call never
reaches the real server — the agent gets an MCP tool error explaining why.

    point the agent at:   python -m mcp_gateway.proxy --resources resources.yaml -- <real-server-cmd...>
    instead of:           <real-server-cmd...>

Same `ProtectionSet` (engine/protect.py) every other surface uses, so one
`resources.yaml` governs the SDK, the Claude hook, and every MCP tool alike.
"""

from .gateway import Gateway

__all__ = ["Gateway"]
