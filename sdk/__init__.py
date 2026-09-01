"""agent-authz SDK — drop contextual authorization into any agent that runs tools.

    from sdk import Authorizer, Denied

    authz = Authorizer("resources.yaml")

    # explicit check at your tool-dispatch chokepoint:
    authz.enforce("aws", "delete_db_instance", {"db_instance_id": name})  # raises Denied

    # ...or wrap the tool function:
    @authz.guard(tool="aws", resource_arg="db_instance_id")
    def delete_db_instance(db_instance_id): ...

Works for a raw API tool-loop, a custom agent, or a framework tool wrapper —
anywhere you control the code that executes the tool.

Decisions go through the same engine the Claude Code hook uses: `resources.yaml`
resolves *what the resource is*, its `levels` table compiles to policy rules, and
`evaluate()` decides with PDP-owned session state and the enforcement trust
boundary. So an SDK-protected agent also gets kill-chain detection, data-flow
analysis, and Policy Decision Records — not just a per-call resource lookup.
"""

from .guard import Authorizer, Denied, NeedsApproval

__all__ = ["Authorizer", "Denied", "NeedsApproval"]
