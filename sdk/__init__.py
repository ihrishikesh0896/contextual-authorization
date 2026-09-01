"""agent-authz SDK — drop resource protection into any agent that runs tools.

    from sdk import Authorizer, Denied

    authz = Authorizer("resources.yaml")

    # explicit check at your tool-dispatch chokepoint:
    d = authz.check("aws_rds", "delete_db_instance",
                    {"db_instance_id": name})
    if d.blocked: refuse(d.reason)

    # ...or wrap the tool function:
    @authz.guard(op="delete", resource_arg="db_instance_id")
    def delete_db_instance(db_instance_id): ...

Works for a raw API tool-loop, a custom agent, or a framework tool wrapper —
anywhere you control the code that executes the tool. The decision comes from
the same resource-centric model (engine/protect.py) every other surface uses.
"""

from .guard import Authorizer, Denied, NeedsApproval

__all__ = ["Authorizer", "Denied", "NeedsApproval"]
