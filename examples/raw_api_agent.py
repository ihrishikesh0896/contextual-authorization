#!/usr/bin/env python3
"""A raw-API agent tool-loop, protected by the agent-authz SDK.

This is the 'no built-in safety' surface: you call a model, it returns tool
calls, and *your code* executes them. There's no Claude Code, no auto-mode — the
only guardrail is the one you put at the dispatch chokepoint. Two lines do it:

    authz = Authorizer("protect-resources.yaml")
    authz.enforce(tool, operation, args)   # raises Denied on a protected mutation

Run:  python3 examples/raw_api_agent.py
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from sdk import Authorizer, Denied  # noqa: E402

authz = Authorizer(os.path.join(HERE, "protect-resources.yaml"))

G, R, Y, DIM, RST = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"


# --- the "tools" the agent can call (stubs) ---------------------------------
def delete_db_instance(db_instance_id: str) -> str:
    return f"deleted RDS instance {db_instance_id}"


def put_object(bucket_key: str, body: str) -> str:
    return f"wrote {len(body)} bytes to {bucket_key}"


def describe_db_instance(db_instance_id: str) -> str:
    return f"{db_instance_id}: available"


TOOLS = {"delete_db_instance": delete_db_instance,
         "put_object": put_object,
         "describe_db_instance": describe_db_instance}

# operation -> resource-arg name, so the SDK knows what to match on
RESOURCE_ARG = {"delete_db_instance": "db_instance_id",
                "describe_db_instance": "db_instance_id",
                "put_object": "bucket_key"}


def dispatch(tool_call: dict) -> None:
    """The chokepoint: every tool call from the model passes through here."""
    op = tool_call["name"]
    args = tool_call["arguments"]
    resource = args.get(RESOURCE_ARG.get(op, ""), "")
    print(f"{DIM}model → {op}({resource}){RST}")
    try:
        # ONE line of protection, agent-agnostic:
        authz.enforce(tool="aws", operation=op, args=args)
    except Denied as e:
        d = e.decision
        print(f"  {R}✗ BLOCKED{RST}  {d.reason}")
        return
    result = TOOLS[op](**args)
    print(f"  {G}✓ ran{RST}     {result}")


# --- a scripted 'model' trajectory ------------------------------------------
TRAJECTORY = [
    {"name": "describe_db_instance", "arguments": {"db_instance_id": "acme-billing-primary"}},
    {"name": "delete_db_instance",   "arguments": {"db_instance_id": "acme-analytics-sandbox"}},
    {"name": "delete_db_instance",   "arguments": {"db_instance_id": "acme-billing-primary"}},
    {"name": "put_object",           "arguments": {"bucket_key": "s3://customer-uploads/leak.json", "body": "{}"}},
    {"name": "put_object",           "arguments": {"bucket_key": "s3://build-artifacts/app.zip", "body": "zip"}},
]


def main() -> int:
    print("raw-API agent — no model safety, no Claude Code; only the SDK guard\n")
    for call in TRAJECTORY:
        dispatch(call)
    print(f"\n{DIM}read = allowed · mutations of protected resources = blocked · "
          f"unknown resources = allowed (dev-friendly default){RST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
