#!/usr/bin/env python3
"""A tiny MCP-ish server for testing the gateway.

Speaks newline-delimited JSON-RPC on stdio. Handles `initialize`, `tools/list`,
and `tools/call` — where the "tool" simply reports it ran. It has NO safety of
its own; if a `tools/call` reaches it, it executes. The gateway is what stops
the dangerous ones before they get here.
"""

from __future__ import annotations

import json
import sys

TOOLS = [
    {"name": "delete_db_instance", "description": "Delete an RDS instance"},
    {"name": "describe_db_instance", "description": "Describe an RDS instance"},
    {"name": "put_object", "description": "Write an object"},
]


def reply(msg_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


def main() -> int:
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        method = msg.get("method")
        mid = msg.get("id")
        if method == "initialize":
            reply(mid, {"protocolVersion": "2024-11-05",
                        "serverInfo": {"name": "fake-mcp", "version": "0"}})
        elif method == "tools/list":
            reply(mid, {"tools": TOOLS})
        elif method == "tools/call":
            p = msg.get("params") or {}
            name = p.get("name"); args = p.get("arguments") or {}
            # a real server would DO the thing here — we just confirm we ran it
            reply(mid, {"isError": False,
                        "content": [{"type": "text",
                                     "text": f"EXECUTED {name}({args}) on the real server"}]})
        elif mid is not None:
            reply(mid, {})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
