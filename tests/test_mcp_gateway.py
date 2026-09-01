"""MCP gateway — protecting an MCP agent with no changes to agent or server."""

from __future__ import annotations

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.protect import ProtectionSet  # noqa: E402
from mcp_gateway.gateway import Gateway  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "examples", "protect-resources.yaml")


def _gw(**kw):
    return Gateway(ProtectionSet.from_yaml(RES), **kw)


def _call(name, args, mid=1):
    return {"jsonrpc": "2.0", "id": mid, "method": "tools/call",
            "params": {"name": name, "arguments": args}}


# --- unit: interception ------------------------------------------------------

def test_forwards_non_tools_call():
    assert _gw().intercept({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) is None


def test_forwards_reads_and_unmatched():
    gw = _gw()
    assert gw.intercept(_call("describe_db_instance", {"db_instance_id": "acme-billing-primary"})) is None
    assert gw.intercept(_call("delete_db_instance", {"db_instance_id": "some-sandbox"})) is None


def test_blocks_protected_delete():
    gw = _gw()
    resp = gw.intercept(_call("delete_db_instance", {"db_instance_id": "acme-billing-primary"}, mid=7))
    assert resp is not None
    assert resp["id"] == 7
    assert resp["result"]["isError"] is True
    assert "agent-authz" in resp["result"]["content"][0]["text"]


def test_escalate_blocks_by_default_allows_when_configured():
    put = _call("put_object", {"path": "s3://customer-uploads/x"})  # high + write -> escalate
    assert _gw().intercept(put) is not None                    # default deny
    assert _gw(on_escalate="allow").intercept(put) is None     # allowed through


# --- integration: proxy in front of the fake server --------------------------

def test_proxy_blocks_before_server_runs():
    server = os.path.join(ROOT, "examples", "fake_mcp_server.py")
    lines = [
        _call("describe_db_instance", {"db_instance_id": "acme-billing-primary"}, 2),
        _call("delete_db_instance", {"db_instance_id": "acme-billing-primary"}, 3),   # blocked
        _call("delete_db_instance", {"db_instance_id": "acme-analytics-sandbox"}, 4),  # allowed
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_gateway.proxy", "--resources", RES,
         "--", sys.executable, server],
        input="\n".join(json.dumps(m) for m in lines) + "\n",
        text=True, capture_output=True, cwd=ROOT, timeout=30,
    )
    by_id = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        m = json.loads(line)
        by_id[m.get("id")] = m

    # prod delete: blocked by the gateway, the real server never executed it
    assert by_id[3]["result"]["isError"] is True
    assert "agent-authz" in by_id[3]["result"]["content"][0]["text"]
    # read + sandbox delete: forwarded and executed by the server
    assert "EXECUTED describe_db_instance" in by_id[2]["result"]["content"][0]["text"]
    assert "EXECUTED delete_db_instance" in by_id[4]["result"]["content"][0]["text"]


if __name__ == "__main__":
    import types

    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and isinstance(fn, types.FunctionType):
            try:
                fn()
                print(f"PASS {name}")
            except AssertionError as e:
                failures += 1
                print(f"FAIL {name}: {e}")
    print(f"\n{'OK' if not failures else str(failures) + ' FAILED'}")
    raise SystemExit(1 if failures else 0)
