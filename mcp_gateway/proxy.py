"""stdio man-in-the-middle proxy for MCP.

The agent launches this instead of the real MCP server. The proxy spawns the real
server as a subprocess and pumps JSON-RPC both ways — except a client->server
`tools/call` is run through the Gateway first; if blocked, the proxy answers the
client itself and the real server never sees it.

    python -m mcp_gateway.proxy --resources resources.yaml -- npx @modelcontextprotocol/server-filesystem /data

Everything before `--` configures the gateway; everything after is the real
server command. MCP stdio framing is newline-delimited JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.protect import ProtectionSet  # noqa: E402
from mcp_gateway.gateway import Gateway  # noqa: E402


def run(downstream_cmd: list[str], gateway: Gateway,
        stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout

    proc = subprocess.Popen(
        downstream_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        text=True, bufsize=1,
    )

    # server -> client (untouched)
    def pump_up():
        assert proc.stdout is not None
        for line in proc.stdout:
            stdout.write(line)
            stdout.flush()

    up = threading.Thread(target=pump_up, daemon=True)
    up.start()

    # client -> server (intercept tools/call)
    assert proc.stdin is not None
    try:
        for raw in stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                proc.stdin.write(line + "\n"); proc.stdin.flush()
                continue
            try:
                blocked = gateway.intercept(msg)
            except Exception as e:  # fail closed — never forward on our own bug
                blocked = gateway._error(msg.get("id"), str(msg.get("method")),
                                         f"gateway error: {type(e).__name__}: {e}")
            if blocked is not None:
                stdout.write(json.dumps(blocked) + "\n"); stdout.flush()
            else:
                proc.stdin.write(line + "\n"); proc.stdin.flush()
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        proc.wait()
        up.join(timeout=5)  # drain any remaining server output before exiting
    return proc.returncode or 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz mcp-gateway", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--resources", required=True, help="resources.yaml (protection source of truth)")
    ap.add_argument("--server-name", default="mcp", help="label for this server in decisions/audit")
    ap.add_argument("--on-escalate", default="deny", choices=["deny", "allow"],
                    help="what ESCALATE means at this gateway (default deny)")
    ap.add_argument("--audit", default=None, help="append decisions here")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="-- then the real MCP server command")
    args = ap.parse_args(argv)

    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    if not cmd:
        ap.error("provide the downstream server command after --")

    gateway = Gateway(
        ProtectionSet.from_yaml(args.resources),
        server_name=args.server_name,
        on_escalate=args.on_escalate,
        audit_path=args.audit,
    )
    return run(cmd, gateway)


if __name__ == "__main__":
    raise SystemExit(main())
