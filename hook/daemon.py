"""agent-authz daemon — a long-lived PDP runtime over a Unix socket.

    python -m hook.daemon                 # dry-run-capable PDP on the default socket
    python -m hook.daemon --socket /path/to.sock --policy policies/local-dev.yaml

The daemon exists to kill the process-per-decision cost: it imports the engine,
parses the policy, and loads session state *once*, then answers every tool call
over a Unix socket. The Claude Code hook (hook/claude_code.py) becomes a thin
client; if this daemon isn't running, the hook silently decides in-process
instead, so nothing breaks — the daemon is an optimization, not a dependency.

Architecture note: the daemon is a **PDP runtime**, not the policy plane. It owns
no policy of its own — it loads the policy files (and hot-reloads them on change)
and serves decisions. Whether to *act* on a decision (dry-run vs enforce) is the
caller's choice, sent per request, so arming stays a surface concern. That
separation is what lets other surfaces (an MCP gateway, an eBPF sensor) reuse the
same runtime and the same PDR contract without this process changing.

Protocol: newline-delimited JSON. Request:

    {"surface": "claude-code", "dry_run": true, "event": {<PreToolUse event>}}

Response:

    {"hook_output": <dict|null>, "decision": {"outcome": "...", "risk": N}}
    {"error": "<Type>: <message>"}   # on failure; the client then falls back
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket as socket_mod
import socketserver
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hook.claude_code import (  # noqa: E402
    DEFAULT_AUDIT,
    DEFAULT_POLICY,
    DEFAULT_RESOURCES,
    DEFAULT_SESSIONS,
    DEFAULT_SOCKET,
    _env_path,
)
from hook.pdp import PDPRuntime  # noqa: E402


def peer_uid(conn) -> int | None:
    """The uid of the process on the other end of a Unix socket, or None when
    the platform can't say. Linux: SO_PEERCRED (struct ucred). macOS/BSD:
    LOCAL_PEERCRED on SOL_LOCAL (struct xucred)."""
    import struct

    try:
        if hasattr(socket_mod, "SO_PEERCRED"):  # Linux
            data = conn.getsockopt(socket_mod.SOL_SOCKET, socket_mod.SO_PEERCRED,
                                   struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", data)
            return uid
        if sys.platform == "darwin":
            data = conn.getsockopt(0, 0x0001, 76)  # SOL_LOCAL, LOCAL_PEERCRED
            _version, uid = struct.unpack_from("II", data)
            return uid
    except (OSError, struct.error):
        pass
    return None


class _Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        # The daemon is a decision oracle for its owner only. File permissions
        # already gate connect(); peer credentials are the second, kernel-attested
        # check — a foreign-uid peer is dropped without an answer (the client
        # treats silence as unavailable and decides in-process, never as allow).
        uid = peer_uid(self.connection)
        if uid is not None and uid != os.geteuid():
            return
        line = self.rfile.readline()
        if not line:
            return
        try:
            msg = json.loads(line.decode())
            event = msg.get("event") or {}
            dry_run = bool(msg.get("dry_run", True))
            decision, _pdr, out = self.server.runtime.authorize_claude_event(
                event, dry_run
            )
            resp = {
                "hook_output": out,
                "decision": {
                    "outcome": decision.decision.value,
                    "risk": decision.risk_score,
                },
            }
        except Exception as e:  # report; the client falls back in-process
            resp = {"error": f"{type(e).__name__}: {e}"}
        try:
            self.wfile.write((json.dumps(resp) + "\n").encode())
        except BrokenPipeError:
            pass


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, socket_path: str, runtime: PDPRuntime):
        self.socket_path = socket_path
        # A stale socket from a previous run would make bind() fail.
        if os.path.exists(socket_path):
            os.unlink(socket_path)
        sock_dir = os.path.dirname(socket_path) or "."
        os.makedirs(sock_dir, exist_ok=True)
        # Owner-only directory: the control plane (socket, sessions, audit)
        # should not even be traversable by other uids.
        try:
            os.chmod(sock_dir, 0o700)
        except OSError:
            pass
        super().__init__(socket_path, _Handler)
        # Owner-only: the socket is a decision oracle; don't expose it.
        os.chmod(socket_path, 0o600)
        self.runtime = runtime


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz-daemon", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--socket", default=None, help="Unix socket path")
    ap.add_argument("--policy", default=None)
    ap.add_argument("--sessions", default=None)
    ap.add_argument("--audit", default=None)
    ap.add_argument("--resources", default=None)
    args = ap.parse_args(argv)

    socket_path = _env_path("AGENT_AUTHZ_SOCKET", args.socket or DEFAULT_SOCKET)
    policy_path = _env_path("AGENT_AUTHZ_POLICY", args.policy or DEFAULT_POLICY)
    sessions_path = _env_path("AGENT_AUTHZ_SESSIONS", args.sessions or DEFAULT_SESSIONS)
    audit_path = _env_path("AGENT_AUTHZ_AUDIT", args.audit or DEFAULT_AUDIT)
    resources_path = _env_path("AGENT_AUTHZ_RESOURCES", args.resources or DEFAULT_RESOURCES)

    runtime = PDPRuntime(policy_path, sessions_path, resources_path, audit_path)
    server = _Server(socket_path, runtime)

    def _shutdown(*_):
        # shutdown() blocks until serve_forever() returns, so it must NOT run in
        # the signal handler's thread (that thread IS the one inside
        # serve_forever) — that deadlocks. Run it from a separate thread.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print(f"agent-authz daemon listening on {socket_path}")
    print(f"  policy   : {policy_path} (v{runtime.policy_version}, hot-reloaded on change)")
    print(f"  sessions : {sessions_path}")
    print(f"  audit    : {audit_path}")
    print("  the hook uses this automatically; stop with Ctrl-C.")
    try:
        server.serve_forever()
    finally:
        server.server_close()
        try:
            os.unlink(socket_path)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
