"""Claude Code PreToolUse hook — the enforcement point (PEP).

Reads a PreToolUse event on stdin, gets an authorization decision, and answers
on stdout:

    engine ALLOW    -> no output; Claude Code's normal permission flow applies
    engine ESCALATE -> permissionDecision "ask"   (user approves in the UI)
    engine DENY     -> permissionDecision "deny"  (blocked, reason shown)

On ALLOW we deliberately emit *nothing* rather than "allow": returning "allow"
would bypass Claude Code's own permission prompts, and this hook is here to add
a gate, never to remove one.

Two ways it gets the decision:

  * fast path — a running ``agent-authz`` daemon (hook/daemon.py) over a Unix
    socket. The decision costs a socket round-trip; the policy is already parsed
    and the engine already imported in the daemon.
  * fallback — no daemon? Decide in-process (hook/pdp.decide_once). Correct, just
    slower. A gate that breaks when its daemon isn't running is worse than a slow
    one, so this module keeps working with nothing else running.

This entry module is deliberately **stdlib-only at import time** — the heavy
engine/yaml/resolver imports live in hook/pdp.py and are pulled in *only* on the
fallback path. That is what makes the fast path fast: when the daemon is up, this
process never imports the engine at all.

Modes: dry-run (default) decides and logs but never changes the outcome; enforce
actually asks/denies. Set via AGENT_AUTHZ_MODE=dry-run|enforce or --enforce.

Failure policy: if the hook itself errors, it exits 0 silently and the action
proceeds. A crashed gate that blocks everything is worse than an open one.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

HOME = os.path.expanduser("~/.agent-authz")
DEFAULT_POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")
DEFAULT_SESSIONS = os.path.join(HOME, "sessions.jsonl")
DEFAULT_AUDIT = os.path.join(HOME, "audit.jsonl")
DEFAULT_RESOURCES = os.path.join(HOME, "resources.yaml")
DEFAULT_SOCKET = os.path.join(HOME, "authz.sock")


def _env_path(var: str, default: str) -> str:
    return os.path.expanduser(os.environ.get(var) or default)


def to_hook_output(decision, dry_run: bool):
    """Map an engine decision onto the PreToolUse response contract.

    Duck-typed on the decision object so this module needs no engine import
    (keeping the fast path light). Returns None when nothing should be emitted.
    """
    outcome = decision.decision.value
    if dry_run or outcome == "allow":
        return None

    # Show what *drove* the decision. `trust.history_replaced` fires on every
    # call (we always prefer our own record), so it is audit-log bookkeeping,
    # not a reason a human needs to read.
    drivers = [
        r.message for r in decision.reasons
        if r.code.startswith(("rule.", "dataflow.", "context."))
        or r.code in ("trust.category_ignored", "trust.lineage_ignored",
                      "trust.history_ignored")
    ][:3]
    reason = "; ".join(drivers) or decision.risk_level
    verdict = "deny" if outcome == "deny" else "ask"
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": verdict,
            "permissionDecisionReason": (
                f"agent-authz: {verdict.upper()} (risk {decision.risk_score}/100) — {reason}"
            ),
        }
    }


class DaemonUnavailable(Exception):
    """The daemon socket could not be reached — caller should fall back."""


def _verify_socket_owner(socket_path: str) -> None:
    """Refuse to talk to a socket we don't own.

    The socket is a decision oracle: anything that binds this path first gets
    to answer "allow" forever. A different-uid squatter is detectable — the
    path must be a socket owned by our euid, never a symlink. (A same-uid
    impostor is indistinguishable by construction; see the trust model.)
    """
    import stat

    try:
        st = os.lstat(socket_path)
    except OSError as e:
        raise DaemonUnavailable(str(e))
    if not stat.S_ISSOCK(st.st_mode):
        raise DaemonUnavailable(f"{socket_path} is not a socket — refusing")
    if st.st_uid != os.geteuid():
        raise DaemonUnavailable(
            f"{socket_path} owned by uid {st.st_uid}, not us ({os.geteuid()}) "
            "— refusing to trust a foreign daemon")


def ask_daemon(event: dict, socket_path: str, dry_run: bool, timeout: float = 2.0):
    """Ask a running daemon to decide. Returns the hook output (dict or None).

    Raises DaemonUnavailable if the daemon can't be reached — or can't be
    *trusted* (foreign socket owner, empty reply) — so main() can fall back
    in-process. Stdlib only — no engine import on this path.
    """
    _verify_socket_owner(socket_path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        try:
            s.connect(socket_path)
        except (FileNotFoundError, ConnectionRefusedError, OSError) as e:
            raise DaemonUnavailable(str(e))
        req = json.dumps(
            {"surface": "claude-code", "dry_run": dry_run, "event": event}
        ) + "\n"
        s.sendall(req.encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except socket.timeout as e:
        raise DaemonUnavailable(f"timeout: {e}")
    except OSError as e:
        # e.g. the daemon dropped the connection mid-request (a refused peer
        # gets a hangup) — fall back in-process, never crash out of the hook.
        raise DaemonUnavailable(f"connection failed mid-request: {e}")
    finally:
        s.close()

    if not buf.strip():
        # A refused or dead connection must NOT read as "silent allow" — an
        # empty reply used to return None, which the hook emits as approval.
        raise DaemonUnavailable("empty response from daemon")
    resp = json.loads(buf.decode())
    if "error" in resp:
        # The daemon reached a real error deciding this call; treat as
        # unavailable so we retry in-process rather than failing the user.
        raise DaemonUnavailable(f"daemon error: {resp['error']}")
    return resp.get("hook_output")


def decide(event: dict, policy_path: str, sessions_path: str, resources_path: str):
    """In-process decision, for tests and callers that want the objects back.

    Returns (decision, pdr, hook_output). Lazy-imports the engine so importing
    this module stays cheap.
    """
    from hook.pdp import decide_once

    return decide_once(event, policy_path, sessions_path, resources_path)


def _audit_error(audit_path: str, event: dict, exc: Exception) -> None:
    """Record a hook failure without importing anything heavy."""
    import traceback

    try:
        os.makedirs(os.path.dirname(audit_path) or ".", exist_ok=True)
        with open(audit_path, "a") as f:
            f.write(json.dumps({
                "ts": time.time(),
                "error": f"{type(exc).__name__}: {exc}",
                "trace": traceback.format_exc()[-800:],
                "tool": event.get("tool_name"),
            }) + "\n")
    except OSError:
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz-hook", description=__doc__)
    ap.add_argument("--enforce", action="store_true",
                    help="actually ask/deny (default is dry-run: log only)")
    ap.add_argument("--policy", default=None)
    args = ap.parse_args(argv)

    mode = os.environ.get("AGENT_AUTHZ_MODE", "").strip().lower()
    dry_run = not (args.enforce or mode == "enforce")

    policy_path = _env_path("AGENT_AUTHZ_POLICY", args.policy or DEFAULT_POLICY)
    sessions_path = _env_path("AGENT_AUTHZ_SESSIONS", DEFAULT_SESSIONS)
    audit_path = _env_path("AGENT_AUTHZ_AUDIT", DEFAULT_AUDIT)
    resources_path = _env_path("AGENT_AUTHZ_RESOURCES", DEFAULT_RESOURCES)
    socket_path = _env_path("AGENT_AUTHZ_SOCKET", DEFAULT_SOCKET)
    use_daemon = os.environ.get("AGENT_AUTHZ_NO_DAEMON", "").strip() == ""

    try:
        event = json.loads(sys.stdin.read() or "{}")
    except (json.JSONDecodeError, OSError):
        return 0

    out = None
    # Fast path: a warm daemon. The daemon writes the PDR itself.
    if use_daemon:
        try:
            out = ask_daemon(event, socket_path, dry_run)
            if out is not None:
                print(json.dumps(out))
            return 0
        except DaemonUnavailable:
            pass  # fall through to in-process

    # Fallback: decide in-process. The heavy engine import happens only here.
    try:
        from hook.pdp import decide_once

        _, _, out = decide_once(
            event, policy_path, sessions_path, resources_path,
            dry_run=dry_run, audit_path=audit_path,
        )
    except Exception as e:  # never break the user's session
        _audit_error(audit_path, event, e)
        return 0

    if out is not None:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
