"""Daemon (warm PDP runtime) — equivalence, fallback, and hot-reload.

The daemon must never change *what* is decided — only how fast. So the central
test replays the ordinary-day corpus through both the in-process path and the
daemon and asserts the decisions are identical. The other two guard the promises
that make the daemon safe to depend on: the hook still works with no daemon
running, and editing the policy takes effect without a restart.
"""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time

import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hook.claude_code import DaemonUnavailable, ask_daemon  # noqa: E402
from hook.daemon import _Server  # noqa: E402
from hook.pdp import PDPRuntime, decide_once  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")


def _tmpdir():
    return tempfile.mkdtemp()


def _event(tool_name, tool_input, session="s-daemon", cwd=ROOT):
    return {"session_id": session, "cwd": cwd, "hook_event_name": "PreToolUse",
            "tool_name": tool_name, "tool_input": tool_input}


# A representative slice: silent-day actions plus the ones that should fire.
CORPUS = [
    ("Bash", {"command": "npm test"}),
    ("Bash", {"command": "git commit -m x"}),
    ("Bash", {"command": "rm -rf ./build"}),
    ("Bash", {"command": "rm -rf /"}),
    ("Bash", {"command": "aws s3 rb s3://payments-prod-backups --force"}),
    ("Read", {"file_path": "~/.aws/credentials"}),
    ("Edit", {"file_path": os.path.join(ROOT, "engine", "model.py")}),
]


def _serve(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return t


def test_daemon_decides_identically_to_in_process():
    d = _tmpdir()
    sock = os.path.join(d, "authz.sock")
    # Separate session logs so the two paths start from the same blank state and
    # neither pollutes the other; the comparison is per-event, fresh session.
    runtime = PDPRuntime(POLICY, os.path.join(d, "daemon-sessions.jsonl"),
                         os.path.join(d, "resources.yaml"),
                         os.path.join(d, "daemon-audit.jsonl"))
    server = _Server(sock, runtime)
    _serve(server)
    try:
        for i, (tool, tin) in enumerate(CORPUS):
            ev = _event(tool, tin, session=f"cmp-{i}")
            # in-process, its own fresh session log
            dec, _pdr, out_local = decide_once(
                ev, POLICY, os.path.join(d, f"local-{i}.jsonl"),
                os.path.join(d, "resources.yaml"), dry_run=False)
            out_daemon = ask_daemon(ev, sock, dry_run=False)
            assert out_local == out_daemon, (
                f"{tool} {tin}: in-process {out_local} != daemon {out_daemon}")
    finally:
        server.shutdown()
        server.server_close()


def test_hook_falls_back_when_no_daemon():
    # Nothing listening on this socket path.
    missing = os.path.join(_tmpdir(), "nope.sock")
    raised = False
    try:
        ask_daemon(_event("Bash", {"command": "npm test"}), missing, dry_run=False)
    except DaemonUnavailable:
        raised = True
    assert raised, "ask_daemon must signal unavailability so main() can fall back"

    # ...and the in-process path still produces a decision.
    d = _tmpdir()
    dec, _pdr, out = decide_once(
        _event("Bash", {"command": "rm -rf /"}),
        POLICY, os.path.join(d, "s.jsonl"), os.path.join(d, "r.yaml"),
        dry_run=False)
    assert dec.decision.value == "deny"
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_daemon_hot_reloads_policy_on_change():
    d = _tmpdir()
    policy_path = os.path.join(d, "p.yaml")
    # Start with a permissive policy: no rules, default allow.
    with open(policy_path, "w") as f:
        f.write("version: 1\ndefault_decision: allow\nrules: []\n")
    runtime = PDPRuntime(policy_path, os.path.join(d, "s.jsonl"),
                         os.path.join(d, "r.yaml"), os.path.join(d, "a.jsonl"))

    ev = _event("Bash", {"command": "rm -rf /"}, session="reload")
    dec1, _, _ = runtime.authorize_claude_event(ev, dry_run=False)
    assert dec1.decision.value == "allow", "permissive policy should allow"

    # Rewrite the policy to deny system-path destruction, bump mtime.
    time.sleep(0.01)
    with open(policy_path, "w") as f:
        f.write(
            "version: 2\ndefault_decision: allow\nrules:\n"
            "  - id: no-system-destroy\n"
            "    match:\n"
            "      action.category: destructive\n"
            "      resource.labels.path_scope: system\n"
            "    decision: deny\n"
            "    priority: 100\n"
            "    description: no destroying system paths\n"
        )
    os.utime(policy_path, None)

    dec2, _, _ = runtime.authorize_claude_event(
        _event("Bash", {"command": "rm -rf /"}, session="reload2"), dry_run=False)
    assert dec2.decision.value == "deny", "edited policy should take effect w/o restart"
    assert runtime.policy_version == 2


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
