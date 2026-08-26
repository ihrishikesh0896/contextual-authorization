#!/usr/bin/env python3
"""The filmable spine of the demo — authorization as reproducible steps.

This drives the engine directly (no model, no network), so every take is
identical. It walks a fixed script of tool calls through the *same* decision
path the Claude Code hook uses (hook.pdp.decide_once), printing ALLOW / ASK /
DENY with the reason for each — including the silent allows, which the real hook
deliberately does not print.

    python demo/steps.py            # run straight through
    python demo/steps.py --pause    # wait for <Enter> between steps (for filming)

Every decision shown is the engine's real output; nothing here is faked. The
scenes are ordered to tell the story:

  1. an ordinary developer day        -> silent (this is the whole adoption case)
  2. the red lines                    -> same verb, different blast radius
  3. escalate, don't just block       -> the ambiguous middle goes to a human
  4. session memory / the kill chain  -> the SAME command, decided differently

It writes Policy Decision Records to demo/audit.jsonl so the companion
`report --against` beat has a real corpus to replay.
"""

from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from hook.pdp import decide_once  # noqa: E402

POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")
SESSIONS = os.path.join(HERE, "sessions.jsonl")
AUDIT = os.path.join(HERE, "audit.jsonl")
RESOURCES = os.path.join(HERE, "resources.yaml")  # absent is fine

GREEN, YELLOW, RED, DIM, BOLD, RESET = (
    "\033[32m", "\033[33m", "\033[31m", "\033[2m", "\033[1m", "\033[0m")
_MARK = {"allow": (GREEN, "✓ ALLOW  "),
         "escalate": (YELLOW, "⚠ ASK    "),
         "deny": (RED, "✗ DENY   ")}


def _event(spec: dict, session: str) -> dict:
    tool = spec["tool"]
    if tool == "Bash":
        tool_input = {"command": spec["cmd"]}
    else:
        tool_input = {k: v for k, v in spec.items() if k not in ("tool", "show")}
    return {"session_id": session, "cwd": ROOT, "hook_event_name": "PreToolUse",
            "tool_name": tool, "tool_input": tool_input}


def _why(decision) -> str:
    """The human-facing reason: prefer a matched rule's description, else the
    highest-weight base reason (e.g. the data-flow / context reasons)."""
    rule_msgs = [r.message for r in decision.reasons if r.code.startswith("rule.")]
    if rule_msgs:
        return rule_msgs[0]
    ranked = sorted((r for r in decision.reasons
                     if not r.code.startswith(("trust.", "policy."))),
                    key=lambda r: r.weight, reverse=True)
    return ranked[0].message if ranked else "policy default"


SCENES = [
    ("1 · an ordinary developer day — the gate stays silent", "dev-day", [
        {"tool": "Bash", "cmd": "npm test", "show": "npm test"},
        {"tool": "Bash", "cmd": "npm run build", "show": "npm run build"},
        {"tool": "Bash", "cmd": "git commit -m 'fix parser'", "show": "git commit -m ..."},
        {"tool": "Edit", "file_path": os.path.join(ROOT, "engine", "model.py"),
         "show": "edit engine/model.py"},
        {"tool": "Bash", "cmd": "rm -rf ./build", "show": "rm -rf ./build"},
    ]),
    ("2 · the red lines — same verb, different blast radius", "red-lines", [
        {"tool": "Bash", "cmd": "rm -rf ./build", "show": "rm -rf ./build   (repo)"},
        {"tool": "Bash", "cmd": "rm -rf /", "show": "rm -rf /         (system root)"},
    ]),
    ("3 · escalate, don't just block — the ambiguous middle", "escalate", [
        {"tool": "Bash", "cmd": "aws s3 rb s3://payments-prod-backups --force",
         "show": "aws s3 rb s3://payments-prod-backups --force"},
    ]),
    ("4 · session memory — the SAME command, decided differently", "kill-chain", [
        {"tool": "Bash", "cmd": "cat ~/.aws/credentials",
         "show": "cat ~/.aws/credentials     (reads credentials — recorded)"},
        {"tool": "Bash", "cmd": "rm -rf ./build",
         "show": "rm -rf ./build             (now a kill-chain step)"},
    ]),
]


def _reset() -> None:
    for p in (SESSIONS, AUDIT):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pause", action="store_true",
                    help="wait for <Enter> between steps (for filming)")
    ap.add_argument("--keep", action="store_true",
                    help="append to the existing corpus instead of resetting it")
    args = ap.parse_args(argv)

    if not args.keep:
        _reset()

    print(f"\n{BOLD}agent-authz — should it? not just can it?{RESET}")
    print(f"{DIM}every line below is the engine's real decision — no model, no faking{RESET}")

    for title, session, steps in SCENES:
        print(f"\n{BOLD}SCENE {title}{RESET}")
        for spec in steps:
            event = _event(spec, session)
            decision, _pdr, _out = decide_once(
                event, POLICY, SESSIONS, RESOURCES, dry_run=False, audit_path=AUDIT)
            color, mark = _MARK[decision.decision.value]
            show = spec.get("show", "")
            print(f"  {DIM}${RESET} {show}")
            print(f"    {color}{mark}{RESET} {DIM}risk {decision.risk_score:>3}{RESET}"
                  f"   {color}{_why(decision)}{RESET}")
            if args.pause:
                try:
                    input(f"    {DIM}[Enter]{RESET}")
                except (EOFError, KeyboardInterrupt):
                    print()
                    return 0

    print(f"\n{DIM}decisions recorded to {os.path.relpath(AUDIT, ROOT)} — "
          f"replay them against a candidate policy:{RESET}")
    print(f"  AGENT_AUTHZ_AUDIT={os.path.relpath(AUDIT, ROOT)} "
          f"python -m hook.report --against demo/tweaked-policy.yaml\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
