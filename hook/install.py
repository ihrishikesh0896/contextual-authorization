"""Install the agent-authz PreToolUse hook into Claude Code settings.

    python -m hook.install                 # dry-run mode (recommended first)
    python -m hook.install --enforce       # arm it
    python -m hook.install --uninstall
    python -m hook.install --settings ./x.json --dry-run-only   # preview

Writes a PreToolUse entry into ~/.claude/settings.json (or --settings PATH),
merging with whatever is already there — existing hooks are preserved, and
re-running replaces only our own entry. A timestamped backup is written first.

Start in dry-run: the hook logs every decision to ~/.agent-authz/audit.jsonl
without changing any outcome. Watch it for a few days, tune
~/.agent-authz/resources.yaml and the policy against your real traces, then
re-run with --enforce.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK_ENTRY_MARKER = "hook.claude_code"
DEFAULT_SETTINGS = os.path.expanduser("~/.claude/settings.json")

# Tools worth gating. WebFetch/Task/TodoWrite have no local resource surface.
MATCHER = "Bash|Edit|Write|MultiEdit|NotebookEdit|Read|mcp__.*"


def build_entry(enforce: bool) -> dict:
    cmd = f"{sys.executable} -m hook.claude_code" + (" --enforce" if enforce else "")
    return {
        "matcher": MATCHER,
        "hooks": [{
            "type": "command",
            # cd into the skill root so `-m hook.claude_code` resolves.
            "command": f"cd {ROOT} && {cmd}",
            "timeout": 15,
            "statusMessage": "agent-authz checking…",
        }],
    }


def _is_ours(entry: dict) -> bool:
    return any(HOOK_ENTRY_MARKER in (h.get("command") or "")
               for h in entry.get("hooks", []))


def install(settings_path: str, enforce: bool, uninstall: bool) -> str:
    settings: dict = {}
    if os.path.exists(settings_path):
        with open(settings_path) as f:
            content = f.read().strip()
        settings = json.loads(content) if content else {}
        backup = f"{settings_path}.bak.{int(time.time())}"
        shutil.copy2(settings_path, backup)
    else:
        backup = None
        os.makedirs(os.path.dirname(settings_path) or ".", exist_ok=True)

    hooks = settings.setdefault("hooks", {})
    pre = hooks.setdefault("PreToolUse", [])
    # Drop any previous entry of ours, keep everyone else's untouched.
    kept = [e for e in pre if not _is_ours(e)]
    removed = len(pre) - len(kept)

    if uninstall:
        hooks["PreToolUse"] = kept
        if not kept:
            hooks.pop("PreToolUse")
        if not hooks:
            settings.pop("hooks")
        action = f"removed {removed} agent-authz hook entry(s)"
    else:
        kept.append(build_entry(enforce))
        hooks["PreToolUse"] = kept
        action = ("installed in ENFORCE mode" if enforce
                  else "installed in DRY-RUN mode (logs only, changes nothing)")

    with open(settings_path, "w") as f:
        json.dump(settings, f, indent=2)
        f.write("\n")

    msg = f"{action}\n  settings: {settings_path}"
    if backup:
        msg += f"\n  backup:   {backup}"
    if not uninstall:
        msg += (f"\n  policy:   {os.path.join(ROOT, 'policies', 'local-dev.yaml')}"
                f"\n  audit:    ~/.agent-authz/audit.jsonl"
                f"\n\nRestart Claude Code for the hook to take effect.")
        if not enforce:
            msg += ("\nWatch decisions with:  python -m hook.report")
    return msg


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz install", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--enforce", action="store_true",
                    help="arm the hook (default: dry-run, logs only)")
    ap.add_argument("--uninstall", action="store_true")
    ap.add_argument("--settings", default=DEFAULT_SETTINGS)
    ap.add_argument("--print-only", action="store_true",
                    help="print the settings entry without writing anything")
    args = ap.parse_args(argv)

    if args.print_only:
        print(json.dumps({"hooks": {"PreToolUse": [build_entry(args.enforce)]}}, indent=2))
        return 0

    print(install(os.path.expanduser(args.settings), args.enforce, args.uninstall))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
