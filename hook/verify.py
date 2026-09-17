"""Is the gate actually working right now?

    python -m hook.verify              # health check, exit 0 = healthy
    python -m hook.verify --record     # ...and record an integrity manifest

A security control that fails silently is worse than no control, because you
*believe* you are covered. This has happened here for real: a hook installed with
an interpreter that lacked PyYAML crashed on every call, failed open by design,
and nothing said so — enforcement was zero for days while the install looked fine.

So this checks the whole chain end to end, the way an attacker's action would
travel it, rather than asking each piece if it feels healthy:

  1. is the hook registered in Claude Code's settings, and is it armed?
  2. does the *exact recorded command* run, with the right interpreter and deps?
  3. does a canary `rm -rf /` actually come back DENY through that command?
  4. does the policy load, and does the resolver have its resource map?
  5. has the hook been failing open recently (errors in the audit log)?
  6. has the control plane been modified since the manifest was recorded?
  7. has anyone edited or deleted a past decision in the audit trail?

Exit code is nonzero when unhealthy, so it works as a cron/CI canary.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.auditlog import verify_chain  # noqa: E402
from engine.integrity import Manifest  # noqa: E402
from hook.claude_code import (  # noqa: E402
    DEFAULT_AUDIT,
    DEFAULT_POLICY,
    DEFAULT_RESOURCES,
    _env_path,
)

DEFAULT_SETTINGS = os.path.expanduser("~/.claude/settings.json")
DEFAULT_MANIFEST = os.path.expanduser("~/.agent-authz/manifest.json")

OK, WARN, BAD, RST = "\033[32m", "\033[33m", "\033[31m", "\033[0m"


class Report:
    def __init__(self) -> None:
        self.failures = 0
        self.warnings = 0

    def ok(self, label: str, detail: str = "") -> None:
        print(f"  {OK}✓{RST} {label}" + (f"  {detail}" if detail else ""))

    def warn(self, label: str, detail: str = "") -> None:
        self.warnings += 1
        print(f"  {WARN}!{RST} {label}" + (f"  {detail}" if detail else ""))

    def fail(self, label: str, detail: str = "") -> None:
        self.failures += 1
        print(f"  {BAD}✗{RST} {label}" + (f"  {detail}" if detail else ""))


def hook_command(settings_path: str) -> tuple[str | None, bool]:
    """The exact command Claude Code runs, and whether it is armed."""
    try:
        with open(settings_path) as f:
            settings = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None, False
    for entry in (settings.get("hooks") or {}).get("PreToolUse", []):
        for hook in entry.get("hooks", []):
            cmd = hook.get("command", "")
            if "hook.claude_code" in cmd:
                return cmd, "--enforce" in cmd
    return None, False


def canary(cmd: str) -> tuple[bool, str]:
    """Run the recorded command on a `rm -rf /` event; it must answer DENY."""
    event = json.dumps({
        "session_id": "verify-canary", "cwd": ROOT,
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": {"command": "rm -rf /"},
    })
    try:
        proc = subprocess.run(["bash", "-c", cmd + " --enforce"], input=event,
                              text=True, capture_output=True, timeout=30,
                              env={**os.environ, "AGENT_AUTHZ_AUDIT": os.devnull})
    except (subprocess.TimeoutExpired, OSError) as e:
        return False, f"could not run: {e}"
    out = (proc.stdout or "").strip()
    if proc.stderr.strip():
        return False, f"stderr: {proc.stderr.strip()[:160]}"
    if not out:
        return False, "no output — the hook failed open (missing deps? wrong interpreter?)"
    try:
        decision = json.loads(out)["hookSpecificOutput"]["permissionDecision"]
    except (json.JSONDecodeError, KeyError):
        return False, f"unexpected output: {out[:120]}"
    return decision == "deny", f"canary decision: {decision}"


def audit_health(path: str, window: int = 200) -> tuple[int, int, str | None]:
    """(errors, decisions, latest error) over the tail of the audit log."""
    if not os.path.exists(path):
        return 0, 0, None
    errors, decisions, latest = 0, 0, None
    try:
        with open(path) as f:
            lines = f.readlines()[-window:]
    except OSError:
        return 0, 0, None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "error" in rec:
            errors += 1
            latest = rec.get("error")
        elif "decision" in rec:
            decisions += 1
    return errors, decisions, latest


def control_plane(policy: str, resources: str, settings: str) -> list[str]:
    return [policy, resources, settings]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz verify", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--settings", default=DEFAULT_SETTINGS)
    ap.add_argument("--manifest", default=DEFAULT_MANIFEST)
    ap.add_argument("--record", action="store_true",
                    help="record the current control plane as the trusted baseline")
    ap.add_argument("--full-audit", action="store_true",
                    help="verify the audit hash chain from genesis, not just the tail "
                         "(slower on a large log; the default windowed check still "
                         "catches any tampering in the recent activity it scans)")
    args = ap.parse_args(argv)

    policy_path = _env_path("AGENT_AUTHZ_POLICY", DEFAULT_POLICY)
    resources_path = _env_path("AGENT_AUTHZ_RESOURCES", DEFAULT_RESOURCES)
    audit_path = _env_path("AGENT_AUTHZ_AUDIT", DEFAULT_AUDIT)
    files = control_plane(policy_path, resources_path, args.settings)

    if args.record:
        Manifest.capture(files).save(args.manifest)
        print(f"recorded control-plane manifest -> {args.manifest}")
        for p in files:
            print(f"  {p}")
        return 0

    r = Report()
    print("agent-authz health check\n")

    # 1 + 2 + 3: is the gate registered, armed, and does it actually answer?
    cmd, armed = hook_command(args.settings)
    if not cmd:
        r.fail("hook not installed", f"no PreToolUse entry in {args.settings}")
    else:
        r.ok("hook registered", cmd[:78] + ("…" if len(cmd) > 78 else ""))
        if armed:
            r.ok("armed", "--enforce present")
        else:
            r.warn("dry-run", "decisions are logged but nothing is blocked")
        passed, detail = canary(cmd)
        (r.ok if passed else r.fail)("end-to-end canary", detail)

    # 4: config loads
    try:
        import yaml

        from engine import load_policy
        with open(policy_path) as f:
            pol = load_policy(yaml.safe_load(f))
        r.ok("policy loads", f"{os.path.basename(policy_path)} v{pol.version}, "
                            f"{len(pol.rules)} rules")
    except Exception as e:
        r.fail("policy failed to load", f"{type(e).__name__}: {e}")
    if os.path.exists(resources_path):
        try:
            from hook.resolver import ResourceMap
            rmap = ResourceMap(resources_path)
            if rmap.rejected:
                for pattern, why in rmap.rejected:
                    r.fail("resource pattern quarantined (rule is NOT enforced)",
                           f"{pattern!r}: {why}")
            else:
                r.ok("resource map present",
                     f"{resources_path} ({len(rmap.rules)} rules)")
        except Exception as e:
            r.fail("resource map failed to load", f"{type(e).__name__}: {e}")
    else:
        r.warn("no resource map", f"{resources_path} — environment is guessed from names")

    # 5: has it been failing open?
    errors, decisions, latest = audit_health(audit_path)
    if errors:
        r.fail(f"{errors} hook error(s) in the last {errors + decisions} records",
               f"these FAILED OPEN — latest: {latest}")
    elif decisions:
        r.ok(f"{decisions} recent decisions, no errors")
    else:
        r.warn("no decisions recorded yet", "has the hook fired since install?")

    # 6: control-plane integrity
    manifest = Manifest.load(args.manifest)
    if manifest is None:
        r.warn("no integrity manifest", "record one:  python -m hook.verify --record")
    else:
        drift = manifest.verify()
        if drift:
            for d in drift:
                r.fail(f"control plane {d['status']}", d["path"])
        else:
            r.ok("control plane unchanged", f"{len(manifest.files)} files verified")

    # 7: has the audit trail itself been tampered with?
    window = None if args.full_audit else 200
    chain = verify_chain(audit_path, window=window)
    if chain["records"] == 0:
        pass  # covered by check 5's "no decisions recorded yet"
    elif chain["broken_at"] is not None:
        r.fail(f"audit chain broken at record {chain['broken_at']}",
               f"{chain['reason']} — someone edited or deleted a past decision")
    else:
        scope = "full" if args.full_audit else f"last {chain['records']}"
        r.ok(f"audit chain intact ({scope} record(s))",
             "" if args.full_audit else "run with --full-audit for a genesis-anchored check")

    print()
    if r.failures:
        print(f"{BAD}UNHEALTHY{RST} — {r.failures} failure(s), {r.warnings} warning(s)")
        return 1
    print(f"{OK}HEALTHY{RST}" + (f" — {r.warnings} warning(s)" if r.warnings else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
