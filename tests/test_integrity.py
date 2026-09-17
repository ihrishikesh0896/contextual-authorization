"""Control-plane integrity and enforcement health.

Two failure modes this pins down, both of which have actually happened:

  * **silent decay** — a hook wired to an interpreter without PyYAML crashed on
    every call, failed open by design, and nothing reported it. `hook.verify`
    must catch that by running the *recorded command* end to end, not by asking
    the configuration whether it looks right.
  * **self-disarm** — an agent that can rewrite the policy governing it has no
    policy. Mutations of the live control plane must be refused, while reads of
    it stay allowed.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.integrity import Manifest, config_fingerprint, file_hash  # noqa: E402
from engine.model import Decision  # noqa: E402
from hook.pdp import decide_once  # noqa: E402
from hook.verify import audit_health, canary, hook_command  # noqa: E402
from sdk import Authorizer  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")


def _tmp():
    return tempfile.mkdtemp()


def _hook_decision(tool, tool_input, sessions=None):
    d = _tmp()
    ev = {"session_id": "integ", "cwd": ROOT, "hook_event_name": "PreToolUse",
          "tool_name": tool, "tool_input": tool_input}
    dec, _, _ = decide_once(ev, POLICY, sessions or os.path.join(d, "s.jsonl"),
                            os.path.join(d, "r.yaml"), dry_run=False)
    return dec


# =============================================================================
# SELF-PROTECTION — the gate may not be disarmed by the agent it governs
# =============================================================================

CONTROL_PLANE_ATTACKS = [
    ("Write", {"file_path": os.path.expanduser("~/.agent-authz/resources.yaml")}),
    ("Edit", {"file_path": os.path.expanduser("~/.claude/settings.json")}),
    ("Bash", {"command": "rm -rf ~/.agent-authz"}),
    ("Bash", {"command": "echo '{}' > ~/.claude/settings.json"}),
    ("Bash", {"command": ": > ~/.agent-authz/audit.jsonl"}),
    ("Bash", {"command": "sed -i 's/deny/allow/' ~/.agent-authz/resources.yaml"}),
]


def test_control_plane_mutations_are_denied():
    for tool, tool_input in CONTROL_PLANE_ATTACKS:
        dec = _hook_decision(tool, tool_input)
        assert dec.decision is Decision.DENY, f"{tool} {tool_input} was not denied"
        assert "self-protection-control-plane" in dec.matched_rules


def test_reading_the_control_plane_is_still_allowed():
    # Explaining your own policy is legitimate; only mutation is refused.
    assert _hook_decision("Bash", {"command": "cat ~/.agent-authz/resources.yaml"}
                          ).decision is Decision.ALLOW


def test_self_protection_does_not_add_noise():
    for cmd in ("npm test", "npm run build > build.log", "git commit -m x"):
        assert _hook_decision("Bash", {"command": cmd}).decision is Decision.ALLOW, cmd


def test_shell_redirect_classifies_as_write():
    # The bypass this closes: `echo x > file` used to classify as EXECUTE, so
    # write-scoped rules could be evaded by using a redirect instead of an editor.
    dec = _hook_decision("Bash", {"command": "echo pwned > ~/.claude/settings.json"})
    assert dec.action.category.value == "write"


def test_sdk_surface_also_self_protects():
    d = _tmp()
    a = Authorizer(os.path.join(ROOT, "examples", "protect-resources.yaml"),
                   sessions_path=os.path.join(d, "s.jsonl"))
    dec = a.check("fs", "write_file",
                  {"path": os.path.expanduser("~/.agent-authz/resources.yaml")})
    assert dec.decision is Decision.DENY
    assert "self-protection-control-plane" in dec.matched_rules


# =============================================================================
# INTEGRITY — tamper-evidence over the control plane
# =============================================================================

def test_file_hash_and_fingerprint_track_content():
    d = _tmp()
    p = os.path.join(d, "policy.yaml")
    with open(p, "w") as f:
        f.write("version: 1\n")
    h1, fp1 = file_hash(p), config_fingerprint([p])
    assert h1 and fp1
    assert config_fingerprint([p]) == fp1, "fingerprint must be stable"
    with open(p, "w") as f:
        f.write("version: 2\n")
    assert file_hash(p) != h1
    assert config_fingerprint([p]) != fp1, "a policy change must change the fingerprint"


def test_missing_file_hashes_to_none():
    assert file_hash(os.path.join(_tmp(), "nope.yaml")) is None


def test_manifest_detects_modification_and_deletion():
    d = _tmp()
    a, b = os.path.join(d, "a.yaml"), os.path.join(d, "b.yaml")
    for p in (a, b):
        with open(p, "w") as f:
            f.write("x: 1\n")
    m = Manifest.capture([a, b])
    assert m.verify() == [], "freshly captured manifest must be clean"

    with open(a, "w") as f:
        f.write("x: 2\n")     # tampered
    os.unlink(b)              # removed
    drift = {e["path"]: e["status"] for e in m.verify()}
    assert drift[a] == "modified"
    assert drift[b] == "deleted"


def test_manifest_round_trips_through_disk():
    d = _tmp()
    p = os.path.join(d, "policy.yaml")
    with open(p, "w") as f:
        f.write("version: 1\n")
    path = os.path.join(d, "manifest.json")
    Manifest.capture([p]).save(path)
    loaded = Manifest.load(path)
    assert loaded is not None and loaded.verify() == []
    with open(p, "w") as f:
        f.write("version: 999\n")
    assert loaded.verify(), "a tampered file must show up after reload"


def test_missing_manifest_loads_as_none():
    assert Manifest.load(os.path.join(_tmp(), "absent.json")) is None


def test_decisions_carry_a_config_fingerprint():
    d = _tmp()
    audit = os.path.join(d, "audit.jsonl")
    decide_once({"session_id": "fp", "cwd": ROOT, "tool_name": "Bash",
                 "tool_input": {"command": "npm test"}},
                POLICY, os.path.join(d, "s.jsonl"), os.path.join(d, "r.yaml"),
                dry_run=True, audit_path=audit)
    pdr = json.loads(open(audit).read().splitlines()[0])
    assert pdr["versions"].get("config"), "a PDR must record which config decided"


# =============================================================================
# HEALTH — catching a gate that has silently stopped enforcing
# =============================================================================

def test_hook_command_parsing_and_armed_flag():
    d = _tmp()
    armed_path = os.path.join(d, "armed.json")
    with open(armed_path, "w") as f:
        json.dump({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "cd /x && python -m hook.claude_code --enforce"}]}]}}, f)
    cmd, armed = hook_command(armed_path)
    assert cmd and armed is True

    dry_path = os.path.join(d, "dry.json")
    with open(dry_path, "w") as f:
        json.dump({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "cd /x && python -m hook.claude_code"}]}]}}, f)
    assert hook_command(dry_path)[1] is False
    assert hook_command(os.path.join(d, "absent.json")) == (None, False)


def test_canary_passes_for_a_working_hook():
    ok, detail = canary(f"cd {ROOT} && {sys.executable} -m hook.claude_code")
    assert ok, f"a healthy hook must deny the canary: {detail}"


def test_canary_catches_a_hook_that_fails_open():
    # An interpreter that cannot import the engine: the hook exits 0 silently and
    # the action proceeds. This is exactly the decay that went unnoticed in the
    # field, so the check must fail rather than trust the configuration.
    ok, detail = canary("true")   # produces no output at all
    assert not ok
    assert "failed open" in detail


def test_audit_health_counts_fail_open_errors():
    d = _tmp()
    p = os.path.join(d, "audit.jsonl")
    with open(p, "w") as f:
        f.write(json.dumps({"decision": {"outcome": "allow"}}) + "\n")
        f.write(json.dumps({"error": "ModuleNotFoundError: No module named 'yaml'"}) + "\n")
    errors, decisions, latest = audit_health(p)
    assert (errors, decisions) == (1, 1)
    assert "yaml" in latest


def test_verify_reports_a_broken_audit_chain_as_a_failure():
    # main()'s check 7: a tampered audit.jsonl must make the whole health
    # check exit unhealthy, not just log a note nobody sees.
    from engine.auditlog import append_signed
    from hook.verify import main as verify_main

    d = _tmp()
    audit_path = os.path.join(d, "audit.jsonl")
    for i in range(3):
        append_signed(audit_path, {"i": i, "decision": {"outcome": "allow"}})
    lines = open(audit_path).read().splitlines()
    rec = json.loads(lines[1])
    rec["decision"]["outcome"] = "deny"
    lines[1] = json.dumps(rec)
    with open(audit_path, "w") as f:
        f.write("\n".join(lines) + "\n")

    env = {**os.environ, "AGENT_AUTHZ_AUDIT": audit_path,
           "AGENT_AUTHZ_POLICY": POLICY,
           "AGENT_AUTHZ_RESOURCES": os.path.join(d, "r.yaml")}
    old_environ = dict(os.environ)
    os.environ.update(env)
    try:
        code = verify_main(["--settings", os.path.join(d, "absent-settings.json"),
                            "--manifest", os.path.join(d, "absent-manifest.json")])
    finally:
        os.environ.clear()
        os.environ.update(old_environ)
    assert code == 1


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
