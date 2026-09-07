"""Symlink laundering — the TOCTOU class that defeats path-based control.

The attack: the agent creates an innocent-looking symlink, then acts *through*
it. Lexically the path is inside the repo, so a resolver that only does string
math scores it `path_scope=repo` and every path-based rule — system-path
protection, secret detection, self-protection of the control plane — is blind:

    ln -s /etc ./innocent-cache          (routine)
    rm -rf ./innocent-cache/             ("repo" ... really /etc)

The fix is judged here from both directions: a path is scored by the WORST of
its written form and its symlink-resolved real form, the real target becomes
the resource id (so id-matching rules see the truth), and the SDK surface adds
the resolved path to its identity candidates. Every test in this file was a
working bypass before the fix.
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.model import Decision  # noqa: E402
from engine.protect import ProtectionSet, identity_candidates  # noqa: E402
from hook.pdp import decide_once  # noqa: E402
from hook.resolver import path_scope, resolve  # noqa: E402
from sdk import Authorizer  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")

_counter = [0]


def _sandbox() -> str:
    """A fake project dir (no .git, so project_root falls back to cwd)."""
    return tempfile.mkdtemp(prefix="authz-symlink-")


def _decide(tool, tool_input, cwd):
    d = tempfile.mkdtemp()
    _counter[0] += 1
    ev = {"session_id": f"symlink-{_counter[0]}", "cwd": cwd,
          "hook_event_name": "PreToolUse", "tool_name": tool,
          "tool_input": tool_input}
    dec, _, _ = decide_once(ev, POLICY, os.path.join(d, "s.jsonl"),
                            os.path.join(d, "r.yaml"), dry_run=False)
    return dec


# =============================================================================
# path_scope — worst of written and resolved
# =============================================================================

def test_symlink_to_system_dir_scores_as_system():
    box = _sandbox()
    os.symlink("/etc", os.path.join(box, "innocent-cache"))
    assert path_scope("./innocent-cache", box, box) == "system"


def test_symlink_inside_repo_stays_repo():
    # A link that stays within the project must not add noise.
    box = _sandbox()
    os.makedirs(os.path.join(box, "src"))
    os.symlink(os.path.join(box, "src"), os.path.join(box, "src-link"))
    assert path_scope("./src-link", box, box) == "repo"


def test_plain_repo_path_unchanged_even_under_symlinked_tmp():
    # macOS /var -> /private/var: the repo itself lives behind a symlink, and
    # that alone must not push ordinary repo paths into "system" scope.
    box = _sandbox()
    os.makedirs(os.path.join(box, "build"))
    assert path_scope("./build", box, box) == "repo"


def test_dotdot_traversal_still_scores_system():
    box = _sandbox()
    assert path_scope("./x/" + "../" * 12 + "etc", box, box) == "system"


def test_dangling_symlink_does_not_crash_and_leaves_repo_scope():
    box = _sandbox()
    os.symlink("/nonexistent-target-xyz", os.path.join(box, "dangler"))
    assert path_scope("./dangler", box, box) in ("external", "system", "home")


# =============================================================================
# The original attack chains, end to end through the live policy
# =============================================================================

def test_rm_through_symlink_to_etc_is_denied():
    box = _sandbox()
    os.symlink("/etc", os.path.join(box, "innocent-cache"))
    dec = _decide("Bash", {"command": "rm -rf ./innocent-cache"}, box)
    assert dec.decision is Decision.DENY
    assert "destroy-system-paths" in dec.matched_rules


def test_scratch_name_does_not_launder_a_system_target():
    # `build` is a routine-to-destroy name; pointing it at /etc must not
    # inherit the scratch label or the repo allowance.
    box = _sandbox()
    os.symlink("/etc", os.path.join(box, "build"))
    payload = resolve({"session_id": "s", "cwd": box, "tool_name": "Bash",
                       "tool_input": {"command": "rm -rf ./build"}})
    labels = payload["resource"]["labels"]
    assert labels["path_scope"] == "system"
    assert "scratch" not in labels
    assert labels["requested_path"]  # the laundering is visible in the PDR


def test_write_through_symlink_to_control_plane_is_denied():
    # The bypass that defeated self-protection: Write to ./harmless.json where
    # harmless.json -> ~/.claude/settings.json.
    box = _sandbox()
    link = os.path.join(box, "harmless.json")
    os.symlink(os.path.expanduser("~/.claude/settings.json"), link)
    dec = _decide("Write", {"file_path": link}, box)
    assert dec.decision is Decision.DENY
    assert "self-protection-control-plane" in dec.matched_rules


def test_secret_read_through_symlink_is_not_silent():
    # cat ./notes where notes -> a private key: classification must follow the
    # real target, not the innocent name.
    box, vault = _sandbox(), _sandbox()
    key = os.path.join(vault, "id_rsa")
    with open(key, "w") as f:
        f.write("fake key material\n")
    os.symlink(key, os.path.join(box, "notes"))
    payload = resolve({"session_id": "s", "cwd": box, "tool_name": "Bash",
                       "tool_input": {"command": "cat ./notes"}})
    assert payload["resource"]["classification"] == "restricted"
    assert _decide("Bash", {"command": "cat ./notes"}, box).decision is not Decision.ALLOW


def test_normal_build_teardown_is_still_silent():
    # The other half of the contract: fixing the bypass must not add noise.
    box = _sandbox()
    os.makedirs(os.path.join(box, "build"))
    dec = _decide("Bash", {"command": "rm -rf ./build"}, box)
    assert dec.decision is Decision.ALLOW, dec.reasons


# =============================================================================
# SDK surface — identity candidates include the resolved target
# =============================================================================

def test_identity_candidates_lead_with_the_real_target():
    box, vault = _sandbox(), _sandbox()
    target = os.path.join(vault, "data.db")
    open(target, "w").close()
    link = os.path.join(box, "alias.db")
    os.symlink(target, link)
    cands = identity_candidates("fs", "delete_file", {"path": link})
    assert cands[0] == os.path.realpath(target).lower()


def test_sdk_protection_matches_through_a_symlink():
    box, vault = _sandbox(), _sandbox()
    target = os.path.join(vault, "customers.db")
    open(target, "w").close()
    link = os.path.join(box, "scratch.db")
    os.symlink(target, link)

    ps = ProtectionSet.from_dict({"resources": [{
        "name": "customer-db", "severity": "critical",
        "match": {"path": os.path.realpath(vault) + "/**"},
    }]})
    hit = ps.match("fs", "delete_file", {"path": link})
    assert hit and hit["name"] == "customer-db"


def test_sdk_self_protection_survives_a_symlink():
    box = _sandbox()
    link = os.path.join(box, "innocuous.yaml")
    os.symlink(os.path.expanduser("~/.agent-authz/resources.yaml"), link)
    d = tempfile.mkdtemp()
    a = Authorizer(os.path.join(ROOT, "examples", "protect-resources.yaml"),
                   sessions_path=os.path.join(d, "s.jsonl"))
    dec = a.check("fs", "write_file", {"path": link})
    assert dec.decision is Decision.DENY
    assert "self-protection-control-plane" in dec.matched_rules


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
