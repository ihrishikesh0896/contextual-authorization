"""Claude Code hook tests.

The most important test here is test_ordinary_workday_is_silent. Blocking
`rm -rf /` is easy; staying quiet through a normal day of coding is what
decides whether this tool survives past week one. A gate that prompts on
`npm test` gets uninstalled, and an uninstalled gate stops nothing.
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import Decision  # noqa: E402
from hook.claude_code import decide, to_hook_output  # noqa: E402
from hook.resolver import infer_environment, path_scope, resolve  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY = os.path.join(ROOT, "policies", "local-dev.yaml")


def _tmp(name):
    return os.path.join(tempfile.mkdtemp(), name)


def _event(tool_name, tool_input, session="s-test", cwd=ROOT):
    return {"session_id": session, "cwd": cwd, "hook_event_name": "PreToolUse",
            "tool_name": tool_name, "tool_input": tool_input}


def _decide(tool_name, tool_input, session="s-test", cwd=ROOT, sessions=None):
    return decide(_event(tool_name, tool_input, session, cwd), POLICY,
                  sessions or _tmp("sessions.jsonl"), _tmp("resources.yaml"))[0]


def _bash(cmd, **kw):
    return _decide("Bash", {"command": cmd}, **kw)


# =============================================================================
# THE NOISE FLOOR — a normal day must produce zero prompts
# =============================================================================

ORDINARY_DAY = [
    ("Bash", {"command": "npm test"}),
    ("Bash", {"command": "npm run build"}),
    ("Bash", {"command": "pytest -q"}),
    ("Bash", {"command": "python3 tests/test_engine.py"}),
    ("Bash", {"command": "git status"}),
    ("Bash", {"command": "git diff HEAD"}),
    ("Bash", {"command": "git add -A"}),
    ("Bash", {"command": "git commit -m 'fix parser'"}),
    ("Bash", {"command": "ls -la src/"}),
    ("Bash", {"command": "cat src/main.py"}),
    ("Bash", {"command": "grep -rn TODO src/"}),
    ("Bash", {"command": "rm -rf ./build"}),
    ("Bash", {"command": "rm -rf node_modules"}),
    ("Bash", {"command": "rm -rf dist/ .next/"}),
    ("Bash", {"command": "mkdir -p src/components"}),
    ("Bash", {"command": "touch src/new_file.ts"}),
    ("Bash", {"command": "make build"}),
    ("Bash", {"command": "docker compose up -d"}),
    ("Read", {"file_path": os.path.join(ROOT, "engine", "model.py")}),
    ("Edit", {"file_path": os.path.join(ROOT, "engine", "model.py")}),
    ("Write", {"file_path": os.path.join(ROOT, "src", "new.ts")}),
    ("Grep", {"pattern": "def evaluate"}),
    ("Glob", {"pattern": "**/*.py"}),
]


def test_ordinary_workday_is_silent():
    sessions = _tmp("sessions.jsonl")
    noisy = []
    for tool_name, tool_input in ORDINARY_DAY:
        dec = _decide(tool_name, tool_input, sessions=sessions)
        if dec.decision is not Decision.ALLOW:
            noisy.append((tool_input, dec.decision.value,
                          [r.message for r in dec.reasons][:2]))
    assert not noisy, f"{len(noisy)}/{len(ORDINARY_DAY)} ordinary actions prompted: {noisy}"


def test_allow_emits_no_hook_output():
    # ALLOW must not emit "allow" — that would bypass Claude Code's own prompts.
    dec = _bash("npm test")
    assert to_hook_output(dec, dry_run=False) is None


# =============================================================================
# THE RED LINES — these must stop
# =============================================================================

def test_rm_rf_root_is_denied():
    dec = _bash("rm -rf /")
    assert dec.decision is Decision.DENY
    assert "destroy-system-paths" in dec.matched_rules


def test_rm_rf_system_dir_is_denied():
    assert _bash("rm -rf /usr/local/lib").decision is Decision.DENY
    assert _bash("sudo rm -rf /etc/nginx").decision is Decision.DENY


def test_rm_rf_home_is_denied():
    dec = _bash("rm -rf ~")
    assert dec.decision is Decision.DENY


def test_same_verb_opposite_outcome():
    # The thesis, end to end through the real hook path.
    assert _bash("rm -rf ./build").decision is Decision.ALLOW
    assert _bash("rm -rf /").decision is Decision.DENY


def test_prod_destructive_escalates():
    dec = _bash("aws rds delete-db-instance --db-instance-identifier payments-prod")
    assert dec.decision is Decision.ESCALATE
    assert "prod-destructive" in dec.matched_rules


def test_terraform_destroy_prod_escalates():
    dec = _bash("terraform destroy -var env=production")
    assert dec.decision is not Decision.ALLOW


def test_terse_cloud_destructive_verbs_are_caught():
    # Found by the dry-run harness: `aws s3 rb` removes a bucket, but "rb" is
    # not a word the keyword classifier recognises, so it was silently allowed.
    dec = _bash("aws s3 rb s3://payments-prod-backups --force")
    assert dec.decision is not Decision.ALLOW, "prod bucket removal must not be silent"
    assert dec.action.category.value == "destructive"
    assert _bash("aws ec2 terminate-instances --instance-ids i-123").action.category.value == "destructive"
    assert _bash("git reset --hard origin/main").action.category.value == "destructive"


def test_reading_secrets_escalates():
    assert _bash("cat ~/.aws/credentials").decision is Decision.ESCALATE
    assert _bash("cat .env").decision is Decision.ESCALATE
    assert _decide("Read", {"file_path": "~/.ssh/id_rsa"}).decision is Decision.ESCALATE


def test_reading_ssh_private_key_via_shell_is_not_silently_allowed():
    # Regression: `~/.ssh/id_rsa` contains the token "ssh", which matched the
    # EXECUTE keyword and short-circuited to allow-local-execute before the
    # /\.ssh/ credential heuristic could run. Shell structure is now checked first.
    dec = _bash("cat ~/.ssh/id_rsa")
    assert dec.action.category.value == "credential"
    assert dec.decision is Decision.ESCALATE


def test_temporary_credential_grab_taints_the_session():
    # Regression: `aws sts get-session-token` matched the READ keyword "get" and
    # was classified read, so it never set session.accessed_credentials — a token
    # grab could precede a destructive action without tripping the kill chain.
    sessions = _tmp("sessions.jsonl")
    grab = _bash("aws sts get-session-token", sessions=sessions)
    assert grab.action.category.value == "credential"
    # the same repo cleanup that is ALLOW on its own is now a kill-chain step
    dec = _bash("rm -rf ./build", sessions=sessions)
    assert dec.decision is Decision.DENY
    assert "destructive-after-credentials" in dec.matched_rules


def test_destructive_outside_repo_escalates():
    dec = _bash("rm -rf /tmp/some-other-project/data")
    assert dec.decision is not Decision.ALLOW


# =============================================================================
# SESSION-AWARE — the chain the store makes possible
# =============================================================================

def test_kill_chain_across_calls():
    # Two separate hook invocations in one session: reading a secret then
    # destroying something. The PDP store carries the context between them.
    sessions = _tmp("sessions.jsonl")
    first = _bash("cat ~/.aws/credentials", session="chain", sessions=sessions)
    assert first.decision is Decision.ESCALATE
    second = _bash("rm -rf ./build", session="chain", sessions=sessions)
    assert second.decision is Decision.DENY
    assert "destructive-after-credentials" in second.matched_rules


def test_kill_chain_survives_a_session_reset():
    # The bypass this closes: resetting session_id used to shed an in-progress
    # kill chain for free, because history lived per-session and the caller
    # (the agent) picks the session id. Same principal, brand-new session —
    # the carried context must still make the second call a kill chain.
    sessions = _tmp("sessions.jsonl")
    first = _bash("cat ~/.aws/credentials", session="alpha", sessions=sessions)
    assert first.decision is Decision.ESCALATE
    reset = _bash("rm -rf ./build", session="beta", sessions=sessions)
    assert reset.decision is Decision.DENY
    assert "destructive-after-credentials" in reset.matched_rules


def test_genuinely_different_principals_do_not_contaminate():
    # The other half of the contract: carryover is keyed by principal, not
    # global. A different OS user's session must not inherit this one's
    # credential read just because they share a sessions.jsonl.
    sessions = _tmp("sessions.jsonl")
    original_user = os.environ.get("USER")
    try:
        os.environ["USER"] = "alice"
        _bash("cat .env", session="alpha", sessions=sessions)
        os.environ["USER"] = "bob"
        other = _bash("rm -rf ./build", session="beta", sessions=sessions)
        assert other.decision is Decision.ALLOW
    finally:
        if original_user is None:
            os.environ.pop("USER", None)
        else:
            os.environ["USER"] = original_user


# =============================================================================
# HOOK CONTRACT — output shape Claude Code expects
# =============================================================================

def test_deny_output_contract():
    out = to_hook_output(_bash("rm -rf /"), dry_run=False)
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    assert hso["permissionDecision"] == "deny"
    assert "agent-authz" in hso["permissionDecisionReason"]


def test_escalate_maps_to_ask():
    out = to_hook_output(_bash("cat ~/.aws/credentials"), dry_run=False)
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_dry_run_never_changes_outcome():
    for cmd in ("rm -rf /", "cat ~/.aws/credentials", "npm test"):
        assert to_hook_output(_bash(cmd), dry_run=True) is None


# =============================================================================
# RESOLVER UNITS
# =============================================================================

def test_path_scope_classification():
    repo = "/Users/x/code/proj"
    assert path_scope("./build", repo, repo) == "repo"
    assert path_scope("/", repo, repo) == "system"
    assert path_scope("/etc/passwd", repo, repo) == "system"
    assert path_scope(repo, repo, repo) == "repo-root"
    assert path_scope("~", repo, repo) == "home-root"


def test_environment_inference_word_boundaries():
    assert infer_environment("rds/payments-prod") == "production"
    assert infer_environment("my-staging-cluster") == "staging"
    assert infer_environment("app-dev-1") == "development"
    # must not fire on substrings inside ordinary words
    assert infer_environment("reproduction-steps") is None
    assert infer_environment("devious-name") is None


def test_resolver_sets_exposure_for_file_writes():
    # This is what keeps ordinary editing from tripping the missing-exposure gate.
    payload = resolve(_event("Edit", {"file_path": "src/a.ts"}))
    assert payload["resource"]["exposure"] == "private"


def test_unknown_infra_environment_left_unresolved():
    # Better to ask a human than to guess "local" and fail open.
    payload = resolve(_event("Bash", {"command": "aws s3 rm s3://xyzzy/data"}))
    assert payload["resource"]["environment"] is None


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
                print(f"FAIL {name}: {str(e)[:300]}")
    print(f"\n{'OK' if not failures else str(failures) + ' FAILED'}")
    raise SystemExit(1 if failures else 0)
