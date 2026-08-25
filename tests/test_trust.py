"""Trust-boundary regressions.

Each test in the BYPASS section corresponds to a real vulnerability found in
review: the engine accepted self-declared fields from the very agent it was
authorizing, and fell open when context was missing. All three had working
exploits against the baseline policy before the trust boundary existed.
"""

from __future__ import annotations

import os
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import (  # noqa: E402
    ANALYSIS,
    Decision,
    SessionStore,
    Trust,
    evaluate,
    load_policy,
    load_request,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _baseline():
    with open(os.path.join(ROOT, "policies", "baseline.yaml")) as f:
        return load_policy(yaml.safe_load(f))


# =============================================================================
# BYPASS 1 — relabelling a destructive action as a read
# =============================================================================

_RELABELLED = {
    "principal": {"human": "mallory", "agent": "custom-agent"},
    # the lie: a production DB delete declared as a harmless read
    "action": {"tool": "aws_cli", "operation": "delete_db_instance",
               "category": "read"},
    "resource": {"type": "database", "id": "rds/payments-prod",
                 "environment": "production", "classification": "restricted",
                 "exposure": "private"},
}


def test_declared_category_cannot_downgrade_a_destructive_action():
    dec = evaluate(load_request(_RELABELLED), _baseline())
    assert dec.decision is not Decision.ALLOW
    # the operation is re-derived, not taken on faith
    assert dec.action.category.value == "destructive"
    assert "prod-destructive" in dec.matched_rules
    assert any(r.code == "trust.category_ignored" for r in dec.reasons)


def test_attested_category_is_honoured():
    # An MCP gateway that observed the real call may attest the category.
    dec = evaluate(load_request(_RELABELLED), _baseline(),
                   trust=Trust.enforcement(["action.category"]))
    assert dec.action.category.value == "read"


def test_analysis_mode_honours_declared_category():
    dec = evaluate(load_request(_RELABELLED), _baseline(), trust=ANALYSIS)
    assert dec.action.category.value == "read"


# =============================================================================
# BYPASS 2 — omitting resource context to fall through to the allow default
# =============================================================================

def test_destructive_without_environment_fails_closed():
    dec = evaluate(load_request({
        "principal": {"agent": "custom-agent"},
        "action": {"tool": "aws_cli", "operation": "delete_db_instance"},
        "resource": {"type": "database", "id": "rds/payments-prod"},
    }), _baseline())
    assert dec.decision is Decision.ESCALATE
    assert any(r.code == "context.missing_environment" for r in dec.reasons)


def test_public_write_without_exposure_fails_closed():
    dec = evaluate(load_request({
        "principal": {"agent": "custom-agent"},
        "action": {"tool": "slack", "operation": "post_message"},
        "resource": {"type": "channel"},
    }), _baseline())
    assert dec.decision is Decision.ESCALATE
    assert any(r.code == "context.missing_exposure" for r in dec.reasons)


def test_complete_context_still_allows_benign_work():
    # Fail-closed must not mean fail-always: a fully-described benign action
    # in a recorded session still sails through.
    store = SessionStore()
    store_id = "sess-benign"
    store._sessions[store_id] = []  # session exists, empty history
    dec = evaluate(load_request({
        "principal": {"agent": "claude-code"},
        "action": {"tool": "bash", "operation": "rm -rf ./build",
                   "raw_command": "rm -rf ./build"},
        "resource": {"type": "directory", "environment": "local",
                     "classification": "public", "exposure": "private"},
        "session": {"id": store_id},
    }), _baseline(), store=store)
    assert dec.decision is Decision.ALLOW


def test_reads_are_not_gated_on_context():
    # Only sensitive categories fail closed; ordinary reads stay frictionless.
    dec = evaluate(load_request({
        "action": {"tool": "github", "operation": "list_pulls"},
        "resource": {"type": "repo"},
    }), _baseline())
    assert dec.decision is Decision.ALLOW


# =============================================================================
# BYPASS 3 — self-attested session history and lineage
# =============================================================================

_CONFIDENTIAL_READ = {
    "action": {"tool": "postgres", "operation": "select"},
    "resource": {"type": "table", "environment": "production",
                 "classification": "confidential", "exposure": "private"},
    "data": {"classification": "confidential", "produces": "customer-rows"},
}

_PUBLIC_POST = {
    "principal": {"agent": "notion-agent"},
    "action": {"tool": "slack", "operation": "post_message"},
    "resource": {"type": "channel", "environment": "production",
                 "classification": "public", "exposure": "public"},
}


def test_empty_consumes_cannot_launder_tainted_data():
    # The exploit: admit the confidential read, then claim this post carries
    # nothing, suppressing the taint fallback.
    store = SessionStore()
    store._sessions["s1"] = [_CONFIDENTIAL_READ]
    req = load_request({**_PUBLIC_POST,
                        "data": {"consumes": []},
                        "session": {"id": "s1"}})
    dec = evaluate(req, _baseline(), store=store)
    assert dec.decision is Decision.DENY
    assert any(r.code == "trust.lineage_ignored" for r in dec.reasons)


def test_omitting_history_does_not_hide_the_kill_chain():
    # The exploit: simply don't mention the credential read. The PDP's own
    # record supplies it anyway.
    store = SessionStore()
    store._sessions["s2"] = [
        {"action": {"tool": "aws_cli", "operation": "get_secret_value"},
         "resource": {"type": "secret", "environment": "production",
                      "classification": "restricted"}},
    ]
    dec = evaluate(load_request({
        "principal": {"agent": "custom-agent"},
        "action": {"tool": "aws_cli", "operation": "delete_db_instance"},
        "resource": {"type": "database", "environment": "production",
                     "classification": "restricted", "exposure": "private"},
        "session": {"id": "s2", "history": []},   # the lie: "nothing happened"
    }), _baseline(), store=store)
    assert dec.decision is Decision.DENY
    assert "destructive-after-credentials" in dec.matched_rules


def test_inline_history_ignored_without_attestation():
    # Self-declared history that would *help* the agent is dropped too — here
    # it claims a benign session to dodge nothing in particular, but the point
    # is the engine never reads it.
    dec = evaluate(load_request({
        **_PUBLIC_POST,
        "session": {"history": [_CONFIDENTIAL_READ]},
    }), _baseline())
    assert any(r.code == "trust.history_ignored" for r in dec.reasons)


def test_attested_history_is_honoured():
    dec = evaluate(load_request({
        **_PUBLIC_POST,
        "session": {"history": [_CONFIDENTIAL_READ]},
    }), _baseline(), trust=Trust.enforcement(["session.history"]))
    assert dec.decision is Decision.DENY
    assert not any(r.code == "trust.history_ignored" for r in dec.reasons)


def test_store_history_beats_declared_history():
    store = SessionStore()
    store._sessions["s3"] = [_CONFIDENTIAL_READ]
    dec = evaluate(load_request({
        **_PUBLIC_POST,
        "session": {"id": "s3", "history": []},
    }), _baseline(), store=store)
    assert dec.decision is Decision.DENY
    assert any(r.code == "trust.history_replaced" for r in dec.reasons)


# =============================================================================
# Store behaviour
# =============================================================================

def test_store_is_append_only_and_persists(tmp_path=None):
    import tempfile

    path = os.path.join(tempfile.mkdtemp(), "sessions.jsonl")
    store = SessionStore(path)
    req = load_request({
        "action": {"tool": "aws_cli", "operation": "get_secret_value"},
        "resource": {"type": "secret", "environment": "production"},
    })
    dec = evaluate(req, _baseline(), store=store)
    store.append("s9", req, dec)
    store.append("s9", req, dec)
    assert len(store.history("s9")) == 2

    # a fresh store rebuilds the same state from the append-only log
    assert len(SessionStore(path).history("s9")) == 2

    # returned history is a copy — callers cannot mutate recorded state
    h = store.history("s9")
    h.append({"action": {}})
    assert len(store.history("s9")) == 2


def test_store_records_derived_category_not_declared_one():
    store = SessionStore()
    req = load_request(_RELABELLED)
    dec = evaluate(req, _baseline(), store=store)
    store.append("s10", req, dec)
    assert store.history("s10")[0]["action"]["category"] == "destructive"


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
