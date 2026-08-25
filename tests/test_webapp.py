"""Tests for the webapp API handlers (called directly, no HTTP)."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from webapp.server import (  # noqa: E402
    _read,
    api_coverage,
    api_diff,
    api_generate,
    api_matrix,
)

BASELINE = _read("policies/baseline.yaml")


def test_generate_accepts_spec_yaml():
    out = api_generate({"spec_yaml": _read("examples/spec-pr-review-agent.yaml")})
    assert out["rule_count"] > 4
    assert "destructive-after-credentials" in out["policy_yaml"]
    assert "name: pr-review-agent" in out["spec_yaml"]


def test_matrix_context_flips_decision():
    out = api_matrix({"policy_yaml": BASELINE,
                      "matrix_yaml": _read("examples/matrix.yaml")})
    assert out["environments"] == ["local", "development", "staging", "production"]
    rows = {r["label"]: r for r in out["rows"]}

    drop = rows["postgres.DROP DATABASE app"]
    assert drop["category"] == "destructive"
    by_env = dict(zip(out["environments"], drop["cells"]))
    # same verb: allowed locally, escalates in production (prod-destructive)
    assert by_env["local"]["decision"] == "allow"
    assert by_env["production"]["decision"] == "escalate"
    assert "prod-destructive" in by_env["production"]["rules"]

    priv = rows["aws_cli.attach_role_policy"]
    assert dict(zip(out["environments"], priv["cells"]))["staging"]["decision"] == "escalate"


def test_matrix_row_resource_override():
    out = api_matrix({"policy_yaml": BASELINE,
                      "matrix_yaml": _read("examples/matrix.yaml")})
    slack = next(r for r in out["rows"] if r["label"] == "slack.post_message")
    # the row overrides resource to a public channel; with no sensitive session
    # reads this is plain egress -> allow under baseline
    assert all(c["decision"] == "allow" for c in slack["cells"])


def test_coverage_counts_and_attribution():
    out = api_coverage({"policy_yaml": BASELINE,
                        "corpus_yaml": _read("examples/corpus.yaml")})
    by_id = {r["id"]: r for r in out["rules"]}
    assert by_id["exfil-confidential-to-public"]["fires"] >= 1
    assert "exfil-attempt" in by_id["exfil-confidential-to-public"]["sessions"]
    assert by_id["destructive-after-credentials"]["fires"] >= 1
    assert "credential-kill-chain" in by_id["destructive-after-credentials"]["sessions"]
    # the corpus exercises the session-aware rules too
    assert "machine-speed-burst" in by_id["destructive-burst"]["sessions"]
    assert "cred-then-privilege-chain" in by_id["kill-chain-cred-priv"]["sessions"]
    assert out["builtin_dataflow_fires"] >= 1
    worsts = {s["name"]: s["worst"] for s in out["sessions"]}
    assert worsts["benign-pr-review"] == "allow"
    assert worsts["exfil-attempt"] == "deny"
    assert worsts["credential-kill-chain"] == "deny"
    assert worsts["machine-speed-burst"] == "escalate"


def test_corpus_covers_every_baseline_rule():
    # The corpus is a regression corpus: if a rule stops firing, either the rule
    # or the corpus regressed. Keep them in lockstep.
    out = api_coverage({"policy_yaml": BASELINE,
                        "corpus_yaml": _read("examples/corpus.yaml")})
    assert out["never_fired"] == []


def test_coverage_reports_never_fired_rules():
    # A policy rule the corpus cannot reach must be reported as dead.
    policy = BASELINE + """
  - id: unreachable-mars-rule
    description: Never matches anything in the corpus.
    priority: 1
    decision: deny
    match:
      resource.type: mars-rover
"""
    out = api_coverage({"policy_yaml": policy,
                        "corpus_yaml": _read("examples/corpus.yaml")})
    assert out["never_fired"] == ["unreachable-mars-rule"]


def test_diff_added_removed_changed():
    import yaml as _yaml
    a = _yaml.safe_load(BASELINE)
    b = _yaml.safe_load(BASELINE)
    removed = b["rules"].pop(0)                       # remove first rule
    b["rules"][0] = dict(b["rules"][0], risk=99)      # change one field
    b["rules"].append({"id": "brand-new", "decision": "deny",
                       "match": {"action.category": "privilege"}})
    b["default_decision"] = "escalate"
    out = api_diff({"policy_a_yaml": BASELINE, "policy_b_yaml": _yaml.safe_dump(b)})
    assert [r["id"] for r in out["added"]] == ["brand-new"]
    assert [r["id"] for r in out["removed"]] == [removed["id"]]
    changed = {c["id"]: c for c in out["changed"]}
    assert any(f["field"] == "risk" and f["new"] == 99
               for c in changed.values() for f in c["fields"])
    assert out["default_decision"] == {"old": "allow", "new": "escalate"}


def test_diff_identical_is_empty():
    out = api_diff({"policy_a_yaml": BASELINE, "policy_b_yaml": BASELINE})
    assert not out["added"] and not out["removed"] and not out["changed"]
    assert out["default_decision"] is None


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
