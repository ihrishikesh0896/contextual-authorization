"""Summarize the audit log — what the hook would have done.

    python -m hook.report                    # summary
    python -m hook.report --noise            # only what would have interrupted you
    python -m hook.report --tail 20          # recent decisions
    python -m hook.report --against P.yaml   # replay the corpus through a candidate
                                             # policy: which decisions would change?

This is the dry-run feedback loop. The number that matters is the **noise rate**:
how often you would have been interrupted. If that is not close to zero on
ordinary work, tune ~/.agent-authz/resources.yaml or the policy before arming
with --enforce.

`--against` closes the loop the other way: before you change the policy, replay
every recorded decision through the new one and see exactly which real actions it
would flip. Records are full Policy Decision Records (engine/pdr.py); the evidence
they carry is what makes replay exact.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import yaml  # noqa: E402

from engine import is_replayable, load_policy, replay_pdr  # noqa: E402

# Honour the same override the hook writes with, so `report` always reads the
# log the hook is actually filling.
DEFAULT_AUDIT = os.path.expanduser(
    os.environ.get("AGENT_AUTHZ_AUDIT") or "~/.agent-authz/audit.jsonl"
)

_COLOR = {"allow": "\033[32m", "escalate": "\033[33m", "deny": "\033[31m"}
_RESET = "\033[0m"


def load(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return out


def _tag(d: str) -> str:
    return f"{_COLOR.get(d, '')}{d.upper():<8}{_RESET}"


def _view(r: dict) -> dict:
    """Normalize a record into a flat view, tolerant of both the PDR format and
    the older thin audit format so a mixed log still reads cleanly."""
    dec = r.get("decision")
    if isinstance(dec, dict):  # PDR
        action = r.get("action") or {}
        resource = r.get("resource") or {}
        return {
            "outcome": dec.get("outcome"),
            "risk": (dec.get("risk") or {}).get("score", 0),
            "tool": action.get("tool"),
            "what": action.get("operation") or resource.get("id"),
            "rules": dec.get("matched_rules") or [],
        }
    # legacy thin format
    return {
        "outcome": dec,
        "risk": r.get("risk", 0),
        "tool": r.get("tool"),
        "what": r.get("command") or (r.get("resource") or {}).get("id"),
        "rules": r.get("rules") or [],
    }


def _summary(records: list[dict], args) -> int:
    errors = [r for r in records if "error" in r]
    decided = [_view(r) for r in records if "decision" in r]
    counts = Counter(v["outcome"] for v in decided)
    total = len(decided)
    interrupts = counts["escalate"] + counts["deny"]

    if args.noise or args.tail:
        rows = [v for v in decided if v["outcome"] != "allow"] if args.noise else decided
        rows = rows[-args.tail:] if args.tail else rows
        for v in rows:
            print(f"{_tag(v['outcome'])} risk={v['risk']:>3} "
                  f"{(v['tool'] or '?'):<10} {str(v['what'])[:70]}")
            if v["outcome"] != "allow":
                for rule in v["rules"]:
                    print(f"           └ {rule}")
        print()

    print(f"decisions : {total}   "
          + "  ".join(f"{k}={counts[k]}" for k in ("allow", "escalate", "deny")))
    rate = (interrupts / total * 100) if total else 0.0
    print(f"interrupts: {interrupts}/{total} ({rate:.1f}%) of actions would have "
          f"stopped or prompted you")
    print("            review them above: were they justified? if yes, arm it — "
          "if not, tune\n            ~/.agent-authz/resources.yaml or the policy first.")

    if counts["deny"] or counts["escalate"]:
        top = Counter(rule for v in decided if v["outcome"] != "allow"
                      for rule in v["rules"])
        print("top rules :", ", ".join(f"{k} ({v})" for k, v in top.most_common(5)) or "—")
    if errors:
        print(f"errors    : {len(errors)} hook error(s) — these failed open")
        print(f"            latest: {errors[-1].get('error')}")
    if not args.noise and not args.tail:
        print("\nsee what would have interrupted you:  python -m hook.report --noise")
        print("test a candidate policy on real traffic:  "
              "python -m hook.report --against <policy.yaml>")
    return 0


def _against(records: list[dict], policy_path: str) -> int:
    """Replay every replayable record through `policy_path` and report the flips."""
    with open(policy_path) as f:
        policy = load_policy(yaml.safe_load(f))

    pdrs = [r for r in records if "decision" in r and is_replayable(r)]
    skipped = sum(1 for r in records if "decision" in r) - len(pdrs)

    if not pdrs:
        print(f"no replayable records in the log yet.")
        print("Records written before the PDR upgrade can't be replayed (no "
              "evidence).\nRun some real work in dry-run, then try again.")
        if skipped:
            print(f"({skipped} legacy record(s) skipped.)")
        return 0

    changed, worse, better, delta_counts = [], 0, 0, Counter()
    _sev = {"allow": 0, "escalate": 1, "deny": 2}
    for r in pdrs:
        was = (r["decision"] or {}).get("outcome")
        now = replay_pdr(r, policy)["outcome"]
        if now != was:
            v = _view(r)
            changed.append((was, now, v))
            delta_counts[f"{was}->{now}"] += 1
            if _sev[now] > _sev[was]:
                worse += 1
            else:
                better += 1

    print(f"replayed {len(pdrs)} recorded decision(s) through {os.path.basename(policy_path)}"
          + (f"  ({skipped} legacy skipped)" if skipped else ""))
    if not changed:
        print("→ 0 changed. This policy would decide your real traffic identically.")
        return 0

    print(f"→ {len(changed)} would change:  "
          f"\033[31m{worse} stricter\033[0m, \033[32m{better} looser\033[0m\n")
    for was, now, v in changed:
        print(f"  {_tag(was)}→ {_tag(now)} {(v['tool'] or '?'):<10} {str(v['what'])[:60]}")
        for rule in v["rules"]:
            print(f"           └ was: {rule}")
    print("\n  net change:  " + ", ".join(f"{k} ({n})" for k, n in delta_counts.most_common()))
    if better:
        print("  ⚠ 'looser' means this policy would ALLOW something the current one "
              "gates — confirm that is intended.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz report", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--audit", default=DEFAULT_AUDIT)
    ap.add_argument("--noise", action="store_true",
                    help="show only escalate/deny — what would have interrupted you")
    ap.add_argument("--tail", type=int, default=0)
    ap.add_argument("--against", metavar="POLICY",
                    help="replay the recorded corpus through POLICY and show flips")
    args = ap.parse_args(argv)

    records = load(os.path.expanduser(args.audit))
    if not records:
        print(f"no decisions logged yet ({args.audit})")
        print("Is the hook installed?  python -m hook.install --print-only")
        return 0

    if args.against:
        return _against(records, os.path.expanduser(args.against))
    return _summary(records, args)


if __name__ == "__main__":
    raise SystemExit(main())
