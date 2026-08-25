"""Command-line interface for the agent-authz engine.

Usage:
    python -m engine.cli decide  --policy POLICY.yaml --request REQUEST.yaml [--json]
    python -m engine.cli replay  --policy POLICY.yaml --session SESSION.yaml [--json]
    python -m engine.cli explain --policy POLICY.yaml --request REQUEST.yaml

`decide`  evaluates a single request.
`replay`  walks a whole recorded session, feeding each step the growing history,
          so you can see where in a trajectory the decision flips to ESCALATE/DENY.
`explain` prints a human-readable breakdown of one decision.

Requests, sessions and policies are YAML (or JSON) files. See examples/.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

import yaml

from .evaluate import evaluate
from .model import Decision, Policy, Request
from .store import SessionStore
from .trust import ANALYSIS, Mode, Trust

_COLOR = {
    Decision.ALLOW: "\033[32m",     # green
    Decision.ESCALATE: "\033[33m",  # yellow
    Decision.DENY: "\033[31m",      # red
}
_RESET = "\033[0m"


def _load(path: str) -> dict[str, Any]:
    with open(path) as f:
        return yaml.safe_load(f)


def _trust(args) -> Trust:
    """Build the trust context from --mode / --attest.

    `decide` defaults to enforcement because it is the hook/gateway path where
    the request describes an agent that may be adversarial. `replay` defaults
    to analysis because it reads an operator-authored trace file.
    """
    if Mode(args.mode) is Mode.ANALYSIS:
        return ANALYSIS
    return Trust.enforcement(args.attest or [])


def _store(args):
    return SessionStore(args.session_store) if getattr(args, "session_store", None) else None


def _tag(decision: Decision, use_color: bool) -> str:
    label = decision.value.upper()
    if use_color and sys.stdout.isatty():
        return f"{_COLOR[decision]}{label}{_RESET}"
    return label


def _print_human(dec, use_color: bool = True) -> None:
    print(f"decision : {_tag(dec.decision, use_color)}"
          + (f"  (approver: {dec.approver})" if dec.approver else ""))
    print(f"risk     : {dec.risk_score}/100  [{dec.risk_level}]")
    a = dec.action
    print(f"action   : {a.tool}.{a.operation}  -> category={a.category.value if a.category else '?'}")
    r = dec.resource
    print(f"resource : type={r.type} env={r.environment} "
          f"class={r.classification} exposure={r.exposure}")
    if dec.matched_rules:
        print(f"rules    : {', '.join(dec.matched_rules)}")
    print("reasons  :")
    for reason in dec.reasons:
        w = f" (+{reason.weight})" if reason.weight else ""
        print(f"   - {reason.message}{w}")


def cmd_decide(args) -> int:
    policy = Policy.from_dict(_load(args.policy))
    request = Request.from_dict(_load(args.request))
    store = _store(args)
    dec = evaluate(request, policy, trust=_trust(args), store=store)
    if store and request.session_id:
        store.append(request.session_id, request, dec)
    if args.json:
        print(json.dumps(dec.to_dict(), indent=2))
    else:
        _print_human(dec)
    return _exit_code(dec.decision, args)


def cmd_explain(args) -> int:
    args.json = False
    return cmd_decide(args)


def cmd_replay(args) -> int:
    policy = Policy.from_dict(_load(args.policy))
    doc = _load(args.session)
    principal = doc.get("principal", {})
    steps = doc.get("steps", doc.get("history", []))

    history: list[dict[str, Any]] = []
    results = []
    worst = Decision.ALLOW
    trust = _trust(args)
    from .model import DECISION_SEVERITY

    for i, step in enumerate(steps, 1):
        req = {
            "principal": step.get("principal", principal),
            "action": step.get("action", {}),
            "resource": step.get("resource", {}),
            "data": step.get("data", {}),
            "context": step.get("context", {}),
            "timestamp": step.get("timestamp"),
            "session": {"history": list(history)},
        }
        dec = evaluate(Request.from_dict(req), policy, trust=trust)
        results.append((i, step, dec))
        if DECISION_SEVERITY[dec.decision] > DECISION_SEVERITY[worst]:
            worst = dec.decision
        # append this step to the history for the next iteration
        history.append({
            "action": step.get("action", {}),
            "resource": step.get("resource", {}),
            "data": step.get("data", {}),
            "timestamp": step.get("timestamp"),
        })

    if args.json:
        print(json.dumps(
            {"worst": worst.value,
             "steps": [{"n": n, "decision": d.to_dict()} for n, _, d in results]},
            indent=2,
        ))
        return _exit_code(worst, args)

    for n, step, dec in results:
        a = step.get("action", {})
        label = f"{a.get('tool','?')}.{a.get('operation','?')}"
        print(f"[{n:>2}] {_tag(dec.decision, True):<9} risk={dec.risk_score:>3} "
              f"{label}")
        for reason in dec.reasons:
            if reason.code.startswith(("dataflow.", "rule.")) or reason.code in (
                "session.destructive_burst", "session.velocity"
            ):
                print(f"       └ {reason.message}")
    print(f"\nsession verdict: {_tag(worst, True)}")
    return _exit_code(worst, args)


def _exit_code(decision: Decision, args) -> int:
    if getattr(args, "strict", False):
        # nonzero exit for anything that isn't a clean ALLOW — useful in CI/hooks
        return 0 if decision == Decision.ALLOW else (2 if decision == Decision.DENY else 1)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-authz", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    for name, fn, needs_request in (
        ("decide", cmd_decide, True),
        ("explain", cmd_explain, True),
        ("replay", cmd_replay, False),
    ):
        sp = sub.add_parser(name)
        sp.add_argument("--policy", required=True)
        if needs_request:
            sp.add_argument("--request", required=True)
        else:
            sp.add_argument("--session", required=True)
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--strict", action="store_true",
                        help="exit nonzero on ESCALATE (1) or DENY (2)")
        sp.add_argument("--mode", choices=[m.value for m in Mode],
                        default="analysis" if name == "replay" else "enforcement",
                        help="enforcement: distrust self-declared fields and fail "
                             "closed on missing context (default for decide). "
                             "analysis: honour the file as written (default for replay)")
        sp.add_argument("--attest", action="append", metavar="FIELD",
                        help="field the enforcement point vouches for, e.g. "
                             "action.category (repeatable)")
        sp.add_argument("--session-store", metavar="PATH",
                        help="JSONL file holding PDP-owned session history")
        sp.set_defaults(func=fn)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
