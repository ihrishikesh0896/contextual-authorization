"""Local web app for the agent-authz engine.

    python -m webapp.server [--port 8787]

Serves a single-page UI (webapp/index.html) and a JSON API over the engine:

    GET  /api/presets            baseline policy + example request/session/spec
    POST /api/generate {spec}                     -> {policy_yaml}
    POST /api/decide   {policy_yaml, request_yaml} -> decision
    POST /api/replay   {policy_yaml, session_yaml} -> per-step decisions
    POST /api/validate {policy_yaml}              -> {errors, warnings}

Binds 127.0.0.1 only — this is a local tool, not a hosted service.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import evaluate, load_policy, load_request  # noqa: E402
from engine.classifier import classify  # noqa: E402
from engine.generate import generate_policy, to_yaml  # noqa: E402
from engine.model import DECISION_SEVERITY, Action, Decision, Request  # noqa: E402
from engine.trust import ANALYSIS, Mode, Trust  # noqa: E402
from engine.validate import validate as validate_policy  # noqa: E402

INDEX = os.path.join(ROOT, "webapp", "index.html")

_PRESET_FILES = {
    "baseline_policy": "policies/baseline.yaml",
    "request_prod_delete": "examples/request-prod-delete.yaml",
    "request_local_delete": "examples/request-local-build-delete.yaml",
    "session_exfil": "examples/session-exfil.yaml",
    "session_lineage": "examples/session-taint-lineage.yaml",
    "session_velocity": "examples/session-velocity.yaml",
    "spec_example": "examples/spec-pr-review-agent.yaml",
    "matrix_example": "examples/matrix.yaml",
    "corpus_example": "examples/corpus.yaml",
}


def _read(rel: str) -> str:
    with open(os.path.join(ROOT, rel)) as f:
        return f.read()


def _trust(body: dict) -> Trust:
    """Trust posture for a webapp request.

    The webapp is a policy *design* tool, so it defaults to analysis mode — the
    YAML in the editor is authored by the operator, not by an agent. The Decide
    tab exposes a mode switch so you can see how the same request is judged at
    a real enforcement point, where self-declared fields are distrusted.
    """
    if Mode(body.get("mode", "analysis")) is Mode.ENFORCEMENT:
        return Trust.enforcement(body.get("attested") or [])
    return ANALYSIS


def _load_yaml_mapping(text: str, what: str) -> dict:
    doc = yaml.safe_load(text or "")
    if not isinstance(doc, dict):
        raise ValueError(f"{what} must be a YAML mapping, got "
                         f"{type(doc).__name__}")
    return doc


def api_presets(_body: dict) -> dict:
    return {name: _read(rel) for name, rel in _PRESET_FILES.items()}


def api_generate(body: dict) -> dict:
    # Accept either a structured spec (from the form) or pasted spec YAML.
    spec = body.get("spec")
    if spec is None and body.get("spec_yaml") is not None:
        spec = _load_yaml_mapping(body["spec_yaml"], "spec")
    if not isinstance(spec, dict):
        raise ValueError("missing 'spec' object or 'spec_yaml' string")
    policy = generate_policy(spec)
    return {
        "policy_yaml": to_yaml(policy),
        "rule_count": len(policy["rules"]),
        "spec_yaml": yaml.safe_dump(spec, sort_keys=False, default_flow_style=False),
    }


def api_validate(body: dict) -> dict:
    doc = _load_yaml_mapping(body.get("policy_yaml"), "policy")
    errors, warnings = validate_policy(doc)
    return {"ok": not errors, "errors": errors, "warnings": warnings,
            "rule_count": len(doc.get("rules", []))}


def api_decide(body: dict) -> dict:
    policy = load_policy(_load_yaml_mapping(body.get("policy_yaml"), "policy"))
    request = load_request(_load_yaml_mapping(body.get("request_yaml"), "request"))
    return evaluate(request, policy, trust=_trust(body)).to_dict()


def _replay_steps(policy, principal: dict, steps: list[dict],
                  trust=ANALYSIS) -> tuple[str, list[dict]]:
    """Evaluate a step list with growing history; return (worst, decisions)."""
    history: list[dict] = []
    out = []
    worst = Decision.ALLOW
    for step in steps:
        req = Request.from_dict({
            "principal": step.get("principal", principal),
            "action": step.get("action", {}),
            "resource": step.get("resource", {}),
            "data": step.get("data", {}),
            "context": step.get("context", {}),
            "timestamp": step.get("timestamp"),
            "session": {"history": list(history)},
        })
        dec = evaluate(req, policy, trust=trust)
        out.append(dec.to_dict())
        if DECISION_SEVERITY[dec.decision] > DECISION_SEVERITY[worst]:
            worst = dec.decision
        history.append({"action": step.get("action", {}),
                        "resource": step.get("resource", {}),
                        "data": step.get("data", {}),
                        "timestamp": step.get("timestamp")})
    return worst.value, out


def api_replay(body: dict) -> dict:
    policy = load_policy(_load_yaml_mapping(body.get("policy_yaml"), "policy"))
    doc = _load_yaml_mapping(body.get("session_yaml"), "session")
    worst, out = _replay_steps(policy, doc.get("principal", {}),
                               doc.get("steps", doc.get("history", [])))
    return {"worst": worst, "steps": out}


def api_matrix(body: dict) -> dict:
    """What-if grid: evaluate each action row across every environment column."""
    policy = load_policy(_load_yaml_mapping(body.get("policy_yaml"), "policy"))
    doc = _load_yaml_mapping(body.get("matrix_yaml"), "matrix")
    base = doc.get("base", {}) or {}
    vary = doc.get("vary", {}) or {}
    environments = vary.get("environment") or ["local", "development", "staging", "production"]
    rows_in = vary.get("action") or []
    if not rows_in:
        raise ValueError("matrix needs vary.action — a list of actions to test")

    rows = []
    for row in rows_in:
        # A row is either a bare action dict or {action: ..., resource: ...}.
        if "action" in row:
            action, res_override = row.get("action", {}), row.get("resource", {})
        else:
            action, res_override = row, {}
        cells = []
        for env in environments:
            resource = {**base.get("resource", {}), **res_override, "environment": env}
            req = Request.from_dict({
                "principal": base.get("principal", {}),
                "action": action,
                "resource": resource,
                "data": base.get("data", {}),
                "session": base.get("session", {}),
            })
            dec = evaluate(req, policy, trust=ANALYSIS).to_dict()
            cells.append({"decision": dec["decision"], "risk": dec["risk"]["score"],
                          "rules": dec["matched_rules"]})
        rows.append({"label": f"{action.get('tool', '?')}.{action.get('operation', '?')}",
                     "category": classify(Action.from_dict(action)).value,
                     "cells": cells})
    return {"environments": environments, "rows": rows}


def api_coverage(body: dict) -> dict:
    """Replay a corpus of sessions; report how often each rule fires."""
    policy_doc = _load_yaml_mapping(body.get("policy_yaml"), "policy")
    policy = load_policy(policy_doc)
    doc = _load_yaml_mapping(body.get("corpus_yaml"), "corpus")
    sessions = doc.get("sessions") or [doc]

    fires: dict[str, int] = {}
    fired_in: dict[str, set] = {}
    dataflow_fires = 0
    totals = {"allow": 0, "escalate": 0, "deny": 0}
    per_session = []

    for i, sess in enumerate(sessions):
        name = sess.get("name", f"session-{i + 1}")
        worst, decisions = _replay_steps(policy, sess.get("principal", {}),
                                         sess.get("steps", sess.get("history", [])))
        per_session.append({"name": name, "worst": worst, "steps": len(decisions)})
        for dec in decisions:
            totals[dec["decision"]] += 1
            for rid in dec["matched_rules"]:
                fires[rid] = fires.get(rid, 0) + 1
                fired_in.setdefault(rid, set()).add(name)
            if any(r["code"] == "dataflow.private_to_public" for r in dec["reasons"]):
                dataflow_fires += 1

    rules = [{
        "id": r.id, "decision": r.decision.value, "fires": fires.get(r.id, 0),
        "sessions": sorted(fired_in.get(r.id, [])),
    } for r in policy.rules]
    return {
        "sessions": per_session,
        "totals": totals,
        "rules": rules,
        "never_fired": [r["id"] for r in rules if r["fires"] == 0],
        "builtin_dataflow_fires": dataflow_fires,
    }


def api_diff(body: dict) -> dict:
    """Semantic policy diff, keyed by rule id."""
    a = _load_yaml_mapping(body.get("policy_a_yaml"), "policy A")
    b = _load_yaml_mapping(body.get("policy_b_yaml"), "policy B")
    a_rules = {r.get("id"): r for r in a.get("rules", []) if isinstance(r, dict)}
    b_rules = {r.get("id"): r for r in b.get("rules", []) if isinstance(r, dict)}

    added = [b_rules[i] for i in b_rules if i not in a_rules]
    removed = [a_rules[i] for i in a_rules if i not in b_rules]
    changed = []
    for rid in sorted(set(a_rules) & set(b_rules)):
        ra, rb = a_rules[rid], b_rules[rid]
        fields = []
        for key in sorted(set(ra) | set(rb)):
            if ra.get(key) != rb.get(key):
                fields.append({"field": key, "old": ra.get(key), "new": rb.get(key)})
        if fields:
            changed.append({"id": rid, "fields": fields})

    default_a = a.get("default_decision", "allow")
    default_b = b.get("default_decision", "allow")
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "default_decision": None if default_a == default_b
        else {"old": default_a, "new": default_b},
    }


_ROUTES = {
    "/api/presets": api_presets,
    "/api/generate": api_generate,
    "/api/validate": api_validate,
    "/api/decide": api_decide,
    "/api/replay": api_replay,
    "/api/matrix": api_matrix,
    "/api/coverage": api_coverage,
    "/api/diff": api_diff,
}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def do_GET(self):  # noqa: N802
        if self.path in ("/", "/index.html"):
            with open(INDEX, "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif self.path == "/api/presets":
            self._json(200, api_presets({}))
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        fn = _ROUTES.get(self.path)
        if fn is None:
            return self._json(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            self._json(200, fn(body))
        except Exception as e:  # user input is arbitrary; always answer
            self._json(400, {"error": f"{type(e).__name__}: {e}"})

    def log_message(self, fmt, *args):  # quiet default request logging
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agent-authz webapp")
    ap.add_argument("--port", type=int, default=8787)
    args = ap.parse_args(argv)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"agent-authz web app: http://127.0.0.1:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
