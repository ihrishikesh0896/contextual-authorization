# agent-authz

**A contextual authorization reasoning + policy engine for AI agents**, packaged
as a Claude Skill.

The problem it targets (distilled from an agent-security interview): the danger
of AI agents is not intelligence —
it is that non-judgmental, machine-speed software is handed permissions designed
for humans, against production systems that are already over-permissioned. Lots
of tools can tell you *what an agent did*; the unsolved, higher-value question is
**"should the agent have been allowed to do it?"** — a contextual authorization
decision. That is what this does.

It is **not a prompt that gives security advice.** It is a real, deterministic
policy engine that answers:

```
AuthZ = f(user_identity, agent_identity, action, resource, data,
          session_state, environment)  →  ALLOW | ESCALATE | DENY  (+ risk, reasons)
```

## Why it's different from a blacklist

Same verb, opposite decision — because context decides, not the verb:

```
$ python -m engine.cli decide --policy policies/baseline.yaml --request examples/request-prod-delete.yaml
decision : DENY        # delete prod DB after the session read credentials → kill chain
risk     : 100/100 [critical]

$ python -m engine.cli decide --policy policies/baseline.yaml --request examples/request-local-build-delete.yaml
decision : ALLOW       # rm -rf ./build in a local dev session → routine
```

And it is **session-aware** — two safe steps can compose into a violation:

```
$ python -m engine.cli replay --policy policies/baseline.yaml --session examples/session-exfil.yaml
[ 1] ALLOW  postgres.select        (read confidential customer table)
[ 2] ALLOW  llm.summarize
[ 3] DENY   slack.post_message     ← private data → public sink: data-flow violation
session verdict: DENY
```

## Enforce it on your own machine (MVP)

The engine is the brain; the hook is the hands. Install it into Claude Code and
it gates every tool call in real time:

```bash
python -m hook.install        # DRY-RUN: logs decisions, changes nothing
# ...work normally for a few days, then:
python -m hook.report --noise # what would have interrupted you?
python -m hook.report --against policies/local-dev.yaml  # replay real traffic
python -m hook.install --enforce                         #   through a tuned policy
```

Every decision is logged as a **Policy Decision Record** — reproducible,
explainable, and replayable. `--against` replays your real recorded decisions
through a candidate policy and shows exactly which would flip, so you never arm a
policy change blind ([`references/decision-records.md`](references/decision-records.md)).

| Engine decision | Claude Code behaviour |
|---|---|
| ALLOW | silent — the normal permission flow applies unchanged |
| ESCALATE | `"ask"` — you approve in the UI |
| DENY | `"deny"` — blocked, reason shown |

The hard part isn't blocking `rm -rf /`; it's staying silent on `npm test`,
`git commit`, `Edit src/*.ts` and `rm -rf ./build`. See
[`hook/README.md`](hook/README.md).

## Quickstart

```bash
pip install -r requirements.txt          # just PyYAML
python tests/test_engine.py              # run the suite (or: python -m pytest -q)

python -m engine.cli decide  --policy policies/baseline.yaml --request examples/request-prod-delete.yaml
python -m engine.cli decide  --json --policy policies/baseline.yaml --request examples/request-prod-delete.yaml
python -m engine.cli replay  --policy policies/baseline.yaml --session examples/session-exfil.yaml
python -m engine.validate    --policy policies/baseline.yaml

# generate a least-privilege policy from an agent spec
python -m engine.generate --spec examples/spec-pr-review-agent.yaml

# web app (policy generator + decision playground + session replay)
python -m webapp.server --port 8787   # then open http://127.0.0.1:8787
```

`--strict` makes `decide`/`replay` exit nonzero on ESCALATE (1) / DENY (2), for
use in Claude Code hooks, MCP gateways, or CI.

## Layout

```
SKILL.md                 Claude Skill entry point + workflows
engine/                  the policy engine (PDP)
  model.py               request / policy / decision data model + ordered domains
  classifier.py          maps platform ops (delete_rds, rm -rf, DROP DATABASE) → semantic categories
  session.py             folds session history into session.* facts (kill chain, data high-water marks)
  evaluate.py            fact namespace, rule matching DSL, data-flow analysis, risk scoring
  validate.py            policy linter
  generate.py            least-privilege policy generation from an agent spec
  trust.py               trust boundary: enforcement vs analysis, attestation
  store.py               PDP-owned append-only session state
  pdr.py                 Policy Decision Records: reproducible + explainable + replayable
  cli.py                 decide / explain / replay
hook/                    Claude Code PreToolUse enforcement point (PEP)
  resolver.py            raw tool call -> resolved resource/environment/exposure
  claude_code.py         the hook entry: thin Unix-socket client, in-process fallback
  pdp.py                 warm, surface-neutral PDP runtime (shared by daemon + fallback)
  daemon.py              long-lived PDP over a Unix socket (~2x faster; optional)
  install.py             merge into ~/.claude/settings.json
  report.py              audit summary + noise rate + --against (replay corpus vs a candidate policy)
webapp/                  local web app + JSON API: policy generator (form or spec
                         YAML), decision playground, what-if matrix (actions ×
                         environments grid), session replay, rule coverage over a
                         trace corpus, and semantic policy diff
policies/baseline.yaml   conservative starter policy (cross-platform invariants)
policies/local-dev.yaml  zero-noise policy the hook runs by default
references/              reasoning model, policy language, threat model, enforcement points, inputs
schema/                  JSON schemas for request and policy
examples/                sample requests + a session trace
tests/                   behaviour tests
```

## Trust boundary

The request describes the agent being authorized, so it cannot be taken at face
value. `evaluate()` defaults to **enforcement**: self-declared `action.category`,
`session.history` and `data.consumes` are dropped unless the enforcement point
attests them, and a sensitive action lacking context escalates instead of
falling through to the policy default. Session state lives in a PDP-owned
append-only `SessionStore`, not in the request.

```
$ python -m engine.cli decide --policy policies/baseline.yaml --request relabelled.yaml
decision : ESCALATE       # "delete_db_instance" declared as category: read
   - ignored self-declared action.category 'read'; derived from the operation instead
```

Analysis mode (`--mode analysis`, used by `replay` and the webapp) honours the
request as written, for offline exploration only. See
[`references/trust-model.md`](references/trust-model.md) — the three bypasses it
closes are regression-tested in `tests/test_trust.py`.

## The 5-level reasoning model

Identity → Capability → Resource → Data → Session history. See
[`references/reasoning-model.md`](references/reasoning-model.md).

## As a Claude Skill

Drop this directory into your skills path. Workflows: `/check-permission`,
`/analyze-agent`, `/analyze-session`, `/generate-policy`, `/threat-model-agent`,
`/review-architecture`. See [`SKILL.md`](SKILL.md).

## Adaptability

The decision layer never sees the model or the agent product — it only sees
resolved tool calls — so adapting it to your setup goes from config to a small
amount of code, cheapest first:

1. **Config only — adapt it to your environment.** Teach the resolver your real
   resources in `~/.agent-authz/resources.yaml`: which names are
   production/restricted, your public sinks, your scratch dirs. This is how you
   remove false prompts without touching Python. Point at your own policy with
   `AGENT_AUTHZ_POLICY`, and arm with `--enforce` when ready.
2. **Author the policy — adapt the rules.** Write an agent spec and let
   `engine/generate.py` emit a least-privilege policy, or hand-edit
   `policies/*.yaml`. Replay it over your real recorded traffic
   (`python -m hook.report --against <policy>`) *before* arming. The rules are
   the policy plane — entirely yours.
3. **Extend the classifier — adapt to your platforms.** `engine/classifier.py`
   maps operations to semantic categories. Add your platforms' verbs
   (GCP, Salesforce, internal APIs) so one invariant ("no destructive in prod")
   covers them without per-tool rules.
4. **New enforcement surface — adapt to other agents.** The hook is Claude
   Code-specific. To gate Cursor, Copilot, an MCP agent, or CI, write a thin
   *adapter* that turns that surface's action into a request payload (what
   `hook/resolver.py` does) and calls the PDP — `decide_once()` in-process or the
   daemon socket. The engine, policy, and PDR contract stay identical; this is
   the seam `PDPRuntime` was built for.
5. **Change the failure posture — adapt for server-side.** The laptop build fails
   *open* (availability over security). A server deployment flips that to
   fail-closed, runs the daemon as a service, and centralizes the policy plane —
   wiring, not a rewrite.

The through-line: **policy + resources + classifier adapt it to your
*environment* (config/data); a new adapter adapts it to a new *agent* (small
code, same core).** Everything left of the adapter is already reusable — that is
the "agent-agnostic PDP" claim, and it holds because the PDP never sees the
surface.

## Roadmap

- **v1 (this):** reasoning + policy generation + deterministic decision engine.
- **v2:** ingest live IAM/RBAC/MCP/OAuth to auto-build capability inventories;
  richer data-classification inference.
- **runtime (MVP shipped):** the Claude Code hook in `hook/` is a working PEP,
  now backed by a persistent PDP daemon (`hook/daemon.py`, ~2× faster) that other
  enforcement surfaces can reuse. Still to come, on the same PDR contract: an MCP
  gateway for remote tools and eBPF/endpoint sensors
  (`references/enforcement-points.md`), plus real cloud-inventory resolution
  instead of naming heuristics. North star: **one PDR, one policy engine, many
  enforcement surfaces.**
