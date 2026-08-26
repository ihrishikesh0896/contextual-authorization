# agent-authz

<p align="center">
  <img src="docs/title_context.png" width="760" alt="agent-authz — from 'can it?' to 'should it?'">
</p>

**A contextual, _adaptable_ authorization layer for AI agents** — shipped as a
Claude Skill, but built as a portable **Policy Decision Point (PDP)** you point at
any environment and any agent.

The problem it targets (distilled from an agent-security interview): the danger of
AI agents is not intelligence — it is that non-judgmental, machine-speed software
is handed permissions designed for humans, against production systems that are
already over-permissioned. Lots of tools can tell you *what an agent did*; the
unsolved, higher-value question is **"should the agent have been allowed to do
it?"** — a contextual authorization decision.

It is **not a prompt that gives security advice.** It is a real, deterministic
policy engine that answers:

```
AuthZ = f(user_identity, agent_identity, action, resource, data,
          session_state, environment)  →  ALLOW | ESCALATE | DENY  (+ risk, reasons)
```

## Architecture — three planes (and why it's adaptable)

<p align="center">
  <img src="docs/arch-contextual-authz.svg" width="820" alt="Three planes: policy, PDP runtime, enforcement surfaces">
</p>

The design deliberately splits into three planes:

- **Policy plane** — the rules (`policies/*.yaml`). *What* is allowed.
- **PDP runtime** — the deterministic engine that decides. It **never sees the
  model or the agent product**; it only sees a resolved tool call.
- **Enforcement surfaces** — where actions are observed and acted on (today a
  Claude Code hook; tomorrow an MCP gateway, an eBPF sensor, CI).

That separation *is* the project. Because the core never sees the surface, you
**adapt the edges and the core stays put** — which is exactly what the next
section is about, and the main thing worth discussing.

## Adaptability

**This is the point of the project.** Not "a Claude Code hook" — a portable PDP
you can bend to your environment and to *other* agents with effort that scales
from config to a little code. Cheapest first:

1. **Config only — adapt it to your environment.** Teach the resolver your real
   resources in `~/.agent-authz/resources.yaml`: which names are
   production/restricted, your public sinks, your scratch dirs. This removes
   false prompts without touching Python. Point at your own policy with
   `AGENT_AUTHZ_POLICY`; arm with `--enforce` when ready.
2. **Author the policy — adapt the rules.** Write an agent spec and let
   `engine/generate.py` emit a least-privilege policy, or hand-edit
   `policies/*.yaml`. Replay it over your real recorded traffic
   (`python -m hook.report --against <policy>`) *before* arming. The rules are
   the policy plane — entirely yours.
3. **Extend the classifier — adapt to your platforms.** `engine/classifier.py`
   maps operations to semantic categories. Add your platforms' verbs (GCP,
   Salesforce, internal APIs) so one invariant ("no destructive in prod") covers
   them without per-tool rules.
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
_environment_ (config/data); a new adapter adapts it to a new _agent_ (small
code, same core).** Everything left of the adapter is already reusable — that is
the "agent-agnostic PDP" claim, and it holds because the PDP never sees the
surface.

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

<p align="center">
  <img src="docs/dfd-contextual-authz.svg" width="820" alt="Data-flow: private read composing with a public write into a violation">
</p>

```
$ python -m engine.cli replay --policy policies/baseline.yaml --session examples/session-exfil.yaml
[ 1] ALLOW  postgres.select        (read confidential customer table)
[ 2] ALLOW  llm.summarize
[ 3] DENY   slack.post_message     ← private data → public sink: data-flow violation
session verdict: DENY
```

## How it works (low level)

A single tool call, end to end — through the hook, the resolver, the PDP
pipeline, into a Policy Decision Record, and back out as ALLOW / ASK / DENY. The
right-hand column is the **policy plane**: where a policy is generated, kept, and
loaded, plus the `report --against` tuning loop.

<p align="center">
  <img src="docs/workflow-lowlevel-preview.svg" width="900" alt="Low-level workflow from command to decision, including the policy plane">
</p>

## In practice

Where each piece lives on disk (repo vs. gitignored runtime), a Claude Code
terminal showing all three outcomes in one session, and the 5-step flow tying
them together:

<p align="center">
  <img src="docs/workflow-inpractice-preview.svg" width="900" alt="Folder layout, Claude Code terminal, and the enforcement flow">
</p>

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
`git commit`, `Edit src/*.ts` and `rm -rf ./build`. Optionally run a persistent
PDP daemon (`python -m hook.daemon`, ~2× faster). See [`hook/README.md`](hook/README.md).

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

# try the whole thing without touching your machine (Docker sandbox)
python demo/steps.py                  # scripted, model-free walkthrough — see demo/
```

`--strict` makes `decide`/`replay` exit nonzero on ESCALATE (1) / DENY (2), for
use in Claude Code hooks, MCP gateways, or CI.

## The 5-level reasoning model

Identity → Capability → Resource → Data → Session history. See
[`references/reasoning-model.md`](references/reasoning-model.md).

## As a Claude Skill

Drop this directory into your skills path. Workflows: `/check-permission`,
`/analyze-agent`, `/analyze-session`, `/generate-policy`, `/threat-model-agent`,
`/review-architecture`. See [`SKILL.md`](SKILL.md).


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
