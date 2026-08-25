---
name: agent-authz
description: >-
  Contextual authorization reasoning + policy engine for AI agents. Use when
  analyzing what an AI agent (Claude Code, Cursor, Copilot, a custom MCP agent,
  etc.) is allowed to do versus what it *should* be allowed to do; when reviewing
  agent identity, tools, MCP servers, OAuth scopes, IAM/RBAC, or session traces
  for over-permissioning; when a proposed agent action needs an ALLOW / ESCALATE
  / DENY decision; or when generating a least-privilege, context-aware
  authorization policy for an agent. Triggers on: agent security, agent
  authorization, agent permissions, MCP tool risk, prompt-injection blast radius,
  "what can this agent do", "should this agent be allowed to", least-privilege
  agent policy, contextual authz, data-flow / exfiltration review of an agent.
---

# agent-authz — Contextual Authorization for AI Agents

## What this skill is

An **AuthZ reasoning layer for AI agents**. It turns an agent's identity, tools,
resources, data, and session history into a **contextual authorization decision**
(`ALLOW` / `ESCALATE` / `DENY`) and generates the **least-privilege policy**
needed to operate the agent safely.

The core thesis (see `references/threat-model.md`): the security problem with
agents is not intelligence, it is that non-judgmental, machine-speed software is
handed permissions designed for humans. The critical control point is the
**authorization boundary between the agent and the resources it can affect** —
not the model. This skill reasons about that boundary and, crucially, answers the
question existing telemetry tools cannot: *not "what did the agent do?" but
"should the agent have been allowed to do it?"*

This is **not a prompt that gives security advice.** It is backed by a real,
deterministic policy engine in `engine/`. Use the engine to compute and verify
decisions; use your own reasoning to interpret configs, assign classifications,
and design policy.

## Trust boundary — read this before wiring anything up

The request describes **the agent being authorized**, which may be
prompt-injected or adversarial. The engine therefore distinguishes who is
speaking (`references/trust-model.md`):

- **Enforcement mode (default).** Self-declared `action.category`,
  `session.history` and `data.consumes` are dropped unless the *enforcement
  point* attests them, and a sensitive action lacking the context to judge it
  escalates rather than falling through to the policy default.
- **Analysis mode.** Honours the request as written. For offline exploration
  only — CLI `replay`, the what-if matrix, the webapp playground. **Never put
  analysis mode in a live enforcement path.**

Three real bypasses motivated this: relabelling `delete_db_instance` as
`category: read`, omitting `resource.environment` to fall through to an allow
default, and declaring `consumes: []` to launder tainted data. All three are
regression-tested in `tests/test_trust.py`.

When you recommend an integration, say which fields the PEP can honestly attest
and where session state will live. Session-aware rules are only as trustworthy
as the session record — use a `SessionStore` keyed by an authenticated session
id, not history supplied by the agent.

## The reasoning model — reason at 5 levels

For any agent or action, reason explicitly through these levels. Full detail in
`references/reasoning-model.md`.

1. **Identity** — Who is the human? Which agent acts? Is the agent using the
   user's identity (attribution, but inherits over-privilege) or its own scoped
   identity (smaller blast radius, but privilege-escalation risk)? Is delegation
   explicit?
2. **Capability** — What tools/APIs/credentials can the agent invoke? What does
   each tool expose (read/write/delete/send/…)?
3. **Resource** — Not `agent → delete` but `agent → delete → production DB` vs
   `agent → delete → local build dir`. Environment and criticality matter.
4. **Data** — Track classification (`public → internal → confidential →
   restricted`) and detect dangerous transitions (private DB → public Slack).
5. **Session history** — What happened earlier? `read credential → enumerate →
   assume role → access prod → destroy` is a kill chain even when the final
   action alone looks routine. Decisions must be session-aware.

The authorization function the engine implements:

```
AuthZ = f(user_identity, agent_identity, action, resource, data,
          session_state, environment)  ->  ALLOW | ESCALATE | DENY  (+ risk, reasons)
```

## Workflows

Invoke these by name. Each says which engine command / reference to use.

### /check-permission — decide a single proposed action
Given a proposed action + context, produce a decision.
1. Assemble a **request** (see `schema/request.schema.json`, `examples/`).
   Fill identity model, action, resource (environment, classification,
   exposure), and any session history.
2. Run: `python -m engine.cli decide --policy <policy.yaml> --request <req.yaml>`
   (use `policies/baseline.yaml` if the user has no policy yet).
3. Report the decision, risk score, matched rules, and **every reason**. If
   `ESCALATE`, state the approver (user vs security) and why.

### /analyze-agent — audit an agent's real vs intended authority
1. Ingest the agent's config: Claude/Codex/Cursor config, MCP server list + tool
   definitions, OAuth scopes, IAM policies, K8s RBAC, GitHub permissions, API
   schemas. See `references/inputs.md` for how to read each.
2. Enumerate capabilities and map each tool operation to a semantic category
   (`engine/classifier.py` does this; verify its output on the real op names).
3. Answer, in order: **What can this agent actually do? What should it be allowed
   to do? Where is it over-permissioned?**
4. Produce a capability table with per-tool risk and a shortlist of the highest
   blast-radius capabilities (destructive, privilege, credential, public-egress).

### /analyze-session — replay a trace for emergent risk
Individually-safe steps can compose into a violation.
1. Shape the trace as a session file (`examples/session-exfil.yaml`).
2. Run: `python -m engine.cli replay --policy <policy.yaml> --session <trace.yaml>`
3. Identify **where** in the trajectory the decision flips and **which**
   composition (e.g. private-read → public-write) caused it.

### /generate-policy — synthesize a least-privilege policy
The killer feature: *given this agent + these permissions + this intended
workflow, generate the minimum contextual authorization policy to operate it
safely.*
1. Write an agent **spec** (see `examples/spec-pr-review-agent.yaml`): name,
   identity model, default posture, max read classification, whether public
   egress is needed, and the capabilities the workflow actually uses.
2. Run: `python -m engine.generate --spec <spec.yaml> --out <policy.yaml>`.
   It emits the non-negotiable invariants (kill-chain deny, exfil deny,
   prod-destructive, privilege changes) plus scoped ALLOW fast-paths for the
   declared workflow, and ESCALATE (not DENY) for ambiguous high-impact use —
   human-in-the-loop is the design goal, not a failure.
3. Hand-tune the output where the workflow needs it; keep DENY for red lines.
4. **Validate**: `python -m engine.validate --policy <new.yaml>` then replay the
   agent's known-good workflow to confirm it isn't blocked, and known-bad
   trajectories to confirm they are caught.

There is also a local web UI for this whole loop (generate → validate → decide
→ replay): `python -m webapp.server` then open http://127.0.0.1:8787.

### /threat-model-agent — blast-radius threat model
Walk `LLM → Agent → Tools → Identity → Permissions → Production → Blast radius`
(`references/threat-model.md`). Enumerate kill chains, prompt-injection paths,
and the identity-model failure (over-privilege vs self-escalation). Output the
top risks ranked by blast radius with the control that shrinks each.

### /enforce — install the gate on this machine
The engine only advises until something enforces it. `hook/` is a working
Claude Code PreToolUse enforcement point.
1. `python -m hook.install` — installs in **dry-run**: every tool call is
   resolved, decided and logged, but no outcome changes. Optionally run
   `python -m hook.daemon` to keep a warm PDP (~2× faster per call); the hook
   uses it if present and decides in-process if not.
2. After real use: `python -m hook.report --noise` shows what would have
   interrupted the user. Judge whether those interruptions were justified.
3. Tune `~/.agent-authz/resources.yaml` (correct wrong environment guesses) or
   `policies/local-dev.yaml`. Before arming, replay the recorded corpus through
   the tuned policy — `python -m hook.report --against <policy.yaml>` — to see
   exactly which real decisions it would flip (stricter vs looser). Then
   `python -m hook.install --enforce`.
Decisions map to ALLOW→silent, ESCALATE→`"ask"`, DENY→`"deny"`. Every decision
is written as a **Policy Decision Record** — reproducible, explainable, and
replayable against a candidate policy (`references/decision-records.md`). Details
in `hook/README.md`.

### /review-architecture — where enforcement must happen
Recommend enforcement points across **browser / endpoint (eBPF/EDR) / gateway
(MCP)** — no single control point sees everything (`references/enforcement-points.md`).
Place the governance/policy plane **outside** any individual agent product so it
is agent-agnostic across Claude, Cursor, Copilot, and custom agents.

## Engine reference (quick)

```bash
# decide one action (enforcement mode by default — distrusts self-declared fields)
python -m engine.cli decide  --policy policies/baseline.yaml --request examples/request-prod-delete.yaml
# ...with PDP-owned session state, and fields the PEP vouches for
python -m engine.cli decide  --policy P.yaml --request R.yaml \
    --session-store ~/.agent-authz/sessions.jsonl --attest resource.environment
python -m engine.cli explain --policy policies/baseline.yaml --request examples/request-prod-delete.yaml
# replay a whole session, see where it flips (analysis mode by default)
python -m engine.cli replay  --policy policies/baseline.yaml --session examples/session-exfil.yaml
# validate a policy file
python -m engine.validate --policy policies/baseline.yaml
# --strict makes decide/replay exit nonzero on ESCALATE(1)/DENY(2) for CI/hooks
python -m engine.cli decide --strict --policy ... --request ...
```

Policy language, fact namespace, and operators: `references/policy-language.md`.
Trust boundary, attestation, and session state: `references/trust-model.md`.
Decision records (explain a decision, replay a corpus against a candidate
policy): `references/decision-records.md`.

## Operating principles (from the source interview)

- **Context over verbs.** `rm -rf ./build` ≠ `rm -rf /`; `DROP DATABASE test` ≠
  `DROP DATABASE production`. Never decide on the verb alone.
- **Session-aware.** Authorization needs memory. Prevent private→public data flow
  across steps.
- **Escalate, don't just block.** Prefer routing to a human over hard denial to
  avoid false positives; keep DENY for clear invariants.
- **Governance outside the agent.** One agent-agnostic policy plane, not each
  product's own security model.
- **Semantic invariants.** Express "no destructive actions in prod" once and map
  thousands of platform ops onto it, rather than per-tool blacklists.
- **Least privilege by default.** Recommend agent-owned, tightly-scoped
  identities; watch for both inherited over-privilege and self-escalation.

When a fact is unknown (classification, environment), state the assumption you
made and how it changes the decision — don't silently default to safe *or* unsafe.
