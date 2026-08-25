# The 5-Level Reasoning Model

Every authorization question about an agent decomposes into five levels. The
engine encodes them as facts; you supply the judgment that fills the facts in.

```
Human → Agent → Tool → Action → Resource → Data
                 (each layer may need its own security semantics)
```

## Level 1 — Identity

Traditional access control is `User → Permission → Resource`. Agents insert a new
principal, so attribution and authority split apart.

| Question | Why it matters |
|---|---|
| Who is the human? | Attribution, accountability, approver routing. |
| Which agent is acting? | Different agents have different blast radius. |
| Whose identity does the agent use? | Determines the two failure modes below. |
| Is delegation explicit and scoped? | Implicit delegation = uncontrolled scope. |

**Two identity models (both imperfect):**

- **Agent-owned identity** — start tightly scoped → smaller blast radius. Risk:
  the agent's privileges may diverge from the human's, enabling **privilege
  escalation** (an agent doing what the user could not). The engine flags
  `agent-owned` identities performing privilege changes.
- **User-inherited identity** — clean attribution ("was it Alice or Alice's
  agent?"). Risk: the agent inherits the human's **over-privilege**, so 100 human
  permissions × no judgment × machine speed = large blast radius.

## Level 2 — Capability

Enumerate what the agent can actually invoke: tools, MCP servers, APIs,
credentials, and the operations each exposes (read/draft/send/delete/search…).
The gap between *granted* and *needed* capability is the over-permissioning to
report. SaaS apps rarely offer micro-granular scopes ("read selected emails,
draft, but never send externally or delete"), so capability at this level is
usually coarser than you want — note where.

## Level 3 — Resource

Never authorize a bare verb. `agent → delete` is meaningless;
`agent → delete → production DB` and `agent → delete → local build dir` are
opposite decisions. The resource attributes the engine uses:

- `environment`: `local < development < staging < production`
- `classification`: `public < internal < confidential < restricted`
- `exposure`: `private < internal < public` (the audience of a **write** sink)

## Level 4 — Data

Track the sensitivity of data as it moves. The dangerous pattern is a
**classification-lowering transition**:

```
restricted DB → agent reads → agent summarizes → public Slack channel
```

Neither the read nor the write is individually forbidden; the **flow** is. The
engine's built-in data-flow analyser detects confidential-or-higher reads
reaching a public sink within one session.

## Level 5 — Session history

Authorization needs memory. Model the session as a state machine:

```
S0 --read(private DB)--> S1 --transform--> S2 --write(public)--> Policy Engine
                                                                  → ALLOW / ESCALATE / DENY
```

The decision depends on **state**, not just the final action. A canonical kill
chain the engine scores highly:

```
read credential → enumerate resources → assume role → access production → destroy
```

The final `destroy` might look routine in isolation; in context it is the tail of
an escalation. The engine models the session three ways, blunt to precise:

1. **High-water marks** — `accessed_credentials`, `performed_privilege_escalation`,
   `touched_production`, `read_max_classification`, `write_max_exposure`. Simple
   and conservative: one confidential read taints the rest of the session.
2. **Taint lineage** — when steps label their outputs (`data.produces`) and
   inputs (`data.consumes`), taint propagates transitively through those labels
   and `flow.source_classification` reflects only what *this* action consumed.
   This is what separates "published the changelog summary" from "published the
   customer summary" in a session that read both.
3. **Ordered sequences** — `category_sequence` preserves order, so policy can
   match `[credential, privilege]` as a pattern rather than two independent
   booleans. Order is often what makes a chain dangerous.

Plus **velocity**: with timestamps on the trace, `duration_seconds`,
`actions_per_minute` and `destructive_last_60s` let policy see machine speed
directly — the second broken human assumption, made matchable.

Prefer the precise signals in policy (`flow.source_classification` over
`read_max_classification`) — they degrade gracefully to the blunt ones when the
trace lacks lineage or timing, so you lose nothing and gain far fewer false
positives when the data is there.

## The decision ladder

Prefer graduated response over binary block/allow:

```
low risk       → ALLOW
medium risk    → ESCALATE (user approval)
high risk      → ESCALATE (security approval)
critical / red-line → DENY
```

Human-in-the-loop is a feature, not a failure: security teams tolerate
escalation far better than false-positive hard blocks.

## The output is a decision, not a vibe

Don't emit "Risk: HIGH." Emit a structured policy decision — `decision`,
`risk{score,level}`, `principal`, `action`, `resource`, `matched_rules`,
`reasons[]`, and (for escalate) an `approver`. That is what `engine/` produces
and what makes this an authorization system rather than a security opinion.
