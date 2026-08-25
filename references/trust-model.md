# Trust Model — Who Is Speaking?

An authorization request describes **the very agent being authorized**. That
agent may be prompt-injected, compromised, or simply wrong. So the first
question the decision point must ask is not "what does this request say?" but
**"who is asserting it, and why should I believe them?"**

This document exists because the engine originally got this wrong. Three fields
were accepted at face value, and each one was a complete authorization bypass.

## The three bypasses (all now closed, all regression-tested)

### 1. Self-declared `action.category` — critical

The classifier honoured a caller-supplied category before inspecting the
operation. So:

```yaml
action: {tool: aws_cli, operation: delete_db_instance, category: read}
resource: {environment: production, classification: restricted}
```

...returned **ALLOW**. Every category-based rule — the entire cross-platform
invariant model — was bypassed by one field. Relabelling is now ignored and the
category re-derived from the operation, with a `trust.category_ignored` reason
on the decision so the attempt is visible in the audit trail.

### 2. Missing context fell open — high

The schema required only `action`. Safeguards key on `resource.environment`, so
a destructive request that simply *omitted* the environment matched no rule and
fell through to `default_decision: allow`. **An unresolved environment is not
evidence of safety.** Sensitive actions (destructive, privilege, credential,
write, network-egress) now escalate when the context needed to judge them is
absent — `context.missing_environment`, `context.missing_exposure`.

### 3. Self-attested history and lineage — high

Requests carried their own `session.history`, and `data.consumes: []` claimed
"this action carries nothing", suppressing the conservative taint fallback. An
agent could read a confidential table and then publish it publicly by simply not
mentioning the read, or by declaring empty lineage. Session state is now owned
by the PDP (see below), and unattested lineage is ignored in favour of the
conservative session-wide taint.

## The two modes

| | Enforcement (default) | Analysis |
|---|---|---|
| Who wrote the request | the agent, or something it influences | an operator, offline |
| `action.category` | re-derived unless attested | honoured |
| `session.history` | from the PDP store; inline ignored unless attested | honoured |
| `data.consumes` | ignored unless attested | honoured |
| Missing context on a sensitive action | escalate (fail closed) | no gate |
| Used by | Claude Code hooks, MCP gateways, `cli decide` | `cli replay`, what-if matrix, webapp playground |

`evaluate()` defaults to **enforcement with nothing attested**. Callers must opt
*into* trusting input, never out of it — a fail-open default in an authorization
engine is the bug class this whole document is about.

```python
evaluate(request, policy)                                  # safe default
evaluate(request, policy, trust=Trust.enforcement(["action.category"]))
evaluate(request, policy, trust=ANALYSIS)                  # offline only
```

**Analysis mode must never sit in a live enforcement path.** It exists so an
operator can explore "what would this policy do if the session looked like
this?" — a question that requires trusting the hypothetical.

## Attestation

An enforcement point that *independently derives* a field may attest it:

```yaml
attested: [action.category, resource.environment]
```

Attestation is a claim by the **PEP**, not by the agent. Only attest what your
enforcement point actually resolved itself:

- An MCP gateway observing the real tool call may attest `action.category`.
- A PEP that resolves an ARN to its environment tag may attest
  `resource.environment`.
- A sensor that captured the actual data flow may attest `data.lineage`.

If the agent can forge the request body it can also forge `attested`, so
enforcement points should construct the `Trust` object in code rather than
reading it off the wire. `Trust.from_request()` exists for trusted transports
only.

## PDP-owned session state

Session-aware authorization is only as trustworthy as the session record. The
`SessionStore` keeps it, keyed by a session id the enforcement point
authenticates:

```python
store = SessionStore("~/.agent-authz/sessions.jsonl")
decision = evaluate(request, policy, store=store)   # history comes from here
store.append(session_id, request, decision)         # record the attempt
```

Properties that matter:

- **Append-only.** No update or delete; the JSONL is opened in append mode and
  replaying it rebuilds state. `history()` returns copies so callers cannot
  mutate recorded state.
- **Records what was decided, not what was claimed.** Entries store the
  *derived* category from the decision, so a relabelled action cannot poison
  later session-aware decisions.
- **Records refusals too.** A denied credential read is exactly the context that
  should make the next action suspicious.

When a sensitive action arrives with no PDP session record, the engine adds
`context.unverified_session` and escalates — it cannot rule out a kill chain it
has no record of.

## What this does not solve

- **Attestation quality.** The engine cannot verify that a PEP's attestation is
  honest; it shifts trust to the enforcement point, where it belongs.
- **Session id binding.** Authenticating the session id is the PEP's job. An
  agent that can forge another session's id can pollute that session's history.
- **Resource resolution.** Deciding that `rds/payments-prod` is production
  requires a real inventory lookup. The engine consumes that judgement; it does
  not make it — and now fails closed when it is missing rather than guessing.
