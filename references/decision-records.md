# Policy Decision Records (PDR)

Once the engine stops advising and starts *enforcing*, two questions become
first-class:

1. **"Why did you block me?"** — an enforced decision has to be explainable after
   the fact, from a record, without re-running anything.
2. **"Would this policy change have flipped any of my real decisions?"** — before
   arming a new or tuned policy, you need to know what it does to *actual traffic*,
   not to hand-written test cases.

A **Policy Decision Record** answers both. Every decision the engine makes is
written as one, by `engine/pdr.py`. It is the normalized contract every
enforcement point emits — the Claude Code hook today, an MCP gateway or eBPF
sensor tomorrow — so the policy plane never has to care where a signal came from.

## Shape

```jsonc
{
  "pdr_version": 1,
  "id": "c929c24918cdf081",        // stable short id, for "see PDR c929…"
  "ts": 1787569159.37,
  "mode": "dry-run",               // or "enforce"
  "enforcement_point": "claude-code-hook",
  "session": "…",

  "principal": { "human", "agent", "identity_model" },
  "action":    { "tool", "operation", "semantic_category" },
  "resource":  { "type", "id", "environment", "classification", "exposure", "labels" },

  "decision": {
    "outcome": "escalate",                 // allow | escalate | deny
    "risk": { "score": 100, "level": "critical" },
    "approver": "security",
    "matched_rules": ["prod-destructive"],
    "reasons": [ { "code", "message", "weight", "rule" }, … ]
  },

  "evidence": {
    "facts":  { … },                       // the EXACT fact namespace matched on
    "floors": { "dataflow": false, "context_gaps": false }
  },

  "versions": { "engine": "0.1.0", "policy": 1 }
}
```

### Why `evidence` is the important part

`decision` explains the outcome to a human. `evidence` makes the outcome
**reproducible by a machine**:

- **`evidence.facts`** is the same flat namespace the rule matcher saw
  (`resource.environment`, `session.category_sequence`, `flow.source_classification`,
  …). Nothing about the decision's rule-matching depends on anything outside it.
- **`evidence.floors`** captures the two escalations that do *not* come from a
  policy rule and therefore aren't recoverable from the rules alone:
  - `dataflow` — the built-in private-data → public-sink analysis fired.
  - `context_gaps` — a sensitive action lacked the context to be judged, so the
    engine failed closed (missing environment/exposure, or an unverified session).

Together they let `replay_pdr(pdr, policy)` recompute the outcome deterministically:
sort the policy's rules by priority, take the most-restrictive matched decision
(policy default as fallback), then re-apply the recorded floors. Risk scoring is
not recomputed — replay answers *what the decision would be*, which is all corpus
replay needs.

> Replay reproduces rule-matching + escalation floors exactly. It does **not**
> re-run the resolver or the session analyser — those already happened when the
> record was written, and their outputs are frozen in `evidence`. So replay tells
> you how a *policy* would treat traffic; it will not retroactively change how a
> command was *resolved*.

## The two ways it's used

**Explain** — a PDR is self-contained. Given `id`, you can show the principal, the
resolved resource, the matched rules, and every weighted reason, tied to the exact
`engine` and `policy` versions that produced it.

**Replay a corpus against a candidate policy** — the tuning loop that gates
arming:

```bash
python -m hook.report --against policies/local-dev-v2.yaml
```

This replays every recorded decision through the candidate and prints only the
**flips**, split into *stricter* (would now gate something previously allowed) and
*looser* (would now allow something previously gated — flagged, because that is
how you accidentally open a hole). Replaying through a policy's own version must
report **zero** changes; that self-consistency is a regression test
(`tests/test_pdr.py`).

Records written before PDRs existed (the old thin audit format) carry no
`evidence` and are skipped by replay rather than guessed at (`is_replayable()`).

## Versioning

- `versions.engine` (`ENGINE_VERSION` in `engine/model.py`) — bump on any change
  to decision semantics.
- `versions.policy` (`Policy.version`) — the version of the policy that decided.
- `pdr_version` — bump when the record shape changes in a way consumers must
  notice.

A PDR is thus reproducible against the exact engine + policy that produced it, and
comparable against any other policy you're considering.
