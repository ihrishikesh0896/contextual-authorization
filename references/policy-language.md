# Policy Language Reference

A policy is a YAML document with a version, optional metadata, a
`default_decision`, and an ordered list of `rules`. The engine flattens each
request into a **fact namespace**, evaluates every rule's `match` against it, and
combines the matches into one decision.

## Document shape

```yaml
version: 1
metadata:
  name: my-agent-policy
  description: ...
  owner: security@example.com
default_decision: allow        # allow | escalate | deny  (when nothing matches)
rules:
  - id: unique-rule-id         # required, unique
    description: human text     # shown as a reason
    priority: 100               # higher = considered first for approver selection
    risk: 40                    # risk weight added when this rule fires (0-100)
    decision: escalate          # allow | escalate | deny
    approver: security          # for escalate: user | security
    match:                      # all conditions AND together
      action.category: destructive
      resource.environment: production
```

## How rules combine

1. Every rule whose `match` fully holds is collected.
2. If **no** rule matches, `default_decision` applies (it is a fallback, not a
   floor). This is what makes a least-privilege posture work: set
   `default_decision: escalate` and add ALLOW fast-paths for the agent's
   legitimate workflow.
3. If rules match, the final decision is the **most restrictive** among them
   (`deny > escalate > allow`). There is no allow-override: an allow rule can
   never defeat a matched escalate/deny rule, so you cannot accidentally punch
   a hole in a red line.
4. If the result is `escalate`, the `approver` comes from the highest-`priority`
   matching escalate rule.
5. `risk` weights from matched rules add to the base risk score (capped at 100).
   `deny` floors the score at 80, `escalate` at 45.

## The fact namespace

`match` keys are dotted fact paths. Available facts:

| Fact | Values |
|---|---|
| `principal.human` | string |
| `principal.agent` | string |
| `principal.identity_model` | `user-inherited` \| `agent-owned` \| `unknown` |
| `action.tool` | string |
| `action.operation` | string |
| `action.category` | `read` `write` `destructive` `execute` `privilege` `network-egress` `credential` `unknown` (derived by the classifier) |
| `resource.type` | string |
| `resource.id` | string |
| `resource.environment` | `local` `development` `staging` `production` |
| `resource.classification` | `public` `internal` `confidential` `restricted` |
| `resource.exposure` | `private` `internal` `public` |
| `data.classification` | same as resource.classification |
| `session.length` | int |
| `session.categories` | list of categories seen earlier (unordered) |
| `session.category_sequence` | list of categories **in order** — for kill-chain patterns |
| `session.accessed_credentials` | bool |
| `session.touched_production` | bool |
| `session.performed_privilege_escalation` | bool |
| `session.read_max_classification` | highest classification read so far (blunt high-water mark) |
| `session.write_max_exposure` | widest sink written so far |
| `session.duration_seconds` | float, `null` without timestamps |
| `session.actions_per_minute` | float, `null` without timestamps |
| `session.destructive_last_60s` | int — destructive actions in the trailing 60s window |
| `flow.source_classification` | classification of the data **this action carries** (lineage-aware — see below) |
| `flow.lineage_declared` | bool — whether the action declared `data.consumes` |
| `context.<k>` | caller-supplied passthrough |
| `resource.labels.<k>` | caller-supplied resource labels |

## Condition operators

A `match` value can be:

| Form | Meaning | Example |
|---|---|---|
| scalar | equality | `resource.environment: production` |
| list | any-of (membership) | `resource.environment: [staging, production]` |
| `"*"` | field is present / non-null | `principal.agent: "*"` |
| `">=v"` `">v"` `"<=v"` `"<v"` | ordinal comparison | `session.read_max_classification: ">=confidential"` |
| `"=v"` `"!=v"` | string (in)equality | `resource.type: "!=cache"` |
| `"~regex"` | regex search | `resource.id: "~prod-.*"` |

Ordinal operators (`>`, `>=`, `<`, `<=` without `~`/`=`) work on the ordinal
fields (`classification`, `environment`, `exposure` and their `session.*`/`flow.*`
counterparts) and, as plain numeric comparisons, on the numeric facts
(`session.length`, `session.duration_seconds`, `session.actions_per_minute`,
`session.destructive_last_60s`). `python -m engine.validate` flags misuse.

Unknown/missing ordinal values rank *below* the lowest rung, so an unclassified
resource never accidentally satisfies a `>=` guard — fail safe, not open.

### Matching list-valued facts

`session.categories` and `session.category_sequence` hold lists, so conditions
mean something slightly different:

| Fact | Condition | Meaning |
|---|---|---|
| `session.categories` | scalar | did the session *ever* do this? `session.categories: credential` |
| `session.categories` | list | **subset** — all listed categories occurred, any order |
| `session.category_sequence` | list | **ordered subsequence** — these categories occurred in this order, gaps allowed |

So `session.category_sequence: [credential, privilege]` matches a session that
read a secret, listed some roles, *then* assumed a role — but not one that
assumed a role before touching credentials. That is how you express kill chains
where order is what makes the pattern dangerous.

## Built-in analysis (always on)

Independent of the rules, the engine runs a data-flow check: if
`flow.source_classification` is `confidential`+ and the current action writes to
a `public`-exposure sink, it escalates (at minimum) with a
`dataflow.private_to_public` reason. Add a `deny` rule (see
`policies/baseline.yaml → exfil-confidential-to-public`) to harden it.

## Taint lineage — precise data flow

`flow.source_classification` answers "how sensitive is the data *this action is
carrying*?" It has two modes:

* **Lineage declared.** A step labels its output with `data.produces`, and a
  later step declares its inputs with `data.consumes`. The engine propagates
  taint transitively through those labels, so the fact reflects only what this
  action actually consumed.
* **No lineage.** Falls back to `session.read_max_classification` — the blunt
  high-water mark, where any confidential read taints everything after it.

This matters because the fallback produces false positives, and false positives
are what get authz systems switched off. Example: an agent reads a confidential
customer table *and* a public changelog, then publishes changelog-derived
release notes. The high-water mark denies that post; lineage allows it and still
denies a post derived from the customer rows. See
`examples/session-taint-lineage.yaml`.

```yaml
# step 1 — read confidential data, label the output
data: {classification: confidential, produces: customer-rows}
# step 3 — derive from a *different*, public source
data: {consumes: [changelog], produces: release-notes}
# step 4 — publishing release-notes is fine; publishing customer-rows is not
data: {consumes: [release-notes]}
```

`consumes: []` means "explicitly carries nothing"; omitting `consumes` means
"lineage unknown" and gets the conservative fallback.

## Velocity — machine speed as a signal

Half the threat model is that agents act at machine speed, so when trace steps
carry a `timestamp` (epoch seconds or ISO 8601), the engine derives rate facts.
`session.destructive_last_60s` counts destructive actions in the trailing
minute — a burst no careful human workflow produces:

```yaml
- id: destructive-burst
  decision: escalate
  approver: security
  match:
    action.category: destructive
    session.destructive_last_60s: ">=2"
```

Without timestamps these facts are `null`/`0` and such rules simply never fire,
so adding them is safe for traces that lack timing.

## Validating

```bash
python -m engine.validate --policy policies/my-policy.yaml
```

Catches duplicate ids, bad decisions, unknown fact paths (typos), ordinal
operators on non-ordinal fields, and out-of-domain comparison values.
