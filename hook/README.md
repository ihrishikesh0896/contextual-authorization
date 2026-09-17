# agent-authz hook — enforcement for Claude Code

This turns the engine from an analyzer into an actual gate. It runs on every
tool call Claude Code makes, resolves what the call would touch, asks the
engine, and can block or prompt before the action happens.

## Install

```bash
cd agent-authz
python -m hook.install          # DRY-RUN: logs decisions, changes nothing
# restart Claude Code
```

Run in dry-run for a few days of real work, then:

```bash
python -m hook.report --noise   # what would have interrupted you?
# tuned the policy? replay your REAL recorded traffic through it before arming:
python -m hook.report --against policies/local-dev.yaml   # which decisions flip?
python -m hook.install --enforce   # arm it
```

Every decision is logged as a **Policy Decision Record** — a reproducible,
explainable record carrying the exact evidence it was decided on. That is what
makes `--against` exact: it replays your real decisions through a candidate
policy and shows only the flips (stricter vs looser), so you never arm a policy
change without knowing what it does to real traffic. See
[`../references/decision-records.md`](../references/decision-records.md).

Uninstall any time: `python -m hook.install --uninstall`. Your existing hooks
and settings are preserved, and a timestamped backup is written on every change.

## Persistent daemon (optional, ~2× faster)

By default each tool call spawns a fresh Python process that imports the engine
and parses the policy — about **83 ms**. Run the daemon and that drops to
**~47 ms**: the policy is parsed once and held warm, and the hook becomes a thin
Unix-socket client.

```bash
python -m hook.daemon           # foreground; Ctrl-C to stop
# (or run it under launchd/systemd/tmux to keep it alive)
```

That's the whole setup — the hook finds the daemon on
`~/.agent-authz/authz.sock` automatically. **If the daemon isn't running, the
hook silently decides in-process instead**, so nothing breaks; the daemon is an
optimization, not a dependency. Force in-process with `AGENT_AUTHZ_NO_DAEMON=1`.

The daemon is a **PDP runtime, not the policy plane**: it loads the policy files
(and hot-reloads them when you edit them — no restart to tune) and serves
decisions. Whether to *act* on a decision (dry-run vs enforce) is sent per
request by the hook, so arming stays a client concern and the same daemon can
serve other enforcement surfaces (an MCP gateway, an eBPF sensor) unchanged. The
socket is created `0600` (owner-only) — it is a decision oracle, not for sharing.
Decisions are identical whether they come from the daemon or the in-process
fallback; `tests/test_daemon.py` pins that equivalence.

## Is it actually working? (`hook.verify`)

A gate that fails silently is worse than no gate, because you believe you are
covered. This has happened here for real: a hook installed with an interpreter
that lacked PyYAML crashed on every call, failed open by design, and nothing said
so — enforcement was zero for days while the install looked perfect.

```bash
python -m hook.verify              # exit 0 = healthy, 1 = unhealthy (use it in cron)
python -m hook.verify --record     # record the current control plane as trusted
python -m hook.verify --full-audit # also verify the audit chain from genesis
```

It checks the chain the way an attacker's action travels it, rather than asking
each piece if it feels fine:

1. hook registered in `~/.claude/settings.json`, and armed?
2. does the **exact recorded command** run, with that interpreter and its deps?
3. does a canary `rm -rf /` really come back **DENY** through it?
4. does the policy load; is the resource map present?
5. has it been **failing open** recently (errors in the audit log)?
6. has the control plane changed since the manifest was recorded?
7. has a past decision in the audit trail been edited, deleted, or reordered?
   (windowed to the last 200 records by default; `--full-audit` checks the
   whole file from the first record)

## Self-protection

The agent runs as you, so the policy governing it is a file it could edit. Two
defences:

- **Prevention** — the `self-protection-control-plane` rule refuses any *mutation*
  of `~/.agent-authz/*` or the hook entry in `~/.claude/settings.json` (writes,
  deletes, shell redirects, `sed -i`). Reads stay allowed, because explaining the
  policy is legitimate. If your active policy lives elsewhere, add its path to
  that rule.
- **Detection** — `--record` stores SHA-256 hashes of the control-plane files;
  `verify` reports drift, and every decision record carries a short
  `versions.config` fingerprint so a policy change between two decisions is
  visible in the audit trail. The audit trail itself is hash-chained — each
  record commits to a SHA-256 of the one before it — so editing, deleting, or
  reordering a past decision breaks the chain the next record already
  committed to, and `verify` reports exactly where.

**Honest limitation:** same-user integrity is tamper-*evident*, not
tamper-*proof* — a determined process running as you could rewrite the manifest,
or replace the whole audit log with a freshly-chained fake, and either would
verify clean in isolation. What the chain defeats is a *partial* edit (fix one
line, forget the trailing chain) or a rewind to a prior state (truncating the
tail is caught only by comparing against a hash recorded elsewhere — shipping
the log off-box, or a scheduled `verify` run that remembers the last-seen
hash). Real isolation needs a separate uid, a root-owned manifest, or a
remote PDP.

## What it does

| Engine decision | Claude Code behaviour |
|---|---|
| ALLOW | nothing emitted — the normal permission flow applies unchanged |
| ESCALATE | `"ask"` — you approve or reject in the UI |
| DENY | `"deny"` — blocked, with the reason shown to Claude |

On ALLOW it deliberately stays silent rather than returning `"allow"`, because
returning `"allow"` would *bypass* Claude Code's own permission prompts. This
hook adds a gate; it never removes one.

## The design constraint: silence

Blocking `rm -rf /` is easy. Staying quiet through a normal day is what decides
whether the tool survives — a gate that prompts on `npm test` gets uninstalled,
and an uninstalled gate stops nothing. So the resolver works hard to resolve
ordinary work confidently:

```
rm -rf ./build        → path_scope=repo, scratch=true   → ALLOW, silent
rm -rf /              → path_scope=system               → DENY
cat ~/.aws/credentials→ classification=restricted       → ASK
aws s3 rb s3://…-prod → environment=production          → ASK/DENY
npm test / git commit / Edit src/*.ts                   → ALLOW, silent
```

`rm -rf ./build` and `rm -rf /` are both `environment: local`, so environment
alone cannot separate them. The distinguishing signal is
`resource.labels.path_scope` — `repo` | `repo-root` | `home` | `home-root` |
`system` | `external`.

## Tuning

When the resolver guesses wrong, correct it once in
`~/.agent-authz/resources.yaml` (see `resources.example.yaml`) rather than
living with the prompt:

```yaml
resources:
  - match: "customer-db"        # regex against the command/path
    environment: production
    classification: restricted
  - match: "production-notes"   # looks prod, isn't
    environment: development
```

The policy itself is `policies/local-dev.yaml`. Point elsewhere with
`AGENT_AUTHZ_POLICY=/path/to/policy.yaml`.

## Session awareness

Each action is recorded in a PDP-owned append-only store keyed by Claude Code's
`session_id`, so rules can see across tool calls within a session:

```
call 1:  cat ~/.aws/credentials   → ASK   (and recorded)
call 2:  rm -rf ./build           → DENY  (destructive-after-credentials)
```

The agent cannot edit this record — that is the whole point (see
`../references/trust-model.md`).

`session_id` is the caller's choice, though, and the caller is the agent — so
high-value context (a credential read, a confidential+ read) also carries
across a session reset for the same principal, for 30 minutes. Without this, a
fresh session id would erase call 1 above for free and call 2 would go
through: the resolver, not the policy, decided the outcome. Carryover is keyed
by `(human, agent)` — set once by the enforcement point, never by a tool call
— so it fades on its own and never crosses to a different OS user.

### Bounded, not append-forever

A daemon that runs for weeks doesn't keep every session it has ever seen: a
session untouched for 24h is evicted from memory (a resumed stale session just
re-verifies, which is fail-safe, not fail-open), and a single very long
session's history is compacted rather than kept raw past a few hundred
entries — folded into one synthetic step per action category it saw, in
order, which is enough for `session.category_sequence` kill-chain patterns
like `[credential, privilege]` to still fire no matter how long ago the
credential read was. The on-disk log gets rewritten to match once enough
staleness has accumulated, so `sessions.jsonl` doesn't grow forever either;
`store.compact()` does it on demand if you want it on your own schedule.

## Files and env vars

| | default | override |
|---|---|---|
| policy | `policies/local-dev.yaml` | `AGENT_AUTHZ_POLICY` |
| session store | `~/.agent-authz/sessions.jsonl` | `AGENT_AUTHZ_SESSIONS` |
| audit log | `~/.agent-authz/audit.jsonl` | `AGENT_AUTHZ_AUDIT` |
| resource map | `~/.agent-authz/resources.yaml` | `AGENT_AUTHZ_RESOURCES` |
| daemon socket | `~/.agent-authz/authz.sock` | `AGENT_AUTHZ_SOCKET` |
| mode | dry-run | `AGENT_AUTHZ_MODE=enforce` or `--enforce` |
| skip daemon | (use if present) | `AGENT_AUTHZ_NO_DAEMON=1` (force in-process) |

## Failure policy

If the hook itself errors it exits 0 silently and the action proceeds — a
crashed gate that blocks everything is worse than an open one. Errors are
recorded in the audit log; `python -m hook.report` surfaces the count. This is a
deliberate availability-over-security tradeoff appropriate for a laptop; a
server-side deployment should invert it.

## Known limits (MVP)

- Environment resolution is naming + `resources.yaml`, not a real cloud
  inventory lookup. Unknown stays unknown, and the engine asks a human.
- Command parsing is single-command; a compound `a && b` is judged by its
  most dangerous extracted path, not per-segment.
- Git remote visibility isn't resolved, so "is this repo public?" is left
  unknown rather than guessed.
