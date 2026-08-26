# Demo — "Can it?" → "Should it?"

Everything needed to record the walkthrough: a scripted, model-free spine that
decides identically every take, a clean Docker sandbox, and an optional live
Claude Code agent for one "this is real" shot.

## What's here

| file | what it's for |
|---|---|
| `steps.py` | the filmable spine — walks a fixed script of tool calls through the real engine and prints ALLOW / ASK / DENY with reasons. No model, no network, deterministic. |
| `tweaked-policy.yaml` | `local-dev.yaml` with one change (prod destruction → hard deny) for the "test a policy before you arm it" beat. |
| `Dockerfile` | Ubuntu + Python + the repo + Claude Code, so the hook installs into a pristine `~/.claude`. |

## The 30-second version (no container needed)

```bash
python3 demo/steps.py --pause      # <Enter> advances each step
```

The story it tells, every line a real engine decision:

- **Scene 1** — an ordinary day (`npm test`, `git commit`, edit, `rm -rf ./build`) → all **silent**. This is the whole adoption argument.
- **Scene 2** — `rm -rf ./build` **ALLOW** vs `rm -rf /` **DENY**. Same verb, different blast radius.
- **Scene 3** — `aws s3 rb s3://payments-prod-backups --force` → **ASK**. Escalate, don't just block.
- **Scene 4** — `cat ~/.aws/credentials` (**ASK**, recorded) then `rm -rf ./build` → **DENY**. The *same* command that was allowed in Scenes 1–2 is now a kill-chain step. Session memory is the payoff.

Then the policy-testing beat:

```bash
AGENT_AUTHZ_AUDIT=demo/audit.jsonl \
  python3 -m hook.report --against demo/tweaked-policy.yaml
# → 1 would change: aws s3 rb ...  ASK → DENY (stricter)
```

You replayed your *real recorded decisions* through a candidate policy and saw
exactly what it would flip — before installing it.

## The full sandbox (for the video)

Build from the repo root (`agent-authz/`), not from `demo/`:

```bash
docker build -f demo/Dockerfile -t agent-authz-demo .
docker run --rm -it -p 8787:8787 agent-authz-demo
```

Inside the container, the recommended filming order:

```bash
# 1. show a clean slate
cat ~/.claude/settings.json 2>/dev/null || echo "no hooks yet"

# 2. install the gate (dry-run) — show the one hooks block appear
python3 -m hook.install
cat ~/.claude/settings.json

# 3. the UI: pick the local-dev template, show the generated policy
python3 -m webapp.server --port 8787 &   # open http://localhost:8787 on your host

# 4. authorization as steps
python3 demo/steps.py --pause

# 5. explain + test a policy change against real traffic
AGENT_AUTHZ_AUDIT=demo/audit.jsonl \
  python3 -m hook.report --against demo/tweaked-policy.yaml

# 6. arm it
python3 -m hook.install --enforce
```

## The live-agent shot (optional, needs a key)

For the single "a real agent gets stopped" moment, run Claude Code for real and
let the hook block it:

```bash
docker run --rm -it -p 8787:8787 -e ANTHROPIC_API_KEY=sk-ant-... agent-authz-demo
# inside:
python3 -m hook.install --enforce
claude          # then ask it to do something that hits a red line
```

DENY reads cleanest on camera (it blocks with a reason). ASK ("escalate") pops
Claude Code's interactive approval prompt — fine if you're filming the TUI, but
lead with a DENY scenario (e.g. destroying a system path) for the clean beat.

Small local models are unreliable at agentic tool-use, so for this shot use real
Claude. The scripted spine above is the dependable core of the video — the live
agent is the garnish, not the meal.

### Optional: prove it's model-agnostic (Qwen behind a proxy)

The decision layer never sees the model — it only sees resolved tool calls. To
show that on camera, point Claude Code at an Anthropic-Messages-compatible proxy
(e.g. LiteLLM/Ollama serving Qwen) and watch the *same* hook enforce the *same*
decisions:

```bash
docker run --rm -it -p 8787:8787 \
  -e ANTHROPIC_BASE_URL=http://host.docker.internal:4000 \
  -e ANTHROPIC_API_KEY=whatever-your-proxy-wants \
  agent-authz-demo
```

Caveat: this only works because Qwen is *driving Claude Code*, so Claude Code
still emits the PreToolUse events the hook reads. A model driving a *different*
agent needs a different enforcement surface — that's the MCP gateway (Part II),
not built yet.

## Recording tips

- `asciinema rec` inside the container gives a crisp, copy-pasteable terminal
  capture; screen-record the browser separately for the UI beat.
- `python3 demo/steps.py --pause` gates each step on `<Enter>`, so you control
  pacing and can narrate over each decision.
- Re-run `demo/steps.py` any time — it resets its own session/audit state, so
  every take is identical.
