# Enforcement Points — Where the Decision Runs

Computing a decision is only half the system; the decision has to be **enforced**
somewhere the agent's action actually passes through. No single control point
sees the whole environment, so real deployments combine several.

## The governance plane sits *outside* the agent

Do not rely on Claude's, Cursor's, or Notion's own security model. Enterprises run
many agents; the important permissions are not the ones *inside* Claude but the
ones exercised **when Claude talks to Slack / GitHub / Gmail / AWS / databases**.
So the policy/governance plane must be **agent-agnostic** and external:

```
                 ┌──────────────────────────┐
                 │  Agent Governance Plane   │
                 │  identity · policy · risk │
                 │  context · session state  │
                 │  approval · audit         │
                 └────────────┬──────────────┘
                              │  (this skill's engine computes decisions here)
              ┌───────────────┼───────────────┐
              ↓               ↓               ↓
           Claude          Cursor          Custom / Copilot
              └───────────────┼───────────────┘
                              ↓
                   Tool / Resource AuthZ
                              ↓
             Slack · GitHub · AWS · Gmail · DB
```

## The three enforcement layers

Each sees only a slice; you usually need a combination.

| Layer | Mechanism | Sees | Blind to |
|---|---|---|---|
| **Browser** | Browser extension / DOM hooks | Browser-based agents, SaaS UI actions | Local processes, native API calls |
| **Endpoint** | eBPF / EDR / local sensor / CLI hook | Local coding agents, process/syscall/file activity, `exec` | Actions that never touch the endpoint (server-side SaaS) |
| **Network / Gateway** | MCP gateway, forward proxy, API gateway | Agent → tool/API traffic, MCP tool calls | Purely local actions that don't egress |

```
                 Agent Security
                        │
        ┌───────────────┼───────────────┐
        ↓               ↓               ↓
     Browser         Endpoint         Gateway
        │           eBPF / EDR          MCP
        └───────────────┼───────────────┘
                        ↓
                   Governance
                        ↓
                     AuthZ  (ALLOW / ESCALATE / DENY)
```

## Where this skill's engine plugs in

The engine is a **Policy Decision Point (PDP)**. Wire it behind whichever
**Policy Enforcement Points (PEPs)** you have:

- **Claude Code hook** — a `PreToolUse` hook builds a request and calls
  `engine.cli decide --strict`; exit 2 (DENY) blocks, exit 1 (ESCALATE) prompts.
- **MCP gateway** — intercept each tool call, map to a request, call the engine,
  and forward / hold-for-approval / reject based on the decision.
- **eBPF / endpoint sensor** — feed observed syscalls/exec as actions (with
  resource context resolved from the target) into the engine for local coding
  agents.
- **CI check** — run `replay --strict` over a proposed agent workflow trace so an
  unsafe trajectory fails the pipeline before it ships.

## Integrate, don't rebuild

Pragmatic rollout advice from the source interview:

1. **Get breadth first.** The ecosystem is fragmented; cover the largest useful
   portion of your agent fleet before going deep on any one layer.
2. **Plug into what you already have** — EDR, SIEM, DLP, IAM — rather than
   deploying yet another isolated endpoint agent. The engine emits structured
   JSON decisions (`--json`) precisely so they can flow into existing SIEM/audit.

The moat is not another telemetry collector; it is the **contextual decision
engine** sitting above the telemetry.
