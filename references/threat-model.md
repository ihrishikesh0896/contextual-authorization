# Agent Threat Model

## The one-sentence problem

The security problem with AI agents is not that they are intelligent — it is that
**non-judgmental, machine-speed software is being handed permissions designed for
humans**, against production systems that are already massively over-permissioned.

## The blast-radius chain

```
LLM → Agent → Tools → Identity → Permissions → Production systems/data → Blast radius
```

The critical control point is **not the model**. It is the **authorization
boundary** between the agent and the resources it can affect. A model alone on a
laptop is low-risk; the danger begins when it is connected to AWS, GitHub, Slack,
Gmail, Google Drive, databases, and production infrastructure.

## Two broken assumptions

Human access control silently relied on two properties agents lack:

1. **Judgment** — humans understand consequences, fear being fired / sued, and
   don't usually try to destroy systems. Agents hallucinate, misunderstand, can
   be manipulated (prompt injection), discover credentials, and pursue goals
   relentlessly.
2. **Limited speed** — a human performs a bounded number of actions before
   someone notices. An agent acts at machine speed.

```
Human: 100 perms × judgment × human speed        = manageable risk
Agent: 100 perms × no judgment × machine speed    = massive blast radius
```

## Primary threats

| Threat | Mechanism | Control the engine supports |
|---|---|---|
| **Prompt injection → action** | Malicious content in a tool result steers the agent into a harmful action. | Context/session-aware authz; escalate high-impact actions regardless of "intent". |
| **Credential-driven kill chain** | `read secret → enumerate → assume role → reach prod → destroy`. | `session.accessed_credentials` + `destructive-after-credentials` deny. |
| **Privilege escalation** | Agent-owned identity grants itself scope the human lacks. | `agent-self-privilege` escalate on `identity_model: agent-owned`. |
| **Data exfiltration** | Private/confidential data read, then written to a public sink. | Built-in data-flow analysis + `exfil-confidential-to-public`. |
| **Over-privilege inheritance** | User-inherited identity carries human over-permissioning to a machine-speed actor. | Capability audit (`/analyze-agent`); least-privilege policy generation. |
| **Destructive blast** | `rm -rf /`, `DROP DATABASE production`, `terraform destroy`. | Semantic `destructive` category × production/context gating. |
| **Context confusion** | Same verb, catastrophic vs benign target. | Resource-level (env, classification) matching, never verb-only. |

## Why verb-level rules fail

```
rm -rf ./build              → normal
rm -rf /                    → catastrophic
DROP DATABASE test          → normal
DROP DATABASE production    → catastrophic
```

Same action, opposite decision. The action alone can never determine danger; you
need **who + which agent + which tool + which action + which resource + which
data + what context + what happened before**.

## Why telemetry is not enough

Everyone can increasingly collect telemetry (eBPF, endpoint agents, proxies,
browser extensions, hooks). "What did the agent do?" is becoming easy and is
table stakes. The unsolved, higher-value question is **"should the agent have
been allowed to do it?"** — a contextual authorization decision, not a log line.
This skill targets that question.

## Identity-model tradeoff (pick deliberately)

```
Agent-owned identity   → small blast radius, BUT privilege-escalation risk
User-inherited identity → clean attribution, BUT inherits human over-privilege
```

Neither is complete. Default recommendation: **agent-owned, least-privilege
identities with explicit scoped delegation**, plus session-aware authz to catch
escalation — and human-in-the-loop for the ambiguous high-impact middle.
