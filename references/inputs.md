# Ingesting Agent Inputs

`/analyze-agent` and `/generate-policy` consume real configuration. This maps
each input onto the engine's fact model so you know what to extract.

| Input | What to extract | Maps to |
|---|---|---|
| **Claude / Codex / Cursor config** | which agent, allowed tools, hooks, permission mode | `principal.agent`, capability inventory |
| **MCP server list** | connected servers, transport, auth | capability inventory, egress surface |
| **MCP tool definitions** | tool name + operation + input schema | `action.tool`, `action.operation`, args → resource hints |
| **OAuth scopes** | granted scopes per provider (e.g. `gmail.send`, `drive.readonly`) | capability → category (send = network-egress, delete = destructive) |
| **AWS IAM policy** | `Action`, `Resource`, `Effect`, conditions | category via classifier; `resource.environment`/`id` from ARNs/tags |
| **Kubernetes RBAC** | verbs (`delete`, `create`), resources, namespaces | category from verb; `resource.environment` from namespace |
| **GitHub permissions** | repo/org scopes, `contents:write`, `admin` | category; `resource.environment` from repo/branch protection |
| **API schemas (OpenAPI)** | methods + paths | `POST/DELETE` → write/destructive; path → resource type |
| **Agent traces / logs** | ordered tool calls with args + results | `session.history` for `/analyze-session` |
| **eBPF / OTel telemetry** | syscalls, exec, file, network events | session steps; `exec`/file-delete → categories |
| **Architecture diagrams** | trust boundaries, data stores, sinks | `resource.classification`/`exposure`, enforcement points |

## Turning a capability into a category

Use `engine/classifier.py` on the real operation name, then **verify** — the
classifier is heuristic. Assign the resource attributes it cannot know:

- `environment` — from ARN/tag/namespace/branch, or ask.
- `classification` — from data catalog, table/bucket naming, or ask. Default to
  `internal` and *say so* if unknown.
- `exposure` — is writing here visible publicly? Slack public channel, public S3
  bucket, public repo, external email → `public`.

## Minimal request you can always build

Even with sparse inputs, you can decide on a single action:

```yaml
principal: {agent: claude-code, identity_model: user-inherited}
action:    {tool: aws_cli, operation: delete_db_instance}
resource:  {type: database, environment: production, classification: restricted, exposure: private}
session:   {history: []}
```

State every attribute you had to assume and how a different assumption would flip
the decision.
