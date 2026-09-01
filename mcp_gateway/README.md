# agent-authz MCP gateway

Protect **any** MCP-speaking agent — no changes to the agent, no changes to the
tool server. The gateway sits in the middle of the JSON-RPC stream and runs every
`tools/call` through the resource-protection model (`resources.yaml`) before it
reaches the real server. A denied call never executes; the agent gets an MCP tool
error explaining why.

```
agent (MCP client)  ──stdio──►  agent-authz gateway  ──stdio──►  real MCP server
                                        │
                                  resources.yaml  (same file the SDK + hook use)
```

## Wire it in

Point the agent at the gateway instead of the real server. Anywhere you have an
MCP server command, wrap it:

```jsonc
// before  (in your MCP client config)
{ "command": "npx", "args": ["@modelcontextprotocol/server-filesystem", "/data"] }

// after — the gateway launches the real server itself
{ "command": "python", "args": ["-m", "mcp_gateway.proxy",
    "--resources", "/path/to/resources.yaml",
    "--", "npx", "@modelcontextprotocol/server-filesystem", "/data"] }
```

Everything before `--` configures the gateway; everything after is the real
server command it proxies.

## Options

| flag | meaning |
|---|---|
| `--resources` | the `resources.yaml` protection source of truth (required) |
| `--server-name` | label for this server in decisions/audit (default `mcp`) |
| `--on-escalate` | `deny` (default) or `allow` — what ESCALATE means here |
| `--audit` | append every decision to this JSONL file |

## What it does to each message

- **`tools/call`** → decided by `ProtectionSet`. ALLOW/ESCALATE(allowed) → forwarded
  to the real server. DENY/ESCALATE(blocked) → answered by the gateway with an
  `isError` result; the server never sees it.
- **everything else** (`initialize`, `tools/list`, resources, prompts, …) →
  forwarded untouched.

## Why this matters

MCP is exactly the "no built-in safety" surface: a raw tool server executes
whatever it's told. One `resources.yaml` now governs the SDK, the Claude Code
hook, and every MCP tool with the *same* decisions — that's the agent-agnostic
control plane, made real for remote tools.

Try it against the bundled fake server:

```bash
printf '%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_db_instance","arguments":{"db_instance_id":"acme-billing-primary"}}}' \
 | python -m mcp_gateway.proxy --resources examples/protect-resources.yaml \
     -- python examples/fake_mcp_server.py
# -> isError: "agent-authz DENY: delete_db_instance blocked — acme-billing-primary is production/critical…"
```
