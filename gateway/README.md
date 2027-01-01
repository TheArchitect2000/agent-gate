# Agent Gate MCP gateway

An MCP server that sits between your agent and your MCP tool servers. The agent connects to the gateway instead of the tools. Every tool call is checked against your policy file, signed into an append-only receipt log, and only then passed on.

```
agent  ->  agent-gate (policy, receipts)  ->  your MCP servers
```

## Run

Docker:

```
docker run -p 8080:8080 \
  -v $PWD/gate.yaml:/config/gate.yaml:ro \
  -v agent-gate-data:/data \
  -e GATE_API_KEY=change-me \
  ghcr.io/thearchitect2000/agent-gate:0.2.1
```

From source (Node 22+):

```
npm install
node gateway/cli.js serve --config gateway/examples/gate.yaml --host 127.0.0.1
```

Point your agent's MCP client at `http://<host>:8080/mcp` with `Authorization: Bearer <GATE_API_KEY>`. The gateway refuses to start on a public address without `GATE_API_KEY` unless you pass `--insecure` (for when a proxy in front already checks callers).

Limits are counted for the whole gateway. To count them per run, set `trust_session_header: true` and send `X-Agent-Session: <run id>`; only do this when every caller is yours, since a caller can pick any value.

For a desktop agent that starts MCP servers itself, use stdio:

```json
{ "command": "node", "args": ["gateway/cli.js", "serve", "--stdio", "--config", "gate.yaml"] }
```

## Policy file

```yaml
policy: support-agent-v1      # name written into every receipt
default: deny                 # used when no rule matches

upstreams:
  shop:                       # tools appear as shop__<tool>
    command: node             # a local MCP server over stdio
    args: ["shop-mcp.js"]
  crm:
    url: http://crm-mcp:9000/mcp
    headers: { Authorization: "Bearer ${CRM_TOKEN}" }   # ${VAR} comes from the environment

limits:
  calls_per_session: 50

receipts:
  dir: /data/receipts
  args: hash                  # default; full keeps the arguments in clear text

rules:                        # the first rule that matches decides
  - id: refund-big
    tool: shop__refund_order
    when: { amount_usd: { gt: 100 } }
    decision: hold
    reason: refunds over $100 need a person
  - id: refund-small
    tool: shop__refund_order
    decision: allow
    max_calls: 2              # per session
  - id: crm-read
    tool: crm__get_*          # * matches anything
    decision: allow
```

`when` maps an argument path (`customer.id`) to a value or to conditions: `eq`, `ne`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `matches`, `not_matches` (regular expressions), `exists`. All of them must hold.

Decisions: `allow` runs the tool. `deny` returns an error to the agent. `hold` returns "held for a person" and does not run the tool.

Check a file before you deploy it:

```
node gateway/cli.js check --config gate.yaml
```

## Receipts

Each decision is one line in `/data/receipts/receipts-<key id>.jsonl` (mode 0600): tool, a hash of the arguments (or the arguments with `args: full`), decision, rule, reason, session, the SHA-256 of the policy file, and the hash of the previous receipt, signed with Ed25519. Allowed calls get a second receipt with the hash of the tool's result. The chain carries on across restarts.

Verify a log:

```
node gateway/cli.js verify receipts.jsonl --url http://gateway:8080 --config gate.yaml
```

The gateway publishes its public key at `/.well-known/agent-gate.json`.

## Configuration

| Variable | Meaning |
|---|---|
| `GATE_CONFIG` | policy file (default `/config/gate.yaml` in the image) |
| `GATE_API_KEY`, `GATE_API_KEY_FILE` | bearer token agents must send |
| `GATE_SIGNING_KEY`, `GATE_SIGNING_KEY_FILE` | base64 Ed25519 seed (`node gateway/cli.js keygen`). If neither is set, a key is created in `/data/keys` |
| `HOST`, `PORT` | listen address (default `0.0.0.0:8080`) |
| `GATE_INSECURE=1` | same as `--insecure` |

Endpoints: `POST /mcp`, `GET /healthz`, `GET /metrics`, `GET /.well-known/agent-gate.json`.

## Limits

- Tool calls only. Prompts, resources and the agent's text replies pass through unchecked or not at all.
- Stateless HTTP, JSON responses, no streaming of tool progress. At most 64 requests in flight and 1 MB per request.
- `matches` patterns are checked for nested quantifiers and run on at most 10,000 characters, but keep them simple.
- `hold` does not queue the call for approval yet; it stops it and records it.
- Zero-knowledge private audits are in [../zk](../zk) and are not wired into the gateway yet.
