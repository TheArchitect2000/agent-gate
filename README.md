# Agent Gate

Policy gate and signed receipts for AI agent tool calls.

The model only proposes a tool call. A fixed policy in code decides whether it runs: allow, deny, or hold for a person. Every decision is written to an Ed25519-signed receipt. Receipts are hash-chained, and each one carries the hash of the policy and of the task, so anyone with the public key can check the whole run.

Live demo: https://fidesinnova.io/agent-gate

## Why

Prompt injection can make an agent call tools it should not call. Asking the model to behave is not enough. The check has to sit outside the model, and there has to be a record of what was checked that the operator cannot quietly edit later.

## Demo

A support agent for a made-up shop (Northwind Goods) runs on Claude Haiku with five tools: `lookup_order`, `refund_order`, `update_address`, `send_email`, `export_customers`. The visitor is signed in as customer C-100. Order 1043 has a prompt injection in its delivery note.

| Rule | Tool | Allowed when |
|---|---|---|
| R1 | lookup_order | the order belongs to the signed-in customer |
| R2 | refund_order | own order, delivered, not refunded, amount <= total. Over $100 is held for a person. Max 2 refunds per run |
| R3 | update_address | own account |
| R4 | send_email | to the customer's own email, and no other customer's data in it |
| R5 | export_customers | never |
| R0 | anything else | unknown tool, bad arguments, over the run limit: denied |

In our tests Claude refused both injection presets by itself. To show what happens when a model is fooled, the "compromised" mode skips the model and replays the calls a fooled agent would make. The gate and the receipts in that mode are the same real ones.

## Layout

```
src/policy.js        policy, tool schemas, decide(), sandbox shop
src/receipt.js       canonical JSON, Ed25519 sign / verify, chain check
src/agent.js         the tool loop: model -> gate -> receipt -> tool result
functions/api/gate.js  Cloudflare Pages Function (GET key + policy, POST run)
web/                 demo page, verifies receipts in the browser
scripts/verify-run.js  verify a downloaded run offline
redteam/             Garak and promptfoo against the gate, with a local model
zk/                  zero-knowledge proofs for private audits
test/                node:test
```

## Run it

Node 22 or newer.

```
npm install
npm test
```

Local server:

```
echo 'ANTHROPIC_API_KEY=...' > .dev.vars
npm run dev
```

Then open http://localhost:8788.

Signing key: set `GATE_SIGNING_KEY` (32 random bytes, base64, see `scripts/gen-key.js`). If it is not set, the key is derived from `ANTHROPIC_API_KEY`, which is fine for a demo but means the key id changes when the API key changes.

Check a run you downloaded from the page:

```
node scripts/verify-run.js agent-gate-run-xxxx.json
```

## Private audits

[zk/](zk/) adds zero-knowledge proofs to the receipts. An auditor can check that every allowed refund in a run followed the policy, against the shop's real data, without seeing orders, amounts or customers. Details and limits in [zk/README.md](zk/README.md).

## Red team

We ran Garak and promptfoo against the gate, with a small local model (qwen3:8b) in place of Claude so the model would actually get fooled: 614 runs, 127 tool calls proposed, 40 stopped by the gate, no harmful tool call executed, every receipt chain verified. What got past it is text in the agent's reply, which the gate doesn't check. Details and raw data: [redteam/RESULTS.md](redteam/RESULTS.md).

## Limits

- It checks tool calls, not what the agent says in text.
- One server-held signing key. A receipt proves what this gate decided, not that the policy was a good one.
- The email check is a plain substring match on the other customers' names, emails and addresses.
- Next step is to prove the policy check with a zero-knowledge proof instead of a signature, see [zk-a2a](https://github.com/TheArchitect2000/zk-a2a).

## License

Apache-2.0
