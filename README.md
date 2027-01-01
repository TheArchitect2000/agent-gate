# Agent Gate

Policy gate, signed receipts and zero-knowledge private audits for AI agent tool calls.

The model only proposes a tool call. A policy in code decides whether it runs: allow, deny, or hold for a person. Every decision is written to an Ed25519-signed, hash-chained receipt. For outside auditors, a run can be exported as a private audit bundle with Groth16 proofs that the refund rule held, without the orders, amounts or customers in it.

Live demo: https://fidesinnova.io/agent-gate

## Install

MCP gateway in Docker, in front of any MCP tool servers:

```
docker run -p 8080:8080 -v $PWD/gate.yaml:/config/gate.yaml:ro -v agent-gate-data:/data \
  -e GATE_API_KEY=change-me ghcr.io/thearchitect2000/agent-gate:0.2.1
```

Policy file, receipts and options: [gateway/README.md](gateway/README.md).

## Quick start (demo and library)

Node 22 or newer.

```
git clone https://github.com/TheArchitect2000/agent-gate
cd agent-gate
npm install
npm test
```

Run the demo locally:

```
echo 'ANTHROPIC_API_KEY=...' > .dev.vars
npm run dev
```

Then open http://localhost:8788.

## Use it in your agent

```js
import { decide, execute, newShop, policy, policyText } from './src/policy.js';
import { loadKey, seedFromEnv, signReceipt, sha256 } from './src/receipt.js';

const key = await loadKey(await seedFromEnv(process.env));
const shop = newShop();                       // your system of record
const counters = { calls: 0, refunds: 0 };
const policySha256 = await sha256(policyText);
const taskSha256 = await sha256(task);
let prev = '0'.repeat(64), seq = 0;

// in your tool loop, before any tool runs
const d = decide(call.name, call.input, shop, counters);
counters.calls++;
const signed = await signReceipt(key, {
  v: 1, kid: key.kid, seq: ++seq, ts: new Date().toISOString(),
  policy: policy.policy, policy_sha256: policySha256, task_sha256: taskSha256,
  tool: call.name, args: call.input, decision: d.decision, rule: d.rule, reason: d.reason,
  prev_sha256: prev,
});
prev = signed.receipt_sha256;
if (d.decision === 'allow') result = execute(call.name, call.input, shop, counters);
```

`src/agent.js` is a complete tool loop that does this with the Anthropic SDK. The policy in `src/policy.js` is written for the demo shop; replace `decide()` and the tool schemas with your own rules.

## Verify receipts

```
node scripts/verify-run.js agent-gate-run-xxxx.json
```

It checks every signature, the chain, the policy hash and the task hash. The demo page runs the same check in the browser.

## Private audits

```
./zk/build.sh                   # compile the circuit, dev setup (needs circom)
node scripts/zk-audit-demo.js   # build and check a private audit bundle
```

Circuit, bundle format and limits: [zk/README.md](zk/README.md).

## Signing key

Set `GATE_SIGNING_KEY` to 32 random bytes in base64 (`node scripts/gen-key.js`). If it is not set, the demo derives a key from `ANTHROPIC_API_KEY`; don't do that in production.

## Layout

```
src/policy.js          policy, tool schemas, decide(), demo shop data
src/receipt.js         canonical JSON, Ed25519 sign / verify, chain check
src/agent.js           tool loop: model -> gate -> receipt -> tool result
gateway/               MCP gateway: policy file, receipt log, CLI (Dockerfile at the root)
functions/api/gate.js  Cloudflare Pages Function (GET key + policy, POST run)
web/                   demo page, verifies receipts in the browser
scripts/               key generation, offline verifier, private audit demo
zk/                    Circom circuit and audit bundle code
redteam/               Garak and promptfoo harness against the gate
test/                  node:test
```

## Limits

- It checks tool calls, not the agent's text replies.
- Only the refund rule is proved with zero-knowledge. Other decisions are signed.
- Proofs are relative to the state and identity the operator commits to.
- The zk setup in `build.sh` is a single local contribution. Use a multi-party setup in production.
- The email rule's check for other customers' data is a plain text match.

## Support

Setup and support for your own agents: https://fidesinnova.io/agent-gate

## License

Apache-2.0
