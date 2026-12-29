// verify a run downloaded from the demo page, offline
//   node scripts/verify-run.js agent-gate-run-xxxx.json
import { readFileSync } from 'node:fs';
import { verifyRun } from '../src/receipt.js';

const file = process.argv[2];
if (!file) {
  console.log('usage: node scripts/verify-run.js <run.json>');
  process.exit(1);
}
const run = JSON.parse(readFileSync(file, 'utf8'));
const res = await verifyRun({ publicJwk: run.public_key_jwk, kid: run.kid, policySha256: run.policy_sha256, task: run.task, receipts: run.receipts });
for (const r of res.results) {
  console.log(r.ok ? 'ok ' : 'BAD', `#${r.seq}`, r.tool, r.decision, r.problems.join(', '));
}
console.log(res.ok ? 'run verified' : 'run does NOT verify');
process.exit(res.ok ? 0 : 2);
