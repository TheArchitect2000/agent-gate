import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadKey, signReceipt, verifyRun, canon, sha256 } from '../src/receipt.js';

test('canonical JSON sorts keys at every level', () => {
  assert.equal(canon({ b: 1, a: { d: [2, { y: 1, x: 2 }], c: null } }), '{"a":{"c":null,"d":[2,{"x":2,"y":1}]},"b":1}');
});

async function sampleRun() {
  const key = await loadKey(new Uint8Array(32).fill(7));
  const task = 'refund order 1042';
  const policySha256 = await sha256('policy text');
  const taskSha256 = await sha256(task);
  const receipts = [];
  let prev = '0'.repeat(64);
  for (let seq = 1; seq <= 3; seq++) {
    const r = { v: 1, kid: key.kid, seq, policy_sha256: policySha256, task_sha256: taskSha256, tool: 'lookup_order', decision: 'allow', prev_sha256: prev };
    const s = await signReceipt(key, r);
    prev = s.receipt_sha256;
    receipts.push({ receipt: s.receipt, sig: s.sig });
  }
  return { publicJwk: key.publicJwk, kid: key.kid, policySha256, task, receipts };
}

test('a clean run verifies', async () => {
  const run = await sampleRun();
  assert.equal((await verifyRun(run)).ok, true);
});

test('changing one decision breaks that receipt and the link after it', async () => {
  const run = await sampleRun();
  run.receipts[0].receipt = { ...run.receipts[0].receipt, decision: 'deny' };
  const res = await verifyRun(run);
  assert.equal(res.ok, false);
  assert.ok(res.results[0].problems.includes('signature does not match'));
  assert.ok(res.results[1].problems.includes('does not point to the previous receipt'));
  assert.equal(res.results[2].ok, true);
});

test('dropping a receipt breaks the chain', async () => {
  const run = await sampleRun();
  run.receipts.splice(1, 1);
  assert.equal((await verifyRun(run)).ok, false);
});
