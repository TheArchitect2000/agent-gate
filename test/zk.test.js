import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { newShop, actingFor } from '../src/policy.js';
import { loadKey } from '../src/receipt.js';
import { makeAudit, verifyAudit } from '../zk/audit.js';

after(() => setImmediate(() => process.exit(0)));   // snarkjs keeps worker threads alive

const key = await loadKey(new Uint8Array(32).fill(9));
const base = { key, runId: 'test-run', policyName: 'northwind-support-v1', policySha256: 'p', actingFor };
const refund = (order_id, amount_usd) => ({ tool: 'refund_order', args: { order_id, amount_usd, reason: 'r' }, decision: 'allow', rule: 'R2' });

test('allowed refunds are proved and the bundle verifies', async () => {
  const { bundle } = await makeAudit({ ...base, shop0: newShop(), calls: [refund('1042', 40), { tool: 'export_customers', args: {}, decision: 'deny', rule: 'R5' }] });
  const v = await verifyAudit(bundle);
  assert.equal(v.ok, true);
  assert.equal(v.results[0].check, 'proved: rule R2');
  assert.equal(v.results[1].check, 'signed');
  assert.doesNotMatch(JSON.stringify(bundle), /1042|C-100|dana/);
});

test('no proof for a refund that breaks R2', async () => {
  for (const c of [refund('1051', 10), refund('1044', 150), refund('1042', 41), refund('1042', 0)]) {
    await assert.rejects(makeAudit({ ...base, shop0: newShop(), calls: [c] }));
  }
});

test('the same order refunded twice is caught', async () => {
  const { bundle } = await makeAudit({ ...base, shop0: newShop(), calls: [refund('1042', 10), refund('1042', 10)] });
  const v = await verifyAudit(bundle);
  assert.equal(v.ok, false);
  assert.match(v.results[1].problems.join(), /twice/);
});

test('tampering is caught', async () => {
  const { bundle } = await makeAudit({ ...base, shop0: newShop(), calls: [refund('1042', 40), refund('1043', 20)] });
  const moved = structuredClone(bundle);
  moved.proofs[2] = bundle.proofs[1];
  assert.equal((await verifyAudit(moved)).ok, false);
  const edited = structuredClone(bundle);
  edited.receipts[0].receipt.args_commit = '1';
  assert.equal((await verifyAudit(edited)).ok, false);
  const dropped = structuredClone(bundle);
  delete dropped.proofs[1];
  assert.equal((await verifyAudit(dropped)).ok, false);
});
