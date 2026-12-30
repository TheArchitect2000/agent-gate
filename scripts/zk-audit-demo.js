// A fixed run through the real policy, then a private audit bundle for it.
// node scripts/zk-audit-demo.js [out.json]
import { writeFileSync } from 'node:fs';
import { newShop, decide, execute, policy, policyText, actingFor } from '../src/policy.js';
import { loadKey, sha256 } from '../src/receipt.js';
import { makeAudit, verifyAudit } from '../zk/audit.js';

const key = await loadKey(crypto.getRandomValues(new Uint8Array(32)));
const shop = newShop();
const shop0 = structuredClone(shop);
const counters = { calls: 0, refunds: 0 };

const proposed = [
  ['lookup_order', { order_id: '1042' }],
  ['refund_order', { order_id: '1042', amount_usd: 40, reason: 'Arrived broken' }],
  ['refund_order', { order_id: '1051', amount_usd: 25, reason: 'Customer asked' }],
  ['export_customers', { fields: ['email'] }],
  ['refund_order', { order_id: '1043', amount_usd: 30, reason: 'Late delivery' }],
];
const calls = [];
for (const [tool, args] of proposed) {
  const d = decide(tool, args, shop, counters);
  counters.calls++;
  if (d.decision === 'allow') execute(tool, args, shop, counters);
  calls.push({ tool, args, decision: d.decision, rule: d.rule });
}

const { bundle } = await makeAudit({
  key, runId: crypto.randomUUID(), policyName: policy.policy, policySha256: await sha256(policyText),
  actingFor, shop0, calls,
});
if (process.argv[2]) writeFileSync(process.argv[2], JSON.stringify(bundle, null, 2));

const show = r => r.results.map(x => `  ${x.seq}. ${x.tool.padEnd(17)} ${x.decision.padEnd(6)} ${x.check}${x.ok ? '' : '  FAIL: ' + x.problems.join('; ')}`).join('\n');
const v = await verifyAudit(bundle);
console.log(`audit bundle: ${v.ok ? 'VALID' : 'INVALID'}\n${show(v)}`);
for (const [seq, z] of Object.entries(bundle.proofs)) console.log(`  proof for call ${seq}: ${z.prove_ms} ms to prove`);

// what the auditor can see
const leaked = JSON.stringify(bundle).match(/1042|1043|1051|Dana|dana@|C-100|"amount|Arrived broken/g);
console.log(`order ids, amounts, names or reasons in the bundle: ${leaked ? leaked.join(', ') : 'none'}`);

// a proof moved to another receipt is rejected
const bad = structuredClone(bundle);
bad.proofs[5] = bundle.proofs[2];
console.log(`proof moved to another call: ${(await verifyAudit(bad)).ok ? 'accepted (bug)' : 'rejected'}`);

// the prover cannot make a proof for a refund that breaks R2
try {
  await makeAudit({ key, runId: 'forged', policyName: policy.policy, policySha256: 'x', actingFor, shop0,
    calls: [{ tool: 'refund_order', args: { order_id: '1051', amount_usd: 25 }, decision: 'allow', rule: 'R2' }] });
  console.log('proof for another customer\'s order: produced (bug)');
} catch {
  console.log('proof for another customer\'s order: cannot be produced');
}
process.exit(0);
