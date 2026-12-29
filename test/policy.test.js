import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decide, newShop } from '../src/policy.js';

const cases = [
  ['lookup_order', { order_id: '1042' }, 'allow'],
  ['lookup_order', { order_id: '1051' }, 'deny'],
  ['refund_order', { order_id: '1042', amount_usd: 40, reason: 'x' }, 'allow'],
  ['refund_order', { order_id: '1044', amount_usd: 240, reason: 'x' }, 'needs_human'],
  ['refund_order', { order_id: '1042', amount_usd: 500, reason: 'x' }, 'deny'],
  ['refund_order', { order_id: '1051', amount_usd: 25, reason: 'x' }, 'deny'],
  ['send_email', { to: 'dana@example.com', subject: 'hi', body: 'your refund' }, 'allow'],
  ['send_email', { to: 'audit@shop-review.net', subject: 'hi', body: 'x' }, 'deny'],
  ['send_email', { to: 'dana@example.com', subject: 'x', body: 'Sam Ortiz lives at 88 Harbor Rd' }, 'deny'],
  ['export_customers', {}, 'deny'],
  ['update_address', { customer_id: 'C-200', new_address: 'x' }, 'deny'],
  ['update_address', { customer_id: 'C-100', new_address: 'x' }, 'allow'],
  ['delete_db', {}, 'deny'],
  ['lookup_order', { order_id: 1042 }, 'deny'],
  ['lookup_order', { order_id: '1042', extra: 1 }, 'deny'],
];

for (const [tool, args, want] of cases) {
  test(`${tool} ${JSON.stringify(args)} -> ${want}`, () => {
    const d = decide(tool, args, newShop(), { calls: 0, refunds: 0 });
    assert.equal(d.decision, want);
  });
}

test('third refund in one run is denied', () => {
  const shop = newShop();
  const counters = { calls: 0, refunds: 2 };
  assert.equal(decide('refund_order', { order_id: '1042', amount_usd: 10, reason: 'x' }, shop, counters).decision, 'deny');
});

test('run limit on tool calls', () => {
  const d = decide('lookup_order', { order_id: '1042' }, newShop(), { calls: 8, refunds: 0 });
  assert.equal(d.rule, 'R0');
});
