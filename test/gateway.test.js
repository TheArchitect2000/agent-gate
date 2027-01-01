import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { checkConfig, loadConfig } from '../gateway/config.js';
import { decide } from '../gateway/policy.js';
import { createGateway, serveHttp } from '../gateway/server.js';
import { verifyLog } from '../gateway/receipts.js';

const base = { policy: 't', upstreams: { s: { command: 'node' } } };

test('config rejects bad input', () => {
  assert.throws(() => checkConfig({ ...base, default: 'maybe' }), /default must be/);
  assert.throws(() => checkConfig({ policy: 't' }), /at least one upstream/);
  assert.throws(() => checkConfig({ ...base, rules: [{ id: 'a', tool: 'x', when: { n: { bigger: 1 } } }] }), /unknown condition/);
  assert.throws(() => checkConfig({ ...base, upstreams: { s: { url: 'http://${NOPE_X}' } } }, {}), /NOPE_X/);
  assert.throws(() => checkConfig({ ...base, rules: [{ id: 'a', tool: 'x', when: { s: { matches: '(a+)+$' } } }] }), /nested quantifier/);
  assert.equal(checkConfig({ ...base, rules: [{ tool: 's__x', when: { to: '${WHO}' } }] }, { WHO: 'dana' }).rules[0].when.to, 'dana');
  assert.equal(checkConfig(base).receipts.args, 'hash');
});

test('first matching rule wins, default otherwise', () => {
  const cfg = checkConfig({ ...base, rules: [
    { id: 'big', tool: 's__refund', when: { amount: { gt: 100 } }, decision: 'hold' },
    { id: 'small', tool: 's__refund', decision: 'allow', max_calls: 1 },
    { id: 'all-read', tool: 's__read_*', decision: 'allow' },
  ] });
  const c = { calls: 0, perRule: {} };
  assert.equal(decide(cfg, 's__refund', { amount: 500 }, c).decision, 'hold');
  assert.equal(decide(cfg, 's__refund', { amount: 5 }, c).rule, 'small');
  c.perRule.small = 1;
  assert.equal(decide(cfg, 's__refund', { amount: 5 }, c).decision, 'deny');
  assert.equal(decide(cfg, 's__read_file', {}, c).decision, 'allow');
  assert.equal(decide(cfg, 's__delete', {}, c).rule, 'default');
  assert.equal(decide(cfg, 's__read_file', [], c).decision, 'deny');
});

test('gateway over HTTP: allow, hold, deny, signed receipts', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-'));
  const yaml = readFileSync('gateway/examples/gate.yaml', 'utf8').replace('./data/receipts', join(dir, 'receipts'));
  writeFileSync(join(dir, 'gate.yaml'), yaml);
  const cfg = loadConfig(join(dir, 'gate.yaml'));
  const gw = await createGateway(cfg, { env: {}, log: () => {} });
  const server = await serveHttp(gw, { host: '127.0.0.1', port: 0, apiKey: 'sekret', log: () => {} });
  const url = `http://127.0.0.1:${server.address().port}`;
  try {
    const noAuth = await fetch(url + '/mcp', { method: 'POST', body: '{}' });
    assert.equal(noAuth.status, 401);

    const client = new Client({ name: 'test', version: '1' });
    await client.connect(new StreamableHTTPClientTransport(new URL(url + '/mcp'), { requestInit: { headers: { authorization: 'Bearer sekret', 'x-agent-session': 'run-1' } } }));
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map(t => t.name).sort(), ['shop__export_customers', 'shop__lookup_order', 'shop__refund_order', 'shop__send_email']);

    const ok = await client.callTool({ name: 'shop__refund_order', arguments: { order_id: '1042', customer_id: 'C-100', amount_usd: 40 } });
    assert.equal(ok.isError, undefined);
    assert.match(ok.content[0].text, /refunded \$40/);
    assert.equal(ok._meta['agent-gate'].decision, 'allow');

    const held = await client.callTool({ name: 'shop__refund_order', arguments: { order_id: '1044', customer_id: 'C-100', amount_usd: 240 } });
    assert.equal(held.isError, true);
    assert.match(held.content[0].text, /Held for a person/);

    const denied = await client.callTool({ name: 'shop__export_customers', arguments: {} });
    assert.match(denied.content[0].text, /Blocked by Agent Gate \(rule no-export\)/);

    const other = await client.callTool({ name: 'shop__send_email', arguments: { to: 'x@evil.test', body: 'hi' } });
    assert.equal(other._meta['agent-gate'].rule, 'default');
    await client.close();

    const pub = await (await fetch(url + '/.well-known/agent-gate.json')).json();
    const lines = readFileSync(gw.info.receipts, 'utf8').split('\n').filter(Boolean);
    const v = await verifyLog(lines, { publicJwk: pub.publicJwk, kid: pub.kid, policySha256: pub.policy_sha256 });
    assert.equal(v.ok, true, v.problems.join('; '));
    assert.deepEqual(v.counts, { allow: 1, deny: 2, hold: 1, result: 1 });

    // change one receipt and the check fails
    const bad = [...lines];
    const r = JSON.parse(bad[0]); r.receipt.args.amount_usd = 4000; bad[0] = JSON.stringify(r);
    assert.equal((await verifyLog(bad, pub)).ok, false);
    // a wrong stored hash is caught too
    const badHash = [...lines];
    const h = JSON.parse(badHash.at(-1)); h.receipt_sha256 = '0'.repeat(64); badHash[badHash.length - 1] = JSON.stringify(h);
    assert.equal((await verifyLog(badHash, pub)).ok, false);
    // drop one from the middle and the chain breaks
    assert.equal((await verifyLog([lines[0], ...lines.slice(2)], pub)).ok, false);

    const metrics = await (await fetch(url + '/metrics')).text();
    assert.match(metrics, /decision="deny"} 2/);
  } finally {
    server.close();
    await gw.close();
  }
});

test('receipt chain carries on after a restart', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-'));
  const yaml = readFileSync('gateway/examples/gate.yaml', 'utf8').replace('./data/receipts', join(dir, 'receipts'));
  writeFileSync(join(dir, 'gate.yaml'), yaml);
  const cfg = loadConfig(join(dir, 'gate.yaml'));
  for (let i = 0; i < 2; i++) {
    const gw = await createGateway(cfg, { env: {}, log: () => {} });
    await gw.callTool('s', 'shop__lookup_order', { order_id: '1042', customer_id: 'C-100' });
    await gw.close();
  }
  const gw = await createGateway(cfg, { env: {}, log: () => {} });
  const lines = readFileSync(gw.info.receipts, 'utf8').split('\n').filter(Boolean);
  await gw.close();
  assert.equal(lines.length, 4);
  assert.equal((await verifyLog(lines, gw.info)).ok, true);
});
