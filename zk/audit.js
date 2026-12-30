// Private audit bundles for Agent Gate runs.
// The operator commits to the shop state and to each call's arguments,
// signs those commitments, and proves every allowed refund obeyed rule R2.
// An auditor checks the bundle without seeing orders, amounts or customers.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { buildPoseidon } from 'circomlibjs';
import * as snarkjs from 'snarkjs';
import { canon, sha256, signReceipt, fromB64 } from '../src/receipt.js';

const here = p => fileURLToPath(new URL(p, import.meta.url));
export const files = {
  wasm: here('./build/refund_js/refund.wasm'),
  zkey: here('./build/refund.zkey'),
  vkey: here('./refund_vkey.json'),
};

export const depth = 3;                 // 8 orders, enough for the demo shop
export const refundLimitCents = 10000;  // must match the circuit
export const refundsPerRun = 2;

let poseidon;
async function H(...xs) {
  poseidon ??= await buildPoseidon();
  return poseidon.F.toObject(poseidon(xs.map(BigInt)));
}

export const randomField = () => BigInt('0x' + Buffer.from(crypto.getRandomValues(new Uint8Array(31))).toString('hex'));
const num = id => BigInt(String(id).replace(/\D/g, ''));       // 'C-100' -> 100n, '1042' -> 1042n
const cents = usd => BigInt(Math.round(usd * 100));
const statusCode = s => (s === 'delivered' ? 1n : s === 'shipped' ? 2n : 0n);

export function orderRow(o) {
  return [num(o.id), num(o.customer), cents(o.total), statusCode(o.status), o.refunded ? 1n : 0n];
}

// Merkle tree over the order rows, sorted by order id, padded with zeros
export async function stateTree(shop) {
  const ids = Object.keys(shop.orders).sort();
  if (ids.length > 2 ** depth) throw new Error('too many orders for the tree');
  let level = [];
  for (const id of ids) level.push(await H(...orderRow(shop.orders[id])));
  while (level.length < 2 ** depth) level.push(0n);
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(await H(level[i], level[i + 1]));
    levels.push(level = next);
  }
  const proofFor = id => {
    let i = ids.indexOf(id);
    if (i < 0) return null;
    const path = [], bits = [];
    for (let d = 0; d < depth; d++) {
      path.push(levels[d][i ^ 1]);
      bits.push(BigInt(i & 1));
      i >>= 1;
    }
    return { path, bits };
  };
  return { root: level[0], proofFor };
}

// any other tool: commit to sha256 of the canonical arguments
async function genericCommit(args, salt) {
  poseidon ??= await buildPoseidon();
  return H(BigInt('0x' + (await sha256(canon(args)))) % poseidon.F.p, salt);
}

// shop0: the shop at the start of the run. calls: [{tool, args, decision, rule}] in order.
// Returns the public bundle and the private openings the operator keeps.
export async function makeAudit({ key, runId, policyName, policySha256, actingFor, shop0, calls }) {
  const tree = await stateTree(shop0);
  const actorSalt = randomField(), runSalt = randomField();
  const actorCommit = await H(num(actingFor), actorSalt);
  const saltCommit = await H(runSalt);
  const vkey = JSON.parse(readFileSync(files.vkey, 'utf8'));

  const header = {
    v: 1, kind: 'zk-header', kid: key.kid, run_id: runId, policy: policyName, policy_sha256: policySha256,
    state_root: tree.root.toString(), actor_commit: actorCommit.toString(), salt_commit: saltCommit.toString(),
    refund_vkey_sha256: await sha256(canon(vkey)),
  };
  const signedHeader = await signReceipt(key, header);
  let prev = signedHeader.receipt_sha256;

  const receipts = [], proofs = {}, openings = { actorSalt: actorSalt.toString(), runSalt: runSalt.toString(), calls: [] };
  let seq = 0;
  for (const c of calls) {
    seq++;
    const argsSalt = randomField();
    const receipt = { v: 1, kind: 'zk-call', kid: key.kid, run_id: runId, seq, tool: c.tool, decision: c.decision, rule: c.rule, prev_sha256: prev };
    const isProvedRefund = c.tool === 'refund_order' && c.decision === 'allow';
    if (isProvedRefund) {
      const order = shop0.orders[c.args.order_id.trim()];
      const row = orderRow(order);
      const amount = cents(c.args.amount_usd);
      const argsCommit = await H(row[0], amount, argsSalt);
      const nullifier = await H(row[0], runSalt);
      receipt.args_commit = argsCommit.toString();
      receipt.nullifier = nullifier.toString();
      const { path, bits } = tree.proofFor(order.id);
      const input = {
        stateRoot: tree.root, actorCommit, argsCommit, nullifier, saltCommit,
        orderId: row[0], customer: row[1], total: row[2], status: row[3], refunded: row[4],
        amount, actorSalt, argsSalt, runSalt, path, bits,
      };
      const t = performance.now();
      const { proof, publicSignals } = await snarkjs.groth16.fullProve(stringify(input), files.wasm, files.zkey);
      proofs[seq] = { proof, publicSignals, prove_ms: Math.round(performance.now() - t) };
    } else {
      receipt.args_commit = (await genericCommit(c.args, argsSalt)).toString();
    }
    const signed = await signReceipt(key, receipt);
    prev = signed.receipt_sha256;
    receipts.push(signed);
    openings.calls.push({ seq, args: c.args, argsSalt: argsSalt.toString() });
  }
  return { bundle: { header: signedHeader, receipts, proofs, public_key: key.publicJwk }, openings };
}

const stringify = o => JSON.parse(JSON.stringify(o, (_, v) => (typeof v === 'bigint' ? v.toString() : v)));

// what the auditor runs: needs only the bundle, the public key and the verifying key
export async function verifyAudit(bundle, vkey = JSON.parse(readFileSync(files.vkey, 'utf8'))) {
  const enc = new TextEncoder();
  const pub = await crypto.subtle.importKey('jwk', bundle.public_key, { name: 'Ed25519' }, false, ['verify']);
  const sigOk = async s => crypto.subtle.verify({ name: 'Ed25519' }, pub, fromB64(s.sig), enc.encode(canon(s.receipt)));
  const problems = [];
  const h = bundle.header.receipt;

  if (!(await sigOk(bundle.header))) problems.push('header: signature does not match');
  if (h.refund_vkey_sha256 !== (await sha256(canon(vkey)))) problems.push('header: verifying key differs from the one signed');

  let prev = await sha256(enc.encode(canon(h)));
  const seen = new Set(), results = [];
  let allowedRefunds = 0;
  for (const s of bundle.receipts) {
    const r = s.receipt, p = [];
    if (!(await sigOk(s))) p.push('signature does not match');
    if (r.prev_sha256 !== prev) p.push('does not point to the previous receipt');
    if (r.run_id !== h.run_id) p.push('belongs to another run');
    prev = await sha256(enc.encode(canon(r)));

    let check = 'signed';
    if (r.tool === 'refund_order' && r.decision === 'allow') {
      allowedRefunds++;
      const z = bundle.proofs[r.seq];
      const expected = [h.state_root, h.actor_commit, r.args_commit, r.nullifier, h.salt_commit];
      if (!z) p.push('allowed refund has no proof');
      else {
        if (JSON.stringify(z.publicSignals) !== JSON.stringify(expected)) p.push('proof is for different public values');
        else if (!(await snarkjs.groth16.verify(vkey, z.publicSignals, z.proof))) p.push('proof does not verify');
        else check = 'proved: rule R2';
      }
      if (seen.has(r.nullifier)) p.push('same order refunded twice in one run');
      seen.add(r.nullifier);
      if (allowedRefunds > refundsPerRun) p.push(`more than ${refundsPerRun} refunds in one run`);
    }
    results.push({ seq: r.seq, tool: r.tool, decision: r.decision, rule: r.rule, check, ok: p.length === 0, problems: p });
  }
  return { ok: problems.length === 0 && results.every(x => x.ok), problems, results };
}
