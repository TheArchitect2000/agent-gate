// append-only receipt log: one signed, hash-chained receipt per line
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { webcrypto } from 'node:crypto';
import { loadKey, signReceipt, sha256, canon, fromB64, toB64 } from '../src/receipt.js';

const zero = '0'.repeat(64);

// key from GATE_SIGNING_KEY, GATE_SIGNING_KEY_FILE, or a new one saved next to the receipts
export async function gatewayKey(env, receiptsDir, log = console.error) {
  if (env.GATE_SIGNING_KEY) return loadKey(fromB64(env.GATE_SIGNING_KEY.trim()));
  const file = env.GATE_SIGNING_KEY_FILE || join(dirname(receiptsDir), 'keys', 'signing.key');
  if (existsSync(file)) return loadKey(fromB64(readFileSync(file, 'utf8').trim()));
  if (env.GATE_SIGNING_KEY_FILE) throw new Error(`GATE_SIGNING_KEY_FILE points to ${file}, which does not exist`);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, toB64(webcrypto.getRandomValues(new Uint8Array(32))) + '\n', { mode: 0o600 });
  chmodSync(file, 0o600);
  log(`agent-gate: created a new signing key at ${file}`);
  return loadKey(fromB64(readFileSync(file, 'utf8').trim()));
}

export class ReceiptLog {
  constructor(dir, key, policyName, policySha256, argsMode = 'full') {
    mkdirSync(dir, { recursive: true });
    this.file = join(dir, `receipts-${key.kid}.jsonl`);
    this.key = key;
    this.policyName = policyName;
    this.policySha256 = policySha256;
    this.argsMode = argsMode;
    this.prev = zero;
    this.seq = 0;
    // carry on the chain after a restart
    if (existsSync(this.file)) {
      const lines = readFileSync(this.file, 'utf8').trim().split('\n').filter(Boolean);
      if (lines.length) {
        const last = JSON.parse(lines.at(-1));
        this.resume = last;
        this.seq = last.receipt.seq;
      }
    }
    // recompute the last hash instead of trusting the stored one
    this.queue = this.resume
      ? sha256(canon(this.resume.receipt)).then(h => { this.prev = h; })
      : Promise.resolve();
  }

  // serialised so the chain never forks under concurrent calls
  write(fields) {
    const p = this.queue.then(async () => {
      const receipt = {
        v: 1, kid: this.key.kid, seq: this.seq + 1, ts: new Date().toISOString(),
        policy: this.policyName, policy_sha256: this.policySha256, ...fields, prev_sha256: this.prev,
      };
      const signed = await signReceipt(this.key, receipt);
      appendFileSync(this.file, JSON.stringify(signed) + '\n', { mode: 0o600 });
      this.prev = signed.receipt_sha256;
      this.seq = receipt.seq;
      return signed;
    });
    this.queue = p.catch(() => {});
    return p;
  }

  async decision({ session, tool, args, decision, rule, reason }) {
    const a = this.argsMode === 'hash' ? { args_sha256: await sha256(canon(args)) } : { args };
    return this.write({ kind: 'decision', session, tool, ...a, decision, rule, reason });
  }

  async result({ session, tool, decisionSeq, result, error }) {
    return this.write({
      kind: 'result', session, tool, decision_seq: decisionSeq,
      ok: !error && !result?.isError, result_sha256: await sha256(canon(result ?? { error: String(error) })),
    });
  }
}

// check a receipt file: signatures, chain, sequence, key and policy hash
export async function verifyLog(lines, { publicJwk, kid, policySha256 }) {
  const pub = await webcrypto.subtle.importKey('jwk', publicJwk, { name: 'Ed25519' }, false, ['verify']);
  const enc = new TextEncoder();
  let prev = zero, seq = 0;
  const problems = [];
  const counts = { allow: 0, deny: 0, hold: 0, result: 0 };
  for (const [i, line] of lines.entries()) {
    const n = i + 1;
    let item;
    try { item = JSON.parse(line); } catch { problems.push(`line ${n}: not JSON`); break; }
    const { receipt, sig } = item;
    const bytes = enc.encode(canon(receipt));
    if (!(await webcrypto.subtle.verify({ name: 'Ed25519' }, pub, fromB64(sig), bytes))) problems.push(`line ${n}: signature does not match`);
    if (receipt.prev_sha256 !== prev) problems.push(`line ${n}: does not point to the previous receipt`);
    if (receipt.seq !== seq + 1) problems.push(`line ${n}: sequence jumps from ${seq} to ${receipt.seq}`);
    if (kid && receipt.kid !== kid) problems.push(`line ${n}: signed with another key`);
    if (policySha256 && receipt.policy_sha256 !== policySha256) problems.push(`line ${n}: policy hash differs`);
    if (receipt.kind === 'result') counts.result++; else counts[receipt.decision] = (counts[receipt.decision] || 0) + 1;
    const h = await sha256(bytes);
    if (item.receipt_sha256 !== h) problems.push(`line ${n}: stored receipt hash is wrong`);
    prev = h;
    seq = receipt.seq;
  }
  return { ok: problems.length === 0, receipts: lines.length, counts, problems };
}
