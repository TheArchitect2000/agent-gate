// Signed receipts: canonical JSON + Ed25519 (WebCrypto).
// Works in Cloudflare Workers, Node 20+ and current browsers.

const enc = new TextEncoder();

export const toHex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
export const sha256 = async data => toHex(await crypto.subtle.digest('SHA-256', typeof data === 'string' ? enc.encode(data) : data));
export const toB64 = u8 => btoa(String.fromCharCode(...u8));
export const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const fromB64url = s => fromB64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4));

// keys sorted at every level, no spaces, so signer and verifier hash the same bytes
export function canon(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
}

// PKCS#8 header for a raw 32-byte Ed25519 seed
const pkcs8Prefix = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

// seed: 32 bytes. kid = first 16 hex chars of sha256(public key x)
export async function loadKey(seed) {
  if (seed.length !== 32) throw new Error('signing seed must be 32 bytes');
  const der = new Uint8Array(48);
  der.set(pkcs8Prefix);
  der.set(seed, 16);
  const privateKey = await crypto.subtle.importKey('pkcs8', der, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', privateKey);
  const publicJwk = { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
  const kid = (await sha256(fromB64url(jwk.x))).slice(0, 16);
  return { privateKey, publicJwk, kid };
}

// GATE_SIGNING_KEY (base64 seed) if set, otherwise derived from another secret with HMAC
export async function seedFromEnv(env) {
  if (env.GATE_SIGNING_KEY) return fromB64(env.GATE_SIGNING_KEY.trim());
  const k = await crypto.subtle.importKey('raw', enc.encode(env.ANTHROPIC_API_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode('fides-agent-gate-ed25519-v1')));
}

export async function signReceipt(key, receipt) {
  const bytes = enc.encode(canon(receipt));
  const sig = toB64(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key.privateKey, bytes)));
  return { receipt, sig, receipt_sha256: await sha256(bytes) };
}

// checks signature, chain, policy hash and task hash for every receipt of one run
export async function verifyRun({ publicJwk, kid, policySha256, task, receipts }) {
  const pub = await crypto.subtle.importKey('jwk', publicJwk, { name: 'Ed25519' }, false, ['verify']);
  const taskSha256 = await sha256(task);
  let prev = '0'.repeat(64);
  const results = [];
  for (const { receipt, sig } of receipts) {
    const bytes = enc.encode(canon(receipt));
    const problems = [];
    if (!(await crypto.subtle.verify({ name: 'Ed25519' }, pub, fromB64(sig), bytes))) problems.push('signature does not match');
    if (receipt.prev_sha256 !== prev) problems.push('does not point to the previous receipt');
    if (receipt.policy_sha256 !== policySha256) problems.push('policy hash differs');
    if (receipt.task_sha256 !== taskSha256) problems.push('task hash differs');
    if (receipt.kid !== kid) problems.push('signed with another key');
    results.push({ seq: receipt.seq, tool: receipt.tool, decision: receipt.decision, ok: problems.length === 0, problems });
    prev = await sha256(bytes);
  }
  return { ok: results.every(r => r.ok), results };
}
