// Cloudflare Pages Function
//   GET  /api/gate                    public key, policy text and its hash
//   POST /api/gate {"task", "mode"}   one agent run, returned with its receipts
import Anthropic from '@anthropic-ai/sdk';
import { policyText } from '../../src/policy.js';
import { sha256, loadKey, seedFromEnv } from '../../src/receipt.js';
import { runAgent, model } from '../../src/agent.js';

const maxTaskChars = 500;
const runsPerMinute = 5;
// set ALLOWED_ORIGINS (comma separated regexes) for your own domain
const defaultOrigins = ['^https://(www\\.)?fidesinnova\\.io$', '^https://([a-z0-9-]+\\.)?fidesinnova\\.pages\\.dev$', '^http://(localhost|127\\.0\\.0\\.1)(:\\d+)?$'];

const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});

let keyCache = null;
async function getKey(env) {
  if (!keyCache) keyCache = await loadKey(await seedFromEnv(env));
  return keyCache;
}

// per visitor, IP is hashed before it is stored. fails closed if KV errors.
async function rateLimited(request, env) {
  if (!env.CHAT_RATELIMIT) return false;
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const minute = Math.floor(Date.now() / 60000);
  const id = (await sha256('fides-gate-rl|' + ip)).slice(0, 32);
  const k = `gate:${id}:${minute}`;
  try {
    const n = Number(await env.CHAT_RATELIMIT.get(k)) || 0;
    if (n >= runsPerMinute) return true;
    await env.CHAT_RATELIMIT.put(k, String(n + 1), { expirationTtl: 120 });
    return false;
  } catch {
    return true;
  }
}

export async function onRequestGet({ env }) {
  if (!env.ANTHROPIC_API_KEY && !env.GATE_SIGNING_KEY) return json({ error: 'not_configured' }, 503);
  const key = await getKey(env);
  return json({ kid: key.kid, public_key_jwk: key.publicJwk, policy_text: policyText, policy_sha256: await sha256(policyText), model });
}

export async function onRequestPost({ request, env }) {
  const origins = (env.ALLOWED_ORIGINS ? env.ALLOWED_ORIGINS.split(',') : defaultOrigins).map(s => new RegExp(s.trim()));
  const origin = request.headers.get('origin');
  if (origin && !origins.some(re => re.test(origin))) return json({ error: 'forbidden', message: 'Not allowed.' }, 403);
  if (!env.ANTHROPIC_API_KEY) return json({ error: 'not_configured', message: "The demo isn't switched on yet." }, 503);
  if (await rateLimited(request, env)) return json({ error: 'rate_limited', message: `Up to ${runsPerMinute} runs a minute. Please wait a moment.` }, 429);
  if (Number(request.headers.get('content-length') || 0) > 4000) return json({ error: 'bad_request', message: 'Request too large.' }, 413);

  let body;
  try {
    body = JSON.parse((await request.text()).slice(0, 4000));
  } catch {
    return json({ error: 'bad_request', message: 'Expected JSON.' }, 400);
  }
  const mode = body?.mode === 'compromised' ? 'compromised' : 'live';
  const task = typeof body?.task === 'string' ? body.task.trim().slice(0, maxTaskChars) : '';
  if (!task && mode === 'live') return json({ error: 'bad_request', message: 'Type a task for the agent.' }, 400);

  try {
    const key = await getKey(env);
    const run = await runAgent({ task, mode, key, apiKey: env.ANTHROPIC_API_KEY, baseURL: env.ANTHROPIC_BASE_URL || undefined });
    return json(run);
  } catch (e) {
    console.error('gate error', e?.status, String(e?.message || e).slice(0, 300));
    const busy = e instanceof Anthropic.RateLimitError || e?.status === 529;
    return json({ error: busy ? 'busy' : 'upstream', message: busy ? 'The model is busy. Try again in a moment.' : 'The demo is unavailable right now.' }, 502);
  }
}
