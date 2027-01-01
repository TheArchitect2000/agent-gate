// load and check a gateway config file (yaml or json)
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';

const decisions = ['allow', 'deny', 'hold'];
const ops = ['eq', 'ne', 'in', 'not_in', 'gt', 'gte', 'lt', 'lte', 'matches', 'not_matches', 'exists'];

// ${VAR} in any string is replaced from the environment
function expand(v, env) {
  if (typeof v === 'string') return v.replace(/\$\{([A-Z0-9_]+)\}/g, (_, k) => {
    if (env[k] === undefined) throw new Error(`config uses \${${k}} but it is not set`);
    return env[k];
  });
  if (Array.isArray(v)) return v.map(x => expand(x, env));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, expand(x, env)]));
  return v;
}

export function loadConfig(path, env = process.env) {
  const text = readFileSync(path, 'utf8');
  return checkConfig(parse(text), env, text);
}

export function checkConfig(raw, env = process.env, text = JSON.stringify(raw)) {
  if (!raw || typeof raw !== 'object') throw new Error('config must be a mapping');
  raw = expand(raw, env);
  const problems = [];
  const cfg = {
    policy: raw.policy || 'agent-gate-policy',
    default: raw.default || 'deny',
    limits: { calls_per_session: raw.limits?.calls_per_session ?? 100 },
    receipts: { dir: raw.receipts?.dir || '/data/receipts', args: raw.receipts?.args || 'hash' },
    trust_session_header: raw.trust_session_header === true,
    upstreams: {},
    rules: [],
    text, // the exact file text is hashed into every receipt
  };
  if (!decisions.includes(cfg.default)) problems.push(`default must be one of ${decisions.join(', ')}`);
  if (!['full', 'hash'].includes(cfg.receipts.args)) problems.push('receipts.args must be full or hash');

  const ups = raw.upstreams || {};
  if (!Object.keys(ups).length) problems.push('at least one upstream is needed');
  for (const [name, u] of Object.entries(ups)) {
    if (!/^[A-Za-z0-9_-]+$/.test(name)) problems.push(`upstream name "${name}" may only use letters, digits, _ and -`);
    const e = u;
    if (!!e.command === !!e.url) problems.push(`upstream "${name}" needs either command or url`);
    cfg.upstreams[name] = { command: e.command, args: e.args || [], env: e.env || {}, url: e.url, headers: e.headers || {}, prefix: e.prefix !== false };
  }

  (raw.rules || []).forEach((r, i) => {
    const id = r.id || `rule${i + 1}`;
    if (!r.tool) problems.push(`${id}: tool is missing`);
    const decision = r.decision || 'allow';
    if (!decisions.includes(decision)) problems.push(`${id}: decision must be one of ${decisions.join(', ')}`);
    for (const [path, cond] of Object.entries(r.when || {})) {
      if (cond && typeof cond === 'object' && !Array.isArray(cond)) {
        for (const op of Object.keys(cond)) if (!ops.includes(op)) problems.push(`${id}: unknown condition "${op}" on ${path}`);
        for (const op of ['matches', 'not_matches']) if (op in cond) {
          const p = cond[op];
          if (typeof p !== 'string' || p.length > 200) problems.push(`${id}: ${op} on ${path} must be a pattern of at most 200 characters`);
          // nested quantifiers such as (a+)+ can take forever on hostile input
          else if (/\([^)]*[+*}][^)]*\)\s*[+*{]/.test(p)) problems.push(`${id}: ${op} on ${path} has a nested quantifier; rewrite it without one`);
          else { try { new RegExp(p); } catch { problems.push(`${id}: ${op} on ${path} is not a valid pattern`); } }
        }
      }
    }
    if (r.max_calls !== undefined && !(Number.isInteger(r.max_calls) && r.max_calls >= 0)) problems.push(`${id}: max_calls must be a whole number`);
    cfg.rules.push({ id, tool: r.tool, when: r.when || {}, decision, reason: r.reason || '', max_calls: r.max_calls });
  });

  if (problems.length) throw new Error('config problems:\n  ' + problems.join('\n  '));
  return cfg;
}
