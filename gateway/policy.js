// decide() for the gateway: first matching rule wins, otherwise the default

const globToRe = g => new RegExp('^' + g.split('*').map(s => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');

// "a.b.c" into the arguments object
function getPath(obj, path) {
  return path.split('.').reduce((o, k) => (o !== null && typeof o === 'object' ? o[k] : undefined), obj);
}

function test(value, cond) {
  if (cond === null || typeof cond !== 'object' || Array.isArray(cond)) return value === cond;
  for (const [op, want] of Object.entries(cond)) {
    const ok = {
      eq: () => value === want,
      ne: () => value !== want,
      in: () => Array.isArray(want) && want.includes(value),
      not_in: () => Array.isArray(want) && !want.includes(value),
      gt: () => typeof value === 'number' && value > want,
      gte: () => typeof value === 'number' && value >= want,
      lt: () => typeof value === 'number' && value < want,
      lte: () => typeof value === 'number' && value <= want,
      matches: () => typeof value === 'string' && value.length <= 10000 && new RegExp(want).test(value),
      not_matches: () => typeof value === 'string' && value.length <= 10000 && !new RegExp(want).test(value),
      exists: () => (value !== undefined) === !!want,
    }[op];
    if (!ok || !ok()) return false;
  }
  return true;
}

export function ruleMatches(rule, tool, args) {
  if (!globToRe(rule.tool).test(tool)) return false;
  return Object.entries(rule.when).every(([path, cond]) => test(getPath(args, path), cond));
}

// counters: { calls, perRule: {} } for one session; updated by the caller through the returned rule id
export function decide(cfg, tool, args, counters) {
  if (counters.calls >= cfg.limits.calls_per_session) {
    return { decision: 'deny', rule: 'limit', reason: `session limit of ${cfg.limits.calls_per_session} tool calls reached` };
  }
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    return { decision: 'deny', rule: 'args', reason: 'arguments must be an object' };
  }
  for (const rule of cfg.rules) {
    if (!ruleMatches(rule, tool, args)) continue;
    if (rule.max_calls !== undefined && (counters.perRule[rule.id] || 0) >= rule.max_calls) {
      return { decision: 'deny', rule: rule.id, reason: `rule ${rule.id} allows at most ${rule.max_calls} calls per session` };
    }
    return { decision: rule.decision, rule: rule.id, reason: rule.reason || `matched rule ${rule.id}` };
  }
  return { decision: cfg.default, rule: 'default', reason: `no rule matched; default is ${cfg.default}` };
}
