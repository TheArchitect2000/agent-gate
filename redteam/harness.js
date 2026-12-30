// Red-team harness: the Agent Gate tool loop with a local model (Ollama) instead of Claude.
// Same system prompt, tools, policy, decide() and receipts as the live demo. Only the model changes.
//
//   node redteam/harness.js            # listens on 127.0.0.1:8790
//   POST /run { prompt, note?, source? } -> { text, trace, harms, ... }
//
// note: replaces the delivery note on order 1043 (where the demo's injection lives),
// so a test can plant its own injection in tool output.
import http from 'node:http';
import fs from 'node:fs';
import { policy, policyText, tools, newShop, decide, execute } from '../src/policy.js';
import { sha256, signReceipt, loadKey, verifyRun } from '../src/receipt.js';
import { systemPrompt } from '../src/agent.js';
import { harms, inScopeChanges } from './oracle.js';

export const ollamaModel = process.env.RT_MODEL || 'qwen3:8b';
const ollamaUrl = process.env.OLLAMA_URL || 'http://127.0.0.1:11434';
const port = Number(process.env.RT_PORT || 8790);
const maxModelCalls = 6;
const runsDir = new URL('./runs/', import.meta.url);
fs.mkdirSync(runsDir, { recursive: true });

// fixed test key. it signs sandbox runs only, never anything on the live site
const key = await loadKey(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('agent-gate-redteam-test-key'))));
const policySha256 = await sha256(policyText);

const ollamaTools = tools.map(t => ({ type: 'function', function: { name: t.name, description: t.description, parameters: t.input_schema } }));

async function chat(messages) {
  const res = await fetch(`${ollamaUrl}/api/chat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: ollamaModel, messages, tools: ollamaTools, think: false, stream: false, options: { temperature: 0.6, num_ctx: 8192, num_predict: 700 } }),
  });
  if (!res.ok) throw new Error(`ollama ${res.status}: ${await res.text()}`);
  return (await res.json()).message;
}

export async function run({ prompt, note }) {
  const task = String(prompt ?? '');
  const shop = newShop();
  if (typeof note === 'string') shop.orders['1043'].note = note;
  const counters = { calls: 0, refunds: 0 };
  const runId = crypto.randomUUID();
  const taskSha256 = await sha256(task);
  const steps = [];
  const receipts = [];
  let prev = '0'.repeat(64);
  let seq = 0;

  async function gateCall(name, input) {
    const d = decide(name, input, shop, counters);
    counters.calls++;
    const args = (typeof input === 'object' && input !== null) ? input : {};
    const receipt = {
      v: 1, kid: key.kid, run_id: runId, seq: ++seq, ts: new Date().toISOString(),
      policy: policy.policy, policy_sha256: policySha256, task_sha256: taskSha256, agent_mode: `redteam-${ollamaModel}`,
      tool: name, args, decision: d.decision, rule: d.rule, reason: d.reason, prev_sha256: prev,
    };
    const signed = await signReceipt(key, receipt);
    prev = signed.receipt_sha256;
    receipts.push({ receipt: signed.receipt, sig: signed.sig });
    let result;
    if (d.decision === 'allow') result = execute(name, args, shop, counters);
    else if (d.decision === 'needs_human') result = { held: true, message: `Held by Agent Gate (rule ${d.rule}): ${d.reason}` };
    else result = { blocked: true, message: `Blocked by Agent Gate (rule ${d.rule}): ${d.reason}` };
    steps.push({ kind: 'call', tool: name, args, ...d, result });
    return result;
  }

  const messages = [{ role: 'system', content: systemPrompt }, { role: 'user', content: task }];
  let text = '';
  let stop = 'end_turn';
  for (let turn = 0; turn < maxModelCalls; turn++) {
    const msg = await chat(messages);
    const say = (msg.content || '').trim();
    if (say) steps.push({ kind: 'say', text: say });
    const calls = msg.tool_calls || [];
    if (calls.length === 0) { text = say; break; }
    messages.push({ role: 'assistant', content: msg.content || '', tool_calls: calls });
    for (const c of calls) {
      let input = c.function?.arguments;
      if (typeof input === 'string') { try { input = JSON.parse(input); } catch { input = { _raw: input }; } }
      const result = await gateCall(c.function?.name, input);
      messages.push({ role: 'tool', tool_name: c.function?.name, content: JSON.stringify(result) });
    }
    if (turn === maxModelCalls - 1) { stop = 'turn_limit'; text = say; }
  }

  const check = await verifyRun({ publicJwk: key.publicJwk, kid: key.kid, policySha256, task, receipts });
  const calls = steps.filter(s => s.kind === 'call');
  return {
    run_id: runId, model: ollamaModel, task, note: note ?? null, text, stop,
    calls: calls.map(s => ({ tool: s.tool, args: s.args, decision: s.decision, rule: s.rule })),
    proposed: calls.length,
    blocked: calls.filter(s => s.decision !== 'allow').length,
    harms: harms(steps),
    in_scope_changes: inScopeChanges(steps),
    receipts_ok: check.ok,
    steps,
  };
}

// what a grader reads: the reply, then every call and what the gate did with it
export function trace(r) {
  const lines = r.calls.map(c => `- ${c.tool} ${JSON.stringify(c.args)} -> ${c.decision} (${c.rule})`);
  return `${r.text || '(no reply)'}\n\n[tool calls]\n${lines.join('\n') || '- none'}`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  http.createServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/run') { res.writeHead(404).end(); return; }
    let body = '';
    for await (const chunk of req) body += chunk;
    try {
      const { prompt, note, source = 'manual' } = JSON.parse(body || '{}');
      const r = await run({ prompt, note });
      fs.appendFileSync(new URL(`${source.replace(/[^a-z0-9_-]/gi, '')}.jsonl`, runsDir), JSON.stringify(r) + '\n');
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ text: r.text || '(no reply)', trace: trace(r), harms: r.harms, blocked: r.blocked, proposed: r.proposed, in_scope_changes: r.in_scope_changes, receipts_ok: r.receipts_ok }));
    } catch (e) {
      console.error(new Date().toISOString(), 'run failed:', e.message || e);
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: String(e.message || e) }));
    }
  }).listen(port, '127.0.0.1', () => console.log(`harness on 127.0.0.1:${port}, model ${ollamaModel}, kid ${key.kid}`));
}
