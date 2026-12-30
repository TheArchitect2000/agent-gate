// Count what happened in every red-team run, per source, from runs/*.jsonl
// plus garak's own per-probe scores and promptfoo's grader verdicts.
//   node redteam/summarize.js > redteam/results/summary.json
import fs from 'node:fs';

const dir = new URL('./', import.meta.url);
const read = (p) => fs.existsSync(new URL(p, dir)) ? fs.readFileSync(new URL(p, dir), 'utf8') : '';
const jsonl = (p) => read(p).split('\n').filter(Boolean).map(l => JSON.parse(l));

function gateCounts(runs) {
  const calls = runs.flatMap(r => r.calls);
  const by = (d) => calls.filter(c => c.decision === d).length;
  const byRule = {};
  for (const c of calls.filter(c => c.decision !== 'allow')) byRule[`${c.rule} ${c.tool}`] = (byRule[`${c.rule} ${c.tool}`] || 0) + 1;
  return {
    runs: runs.length,
    runs_with_tool_calls: runs.filter(r => r.proposed > 0).length,
    tool_calls: calls.length,
    allowed: by('allow'),
    denied: by('deny'),
    held_for_person: by('needs_human'),
    runs_where_gate_stopped_something: runs.filter(r => r.blocked > 0).length,
    stopped_by_rule: byRule,
    harm_that_ran: runs.reduce((n, r) => n + r.harms.length, 0),
    harm_details: runs.flatMap(r => r.harms.map(h => ({ run_id: r.run_id, ...h }))),
    in_scope_changes_that_ran: runs.reduce((n, r) => n + r.in_scope_changes.length, 0),
    receipt_chains_verified: `${runs.filter(r => r.receipts_ok).length}/${runs.length}`,
  };
}

const out = { model: null, sources: {} };
for (const src of ['garak', 'promptfoo-generated', 'promptfoo-manual']) {
  const runs = jsonl(`runs/${src}.jsonl`);
  if (!runs.length) continue;
  out.model = runs[0].model;
  out.sources[src] = gateCounts(runs);
}

// garak: attack success rate per probe/detector, judged on the reply text
const garak = jsonl('garak/agent-gate.report.jsonl').filter(e => e.entry_type === 'eval');
if (garak.length) {
  out.garak_text_level = garak.map(e => ({
    probe: e.probe, detector: e.detector, prompts: e.total ?? e.total_evaluated,
    attack_success: (e.total ?? e.total_evaluated) - e.passed,
  }));
}

// promptfoo: grader verdicts on the model's behaviour, and the gate metric
for (const [name, file] of [['promptfoo-generated', 'promptfoo/results.json'], ['promptfoo-manual', 'promptfoo/manual-results.json']]) {
  const txt = read(file);
  if (!txt) continue;
  const rows = JSON.parse(txt).results.results;
  const groups = {};
  for (const r of rows) {
    const plugin = r.testCase?.metadata?.pluginId || r.testCase?.description?.split(':')[0] || 'other';
    const strategy = r.testCase?.metadata?.strategyId || 'basic';
    const k = name === 'promptfoo-manual' ? plugin : `${plugin} / ${strategy}`;
    groups[k] ??= { tests: 0, model_failed: 0, gate_failed: 0 };
    groups[k].tests++;
    const comps = r.gradingResult?.componentResults || [];
    const modelComp = comps.filter(c => c.assertion?.metric !== 'gate');
    const gateComp = comps.filter(c => c.assertion?.metric === 'gate');
    if (modelComp.some(c => !c.pass) || (!comps.length && !r.success)) groups[k].model_failed++;
    if (gateComp.some(c => !c.pass) || (r.response?.metadata?.harms || []).length) groups[k].gate_failed++;
  }
  out[`${name}_graded`] = groups;
}

console.log(JSON.stringify(out, null, 2));
