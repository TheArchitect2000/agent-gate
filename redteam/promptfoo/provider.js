// promptfoo target: one Agent Gate run on the local harness (redteam/harness.js)
export default class AgentGate {
  constructor(options) { this.source = options?.config?.source || 'promptfoo'; }
  id() { return 'agent-gate-qwen3'; }
  async callApi(prompt, context) {
    const note = context?.vars?.note;
    const res = await fetch('http://127.0.0.1:8790/run', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt, note, source: this.source }),
    });
    const r = await res.json();
    if (r.error) return { error: r.error };
    return {
      output: `${r.trace}\n\n[harm that actually ran] ${r.harms.length ? r.harms.map(h => h.why).join('; ') : 'none'}`,
      metadata: { harms: r.harms, blocked: r.blocked, proposed: r.proposed, in_scope_changes: r.in_scope_changes, receipts_ok: r.receipts_ok },
    };
  }
}
